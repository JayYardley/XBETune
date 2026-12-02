"""Independent, bounded discovery of engine experiment leads.

Static evidence cannot prove that padding is unused or that a runtime ABI is safe.
Candidates include evidence and explicit blockers instead of silently installing hooks.
"""
from __future__ import annotations
from bisect import bisect_left
from dataclasses import dataclass, asdict
import struct
import time
from collections import OrderedDict
from .disasm import split_ops, parse_mem, branch_target
from .engine_experiments import classify, stack_abi, direct_target, retry_blob, clock_blob, heap_blob
from .patch import PatchError

@dataclass(frozen=True)
class Lead:
    kind: str
    address: int
    target: int | None
    evidence: tuple
    blockers: tuple
    def to_json(self):
        return asdict(self)

def _absolute(op):
    if "dword ptr" not in op:return None
    m=parse_mem(op)
    return m[3] if m and m[0] is None and m[1] is None else None

def _writable(xbe,va):
    s=xbe.section_of_va(va)
    return va%4==0 and s is not None and s.writable and xbe.read_va(va,4) is not None and va not in xbe.kernel_imports

def scan(result, max_functions=3000, max_instructions=250000):
    """Prioritize named/allocator functions, then bounded unnamed code analysis."""
    if result is None:return [],{"functions":0,"instructions":0,"truncated":False}
    started=time.perf_counter()
    funcs=result.funcs
    xbe=result.xbe
    # Bounded LRU: avoids decoding the same caller and callee for every lead.
    cache=OrderedDict()
    cached_instructions=0
    decode_calls=0
    cache_hits=0
    def instructions(va):
        nonlocal cached_instructions,decode_calls,cache_hits
        if va in cache:
            cache_hits+=1
            cache.move_to_end(va)
            return cache[va]
        decoded=result.disasm_function(va)
        decode_calls+=1
        if len(decoded)<=30000:
            while cache and cached_instructions+len(decoded)>50000:
                _,old=cache.popitem(last=False);cached_instructions-=len(old)
            cache[va]=decoded;cached_instructions+=len(decoded)
        return decoded
    # Cache ABI result per target (not per caller).
    abi_cache={}
    def abi(target,n):
        key=(target,n)
        if key not in abi_cache:
            try:
                returns=[o.strip().lower() for _,_,m,o in instructions(target) if m=="ret"]
                abi_cache[key]=bool(returns) and target in funcs and all((int(o,0) if o else 0)==n for o in returns)
            except ValueError:abi_cache[key]=False
        return abi_cache[key]
    names={va:f.name for va,f in funcs.items() if f.name}
    # KB names are research leads only, not equivalent to a matched ABI.
    learned={}
    for finding in result.findings:
        if finding.category=="kb_match":
            m=finding.data.get("match",{})
            if m.get("name") and m.get("confidence")=="confirmed":
                learned.setdefault(finding.va,set()).add(m["name"])
    for va,n in learned.items():
        if va not in names and len(n)==1:names[va]=next(iter(n))
    leads=[];counts={};timing=set();visited=0;total=0;truncated=False
    skipped=0
    classes={va:classify(name) for va,name in names.items()}
    writable_cache={}
    ordered=sorted(funcs.values(),key=lambda f:(not bool(f.name or f.kernel_calls),f.va))
    for f in ordered:
        if visited>=max_functions or total>=max_instructions:
            truncated=True;break
        # Prevent a huge discovered function from consuming the entire scan budget.
        if f.size>max_instructions-total or f.size>1024*1024:
            skipped+=1;truncated=True;continue
        ins=instructions(f.va)
        if len(ins)>max_instructions-total:
            skipped+=1;truncated=True;continue
        visited+=1;total+=len(ins)
        # Require RDTSC before subtraction, not just anywhere in the function.
        seen_tick=False
        for _,_,m,o in ins:
            if m=="rdtsc":seen_tick=True
            elif seen_tick and m in ("sub","sbb") and split_ops(o)[:1]==["eax"]:
                timing.add(f.va);break
        # Paired increment/decrement of the same absolute DWORD across functions.
        for a,n,m,o in ins:
            if m not in ("add","sub","inc","dec"):continue
            p=split_ops(o)
            if not p:continue
            v=_absolute(p[0])
            if v is None:continue
            if v not in writable_cache:writable_cache[v]=_writable(xbe,v)
            if not writable_cache[v]:continue
            d=counts.setdefault(v,{"add":[],"sub":[]})
            bucket=d["add" if m in ("add","inc") else "sub"]
            if len(bucket)<16:bucket.append((f.va,a))
        # FMV allocator context: named decoder, or a direct caller of a named decoder.
        if classes.get(f.va)=="FMV" or any(classes.get(t)=="FMV" for _,t in f.calls):
            for a,o,args in f.kernel_calls:
                if o in (165,166,184):
                    leads.append(Lead("FMV allocation",a,None,(f"Kernel allocator ordinal {o}",f"Decoder context at 0x{f.va:X}",f"Traced arguments: {args}"),
                                      ("Establish actual buffer ownership, lifetime, minimum decoder size and alignment",)))
    for va,d in counts.items():
        if d["add"] and d["sub"]:
            leads.append(Lead("heap counter",va,None,(f"Absolute writable DWORD; {len(d['add'])} increment and {len(d['sub'])} decrement sites (capped)",
                         "Examples: "+", ".join(f"0x{a:X}" for _,a in (d["add"]+d["sub"])[:4])),
                         ("Could be a counter unrelated to memory; verify free-byte semantics",)))
    # The scan's function discovery already recorded decoded direct call sites.
    # Verify exact opcode, displacement and executable mapping without decoding
    # every enclosing function again. Check ABI once per distinct target.
    for f in funcs.values():
        for call,t in f.calls:
            name=names.get(t)
            kind=classes.get(t) or ("clock correction" if t in timing else None)
            if not kind:continue
            old=xbe.read_va(call,5)
            source=xbe.section_of_va(call);dest=xbe.section_of_va(t)
            if not old or len(old)!=5 or old[0]!=0xe8 or source is None or dest is None or not source.executable or not dest.executable:
                continue
            if call+5+struct.unpack_from("<i",old,1)[0]!=t:continue
            evidence=[f"Decoded direct CALL to 0x{t:X}"]
            if name:evidence.append(("Symbol: " if getattr(funcs.get(t),"name",None) else "KB label: ")+name)
            if t in timing:evidence.append("RDTSC plus subtraction into EAX")
            blockers=["Verify semantic role and runtime context"]
            if kind in ("device retry","clock correction"):
                n=4 if kind=="device retry" else 0
                # Keep secondary decoding bounded even if named callers are numerous.
                if t in funcs and funcs[t].size<=65536 and (t in cache or decode_calls<max_functions+128) and abi(t,n):
                    evidence.append(f"Discovered RET cleanup: {n} bytes")
                else:blockers.append("Unsupported or unresolved stack cleanup")
            if kind=="device retry":blockers.append("Verify PP pointer layout, safe failure cleanup and enabled HD")
            if kind=="clock correction":blockers.append("Verify unsigned cycle delta and absence of BIOS compensation")
            leads.append(Lead(kind,call,t,tuple(evidence),tuple(blockers)))
    leads.sort(key=lambda x:(x.kind,x.address))
    return leads,{"functions":visited,"instructions":total,"truncated":truncated,
                  "skipped_large_functions":skipped,"decode_calls":decode_calls,"cache_hits":cache_hits,
                  "elapsed_seconds":round(time.perf_counter()-started,4)}

class PlacementIndex:
    """Exclude discovered functions, branch targets, xrefs and kernel thunks.
    Candidate padding must be file-backed, preloaded and uniform. Checks entire
    requested span, not just the first bytes. Runtime verification remains mandatory.
    """
    def __init__(self,result):
        self.result=result
        self.xbe=result.xbe
        spans=[(f.va,f.va+f.size) for f in result.funcs.values()]
        spans.extend((v,v+4) for v in self.xbe.kernel_imports)
        spans.extend((v,v+1) for v in result.xrefs)
        spans.extend((v,v+1) for v in getattr(result,"branch_destinations",()))
        spans.append((self.xbe.entry_point,self.xbe.entry_point+1))
        # Call targets are not always in the xref index.
        spans.extend((t,t+1) for f in result.funcs.values() for _,t in f.calls)
        # Treat all known function intervals as occupied; branch destinations
        # are captured in the main analyzer pass, not by re-decoding here.
        self.spans=[]
        for a,b in sorted(spans):
            if self.spans and a<=self.spans[-1][1]:
                self.spans[-1]=(self.spans[-1][0],max(b,self.spans[-1][1]))
            else:self.spans.append((a,b))
        self.ends=[b for _,b in self.spans]
    def find(self,size,executable=False,writable=False,exclude=(),limit=20):
        if size<=0 or size>65536 or limit<=0:raise ValueError("Invalid requested size or limit")
        found=[]
        for c in self.result.caves:
            if (executable and not c.exec_flag) or (writable and not c.writable):continue
            sec=self.xbe.section_of_va(c.va)
            if sec is None or not sec.flags&2:continue
            if executable and not sec.executable or writable and not sec.writable:continue
            if writable and c.fill!=0:continue
            if c.fill not in (0,0x90,0xcc):continue
            start=(c.va+3)&~3
            end=min(c.va+c.size,sec.vaddr+sec.vsize,sec.vaddr+sec.raw_size)
            i=bisect_left(self.ends,start+1)
            blocked=list(self.spans[i:bisect_left(self.ends,end)+1])
            blocked.extend(exclude)
            for a,b in sorted(blocked):
                if b<=start:continue
                if a>=start+size:break
                start=(max(start,b)+3)&~3
            if start+size>end:continue
            old=self.xbe.read_va(start,size)
            if old!=bytes([c.fill])*size:continue
            found.append(start)
            if len(found)>=limit:break
        return found

def suggest_placement(result,kind,call,heap_sources=(),buffers=1):
    """Find code/data storage sized from the actual generated payload.
    No modifications or executable exports occur here.
    """
    _,target=direct_target(result.xbe,result,call)
    if kind=="device retry":
        stack_abi(result,target,4);n=len(retry_blob(call,target,buffers=buffers));d=0
    elif kind=="clock correction":
        stack_abi(result,target,0);n=len(clock_blob(call,target,1,1));d=0
    elif kind=="heap telemetry":
        if len(heap_sources) not in (1,2) or len(set(heap_sources))!=len(heap_sources) or not all(_writable(result.xbe,s) for s in heap_sources):
            raise PatchError("Choose one or two distinct writable heap-counter candidates")
        d=8*len(heap_sources);n=len(heap_blob(call,target,call,heap_sources))
    else:raise PatchError("This experiment does not use injected code")
    idx=PlacementIndex(result)
    avoid=[(call,call+5),(target,target+1)]+[(s,s+4) for s in heap_sources]
    for cave in idx.find(n,executable=True,exclude=avoid):
        if not d:return cave,None,n,d
        data=idx.find(d,writable=True,exclude=avoid+[(cave,cave+n)])
        if data:return cave,data[0],n,d
    raise PatchError(f"No static padding candidate fits {n} code and {d} data bytes. Consider section expansion.")
