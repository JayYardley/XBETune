"""Independent, bounded discovery of engine experiment leads.

Static evidence cannot prove that padding is unused or that a runtime ABI is safe.
Candidates include evidence and explicit blockers instead of silently installing hooks.
"""
from __future__ import annotations
from bisect import bisect_left
from dataclasses import dataclass, asdict
import struct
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
    funcs=result.funcs
    xbe=result.xbe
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
    ordered=sorted(funcs.values(),key=lambda f:(not bool(f.name or f.kernel_calls),f.va))
    for f in ordered:
        if visited>=max_functions or total>=max_instructions:
            truncated=True;break
        ins=result.disasm_function(f.va)
        if len(ins)>max_instructions-total:
            truncated=True;break
        visited+=1;total+=len(ins)
        mn=[m for _,_,m,_ in ins]
        # RDTSC followed by a subtract into EAX: timing lead, not a proven cycle delta.
        if "rdtsc" in mn and any(m in ("sub","sbb") and split_ops(o)[:1]==["eax"] for _,_,m,o in ins):
            timing.add(f.va)
        # Paired increment/decrement of the same absolute DWORD across functions.
        for a,n,m,o in ins:
            p=split_ops(o)
            if m not in ("add","sub","inc","dec") or not p:continue
            v=_absolute(p[0])
            if v is None or not _writable(xbe,v):continue
            d=counts.setdefault(v,{"add":[],"sub":[]})
            bucket=d["add" if m in ("add","inc") else "sub"]
            if len(bucket)<16:bucket.append((f.va,a))
        # FMV allocator context: named decoder, or a direct caller of a named decoder.
        decoder_calls=[t for _,t in f.calls if classify(names.get(t))=="FMV"]
        if classify(names.get(f.va))=="FMV" or decoder_calls:
            for a,o,args in f.kernel_calls:
                if o in (165,166,184):
                    leads.append(Lead("FMV allocation",a,None,(f"Kernel allocator ordinal {o}",f"Decoder context at 0x{f.va:X}",f"Traced arguments: {args}"),
                                      ("Establish actual buffer ownership, lifetime, minimum decoder size and alignment",)))
    for va,d in counts.items():
        if d["add"] and d["sub"]:
            leads.append(Lead("heap counter",va,None,(f"Absolute writable DWORD; {len(d['add'])} increment and {len(d['sub'])} decrement sites (capped)",
                         "Examples: "+", ".join(f"0x{a:X}" for _,a in (d["add"]+d["sub"])[:4])),
                         ("Could be a counter unrelated to memory; verify free-byte semantics",)))
    for f in funcs.values():
        for call,t in f.calls:
            name=names.get(t)
            kind=classify(name) or ("clock correction" if t in timing else None)
            if not kind:continue
            try:direct_target(xbe,result,call)
            except (PatchError,ValueError,struct.error):continue
            evidence=[f"Decoded direct CALL to 0x{t:X}"]
            if name:evidence.append(("Symbol: " if getattr(funcs.get(t),"name",None) else "KB label: ")+name)
            if t in timing:evidence.append("RDTSC plus subtraction into EAX")
            blockers=["Verify semantic role and runtime context"]
            if kind in ("device retry","clock correction"):
                n=4 if kind=="device retry" else 0
                try:stack_abi(result,t,n);evidence.append(f"Discovered RET cleanup: {n} bytes")
                except (PatchError,ValueError):blockers.append("Unsupported or unresolved stack cleanup")
            if kind=="device retry":blockers.append("Verify PP pointer layout, safe failure cleanup and enabled HD")
            if kind=="clock correction":blockers.append("Verify unsigned cycle delta and absence of BIOS compensation")
            leads.append(Lead(kind,call,t,tuple(evidence),tuple(blockers)))
    leads.sort(key=lambda x:(x.kind,x.address))
    return leads,{"functions":visited,"instructions":total,"truncated":truncated}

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
        spans.append((self.xbe.entry_point,self.xbe.entry_point+1))
        # Call targets are not always in the xref index.
        spans.extend((t,t+1) for f in result.funcs.values() for _,t in f.calls)
        # Disassemble only functions near possible executable padding; limit work
        # by treating all known function intervals as occupied.
        self.spans=[]
        for a,b in sorted(spans):
            if self.spans and a<=self.spans[-1][1]:
                self.spans[-1]=(self.spans[-1][0],max(b,self.spans[-1][1]))
            else:self.spans.append((a,b))
        self.ends=[b for _,b in self.spans]
    def find(self,size,executable=False,writable=False,exclude=(),limit=20):
        if size<=0 or size>65536:raise ValueError("Invalid requested size")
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
