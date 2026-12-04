"""Bounded consumer audit of exact allocation result slots.

Only indexed direct references and a short local register-flow window are
examined. Computed aliases, data-table pointers, concurrent readers and
unindexed calls are not ruled out; no result authorizes reordering.
"""
from dataclasses import dataclass
from . import allocation_dependencies as D,heap_inventory as H
from .disasm import split_ops,parse_mem,parse_imm,branch_target
from .allocation_lifetime import exact_call
import struct

MAX_SLOTS=64
MAX_REFS=2048
MAX_DECODE_BYTES=250000
WINDOW=8
REGS=("eax","ecx","edx","ebx","esp","ebp","esi","edi")
BASE_KINDS=("expected_store","other_write","read_null_check","read_dereference","read_escape","read_unresolved","address_reference","unresolved_reference")
EXTRA_KINDS=("read_null_branch","read_leaf_dereference","read_release")
KINDS=BASE_KINDS+EXTRA_KINDS
MAX_LEAVES=128
MAX_LEAF_BYTES=32

@dataclass(frozen=True)
class Reference:
    address:int
    kind:str
    paths:tuple=()
    return_value:int|None=None
    owner:int|None=None

def mem_absolute(op,slot):
    if ":" in op:return False
    m=parse_mem(op)
    return bool(m and m[0] is None and m[1] is None and m[3]==slot)

def null_branch(x,ins,i,branches):
    """An immediate conditional zero/nonzero split, not proof of recovery."""
    if i+2>=len(ins):return False
    va,n,_,_=ins[i];a,size,m,o=ins[i+1];fall=ins[i+2][0]
    if a!=va+n or fall!=a+size or any(a+k in branches for k in range(size)):return False
    if m not in ("je","jz","jne","jnz"):return False
    raw=x.read_va(a,size)
    if not raw or not ((size==2 and raw[0] in (0x74,0x75)) or (size==6 and raw[:2] in (b"\x0f\x84",b"\x0f\x85"))):return False
    target=branch_target(m,o)
    delta=struct.unpack_from("<b" if size==2 else "<i",raw,1 if size==2 else 2)[0]
    return target==fall+delta and target!=fall and any(row[0]==target for row in ins)

def next_call(x,ins,i,branches,resolve):
    if i+1>=len(ins):return "read_escape"
    a,n,_,_=ins[i];row=ins[i+1]
    if row[0]!=a+n or any(row[0]+k in branches for k in range(row[1])):return "read_escape"
    if exact_call(x,row,171):return "read_release"
    va,size,m,_=row
    raw=x.read_va(va,size)
    if resolve is not None and m=="call" and size==5 and raw and raw[0]==0xe8:
        target=va+5+struct.unpack_from("<i",raw,1)[0]
        if resolve(target):return "read_leaf_dereference"
    return "read_escape"

def leaf_reader(x,res,target):
    """Exact stdcall leaf: load sole stack arg, load DWORD through it, RET 4.

    No other writes, calls, branches, register effects (except EAX),
    or stack manipulation. Still not proof of valid pointer or runtime use.
    """
    f=getattr(res,"funcs",{}).get(target)
    if not f or not 0<f.size<=MAX_LEAF_BYTES:return False
    sec=x.section_of_va(target)
    if not sec or not sec.executable or target+f.size>sec.vaddr+min(sec.vsize,sec.raw_size):return False
    raw=x.read_va(target,f.size)
    if not raw or not raw.startswith(b"\x8b\x44\x24\x04") or not raw.endswith(b"\xc2\x04\x00"):return False
    body=raw[4:-3]
    if not (body==b"\x8b\x00" or len(body)==3 and body[:2]==b"\x8b\x40" or len(body)==6 and body[:2]==b"\x8b\x80"):return False
    # Exact decoding boundaries and no alternate interior entry.
    ins=res.disasm_function(target)
    if [(a,n,m) for a,n,m,_ in ins]!=[(target,4,"mov"),(target+4,len(body),"mov"),(target+4+len(body),3,"ret")]:return False
    branches=getattr(res,"branch_destinations",set());refs=getattr(res,"xrefs",{})
    return not any(v in branches or v in refs for v in range(target+1,target+f.size))

def loaded_use(x,ins,i,reg,branches,resolve=None,observe=None):
    live={reg};end=ins[i][0]+ins[i][1]
    for j in range(i+1,min(len(ins),i+1+WINDOW)):
        va,n,m,ops=ins[j]
        if va!=end or any(va+k in branches for k in range(n)):break
        end=va+n;raw=x.read_va(va,n);p=split_ops(ops)
        if raw==b"\x90":continue
        copy=H.reg_copy(raw) if m=="mov" else None
        if copy:
            dst,src=copy
            if src in live:live.add(dst)
            else:live.discard(dst)
            if not live:break
            continue
        names={REGS[r] for r in live}
        if len(p)==2 and p[0] in names and ((m=="test" and p[1]==p[0]) or (m=="cmp" and parse_imm(p[1])==0)):
            if null_branch(x,ins,j,branches):
                if observe is not None:observe(j)
                return "read_null_branch"
            return "read_null_check"
        # Follow only a single exact PUSH plus immediate known call. Unknown
        # callees and any other pointer store remain escapes.
        if m=="push" and len(p)==1 and p[0] in names:
            if raw and len(raw)==1 and raw[0] in {0x50+r for r in live}:return next_call(x,ins,j,branches,resolve)
            return "read_escape"
        if m=="mov" and len(p)==2 and "[" in p[0] and p[1] in names:return "read_escape"
        if any((v:=parse_mem(o)) and (v[0] in names or v[1] in names) for o in p):
            return "read_dereference"
        # Do not carry a register through unknown instructions, even if
        # the disassembler's textual operands appear unrelated.
        break
    return "read_unresolved"

def classify(x,ins,i,slot,expected,branches,resolve=None,observe=None):
    va,n,m,ops=ins[i];raw=x.read_va(va,n);p=split_ops(ops)
    if any(va+k in branches for k in range(1,n)):return "unresolved_reference"
    store=H.slot_store(raw) if m=="mov" else None
    if store and store[1]==slot:
        return "expected_store" if va in expected and store[0]==0 else "other_write"
    load=H.slot_load(raw) if m=="mov" else None
    if load and load[1]==slot:return loaded_use(x,ins,i,load[0],branches,resolve,observe)
    if raw==b"\xff\x35"+struct.pack("<I",slot):return next_call(x,ins,i,branches,resolve)
    if any(parse_imm(o)==slot for o in p) or (m=="lea" and any(mem_absolute(o,slot) for o in p)):return "address_reference"
    if p and mem_absolute(p[0],slot) and m not in ("cmp","test","push","call","jmp"):
        return "other_write"
    if m=="cmp" and len(p)==2 and p[0].startswith("dword ptr [") and mem_absolute(p[0],slot) and parse_imm(p[1])==0:
        if null_branch(x,ins,i,branches):
            if observe is not None:observe(i)
            return "read_null_branch"
        return "read_null_check"
    return "unresolved_reference"

def scan(x,res,rows=None):
    if rows is None:rows,limited=D.audit(x,res)
    else:limited=False
    targets={}
    for r in rows:
        if r.status!="local_independent_blocks":continue
        for slot,store in zip(r.slots,r.stores):
            targets.setdefault(slot,set()).add(store)
    if len(targets)>MAX_SLOTS:limited=True
    branches=getattr(res,"branch_destinations",set());xref=getattr(res,"xrefs",{})
    remaining=MAX_DECODE_BYTES;refs_left=MAX_REFS;decoded={};result={};leaves={}
    def resolve(target):
        nonlocal limited
        if target not in leaves:
            if len(leaves)>=MAX_LEAVES:limited=True;return False
            leaves[target]=leaf_reader(x,res,target)
        return leaves[target]
    for slot,expected in sorted(targets.items())[:MAX_SLOTS]:
        # Include interior-byte indexed references and expected stores. An
        # interior reference is unresolved, not a complete DWORD access.
        refs=set(expected);interior=set()
        for k in range(4):
            addresses=xref.get(slot+k,())
            if len(addresses)>MAX_REFS:limited=True
            refs.update(addresses[:MAX_REFS])
            if k:interior.update(addresses[:MAX_REFS])
        observations=[]
        for va in sorted(refs):
            if refs_left<=0:limited=True;break
            refs_left-=1;kind="unresolved_reference";paths=[];values=[]
            f=res.func_at(va) if hasattr(res,"func_at") else None
            if f is not None and va not in interior:
                fn=f.va
                if fn not in decoded:
                    if not 0<f.size<=remaining:
                        limited=True;decoded[fn]=([], {})
                    else:
                        remaining-=f.size;ins=res.disasm_function(fn);decoded[fn]=(ins,{v[0]:i for i,v in enumerate(ins)})
                ins,index=decoded[fn]
                if va in index:
                    from .allocation_failure_paths import inspect
                    def observe(j):
                        result=inspect(x,ins,j,branches,detail=True)
                        if result is None:paths.extend(("null_unresolved","nonnull_unresolved"))
                        else:
                            categories,value=result;paths.extend(categories);values.append(value)
                    kind=classify(x,ins,index[va],slot,expected,branches,resolve,observe)
            observations.append(Reference(va,kind,tuple(paths),values[0] if values else None,f.va if f is not None else None))
        result[slot]=observations
    return result,limited

def summary(x,res):
    result,limited=scan(x,res)
    from .allocation_failure_paths import KINDS as PATH_KINDS
    counts=dict.fromkeys(KINDS,0);paths=dict.fromkeys(PATH_KINDS,0);roots=set()
    for refs in result.values():
        for r in refs:
            counts[r.kind]+=1
            for k in r.paths:paths[k]+=1
            if r.owner is not None and r.return_value is not None:roots.add((r.owner,r.return_value))
    from .allocation_caller_paths import summary as caller_summary
    return {"slots":len(result),"counts":counts,"truncated":limited,"failure_paths":paths,"caller_paths":caller_summary(x,res,roots)}

def clean(v):
    if not isinstance(v,dict) or type(v.get("truncated"))!=bool or type(v.get("slots"))!=int or not 0<=v["slots"]<=MAX_SLOTS:return None
    c=v.get("counts")
    if not isinstance(c,dict):return None
    # Legacy reports predate the additional consumer categories.
    keys=KINDS if any(k in c for k in EXTRA_KINDS) else BASE_KINDS
    if any(type(c.get(k))!=int or not 0<=c[k]<=MAX_REFS for k in keys) or sum(c[k] for k in keys)>MAX_REFS or (not v["slots"] and any(c[k] for k in keys)):return None
    result={"slots":v["slots"],"counts":{k:c[k] for k in keys},"truncated":v["truncated"]}
    if "failure_paths" in v:
        from .allocation_failure_paths import clean as clean_paths
        paths=clean_paths(v["failure_paths"],c.get("read_null_branch",0))
        if paths is None:return None
        result["failure_paths"]=paths
    if "caller_paths" in v:
        from .allocation_caller_paths import clean as clean_callers
        callers=clean_callers(v["caller_paths"])
        if callers is None or ("failure_paths" not in result) or (callers["edges"] and not (result["failure_paths"]["null_constant_return"] or result["failure_paths"]["null_cleanup_return"])):return None
        result["caller_paths"]=callers
    return result
