"""Bounded consumer audit of exact allocation result slots.

Only indexed direct references and a short local register-flow window are
examined. Computed aliases, data-table pointers, concurrent readers and
unindexed calls are not ruled out; no result authorizes reordering.
"""
from dataclasses import dataclass
from . import allocation_dependencies as D,heap_inventory as H
from .disasm import split_ops,parse_mem,parse_imm,REG_FAMILY
import struct

MAX_SLOTS=64
MAX_REFS=2048
MAX_DECODE_BYTES=250000
WINDOW=8
REGS=("eax","ecx","edx","ebx","esp","ebp","esi","edi")
KINDS=("expected_store","other_write","read_null_check","read_dereference","read_escape","read_unresolved","address_reference","unresolved_reference")

@dataclass(frozen=True)
class Reference:
    address:int
    kind:str

def mem_absolute(op,slot):
    if ":" in op:return False
    m=parse_mem(op)
    return bool(m and m[0] is None and m[1] is None and m[3]==slot)

def loaded_use(x,ins,i,reg,branches):
    live={reg};end=ins[i][0]+ins[i][1]
    for va,n,m,ops in ins[i+1:i+1+WINDOW]:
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
        if m in ("test","cmp") and len(p)==2 and p[0] in names and (p[1]==p[0] and m=="test" or parse_imm(p[1])==0):
            return "read_null_check"
        # A pointer passed as an argument or stored elsewhere is an escape,
        # not an identified consumer ABI or proof of exclusive ownership.
        if (m=="push" and p and p[0] in names) or (m=="mov" and len(p)==2 and "[" in p[0] and p[1] in names):
            return "read_escape"
        if any((v:=parse_mem(o)) and (v[0] in names or v[1] in names) for o in p):
            return "read_dereference"
        # Do not carry a register through unknown instructions, even if
        # the disassembler's textual operands appear unrelated.
        break
    return "read_unresolved"

def classify(x,ins,i,slot,expected,branches):
    va,n,m,ops=ins[i];raw=x.read_va(va,n);p=split_ops(ops)
    if any(va+k in branches for k in range(1,n)):return "unresolved_reference"
    store=H.slot_store(raw) if m=="mov" else None
    if store and store[1]==slot:
        return "expected_store" if va in expected and store[0]==0 else "other_write"
    load=H.slot_load(raw) if m=="mov" else None
    if load and load[1]==slot:return loaded_use(x,ins,i,load[0],branches)
    if raw==b"\xff\x35"+struct.pack("<I",slot):return "read_escape"
    if any(parse_imm(o)==slot for o in p) or (m=="lea" and any(mem_absolute(o,slot) for o in p)):return "address_reference"
    if p and mem_absolute(p[0],slot) and m not in ("cmp","test","push","call","jmp"):
        return "other_write"
    if m in ("cmp","test") and len(p)==2 and mem_absolute(p[0],slot) and parse_imm(p[1])==0:return "read_null_check"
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
    remaining=MAX_DECODE_BYTES;refs_left=MAX_REFS;decoded={};result={}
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
            refs_left-=1;kind="unresolved_reference"
            f=res.func_at(va) if hasattr(res,"func_at") else None
            if f is not None and va not in interior:
                fn=f.va
                if fn not in decoded:
                    if not 0<f.size<=remaining:
                        limited=True;decoded[fn]=([], {})
                    else:
                        remaining-=f.size;ins=res.disasm_function(fn);decoded[fn]=(ins,{v[0]:i for i,v in enumerate(ins)})
                ins,index=decoded[fn]
                if va in index:kind=classify(x,ins,index[va],slot,expected,branches)
            observations.append(Reference(va,kind))
        result[slot]=observations
    return result,limited

def summary(x,res):
    result,limited=scan(x,res)
    counts=dict.fromkeys(KINDS,0)
    for refs in result.values():
        for r in refs:counts[r.kind]+=1
    return {"slots":len(result),"counts":counts,"truncated":limited}

def clean(v):
    if not isinstance(v,dict) or type(v.get("truncated"))!=bool or type(v.get("slots"))!=int or not 0<=v["slots"]<=MAX_SLOTS:return None
    c=v.get("counts")
    if not isinstance(c,dict) or any(type(c.get(k))!=int or not 0<=c[k]<=MAX_REFS for k in KINDS) or sum(c[k] for k in KINDS)>MAX_REFS or (not v["slots"] and any(c[k] for k in KINDS)):return None
    return {"slots":v["slots"],"counts":{k:c[k] for k in KINDS},"truncated":v["truncated"]}
