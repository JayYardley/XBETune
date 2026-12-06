"""Read-only capacity evidence for a narrowly recognized linear arena.

Recognizes exact immediate kernel backing allocations followed by base/cursor
initialization and a matching end pointer, plus a checked bump-allocation path.
These are structural leads, not authorization to reduce heap capacity.
"""
from dataclasses import dataclass
import struct
from .allocation_lifetime import ALLOC,exact_call
from .heap_inventory import _writable
from .disasm import branch_target

MAX_BYTES=16*1024*1024
LIMIT=128
MAX_CAPACITY=256*1024*1024
COUNT_KEYS=("initialized_arenas","checked_bump_arenas","ambiguous_arenas")

@dataclass(frozen=True)
class Arena:
    call:int
    base:int
    cursor:int
    end:int
    capacity:int
    checked_bumps:tuple=()
    ambiguous:bool=False

def absolute(raw,prefix):
    if raw and len(raw)==len(prefix)+4 and raw.startswith(prefix):
        return struct.unpack_from("<I",raw,len(prefix))[0]
    return None

def bump_increment(raw):
    # The accumulator and generic ModRM forms are equivalent unsigned adds
    # for positive immediates; reject sign-extended negatives and zero.
    n=absolute(raw,b"\x05")
    if n is None:n=absolute(raw,b"\x81\xc0")
    if n is None and raw and len(raw)==3 and raw[:2]==b"\x83\xc0":
        n=raw[2] if raw[2]<128 else None
    return n if n and n<=0x7fffffff else None

def dynamic_increment(raw):
    """Exact ADD EAX,other GPR; no memory operand or stack/frame register.

    This supports observing a checked variable-size bump. It does not prove
    an upper bound on any future request; the resize planner still rejects it.
    """
    if not raw or len(raw)!=2:return None
    regs={1:"ecx",2:"edx",3:"ebx",6:"esi",7:"edi"}
    if raw[0]==1 and raw[1]&0xc7==0xc0:return regs.get((raw[1]>>3)&7)
    if raw[0]==3 and raw[1]&0xf8==0xc0:return regs.get(raw[1]&7)
    return None

def adjacent(ins,branches,*,allow_first=False):
    return all(a+n==b for (a,n,_,_), (b,_,_,_) in zip(ins,ins[1:])) and not any(
        a+j in branches for i,(a,n,_,_) in enumerate(ins) for j in range(n)
        if not (allow_first and i==j==0))

def scan(x,res):
    if not hasattr(res,"disasm_function"):return [],False
    funcs=getattr(res,"funcs",{})
    branches=getattr(res,"branch_destinations",set())
    budget=MAX_BYTES;truncated=False;found=[];decoded=[]
    ordered=sorted(funcs.values(),key=lambda f:(not any(o in ALLOC for _,o,_ in getattr(f,"kernel_calls",())),f.va))
    for f in ordered:
        if budget<=0:truncated=True;break
        if not 0<f.size<=budget:truncated=True;continue
        budget-=f.size
        ins=res.disasm_function(f.va)
        # Retain only functions with plausible exact absolute cursor loads.
        if any(v[2]=="mov" and x.read_va(v[0],1)==b"\xa1" for v in ins):decoded.append(ins)
        calls={a:o for a,o,_ in getattr(f,"kernel_calls",()) if o in ALLOC}
        for i,cur in enumerate(ins):
            a,n,_,_=cur;o=calls.get(a)
            if o is None or not exact_call(x,cur,o) or i<1 or i+4>=len(ins):continue
            seq=ins[i-1:i+5]
            if not adjacent(seq,branches,allow_first=True):continue
            # push imm32 (size, final stdcall push); call [allocator];
            # mov [base],eax; mov [cursor],eax;
            # lea ecx,[eax+size]; mov [end],ecx.
            if [p[2] for p in seq]!=["push","call","mov","mov","lea","mov"]:continue
            raw=[x.read_va(p[0],p[1]) for p in seq]
            capacity=absolute(raw[0],b"\x68")
            if capacity is None or not 0<capacity<=MAX_CAPACITY:continue
            base=absolute(raw[2],b"\xa3")
            cursor=absolute(raw[3],b"\xa3")
            extent=absolute(raw[4],b"\x8d\x88")
            end=absolute(raw[5],b"\x89\x0d")
            if extent!=capacity or None in (base,cursor,end) or len({base,cursor,end})!=3:continue
            if not all(_writable(x,v) for v in (base,cursor,end)):continue
            if len(found)>=LIMIT:truncated=True;continue
            found.append(Arena(a,base,cursor,end,capacity))
    # Second pass over the already bounded decoded bytes. Match a specific
    # overflow-guarded, exclusive-end unsigned bump allocation.
    by_cursor={}
    for a in found:by_cursor.setdefault(a.cursor,[]).append(a)
    bumps={a.call:[] for a in found}
    for ins in decoded:
        for i in range(len(ins)-5):
            seq=ins[i:i+6]
            if [p[2] for p in seq]!=["mov","add","jb","cmp","ja","mov"]:continue
            if not adjacent(seq,branches,allow_first=True):continue
            raw=[x.read_va(p[0],p[1]) for p in seq]
            cursor=absolute(raw[0],b"\xa1")
            if cursor not in by_cursor:continue
            size=bump_increment(raw[1])
            end=absolute(raw[3],b"\x3b\x05")
            variable=dynamic_increment(raw[1])
            if (not size and not variable) or absolute(raw[5],b"\xa3")!=cursor:continue
            fail=branch_target(seq[2][2],seq[2][3])
            if fail is None or fail!=branch_target(seq[4][2],seq[4][3]) or fail<seq[-1][0]+seq[-1][1] or not any(v[0]==fail for v in ins):continue
            for a in by_cursor[cursor]:
                if end==a.end and (variable or size<=a.capacity) and len(bumps[a.call])<LIMIT:
                    bumps[a.call].append(seq[0][0])
    owners={}
    for a in found:
        for slot in (a.base,a.cursor,a.end):owners[slot]=owners.get(slot,0)+1
    result=([Arena(a.call,a.base,a.cursor,a.end,a.capacity,tuple(bumps[a.call]),
                  any(owners[s]>1 for s in (a.base,a.cursor,a.end))) for a in found],truncated)
    return result

def summary(x,res):
    arenas,truncated=scan(x,res)
    return {"counts":{"initialized_arenas":len(arenas),
            "checked_bump_arenas":sum(bool(a.checked_bumps) and not a.ambiguous for a in arenas),
            "ambiguous_arenas":sum(a.ambiguous for a in arenas)},"truncated":truncated}

def usage(arena,base,cursor,end):
    """Validate one externally observed triple; no minimum-safe claim."""
    if arena.ambiguous or not arena.checked_bumps:raise ValueError("Arena usage semantics are unresolved")
    if any(type(v)!=int or not 0<v<=0xffffffff for v in (base,cursor,end)) or not base<=cursor<=end or end-base!=arena.capacity:
        raise ValueError("Observed pointer values do not agree with the recognized capacity")
    return {"capacity_bytes":arena.capacity,"observed_cursor_bytes":cursor-base,
            "remaining_cursor_bytes":end-cursor}

def describe(x,res):
    arenas,truncated=scan(x,res)
    lines=["Linear arena capacity leads (exact recognized initialization only).",
           "No safe minimum capacity can be inferred from static code.",""]
    for a in arenas:
        status="ambiguous shared slots" if a.ambiguous else "checked bump path found" if a.checked_bumps else "usage semantics unresolved"
        lines.append(f"Base slot 0x{a.base:08X}: {a.capacity:,} requested bytes; {status}.")
    if not arenas:lines.append("No supported linear arena initialization found.")
    if truncated:lines.append("Scan budget reached; findings are incomplete.")
    return "\n".join(lines)
