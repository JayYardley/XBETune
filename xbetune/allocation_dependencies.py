"""Read-only dependency audit for potential contiguous allocation ordering.

Recognize only adjacent, independent-looking immediate argument/call/store
blocks. This does not prove safe reordering: kernel allocator side effects,
failure handling, asynchronous readers, aliases and address-dependent
consumers are outside the bounded local audit. No patch recipes are emitted.
"""
from dataclasses import dataclass
import struct
from . import allocation_order as O,heap_inventory as H
from .allocation_lifetime import exact_call

BASE_KEYS=("pairs","local_independent_blocks","shared_result_slot","intervening_operations",
      "unresolved_arguments_or_result","branch_or_reference","larger_later_candidates")
KEYS=BASE_KEYS+("local_initialization_gap","larger_later_gap_candidates")
SUPPORTED=("local_independent_blocks","local_initialization_gap")
MAX_SPAN=128
MAX_GAP_BYTES=20

def initialization_gap(x,ins,start,end,slots,branches):
    """Exact absolute DWORD immediate stores and NOPs only.
    No stack/register reads, flag changes, calls, or pointer-slot writes.
    This is a local observation, not a proof of concurrent independence.
    """
    if not 0<end-start<=MAX_GAP_BYTES:return None
    cursor=start;targets=[]
    for va,n,m,_ in ins:
        if va<start:continue
        if va>=end:break
        if va!=cursor or va+n>end or any(va+k in branches for k in range(n)):return None
        raw=x.read_va(va,n)
        if raw==b"\x90":pass
        elif m=="mov" and n==10 and raw and raw[:2]==b"\xc7\x05":
            slot,value=struct.unpack_from("<II",raw,2)
            if slot in slots or slot in targets or not H._writable(x,slot):return None
            # Require preloaded, file-backed global storage, not an
            # allocator return or a guessed hardware register.
            sec=x.section_of_va(slot)
            if not sec.flags&2:return None
            targets.append(slot)
        else:return None
        cursor=va+n
    return tuple(targets) if cursor==end and targets else None

@dataclass(frozen=True)
class Audit:
    earlier:int
    later:int
    status:str
    larger_later:bool
    slots:tuple=()
    stores:tuple=()
    gap_slots:tuple=()

def result_block(x,ins,i,ordinal,branches):
    n={165:1,166:5}.get(ordinal)
    if n is None or i<n or i+1>=len(ins):return None
    if O.immediate_request(x,ins,i,ordinal,branches) is None:return None
    seq=ins[i-n:i+2]
    if any(a[0]+a[1]!=b[0] for a,b in zip(seq,seq[1:])):return None
    va,size,m,_=seq[-1]
    store=H.slot_store(x.read_va(va,size)) if m=="mov" else None
    if not store or store[0]!=0 or not H._writable(x,store[1]):return None
    return seq[0][0],va+size,store[1]

def audit(x,res,rows=None):
    if rows is None:rows,limited=O.scan(x,res)
    else:limited=False
    branches=getattr(res,"branch_destinations",set())
    # Index only functions with both selected calls; do not repeatedly decode
    # large functions or assume the nearest address is the enclosing function.
    locations={}
    needed={v for r in rows for v in (r.earlier,r.later)}
    for fn,f in getattr(res,"funcs",{}).items():
        for va,o,_ in getattr(f,"kernel_calls",()):
            if va in needed and o in (165,166):locations.setdefault(va,[]).append((fn,o))
    decoded={};remaining=O.MAX_BYTES;out=[]
    for row in rows[:O.LIMIT]:
        a,b=locations.get(row.earlier,[]),locations.get(row.later,[])
        status="unresolved_arguments_or_result";slots=();stores=();gap_slots=()
        if len(a)==len(b)==1 and a[0][0]==b[0][0]:
            fn,ordinal=a[0];_,later_ordinal=b[0]
            if fn not in decoded:
                f=res.funcs[fn]
                if not 0<f.size<=remaining:
                    limited=True;continue
                remaining-=f.size
                ins=res.disasm_function(fn)
                decoded[fn]=(ins,{r[0]:i for i,r in enumerate(ins)})
            ins,index=decoded[fn]
            i,j=index.get(row.earlier),index.get(row.later)
            if i is not None and j is not None and i<j:
                left=result_block(x,ins,i,ordinal,branches)
                right=result_block(x,ins,j,later_ordinal,branches)
                if left and right:
                    start,end=left[0],right[1]
                    if end-start>MAX_SPAN:status="intervening_operations"
                    elif left[2]==right[2]:status="shared_result_slot"
                    elif any(v in branches or v in getattr(res,"xrefs",{}) for v in range(start+1,end)):
                        status="branch_or_reference"
                    elif left[1]==right[0]:status="local_independent_blocks"
                    else:
                        gap=initialization_gap(x,ins,left[1],right[0],(left[2],right[2]),branches)
                        status="local_initialization_gap" if gap else "intervening_operations"
                        gap_slots=gap or ()
                    if status in SUPPORTED:
                        slots=(left[2],right[2]);stores=(ins[i+1][0],ins[j+1][0])
        out.append(Audit(row.earlier,row.later,status,row.later_size>row.earlier_size,slots,stores,gap_slots))
    return out,limited

def summary(x,res):
    rows,limited=audit(x,res)
    counts=dict.fromkeys(KEYS,0);counts["pairs"]=len(rows)
    for r in rows:
        counts[r.status]+=1
        if r.status=="local_independent_blocks" and r.larger_later:counts["larger_later_candidates"]+=1
        if r.status=="local_initialization_gap" and r.larger_later:counts["larger_later_gap_candidates"]+=1
    return {"counts":counts,"truncated":limited}

def clean(v):
    if not isinstance(v,dict) or type(v.get("truncated"))!=bool:return None
    c=v.get("counts")
    if not isinstance(c,dict):return None
    keys=KEYS if any(k in c for k in KEYS[len(BASE_KEYS):]) else BASE_KEYS
    if any(type(c.get(k))!=int or not 0<=c[k]<=O.LIMIT for k in keys):return None
    if c["pairs"]!=sum(c[k] for k in BASE_KEYS[1:-1])+c.get("local_initialization_gap",0) or c["larger_later_candidates"]>c["local_independent_blocks"] or c.get("larger_later_gap_candidates",0)>c.get("local_initialization_gap",0):return None
    return {"counts":{k:c[k] for k in keys},"truncated":v["truncated"]}
