"""Read-only dependency audit for potential contiguous allocation ordering.

Recognize only adjacent, independent-looking immediate argument/call/store
blocks. This does not prove safe reordering: kernel allocator side effects,
failure handling, asynchronous readers, aliases and address-dependent
consumers are outside the bounded local audit. No patch recipes are emitted.
"""
from dataclasses import dataclass
from . import allocation_order as O,heap_inventory as H
from .allocation_lifetime import exact_call

KEYS=("pairs","local_independent_blocks","shared_result_slot","intervening_operations",
      "unresolved_arguments_or_result","branch_or_reference","larger_later_candidates")
MAX_SPAN=128

@dataclass(frozen=True)
class Audit:
    earlier:int
    later:int
    status:str
    larger_later:bool
    slots:tuple=()
    stores:tuple=()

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
        status="unresolved_arguments_or_result";slots=();stores=()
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
                    if end-start>MAX_SPAN or left[1]!=right[0]:status="intervening_operations"
                    elif left[2]==right[2]:status="shared_result_slot"
                    elif any(v in branches or v in getattr(res,"xrefs",{}) for v in range(start+1,end)):
                        status="branch_or_reference"
                    else:
                        status="local_independent_blocks"
                        slots=(left[2],right[2]);stores=(ins[i+1][0],ins[j+1][0])
        out.append(Audit(row.earlier,row.later,status,row.later_size>row.earlier_size,slots,stores))
    return out,limited

def summary(x,res):
    rows,limited=audit(x,res)
    counts=dict.fromkeys(KEYS,0);counts["pairs"]=len(rows)
    for r in rows:
        counts[r.status]+=1
        if r.status=="local_independent_blocks" and r.larger_later:counts["larger_later_candidates"]+=1
    return {"counts":counts,"truncated":limited}

def clean(v):
    if not isinstance(v,dict) or type(v.get("truncated"))!=bool:return None
    c=v.get("counts")
    if not isinstance(c,dict) or any(type(c.get(k))!=int or not 0<=c[k]<=O.LIMIT for k in KEYS):return None
    if c["pairs"]!=sum(c[k] for k in KEYS[1:-1]) or c["larger_later_candidates"]>c["local_independent_blocks"]:return None
    return {"counts":{k:c[k] for k in KEYS},"truncated":v["truncated"]}
