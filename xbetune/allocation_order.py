"""Bounded static adjacency leads for contiguous allocation ordering.

No claims about execution, success, ownership, physical page placement,
or safety of moving calls. A straight-line sequence of recognized calls
is only a useful diagnostic target.
"""
import struct
from dataclasses import dataclass
from .allocation_lifetime import exact_call
from .allocation_inventory import inventory
LIMIT=1024
MAX_BYTES=250000
MAX_GAP=48
PAGE=4096
LARGE=1024*1024
KINDS=("surface_link","graphics_context")
SAFE={"mov","lea","push","pop","nop","test","cmp","add","sub","and","or","xor","shl","shr","imul","inc","dec"}

@dataclass(frozen=True)
class Order:
    earlier:int
    later:int
    earlier_size:int
    later_size:int
    context:str

def immediate_request(x,ins,i,ordinal,branches):
    n={165:1,166:5}.get(ordinal)
    if not n or i<n or not exact_call(x,ins[i],ordinal):return None
    seq=ins[i-n:i+1]
    if any(a[0]+a[1]!=b[0] for a,b in zip(seq,seq[1:])):return None
    if any(va+k in branches for va,size,_,_ in seq for k in range(size)):return None
    args=[]
    for va,size,m,_ in seq[:-1]:
        raw=x.read_va(va,size)
        if m!="push" or not raw:return None
        if size==5 and raw[0]==0x68:args.append(struct.unpack_from("<I",raw,1)[0])
        elif size==2 and raw[0]==0x6a:args.append(struct.unpack_from("<b",raw,1)[0]&0xffffffff)
        else:return None
    size=args[-1]
    if not LARGE<=size<=256*LARGE:return None
    if ordinal==166:
        _,low,high,alignment,_=reversed(args)
        if alignment and alignment&(alignment-1):return None
        alignment=max(PAGE,alignment)
        start=(low+alignment-1)//alignment*alignment
        if start+(size+PAGE-1)//PAGE*PAGE-1>high:return None
    return (size+PAGE-1)//PAGE*PAGE

def scan(x,res,leads=None):
    if leads is None:leads,limited=inventory(x,res)
    else:limited=False
    contexts={(l.call,l.ordinal):l.context for l in leads}
    branches=getattr(res,"branch_destinations",set())
    out=[];seen=set();remaining=MAX_BYTES
    for fn,f in getattr(res,"funcs",{}).items():
        calls={va:o for va,o,_ in getattr(f,"kernel_calls",()) if o in (165,166)}
        if len(calls)<2 or not any(contexts.get((v,o)) in KINDS for v,o in calls.items()):continue
        if not 0<f.size<=remaining:limited=True;continue
        remaining-=f.size
        ins=res.disasm_function(fn);previous=None;end=None
        for i,row in enumerate(ins):
            va,n,m,_=row
            if va!=end or any(va+k in branches for k in range(n)):previous=None
            end=va+n
            ordinal=calls.get(va)
            if m=="call":
                size=immediate_request(x,ins,i,ordinal,branches)
                if size is None:previous=None;continue
                context=contexts.get((va,ordinal))
                if previous is not None and i-previous[0]<=MAX_GAP and context in KINDS:
                    key=(previous[1],va)
                    if key not in seen:
                        if len(out)>=LIMIT:return out,True
                        seen.add(key);out.append(Order(previous[1],va,previous[2],size,context))
                previous=(i,va,size)
            elif m not in SAFE:previous=None
    return out,limited

def summary(x,res):
    rows,limited=scan(x,res)
    return {"pairs":len(rows),"surface_link_pairs":sum(r.context=="surface_link" for r in rows),
            "graphics_context_pairs":sum(r.context=="graphics_context" for r in rows),
            "largest_preceding_request_bytes":max((r.earlier_size for r in rows),default=0),
            "largest_later_request_bytes":max((r.later_size for r in rows),default=0),"truncated":limited}

def clean(v):
    if not isinstance(v,dict) or type(v.get("truncated"))!=bool:return None
    keys=("pairs","surface_link_pairs","graphics_context_pairs")
    if any(type(v.get(k))!=int or not 0<=v[k]<=LIMIT for k in keys) or v["pairs"]!=v["surface_link_pairs"]+v["graphics_context_pairs"]:return None
    sizes=("largest_preceding_request_bytes","largest_later_request_bytes")
    if any(type(v.get(k))!=int or v[k]%PAGE or not (LARGE<=v[k]<=256*LARGE if v["pairs"] else v[k]==0) for k in sizes):return None
    return {k:v[k] for k in (*keys,*sizes,"truncated")}
