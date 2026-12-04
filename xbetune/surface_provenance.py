"""Bounded straight-line surface provenance leads using known stdcall signatures.

Track exact local absolute output slots written by named API calls, then
follow simple MOV and PUSH consumers. A call can fail, aliases can exist,
and no control-flow join or lifetime proof is attempted. CopyRects is a
copy, not an upscaler. No executable edits are produced.
"""
from collections import Counter
from .disasm import split_ops,parse_imm,parse_mem,branch_target

MAX_FUNCTIONS=128
MAX_INSNS=4096
MAX_EDGES=256
MAX_TOTAL_INSNS=32768
NAMES={"D3DDevice_CreateImageSurface","D3DDevice_GetBackBuffer",
       "D3DDevice_GetBackBuffer2","D3DDevice_SetRenderTarget",
       "D3DDevice_SetRenderTargetFast","D3DDevice_CopyRects",
       "D3DDevice_Present","D3DDevice_Swap"}
KEYS=("surface_origins","backbuffer_origins","render_target_bindings","copy_to_backbuffer","copy_then_present")

def symbol(res,target):
    sy=getattr(res,"symbols",{}).get(target)
    if not sy or sy.ltcg or sy.base not in NAMES:return None
    sig=sy.sig
    if not sig or sig.get("conv")!="stdcall":return None
    return sy.base,tuple(p["name"] for p in sig["params"])

def slot(x,op,*,write=False):
    if not op.startswith("dword ptr ["):return None
    m=parse_mem(op)
    if not m or m[0] is not None or m[1] is not None:return None
    va=m[3]
    sec=x.section_of_va(va)
    if va%4 or not sec or sec.executable or not sec.writable or not sec.flags&2 or va+4>sec.vaddr+min(sec.vsize,sec.raw_size):return None
    if any(va<s+4 and s<va+4 for s in x.kernel_imports):return None
    return va

def absolute_out(x,v):
    return slot(x,f"dword ptr [{v[1]:#x}]",write=True) if v and v[0]=="imm" else None

def flow(x,res,fn,ins,emit):
    # Reset on all joins, branch/unknown operations, unrecognized calls and
    # arbitrary writes. No claim across functions, loops or aliasing.
    joins=set(getattr(res,"branch_destinations",()))
    joins.update(t for _,_,m,o in ins if m!="call" and (t:=branch_target(m,o)) is not None)
    regs={};slots={};args=[];last_copy=None
    gprs={"eax","ebx","ecx","edx","esi","edi"}
    def reset():
        nonlocal last_copy
        regs.clear();slots.clear();args.clear();last_copy=None
    def value(op):
        if op in gprs:return regs.get(op)
        v=parse_imm(op)
        if v is not None:return ("imm",v)
        a=slot(x,op)
        return slots.get(a) if a is not None else None
    prev=None
    for va,n,m,ops in ins:
        if prev is not None and prev!=va:reset()
        prev=va+n
        if va in joins:reset()
        p=split_ops(ops)
        if m=="nop":continue
        if m=="mov" and len(p)==2 and not args:
            dst,src=p
            if dst in gprs:
                v=value(src)
                if v is None:regs.pop(dst,None)
                else:regs[dst]=v
                continue
            a=slot(x,dst,write=True)
            if a is not None:
                v=value(src);slots.pop(a,None)
                if v and v[0] in ("surface","backbuffer"):slots[a]=v
                continue
            reset();continue
        if m=="push" and len(p)==1 and len(args)<16:
            args.append(value(p[0]));continue
        if m!="call" or n!=5:reset();continue
        target=branch_target(m,ops);sy=symbol(res,target)
        if not sy:reset();continue
        name,params=sy
        # Require exact known argument count, no speculative parameter order.
        if len(args)!=len(params):reset();continue
        a=dict(zip(params,reversed(args)));args.clear()
        # Registers are not propagated across any call, even callee-saved.
        regs.clear()
        if name in ("D3DDevice_CreateImageSurface","D3DDevice_GetBackBuffer"):
            out=absolute_out(x,a.get("ppBackBuffer"))
            if out is None:reset();continue
            if name=="D3DDevice_CreateImageSurface":
                w,h=a.get("Width"),a.get("Height")
                if not w or not h or w[0]!="imm" or h[0]!="imm" or not all(1<=v[1]<=4096 for v in (w,h)):reset();continue
                origin=("surface",va)
                emit("surface_origins",fn,va,dimensions=[w[1],h[1]])
            else:
                if a.get("BackBuffer")!=("imm",0):reset();continue
                origin=("backbuffer",va);emit("backbuffer_origins",fn,va)
            slots[out]=origin;last_copy=None
        elif name=="D3DDevice_GetBackBuffer2":
            if a.get("BackBuffer")!=("imm",0):reset();continue
            regs["eax"]=("backbuffer",va);emit("backbuffer_origins",fn,va);last_copy=None
        elif name in ("D3DDevice_SetRenderTarget","D3DDevice_SetRenderTargetFast"):
            rt=a.get("pRenderTarget");depth=a.get("pNewZStencil")
            if rt and rt[0]=="surface":
                emit("render_target_bindings",fn,va,origin=rt[1],depth_origin=depth[1] if depth and depth[0]=="surface" else None)
            last_copy=None
        elif name=="D3DDevice_CopyRects":
            src,dst=a.get("pSourceSurface"),a.get("pDestinationSurface")
            if src and dst and src[0]=="surface" and dst[0]=="backbuffer":
                emit("copy_to_backbuffer",fn,va,origin=src[1],backbuffer_origin=dst[1])
                last_copy=(src[1],va,dst[1])
            else:last_copy=None
        elif name in ("D3DDevice_Present","D3DDevice_Swap"):
            if last_copy:
                emit("copy_then_present",fn,va,origin=last_copy[0],copy_call=last_copy[1],backbuffer_origin=last_copy[2])
            # Presentation may rotate the buffers.
            reset()
        else:reset()

def scan(x,res):
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():raise ValueError("Analysis identity mismatch")
    funcs=[]
    for va,f in sorted(res.funcs.items()):
        if any(symbol(res,t) for _,t in f.calls):funcs.append(va)
    truncated=len(funcs)>MAX_FUNCTIONS
    edges=[];counts=Counter({k:0 for k in KEYS});total=0
    def emit(kind,fn,va,**kw):
        nonlocal truncated
        if len(edges)>=MAX_EDGES:truncated=True;return
        edges.append({"kind":kind,"function_va":fn,"call_va":va,**kw});counts[kind]+=1
    for fn in funcs[:MAX_FUNCTIONS]:
        f=res.funcs[fn]
        if f.size>MAX_INSNS*15:truncated=True;continue
        ins=res.disasm_function(fn)
        if len(ins)>MAX_INSNS or total+len(ins)>MAX_TOTAL_INSNS:truncated=True;continue
        total+=len(ins)
        flow(x,res,fn,ins,emit)
    return {"counts":dict(counts),"truncated":truncated,"edges":edges,
            "interpretation":"Conditional same-function surface provenance only. Calls may fail, aliases/lifetimes are unknown. CopyRects does not establish scaling; no automatic resize is authorized."}

def summary(x,res):
    v=scan(x,res)
    return {"counts":v["counts"],"truncated":v["truncated"]}

def clean(v):
    if not isinstance(v,dict) or type(v.get("truncated"))!=bool:return None
    c=v.get("counts")
    if not isinstance(c,dict) or any(type(c.get(k))!=int or not 0<=c[k]<=MAX_EDGES for k in KEYS) or sum(c[k] for k in KEYS)>MAX_EDGES:return None
    if c["copy_then_present"]>c["copy_to_backbuffer"]:return None
    return {"counts":{k:c[k] for k in KEYS},"truncated":v["truncated"]}
