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
MAX_HELPERS=128
MAX_HELPER_INSNS=96
MAX_HELPER_CALLS=16
CROSS_KEYS=("render_target_bindings","copy_to_backbuffer","copy_then_present")
DEPENDENCY_KEYS=("paired_surface_arguments","paired_dimensions_match","paired_dimensions_differ","viewport_dimensions_match","viewport_exceeds_surface","viewport_other_dimensions","whole_surface_copy")
NAMES={"D3DDevice_CreateImageSurface","D3DDevice_GetBackBuffer",
       "D3DDevice_GetBackBuffer2","D3DDevice_SetRenderTarget",
       "D3DDevice_SetRenderTargetFast","D3DDevice_CopyRects",
       "D3DDevice_Present","D3DDevice_Swap","D3DDevice_SetViewport"}
KEYS=("surface_origins","backbuffer_origins","render_target_bindings","copy_to_backbuffer","copy_then_present")

def symbol(res,target):
    sy=getattr(res,"symbols",{}).get(target)
    if not sy or sy.ltcg or sy.base not in NAMES:return None
    sig=sy.sig
    if not sig or sig.get("conv")!="stdcall":return None
    return sy.base,tuple(p["name"] for p in sig["params"])

def slot(x,op,*,write=False):
    if not op.startswith("dword ptr [") or ":" in op:return None
    m=parse_mem(op)
    if not m or m[0] is not None or m[1] is not None:return None
    va=m[3]
    sec=x.section_of_va(va)
    if va%4 or not sec or sec.executable or not sec.writable or not sec.flags&2 or va+4>sec.vaddr+min(sec.vsize,sec.raw_size):return None
    if any(va<s+4 and s<va+4 for s in x.kernel_imports):return None
    return va

def absolute_out(x,v):
    return slot(x,f"dword ptr [{v[1]:#x}]",write=True) if v and v[0]=="imm" else None

def flow(x,res,fn,ins,emit,helpers=None,audit=None):
    # Reset on all joins, branch/unknown operations, unrecognized calls and
    # arbitrary writes. No claim across functions, loops or aliasing.
    joins=set(getattr(res,"branch_destinations",()))
    joins.update(t for _,_,m,o in ins if m!="call" and (t:=branch_target(m,o)) is not None)
    regs={};slots={};scalars={};sizes={};args=[];last_copy=None;bound=None;viewport_target=None
    gprs={"eax","ebx","ecx","edx","esi","edi"}
    def reset():
        nonlocal last_copy,bound,viewport_target
        if audit:
            for origin in set(slots.values())|set(regs.values()):
                if origin[0]=="surface":audit("flow_lost",active,prev or fn,origin=origin[1])
        regs.clear();slots.clear();scalars.clear();sizes.clear();args.clear();last_copy=None;bound=None;viewport_target=None
    def value(op):
        if op in gprs:return regs.get(op)
        v=parse_imm(op)
        if v is not None:return ("imm",v)
        a=slot(x,op)
        return slots.get(a) if a is not None else None
    # Inline only prevalidated leaf helpers at a call with no pending
    # arguments. No register provenance crosses a helper boundary.
    def walk(owner,code):
        for va,n,m,ops in code:
            yield owner,va,n,m,ops
    stack=[iter(walk(fn,ins))];prev=None;active=fn;return_va=None
    while stack:
        event=next(stack[-1],None)
        if event is None:
            stack.pop()
            if stack:
                regs.clear();args.clear();active=fn;prev=return_va;return_va=None
            continue
        owner,va,n,m,ops=event
        if owner!=active:
            active=owner;prev=None
        if prev is not None and prev!=va:reset()
        prev=va+n
        if va in joins and not (len(stack)==2 and va==owner):reset()
        if len(stack)==2 and m=="ret":
            continue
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
                v=value(src)
                prior=slots.pop(a,None);scalars.pop(a,None)
                if audit and prior and prior[0]=="surface":audit("slot_overwrite",active,va,origin=prior[1],slot=a)
                if v and v[0] in ("surface","backbuffer"):
                    slots[a]=v
                    if audit and v[0]=="surface":audit("alias_slot",active,va,origin=v[1],slot=a)
                elif v and v[0]=="imm":scalars[a]=v[1]
                continue
            reset();continue
        if m=="push" and len(p)==1 and len(args)<16:
            args.append(value(p[0]));continue
        if m!="call" or n!=5:reset();continue
        target=branch_target(m,ops);sy=symbol(res,target)
        if not sy:
            if audit:
                release=getattr(res,"symbols",{}).get(target)
                sig=getattr(release,"sig",None) or {}
                if (release and not release.ltcg and release.base=="D3DResource_Release"
                    and sig.get("conv")=="stdcall" and tuple(p["name"] for p in sig.get("params",()))==("pThis",)
                    and len(args)==1 and args[0] and args[0][0]=="surface"):
                    audit("release_return_unknown",active,va,origin=args[0][1])
                else:
                    for origin in set(v for v in args if v and v[0]=="surface"):
                        audit("opaque_argument",active,va,origin=origin[1])
            if helpers and target in helpers and len(stack)==1 and not args:
                regs.clear();return_va=va+n
                stack.append(iter(walk(target,helpers[target])))
                continue
            reset();continue
        name,params=sy
        # Require exact known argument count, no speculative parameter order.
        if len(args)!=len(params):reset();continue
        a=dict(zip(params,reversed(args)));args.clear()
        # Registers are not propagated across any call, even callee-saved.
        regs.clear()
        local_scalars=scalars.copy();scalars.clear()
        if name in ("D3DDevice_CreateImageSurface","D3DDevice_GetBackBuffer"):
            out=absolute_out(x,a.get("ppBackBuffer"))
            if out is None:reset();continue
            if name=="D3DDevice_CreateImageSurface":
                w,h=a.get("Width"),a.get("Height")
                if not w or not h or w[0]!="imm" or h[0]!="imm" or not all(1<=v[1]<=4096 for v in (w,h)):reset();continue
                origin=("surface",va);sizes[va]=(w[1],h[1])
                emit("surface_origins",active,va,dimensions=[w[1],h[1]])
                if audit:
                    fmt=a.get("Format");audit("creation_slot",active,va,origin=va,slot=out,
                        dimensions=(w[1],h[1]),format=fmt[1] if fmt and fmt[0]=="imm" else None)
            else:
                if a.get("BackBuffer")!=("imm",0):reset();continue
                origin=("backbuffer",va);emit("backbuffer_origins",active,va)
            prior=slots.get(out)
            if audit and prior and prior[0]=="surface":audit("slot_overwrite",active,va,origin=prior[1],slot=out)
            slots[out]=origin;last_copy=None;bound=None;viewport_target=None
        elif name=="D3DDevice_GetBackBuffer2":
            if a.get("BackBuffer")!=("imm",0):reset();continue
            regs["eax"]=("backbuffer",va);emit("backbuffer_origins",active,va);last_copy=None;bound=None;viewport_target=None
        elif name in ("D3DDevice_SetRenderTarget","D3DDevice_SetRenderTargetFast"):
            rt=a.get("pRenderTarget");depth=a.get("pNewZStencil")
            bound=None;viewport_target=None
            # Ordinary binding only. Fast binding has separate contracts.
            if name=="D3DDevice_SetRenderTarget" and rt and rt[0] in ("surface","backbuffer"):
                viewport_target=(rt[0],rt[1],va,depth==("imm",0))
            if audit and depth and depth[0]=="surface":audit("depth_binding",active,va,origin=depth[1],color_origin=rt[1] if rt and rt[0]=="surface" else None)
            if rt and rt[0]=="surface":
                emit("render_target_bindings",active,va,origin=rt[1],depth_origin=depth[1] if depth and depth[0]=="surface" else None)
                bound=(rt[1],va)
                if audit:audit("binding_depth_status",active,va,origin=rt[1],status="explicit_null" if depth==("imm",0) else "tracked" if depth and depth[0]=="surface" else "unknown")
                if depth and depth[0]=="surface" and depth[1]!=rt[1] and rt[1] in sizes and depth[1] in sizes:
                    dims=sizes[rt[1]];z=sizes[depth[1]]
                    emit("paired_surface_arguments",active,va,origin=rt[1],depth_origin=depth[1],dimensions=dims,depth_dimensions=z)
                    emit("paired_dimensions_match" if dims==z else "paired_dimensions_differ",active,va,origin=rt[1],depth_origin=depth[1])
            last_copy=None
        elif name=="D3DDevice_SetViewport":
            v=absolute_out(x,a.get("pViewport"));recognized=False
            if bound and v is not None and all(slot(x,f"dword ptr [{v+i*4:#x}]") is not None and v+i*4 in local_scalars for i in range(6)):
                left,top,w,h,zmin,zmax=(local_scalars[v+i*4] for i in range(6))
                if all(type(n)==int and 0<=n<=4096 for n in (left,top)) and all(type(n)==int and 1<=n<=4096 for n in (w,h)) and zmin==0 and zmax==0x3f800000 and bound[0] in sizes:
                    dims=sizes[bound[0]]
                    kind="viewport_exceeds_surface" if left+w>dims[0] or top+h>dims[1] else "viewport_dimensions_match" if (left,top,w,h)==(0,0,*dims) else "viewport_other_dimensions"
                    emit(kind,active,va,origin=bound[0],binding_call=bound[1],viewport=(left,top,w,h),surface_dimensions=dims)
                    recognized=True
            if audit and viewport_target and v is not None and all(slot(x,f"dword ptr [{v+i*4:#x}]") is not None and v+i*4 in local_scalars for i in range(6)):
                vals=tuple(local_scalars[v+i*4] for i in range(6))
                if vals[4:]==(0,0x3f800000) and all(0<=n<=4096 for n in vals[:2]) and all(1<=n<=4096 for n in vals[2:4]):
                    role,origin,binding,null_depth=viewport_target
                    audit("viewport_target",active,va,origin=origin,binding_call=binding,target_role=role,viewport=vals[:4],explicit_null_depth=null_depth)
            if audit and bound and not recognized:audit("viewport_unknown",active,va,origin=bound[0],binding_call=bound[1])
            last_copy=None
        elif name=="D3DDevice_CopyRects":
            src,dst=a.get("pSourceSurface"),a.get("pDestinationSurface")
            if audit:
                for role,v in (("copy_source",src),("copy_destination",dst)):
                    if v and v[0]=="surface":audit(role,active,va,origin=v[1],other_origin=(dst if role=="copy_source" else src),
                        whole=a.get("pSourceRectsArray")==("imm",0) and a.get("cRects")==("imm",0) and a.get("pDestPointsArray")==("imm",0))
            if src and dst and src[0]=="surface" and dst[0]=="backbuffer":
                emit("copy_to_backbuffer",active,va,origin=src[1],backbuffer_origin=dst[1])
                last_copy=(src[1],va,dst[1])
                if a.get("pSourceRectsArray")==("imm",0) and a.get("cRects")==("imm",0) and a.get("pDestPointsArray")==("imm",0):
                    emit("whole_surface_copy",active,va,origin=src[1],backbuffer_origin=dst[1])
            else:last_copy=None
        elif name in ("D3DDevice_Present","D3DDevice_Swap"):
            if last_copy:
                emit("copy_then_present",active,va,origin=last_copy[0],copy_call=last_copy[1],backbuffer_origin=last_copy[2])
            # Presentation may rotate the buffers.
            reset()
        else:reset()

def leaf(x,res,fn,ins):
    """No implicit stack args, branches, unknown memory operands or nested
    helpers. This is a deliberately small conditional observation model."""
    if not ins or len(ins)>MAX_HELPER_INSNS or ins[0][0]!=fn or ins[-1][2:]!=("ret",""):return False
    if getattr(res.funcs[fn],"size",None)!=ins[-1][0]+ins[-1][1]-fn:return False
    joins=set(getattr(res,"branch_destinations",()))
    gprs={"eax","ebx","ecx","edx","esi","edi"}
    # Never assume an incoming register value in the helper.
    def operand(op):
        return op in gprs or parse_imm(op) is not None or slot(x,op) is not None
    cursor=fn;pending=0;calls=0
    for i,(va,n,m,o) in enumerate(ins):
        if va!=cursor or not 1<=n<=15 or (i and va in joins):return False
        cursor+=n;p=split_ops(o)
        if m=="nop":continue
        if m=="ret":return i==len(ins)-1 and pending==0 and 0<calls<=MAX_HELPER_CALLS
        if m=="push" and len(p)==1 and operand(p[0]):
            pending+=1
            if pending>16:return False
            continue
        if m=="mov" and not pending and len(p)==2 and (p[0] in gprs or slot(x,p[0],write=True) is not None) and operand(p[1]):continue
        if m=="call" and n==5:
            sy=symbol(res,branch_target(m,o))
            if sy is None or len(sy[1])!=pending:return False
            calls+=1;pending=0;continue
        return False
    return False

def cross_scan(x,res):
    # Avoid repeated expansion of a shared helper beyond a fixed budget.
    helpers={};truncated=False;decoded=0
    candidates=[(va,f) for va,f in sorted(res.funcs.items()) if va not in getattr(res,"symbols",{}) and any(symbol(res,t) for _,t in f.calls)]
    if len(candidates)>MAX_HELPERS:truncated=True
    for va,f in candidates[:MAX_HELPERS]:
        if f.size>MAX_HELPER_INSNS*15:continue
        ins=res.disasm_function(va);decoded+=len(ins)
        if leaf(x,res,va,ins):helpers[va]=ins
    roots=[(va,f) for va,f in sorted(res.funcs.items()) if va not in helpers and any(t in helpers for _,t in f.calls)]
    if len(roots)>MAX_FUNCTIONS:truncated=True
    edges=[];counts=Counter({k:0 for k in CROSS_KEYS});deps=Counter({k:0 for k in DEPENDENCY_KEYS});dep_edges=[];seen=set()
    for root,f in roots[:MAX_FUNCTIONS]:
        if f.size>MAX_INSNS*15:truncated=True;continue
        ins=res.disasm_function(root)
        expanded=len(ins)+sum(len(helpers[t]) for _,t in f.calls if t in helpers)
        if len(ins)>MAX_INSNS or decoded+expanded>MAX_TOTAL_INSNS:truncated=True;continue
        decoded+=expanded
        origins={}
        def emit(kind,owner,va,**kw):
            nonlocal truncated
            if kind in ("surface_origins","backbuffer_origins","copy_to_backbuffer","render_target_bindings"):origins[va]=owner
            if kind not in CROSS_KEYS+DEPENDENCY_KEYS:return
            linked=[origins.get(kw.get(k)) for k in ("origin","depth_origin","backbuffer_origin","copy_call","binding_call") if kw.get(k) is not None]
            if not any(v is not None and v!=owner for v in linked):return
            key=(kind,root,owner,va,tuple(sorted(kw.items())))
            if key in seen:return
            bucket,counter=(dep_edges,deps) if kind in DEPENDENCY_KEYS else (edges,counts)
            if len(bucket)>=MAX_EDGES:truncated=True;return
            seen.add(key);bucket.append({"kind":kind,"root_function_va":root,"function_va":owner,"call_va":va,**kw});counter[kind]+=1
        flow(x,res,root,ins,emit,helpers=helpers)
    return {"counts":dict(counts),"truncated":truncated,"edges":edges,"dependency_counts":dict(deps),"dependency_edges":dep_edges,
            "interpretation":"Conditional paths through bounded direct leaf helpers only; no argument/return ABI, alias, lifetime, scaling or control-flow proof."}

def scan(x,res):
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():raise ValueError("Analysis identity mismatch")
    funcs=[]
    for va,f in sorted(res.funcs.items()):
        if any(symbol(res,t) for _,t in f.calls):funcs.append(va)
    truncated=len(funcs)>MAX_FUNCTIONS
    edges=[];counts=Counter({k:0 for k in KEYS});deps=Counter({k:0 for k in DEPENDENCY_KEYS});dep_edges=[];total=0
    def emit(kind,fn,va,**kw):
        nonlocal truncated
        bucket,counter=(dep_edges,deps) if kind in DEPENDENCY_KEYS else (edges,counts)
        if len(bucket)>=MAX_EDGES:truncated=True;return
        bucket.append({"kind":kind,"function_va":fn,"call_va":va,**kw});counter[kind]+=1
    for fn in funcs[:MAX_FUNCTIONS]:
        f=res.funcs[fn]
        if f.size>MAX_INSNS*15:truncated=True;continue
        ins=res.disasm_function(fn)
        if len(ins)>MAX_INSNS or total+len(ins)>MAX_TOTAL_INSNS:truncated=True;continue
        total+=len(ins)
        flow(x,res,fn,ins,emit)
    cross=cross_scan(x,res)
    return {"counts":dict(counts),"truncated":truncated,"edges":edges,"dependency_counts":dict(deps),"dependency_edges":dep_edges,"cross_function":cross,
            "interpretation":"Conditional same-function surface provenance only. Calls may fail, aliases/lifetimes are unknown. CopyRects does not establish scaling; no automatic resize is authorized."}

def summary(x,res):
    v=scan(x,res)
    c=v["cross_function"]
    return {"counts":v["counts"],"truncated":v["truncated"],"dependency_counts":v["dependency_counts"],"cross_function":{"counts":c["counts"],"truncated":c["truncated"],"dependency_counts":c["dependency_counts"]}}

def clean(v):
    if not isinstance(v,dict) or type(v.get("truncated"))!=bool:return None
    c=v.get("counts")
    if not isinstance(c,dict) or any(type(c.get(k))!=int or not 0<=c[k]<=MAX_EDGES for k in KEYS) or sum(c[k] for k in KEYS)>MAX_EDGES:return None
    if c["copy_then_present"]>c["copy_to_backbuffer"]:return None
    out={"counts":{k:c[k] for k in KEYS},"truncated":v["truncated"]}
    if "dependency_counts" in v:
        deps=clean_dependencies(v["dependency_counts"])
        if deps is None:return None
        out["dependency_counts"]=deps
    if "cross_function" in v:
        cross=v["cross_function"]
        if not isinstance(cross,dict) or type(cross.get("truncated"))!=bool:return None
        cc=cross.get("counts")
        if not isinstance(cc,dict) or any(type(cc.get(k))!=int or not 0<=cc[k]<=MAX_EDGES for k in CROSS_KEYS) or sum(cc[k] for k in CROSS_KEYS)>MAX_EDGES:return None
        out["cross_function"]={"counts":{k:cc[k] for k in CROSS_KEYS},"truncated":cross["truncated"]}
        if "dependency_counts" in cross:
            deps=clean_dependencies(cross["dependency_counts"])
            if deps is None:return None
            out["cross_function"]["dependency_counts"]=deps
    return out

def clean_dependencies(v):
    if not isinstance(v,dict) or any(type(v.get(k))!=int or not 0<=v[k]<=MAX_EDGES for k in DEPENDENCY_KEYS) or sum(v[k] for k in DEPENDENCY_KEYS)>MAX_EDGES:return None
    return {k:v[k] for k in DEPENDENCY_KEYS}
