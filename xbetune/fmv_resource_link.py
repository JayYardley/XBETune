"""Conditional cross-function resource-slot linkage for native movie textures.

A texture pointer is not a surface pointer. Require the original level-zero
surface accessor between the texture creation output and the locked surface.
Shared absolute slots are static identity leads, not proof of runtime object
identity, initialization, alias closure, successful calls or lifetimes.
"""
from collections import defaultdict
from .disasm import parse_imm, split_ops, branch_target
from .surface_provenance import slot, absolute_out
from .texture_composite_paths import api
from .fmv_selector import _contiguous
from .fmv_copy_flow import _raw_call

MAX_FUNCTIONS=65536
MAX_EDGES=131072
MAX_BYTES=2*1024*1024
MAX_FUNCTION_BYTES=8192
MAX_INSNS=2048
MAX_ACCESSORS=64
MAX_LINKS=64

def creation_slot(x,ins,consumer):
    """Read only a literal mapped texture output argument in a known sequence."""
    if not consumer:return None
    pos={v[0]:i for i,v in enumerate(ins)}
    i=pos.get(consumer.get("call_va"),-1)
    if i<7 or ins[i][1:3]!=(5,"call"):return None
    p=ins[i-7:i+1]
    if not all(_contiguous(a,b) for a,b in zip(p,p[1:])):return None
    if any(v[2]!="push" for v in p[:7]):return None
    if p[2][0]!=consumer.get("format_push_va"):return None
    output=parse_imm(p[0][3])
    return absolute_out(x,("imm",output)) if output is not None else None

def view_slot(x,ins,call,target,*,external_joins=()):
    """push 0; push [texture_slot]; call known accessor; mov [surface_slot],eax."""
    pos={v[0]:i for i,v in enumerate(ins)}
    i=pos.get(call,-1)
    if not 2<=i<len(ins)-1:return None
    p=ins[i-2:i+2]
    if not all(_contiguous(a,b) for a,b in zip(p,p[1:])):return None
    if p[0][2]!="push" or parse_imm(p[0][3])!=0 or p[1][2]!="push":return None
    texture=slot(x,p[1][3])
    if p[2][1:3]!=(5,"call") or branch_target("call",p[2][3])!=target:return None
    if not _raw_call(x,call,target) or p[3][2]!="mov":return None
    ops=split_ops(p[3][3])
    if len(ops)!=2 or ops[1]!="eax":return None
    surface=slot(x,ops[0],write=True)
    if texture is None or surface is None or texture==surface:return None
    joins={t for _,_,m,o in ins if m!="call" and (t:=branch_target(m,o)) is not None}
    if any(v[0] in joins or v[0] in external_joins for v in p[1:]):return None
    return {"accessor_call_va":call,"texture_slot_va":texture,"surface_slot_va":surface,
            "surface_store_va":p[3][0],"level":0}

def locked_slot(x,ins,copy):
    """Find the actual surface operand of the previously recognized lock."""
    pos={v[0]:i for i,v in enumerate(ins)}
    i=pos.get(copy.get("lock_call_va"),-1)
    if i<1 or ins[i][2]!="call":return None
    p=ins[i-1]
    return slot(x,p[3]) if p[2]=="push" and _contiguous(p,ins[i]) else None

def inspect(x,res,selector,copy,*,stopped=lambda:False):
    result={"schema":"xbetune-fmv-resource-links-v1","links":[],"truncated":False,
        "decoded_bytes":0,"patch_eligible":False,"runtime_object_identity_verified":False}
    owner=getattr(res,"xbe",None)
    funcs=getattr(res,"funcs",{})
    if owner is None or owner.sha256()!=x.sha256() or not isinstance(funcs,dict):
        result["status"]="analysis_identity_unavailable";return result
    if not selector.get("leads") or not copy.get("leads"):
        result["status"]="missing_local_flow_leads";return result
    cache={}
    def decode(fn):
        if fn in cache:return cache[fn]
        f=funcs.get(fn)
        if not f or not 0<f.size<=MAX_FUNCTION_BYTES:return []
        if stopped() or result["decoded_bytes"]+f.size>MAX_BYTES:
            result["truncated"]=True;return []
        result["decoded_bytes"]+=f.size
        ins=res.disasm_function(fn)
        if len(ins)>MAX_INSNS:result["truncated"]=True;ins=[]
        cache[fn]=ins
        return ins
    creations=defaultdict(list)
    for s in selector["leads"][:MAX_LINKS]:
        c=s.get("local_format_consumer")
        ins=decode(s["function_va"])
        if not c:continue
        target=next((branch_target(m,o) for va,n,m,o in ins if va==c["call_va"] and (n,m)==(5,"call")),None)
        if target is None or api(res,target)!="D3DDevice_CreateTexture" or not _raw_call(x,c["call_va"],target):continue
        a=creation_slot(x,ins,c)
        if a is not None:creations[a].append(s)
    locks=defaultdict(list)
    for c in copy["leads"][:MAX_LINKS]:
        a=locked_slot(x,decode(c["function_va"]),c)
        if a is not None:locks[a].append(c)
    if not creations or not locks:
        result["status"]="no_supported_absolute_slot_chain";return result
    edges=0
    views=[]
    for i,(fn,f) in enumerate(funcs.items()):
        if stopped() or i>=MAX_FUNCTIONS:result["truncated"]=True;break
        for call,target in f.calls:
            if edges>=MAX_EDGES:result["truncated"]=True;break
            edges+=1
            if api(res,target)!="D3DTexture_GetSurfaceLevel2":continue
            v=view_slot(x,decode(fn),call,target,external_joins=getattr(res,"branch_destinations",()))
            if v is None or v["texture_slot_va"] not in creations or v["surface_slot_va"] not in locks:continue
            views.append({"function_va":fn,**v})
            if len(views)>=MAX_ACCESSORS:result["truncated"]=True;break
        if result["truncated"]:break
    result["root_scan_edges"]=edges
    for v in views:
        tex,surf=v["texture_slot_va"],v["surface_slot_va"]
        for s in creations[tex]:
            for c in locks[surf]:
                if len(result["links"])>=MAX_LINKS:
                    result["truncated"]=True;break
                known=s.get("literal_callers",[])
                expected={3:0x1e,10:0x11}.get(c.get("conversion_value"))
                # Compatibility of a literal call choice is conditional; the
                # chosen caller and decoder branch need not execute together.
                modes=sorted({r["selector_value"] for r in known if (
                    s["equal_literal"] if r["selector_value"]==s["tested_selector"]
                    else s["other_literal"])==expected})
                result["links"].append({"selector_function_va":s["function_va"],
                    "creation_call_va":s["local_format_consumer"]["call_va"],**v,
                    "copy_function_va":c["function_va"],"copy_call_va":c["copy_call_va"],"lock_call_va":c["lock_call_va"],
                    "conversion_value":c["conversion_value"],
                    "locally_compatible_selector_values":modes,
                    "multiple_indexed_creation_leads":len(creations[tex])>1,
                    "multiple_indexed_accessor_leads":sum(w["surface_slot_va"]==surf for w in views)>1,
                    "conditional_absolute_slot_chain":True,
                    "selector_conversion_link_verified":False,
                    "runtime_object_identity_verified":False,
                    "resource_lifetime_verified":False,"patch_eligible":False})
            if len(result["links"])>=MAX_LINKS:result["truncated"]=True;break
        if len(result["links"])>=MAX_LINKS:break
    result["status"]="conditional_slot_links" if result["links"] else "no_supported_absolute_slot_chain"
    return result
