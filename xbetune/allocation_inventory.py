"""Bounded static allocation inventory, not a runtime heap or ownership map.

Xbox kernel export identities: https://xboxdevwiki.net/Kernel
Only the adjacent decoded linear-layout link is treated as a surface-specific
lead. Other classifications do not establish allocation purpose or lifetime.
"""
from dataclasses import dataclass
from .allocation_layout import adjacent_allocation

LIMIT=4096
KINDS=("surface_link","graphics_context","pool_unclassified","virtual_unclassified","contiguous_unclassified")
ORDINALS={14:"pool_unclassified",15:"pool_unclassified",165:"contiguous_unclassified",166:"contiguous_unclassified",184:"virtual_unclassified"}
GRAPHICS_CATEGORIES={"resolution_setup","viewport_setup","render_target","projection_call","projection_matrix","d3d_callsite","d3d_symbol"}

@dataclass(frozen=True)
class Lead:
    call:int
    ordinal:int
    context:str

def inventory(xbe,res):
    funcs=getattr(res,"funcs",{})
    graphics={getattr(f,"func_va",None) for f in getattr(res,"findings",()) if getattr(f,"category",None) in GRAPHICS_CATEGORIES and getattr(f,"func_va",None) is not None}
    links=set()
    for fn,stores,_,_,_ in getattr(res,"surface_layouts",())[:256]:
        if not funcs.get(fn):continue
        a=adjacent_allocation(xbe,res,fn,stores)
        if a:links.add((a.call,a.ordinal))
    out={};truncated=False
    for fn,f in funcs.items():
        for call,ordinal,_ in getattr(f,"kernel_calls",()):
            if ordinal not in ORDINALS:continue
            key=(call,ordinal)
            context="surface_link" if key in links else "graphics_context" if fn in graphics else ORDINALS[ordinal]
            if key in out:
                if KINDS.index(context)<KINDS.index(out[key].context):out[key]=Lead(call,ordinal,context)
                continue
            if len(out)>=LIMIT:
                truncated=True
                continue
            out[key]=Lead(call,ordinal,context)
    return sorted(out.values(),key=lambda v:(KINDS.index(v.context),v.call,v.ordinal)),truncated

def summary(xbe,res):
    leads,truncated=inventory(xbe,res)
    counts={k:0 for k in KINDS}
    for v in leads:counts[v.context]+=1
    return {"counts":counts,"truncated":truncated}
