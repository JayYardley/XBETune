"""Conditional same-block target/viewport relationships, not runtime ownership.

Reuse surface provenance, require an ordinary explicit target bind, all six
local viewport words, and known function/call identity. Unknown paths stay
unknown, including stack-local and inlined viewport setters.
"""
from . import surface_provenance as P

MAX_ROWS=256

def scan(x,res):
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():raise ValueError("Analysis identity mismatch")
    rows=[];truncated=False;decoded=0;expected=set()
    funcs=getattr(res,"funcs",{})
    if not callable(getattr(res,"disasm_function",None)):
        return {"rows":[],"truncated":True,"runtime_verified":False}
    selected=[(fn,f) for fn,f in sorted(funcs.items()) if any(
        (s:=P.symbol(res,t)) and s[0]=="D3DDevice_SetViewport" for _,t in f.calls)]
    if len(selected)>P.MAX_FUNCTIONS:truncated=True
    for fn,f in selected[:P.MAX_FUNCTIONS]:
        expected.update((fn,a) for a,t in f.calls if (s:=P.symbol(res,t)) and s[0]=="D3DDevice_SetViewport")
    def audit(kind,fn,va,**kw):
        nonlocal truncated
        if kind!="viewport_target":return
        if len(rows)>=MAX_ROWS:truncated=True;return
        rows.append({"function_va":fn,"call_va":va,**kw})
    for fn,f in selected[:P.MAX_FUNCTIONS]:
        if f.size>P.MAX_INSNS*15:truncated=True;continue
        ins=res.disasm_function(fn)
        if len(ins)>P.MAX_INSNS or decoded+len(ins)>P.MAX_TOTAL_INSNS:truncated=True;continue
        decoded+=len(ins)
        P.flow(x,res,fn,ins,lambda *a,**k:None,audit=audit)
    observed={(r["function_va"],r["call_va"]) for r in rows}
    return {"rows":rows,"truncated":truncated,"unresolved_call_count":len(expected-observed),"runtime_verified":False}

def primary_viewports(x,res,viewports,source):
    """Return only positively identified full backbuffer viewports.

    Every other linked viewport must be positively bound to a private
    surface; never infer a secondary role just from smaller dimensions.
    Reject duplicate call identities, ambiguous/inset backbuffer paths,
    unknown depth binding, and unaccounted recognized viewport calls.
    """
    result=scan(x,res)
    if result["truncated"] or result.get("unresolved_call_count",0):return None
    rows={}
    for row in result["rows"]:
        key=(row["function_va"],row["call_va"])
        if key in rows:return None
        rows[key]=row
    seen=set();primary=[]
    for f in viewports:
        d=f.data;key=(d.get("call_func_va"),d.get("call_va"))
        if key in seen or key not in rows or f.func_va!=key[0]:return None
        seen.add(key);r=rows[key]
        origin=d.get("origin")
        if not isinstance(origin,(tuple,list)) or len(origin)!=2:return None
        if tuple(r["viewport"])!=(*origin,d.get("width"),d.get("height")):return None
        if r["target_role"]=="backbuffer":
            if tuple(r["viewport"])!=(0,0,*source) or not r["explicit_null_depth"]:return None
            primary.append(f)
        elif r["target_role"]!="surface":return None
    if seen!=set(rows) or not primary:return None
    return primary
