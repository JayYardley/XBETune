"""Exact direct-call presentation groups and narrow LTCG Clear recognition.

Preserve original presentation ABI by tail-jumping to the common callee.
An injected drawing call still requires positive six-stack-argument evidence;
register-specialized Clear is not treated as conventional.
"""
import re
from .patch import PatchError
from .engine_experiments import direct_target,stack_abi

PRESENT={"d3ddevicepresent","d3ddeviceswap","idirect3ddevice8present","idirect3ddevice8swap"}
CLEAR={"d3ddeviceclear","idirect3ddevice8clear","d3dclear"}

def family(name):
    name=(name or "").split("__LTCG",1)[0].split("@",1)[0].lower()
    return re.sub(r"_\d+$","",name).replace("_","")

def presentation_group(x,res,*,multiple=False):
    from .ltcg_overlay_adapter import presentation
    exact=presentation(x,res)
    if exact is not None:
        if not multiple:raise PatchError("Reviewed LTCG presentation uses multiple callers; grouped hooks required")
        return exact
    rows={}
    for f in res.funcs.values():
        for call,target in f.calls:
            callee=res.funcs.get(target)
            sy=getattr(res,"symbols",{}).get(target)
            name=family(getattr(sy,"base",None) or getattr(sy,"name",None) or getattr(callee,"name",None))
            if name not in PRESENT:continue
            old,actual=direct_target(x,res,call)
            if actual!=target or any(call<v<call+5 for v in set(res.xrefs)|set(res.branch_destinations)):raise PatchError("Unsupported presentation hook")
            if call in rows and rows[call]!=(call,old,actual):raise PatchError("Ambiguous presentation call")
            rows[call]=(call,old,actual)
            if len(rows)>16:raise PatchError("Presentation path count exceeds supported group")
    if not rows:raise PatchError("No recognized presentation CALL (direct named or reviewed LTCG path)")
    if not multiple and len(rows)!=1:raise PatchError("Multiple presentation calls require grouped hooks")
    result=tuple(rows[k] for k in sorted(rows))
    if len({row[2] for row in result})!=1:raise PatchError("Multiple presentation callees have unresolved ownership")
    return result

def six_stack_pushes(res,va):
    # For optimized Clear, require positive observed caller ABI. Never
    # infer register argument positions from a RET count alone.
    for fn in res.funcs.values():
        for call,target in fn.calls:
            if target!=va:continue
            ins=res.disasm_function(fn.va)
            for i,(a,_,mn,_) in enumerate(ins):
                if a!=call or mn!="call" or i<6:continue
                before=ins[i-6:i]
                if all(m=="push" for _,_,m,_ in before) and all(p[0]+p[1]==q[0] for p,q in zip(before,before[1:]+[ins[i]])):
                    if not any(before[0][0]<v<=call for v in getattr(res,"branch_destinations",())):
                        return True
    return False

def clear_candidates(res):
    candidates=[]
    for va,f in res.funcs.items():
        sy=getattr(res,"symbols",{}).get(va)
        name=getattr(sy,"name",None) or f.name or ""
        if family(name) not in CLEAR:continue
        try:stack_abi(res,va,24)
        except (PatchError,ValueError):continue
        optimized=bool(sy and (getattr(sy,"ltcg",False) or "LTCG" in getattr(sy,"lib","").upper()))
        if optimized:
            # Explicit register-specific signatures are not compatible with
            # this adapter. Six actual consecutive stack pushes plus RET 24
            # are a narrow experimental lead, not hardware proof.
            from .optimized_abi import signature,infer
            declared=signature(name)
            if declared and (declared["register_parameters"] or declared["stack_bytes"]!=24):continue
            if re.search(r"__(?:LTCG).*?(?:eax|ebx|ecx|edx|esi|edi|ebp|xmm|st)[0-9]",name,re.I):continue
            # A proven live-in contradicts the existing six-stack adapter.
            if hasattr(res,"xbe"):
                evidence=infer(res,va)
                if evidence.get("register_live_ins") or evidence.get("status")=="conflict":continue
            if not six_stack_pushes(res,va):continue
        candidates.append(va)
    return candidates
