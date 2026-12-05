"""Coordinated known presentation/viewport consumers for native mode trials.

Positive static coverage of recognized calls only. Inlined or unidentified
graphics paths and effective GPU state are not established.
"""
from .patch import PatchError
from .engine_experiments import direct_target,stack_abi
from .frame_lifecycle import NAMES
from .symbols import SIGS
from .output_strategies import DRAW

APIS=("Direct3D_CreateDevice","D3DDevice_Reset")
VP="D3DDevice_SetViewport"
LIMIT=32

def calls(x,res,names):
    symbols=getattr(res,"symbols",{});possible={va:s for va,s in symbols.items() if any(s.base.startswith(n) for n in names)}
    out={};visited=0;refs=set(getattr(res,"xrefs",{}))|set(getattr(res,"branch_destinations",()))
    for fn,f in getattr(res,"funcs",{}).items():
        for call,t in f.calls:
            visited+=1
            if visited>131072:raise PatchError("Display call inventory truncated")
            if t not in possible:continue
            s=possible[t];sig=SIGS.get(s.base)
            if s.base not in names or s.ltcg or not sig or not s.sig or s.sig.get("conv")!="stdcall" or s.sig.get("params")!=sig.get("params"):
                raise PatchError("Unresolved display call ABI")
            if call in out or len(out)>=LIMIT or not fn<=call<=fn+f.size-5 or any(call<q<call+5 for q in refs):
                raise PatchError("Ambiguous display call")
            if direct_target(x,res,call)[1]!=t:raise PatchError("Display target differs")
            stack_abi(res,t,4*len(sig["params"]))
            for va,n in ((call,5),(t,16)):
                sec=x.section_of_va(va)
                if not sec or not sec.executable or not sec.flags&2 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size) or len(x.read_va(va,n) or b"")!=n:
                    raise PatchError("Display call not preloaded")
            out[call]=(s.base,fn)
    # Positive named leads in findings must also be represented, including
    # signatures not accepted by the exact-call contract.
    for f in getattr(res,"findings",()):
        if f.category!="d3d_callsite":continue
        n=f.data.get("callee")
        if isinstance(n,str) and any(n.startswith(k) for k in names) and out.get(f.va)!=(n,f.func_va):
            raise PatchError("Unaccounted named display call")
    return out

def display_group(x,res,displays):
    if not 1<=len(displays)<=8:return None
    init=[f for f in displays if f.data.get("linked")==APIS[0]]
    if len(init)!=1:return None
    d=init[0]
    if any(f.data.get("linked") not in APIS for f in displays):return None
    known=calls(x,res,APIS)
    if not known:
        # Preserve legacy synthetic/non-linked single-site analysis only.
        return (d,[],False) if len(displays)==1 and not d.data.get("presentation_calls") else None
    if sum(n==APIS[0] for n,_ in known.values())!=1:return None
    seen={}
    for f in displays:
        links=f.data.get("presentation_calls")
        if not isinstance(links,list) or not links:return None
        for v in links:
            if not isinstance(v,dict):return None
            a,n,fn=(v.get(k) for k in ("call_va","api","function_va"))
            if type(a)!=int or a in seen or known.get(a)!=(n,fn):return None
            if f is not d and n!=APIS[1]:return None
            seen[a]=(n,fn)
    if seen!=known:return None
    return d,[f for f in displays if f is not d],any(n==APIS[1] for n,_ in known.values())

def viewport_complete(x,res,viewports):
    known=calls(x,res,(VP,))
    if not known:return not getattr(res,"funcs",{}) and not getattr(res,"symbols",{}) or not any(f.data.get("call_va") is not None for f in viewports)
    seen={}
    for f in viewports:
        a,fn=f.data.get("call_va"),f.data.get("call_func_va")
        if type(a)!=int or a in seen or f.data.get("linked")!=VP:return False
        seen[a]=(VP,fn)
    return seen==known

def implicit_primary(x,res,d,hazards):
    """Narrow default-target route, not proof of a native rendered frame."""
    if any(hazards["counts"][k] for k in ("target_binding","fast_target","copy","copy_state","scaling","tile","recorded_commands","display_persistence","depth_access")):return False
    if any(f.category in ("render_target","screen_framing","mode_dependent_resolution") for f in res.findings):return False
    if calls(x,res,(VP,)):return False
    present=calls(x,res,("D3DDevice_Present","D3DDevice_Swap"))
    draw=calls(x,res,tuple(sorted(DRAW)))
    if len(present)!=1 or not draw:return False
    a,(_,fn)=next(iter(present.items()))
    from .native_mode_candidate import _related
    if not _related(res,d.func_va,fn):return False
    # A positive local draw before the sole recognized default presentation.
    from .disasm import split_ops,parse_imm
    ins=res.disasm_function(fn)
    if len(ins)>4096:return False
    i=next((i for i,v in enumerate(ins) if v[0]==a),-1)
    argc=1 if present[a][0]=="D3DDevice_Swap" else 4
    if i<argc:return False
    pushes=ins[i-argc:i]
    if any(m!="push" or parse_imm(o)!=0 or x.read_va(va,n) not in (b"\x6a\x00",b"\x68\x00\x00\x00\x00") for va,n,m,o in pushes):return False
    if any(q[0]+q[1]!=r[0] for q,r in zip(pushes,ins[i-argc+1:i+1])):return False
    joins=set(getattr(res,"branch_destinations",()))|set(getattr(res,"xrefs",{}))
    if any(v[0] in joins for v in ins[i-argc:i+1]):return False
    for j in range(i-argc-1,-1,-1):
        va,n,m,o=ins[j]
        if va in joins or va+n!=ins[j+1][0]:break
        if va in draw and draw[va][1]==fn:return True
        if m not in ("nop",):break
    return False
