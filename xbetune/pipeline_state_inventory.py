"""Bounded evidence of original game's pipeline state calls.

Immediate arguments at a conventional direct call are local evidence, not
the active state at presentation. Never authorize writes from this inventory.
"""
import struct
from .patch import PatchError
from .disasm import parse_imm,branch_target
from . import sampler_state_contract as S

GENERIC="D3DDevice_SetRenderStateNotInline"
TEXTURE="D3DDevice_SetTextureStageStateNotInline"
# These simple indices precede SDK-dependent entries in supported builds.
SIMPLE={59:"alpha_blend",60:"alpha_test",64:"depth_write",67:"color_write_mask"}
NAMED={"D3DDevice_SetRenderState_ZEnable":"depth_test",
       "D3DDevice_SetRenderState_StencilEnable":"stencil",
       "D3DDevice_SetRenderState_CullMode":"cull_mode",
       "D3DDevice_SetRenderState_FillMode":"fill_mode",
       "D3DDevice_SetRenderState_LogicOp":"logic_op"}
REQUIREMENTS={"alpha_blend":0,"alpha_test":0,"depth_write":0,"depth_test":0,"stencil":0}
LIMIT=128
MAX_FUNCTIONS=256
MAX_INSNS=32768

def identity(res,va):
    s=getattr(res,"symbols",{}).get(va)
    if not s or s.ltcg or not s.sig or s.sig.get("conv")!="stdcall":return None
    name=s.base
    expected=("State","Value") if name==GENERIC else ("Stage","Type","Value") if name==TEXTURE else ("Value",) if name in NAMED else ()
    if not expected or tuple(p["name"] for p in s.sig.get("params",()))!=expected:return None
    return name,len(expected)

def immediate(x,row):
    va,n,m,o=row
    if m!="push":return None
    v=parse_imm(o)
    if v is None:return None
    b=x.read_va(va,n)
    if n==5 and b==b"\x68"+struct.pack("<I",v):return v
    if n==2 and b and len(b)==2 and b[0]==0x6a and (struct.unpack("b",b[1:])[0]&0xffffffff)==v:return v
    return None

def inventory(x,res):
    if res.xbe.sha256()!=x.sha256():raise PatchError("Analysis identity differs")
    out={"schema":"xbetune-pipeline-state-inventory-v1","rows":[],"truncated":False,
         "active_state_verified":False,"setter_invocation_authorized":False,
         "draw_authorized":False,"unresolved":list(REQUIREMENTS)}
    libs=[l for l in getattr(x,"libs",()) if l.name.upper()=="D3D8"]
    if len(libs)!=1 or libs[0].debug_build or libs[0].build not in S.BUILDS:
        out["reason"]="Unsupported SDK index mapping";return out
    build=libs[0].build;out["build"]=build
    names={va:i for va in getattr(res,"symbols",{}) if (i:=identity(res,va)) is not None}
    funcs=[(va,f) for va,f in sorted(getattr(res,"funcs",{}).items()) if any(t in names for _,t in f.calls)]
    out["truncated"]=len(funcs)>MAX_FUNCTIONS
    count=0;seen=set()
    for fn,f in funcs[:MAX_FUNCTIONS]:
        if f.size>15*4096:out["truncated"]=True;continue
        ins=res.disasm_function(fn);count+=len(ins)
        if count>MAX_INSNS:out["truncated"]=True;break
        joins=set(getattr(res,"branch_destinations",()))
        joins.update(t for _,_,m,o in ins if m!="call" and (t:=branch_target(m,o)) is not None)
        for i,(va,n,m,o) in enumerate(ins):
            t=branch_target(m,o) if m=="call" else None
            if t not in names or n!=5 or va in seen:continue
            if x.read_va(va,5)!=b"\xe8"+struct.pack("<i",t-va-5):continue
            name,argc=names[t]
            if i<argc:continue
            args=ins[i-argc:i]
            if any(a[0]+a[1]!=b[0] or b[0] in joins for a,b in zip(args,args[1:]+[ins[i]])):continue
            values=[immediate(x,v) for v in reversed(args)]
            if any(v is None for v in values):continue
            stage=None
            if name==GENERIC:
                field=SIMPLE.get(values[0]);value=values[1]
            elif name==TEXTURE:
                stage,index,value=values
                if not 0<=stage<4:continue
                field=next((q["name"] for q in S.requirements(build) if q["sdk_index"]==index),None)
            else:field=NAMED[name];value=values[0]
            if field is None:continue
            seen.add(va)
            if len(out["rows"])>=LIMIT:out["truncated"]=True;break
            out["rows"].append({"function_va":fn,"call_va":va,"setter_va":t,"field":field,
                                "literal_value":value,"stage":stage,
                                "matches_requested_value":value==REQUIREMENTS[field] if field in REQUIREMENTS else None})
        if len(out["rows"])>=LIMIT:break
    out["observed_fields"]=sorted({r["field"] for r in out["rows"]})
    # Even an observed matching literal does not prove active presentation state.
    return out
