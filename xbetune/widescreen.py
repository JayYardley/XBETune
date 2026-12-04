"""Built-in camera and screen-framing analysis, never a float-value sweep.

Recognizes narrow decoded projection dataflow and keeps unproven math,
viewport and cinematic framing separate. No external patch inputs.
"""
import math,struct
from .disasm import parse_mem

MAX_FUNCTIONS=256
MAX_INSNS=8192
MAX_LEADS=256

def horizontal_fov(vertical,aspect):
    if not 0<vertical<math.pi or not math.isfinite(aspect) or aspect<=0:
        raise ValueError("Invalid vertical field of view or aspect")
    return 2*math.atan(math.tan(vertical/2)*aspect)

def _mem(insn,mn):
    if insn[2]!=mn or not insn[3].startswith("dword ptr "):return None
    m=parse_mem(insn[3])
    if m is None or m[1] is not None:return None
    return (m[0] or "abs",m[3])

def _abs(insn,mn):
    m=_mem(insn,mn)
    return m[1] if m and m[0]=="abs" else None

def _value(x,va):
    if va is None:return None
    s=x.section_of_va(va)
    if not s or s.executable or s.flags&1:return None
    raw=x.read_va(va,4)
    if raw is None or len(raw)!=4:return None
    v=struct.unpack("<f",raw)[0]
    return v if math.isfinite(v) else None

def _linked_matrix(res,p):
    return any(f.category=="projection_setup" and f.data.get("linked") and
               f.data.get("matrix")==p.id and f.func_va==p.func_va
               for f in res.findings)

def _contiguous(block,branches):
    return all(a[0]+a[1]==b[0] and b[0] not in branches for a,b in zip(block,block[1:]))

def _exclusive_ref(res,va,site):
    # Exact decoded reference inventory, not proof of absence of computed
    # references. Reject shared constants even if all uses look similar.
    return set(res.xrefs.get(va,()))=={site}

def inspect(res):
    x=res.xbe;rows=[];dynamic=[];truncated=False
    matrices=[p for p in res.findings if p.category=="projection_matrix" and p.data.get("linked")]
    branches=getattr(res,"branch_destinations",set())
    for p in matrices[:MAX_FUNCTIONS]:
        if not _linked_matrix(res,p):continue
        st=p.data.get("struct",{});base=st.get("base");d=st.get("disp")
        # Local pointer registers only. Stack/absolute destinations need
        # independent alias and stack-epoch tracking.
        if base not in ("eax","ebx","ecx","edx","esi","edi") or type(d)!=int:continue
        ins=res.disasm_function(p.func_va)
        if len(ins)>MAX_INSNS:truncated=True;continue
        for i in range(len(ins)-4):
            block=ins[i:i+5]
            # Both stores use the same scale. Support horizontal division
            # by aspect and horizontal multiplication by inverse aspect.
            for vert,hor in ((block[:2],block[2:]),(block[3:],block[:3])):
                if not _contiguous(block,branches):continue
                scale=_abs(vert[0],"fld")
                if scale is None or _abs(hor[0],"fld")!=scale:continue
                if _mem(vert[1],"fstp")!=(base,d+0x14) or _mem(hor[2],"fstp")!=(base,d):continue
                op=hor[1][2]
                if op not in ("fdiv","fmul"):continue
                ratio=_abs(hor[1],op);value=_value(x,ratio);scale_value=_value(x,scale)
                if value is None or scale_value is None or not 0<scale_value<=100 or ratio==scale:continue
                expected=4/3 if op=="fdiv" else 3/4
                if abs(value-expected)>0.0001:continue
                exclusive=_exclusive_ref(res,ratio,hor[1][0])
                # Keep native widescreen choices and alternate modes; the
                # planner will also suppress a candidate when a widescreen
                # branch was recognized anywhere in this executable.
                row={"matrix_id":p.id,"function_va":p.func_va,"ratio_va":ratio,
                     "ratio_bits":struct.unpack("<I",x.read_va(ratio,4))[0],
                     "value":value,"representation":"aspect" if op=="fdiv" else "inverse_aspect",
                     "horizontal_store_va":hor[2][0],"vertical_store_va":vert[1][0],
                     "ratio_use_va":hor[1][0],"exclusive_decoded_reference":exclusive,
                     "vertical_scale_preserved":True,"runtime_verified":False,
                     "candidate_eligible":exclusive}
                if row not in rows:rows.append(row)
            # Integer width/height math can produce aspect without a 4:3
            # literal. Detect it independently, no guessed ratio rewrite.
            if len(dynamic)<MAX_LEADS:
                a,b,c=block[:3]
                w=_abs(a,"fild");h=_abs(b,"fidiv")
                dest=_mem(c,"fstp")
                if w is not None and h is not None and w!=h and dest and _contiguous(block[:3],branches):
                    dynamic.append({"function_va":p.func_va,"matrix_id":p.id,"numerator_va":w,"denominator_va":h,
                                    "store_va":c[0],"kind":"integer_ratio_math","dimension_roles_verified":False})
            else:truncated=True
            if len(rows)>=MAX_LEADS:truncated=True;break
        if len(rows)>=MAX_LEADS:break
    if len(matrices)>MAX_FUNCTIONS:truncated=True
    # Conflicting recognized paths through one constant must not be
    # eligible (one physical write would affect multiple paths).
    for r in rows:
        if sum(s["ratio_va"]==r["ratio_va"] for s in rows)>1:r["candidate_eligible"]=False
    return {"schema":"xbetune-widescreen-analysis-v1","linked_matrices":len(matrices),
            "ratio_flows":rows,"computed_ratio_leads":dynamic,"truncated":truncated,
            "runtime_verified":False,"automatic_bar_removal":False}

def framing(res):
    """A smaller viewport is a positive lead, not proof of a black bar."""
    findings=res.findings
    sizes={(f.data.get("width"),f.data.get("height")) for f in findings
           if f.category=="resolution_setup" and f.data.get("linked")}
    sizes={s for s in sizes if all(type(v)==int and 0<v<=8192 for v in s)}
    out=[]
    for f in findings:
        if f.category!="viewport_setup" or not f.data.get("linked"):continue
        w,h=f.data.get("width"),f.data.get("height")
        if not all(type(v)==int and v>0 for v in (w,h)):continue
        candidates=sorted((a,b) for a,b in sizes if w<=a and h<=b and (w,h)!=(a,b))
        # Same dimensions can be an intentional alternative mode.
        if (w,h) in sizes or not candidates:continue
        origin=f.data.get("origin")
        centered=[]
        if isinstance(origin,(list,tuple)) and len(origin)==2 and all(type(v)==int and v>=0 for v in origin):
            x,y=origin
            for a,b in candidates:
                if 2*x+w==a and 2*y+h==b:
                    centered.append({"canvas":[a,b],"kind":"pillarbox_lead" if x and not y else "letterbox_lead" if y and not x else "inset_lead"})
        out.append({"finding_id":f.id,"va":f.va,"size":[w,h],"possible_canvases":[list(v) for v in candidates],
                    "centered":centered,"intent_verified":False,"removal_eligible":False})
        if len(out)>=MAX_LEADS:break
    return out
