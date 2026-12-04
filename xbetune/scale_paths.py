"""Recognize existing scale calls and bounded textured presentation leads.

No claim of a working upscale path or of smaller allocations. In particular,
a SetBackBufferScale call is not a measurement of internal pixel dimensions.
"""
import struct,math
from collections import Counter
from .disasm import branch_target,parse_imm,split_ops
from .research_patch import _checked_immediate

LIMIT=256
MAX_FUNCTIONS=128
MAX_INSNS=4096
MAX_TOTAL=32768
SCALE="D3DDevice_SetBackBufferScale"
TEXTURE="D3DDevice_SetTexture"
DRAW="D3DDevice_DrawVerticesUP"
PRESENT={"D3DDevice_Present","D3DDevice_Swap"}
NAMES={SCALE,TEXTURE,DRAW}|PRESENT
KEYS=("scale_calls","literal_scale_pairs","unit_scale_pairs","nonunit_scale_pairs","textured_quad_leads")

def name(res,target):
    sy=getattr(res,"symbols",{}).get(target)
    if not sy or sy.ltcg or sy.base not in NAMES:return None
    sig=sy.sig
    if not sig or sig.get("conv")!="stdcall":return None
    expected={SCALE:("x","y"),TEXTURE:("Stage","pTexture"),DRAW:("PrimitiveType","VertexCount","pVertexStreamZeroData","VertexStreamZeroStride"),
              "D3DDevice_Present":("pSourceRect","pDestRect","pDummy1","pDummy2"),"D3DDevice_Swap":("Flags",)}
    return sy.base if tuple(v["name"] for v in sig["params"])==expected[sy.base] else None

def literal_pair(x,ins,i,joins):
    if i<2:return None
    a,b,c=ins[i-2:i+1]
    if a[0]+a[1]!=b[0] or b[0]+b[1]!=c[0] or any(v[0] in joins for v in (b,c)):return None
    result=[]
    for va,n,m,op in (b,a):
        if m!="push" or n!=5:return None
        v=parse_imm(op)
        if type(v)!=int or not 0<=v<=0xffffffff:return None
        site={"insn_va":va,"insn_len":n,"imm":v,"imm_va":va+1}
        if not _checked_immediate(x,site):return None
        sec=x.section_of_va(va)
        if not sec or not sec.executable or not sec.flags&2 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size):return None
        f=struct.unpack("<f",struct.pack("<I",v))[0]
        if not math.isfinite(f) or not .125<=f<=4:return None
        result.append(f)
    return result

def scan(x,res):
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():raise ValueError("Analysis identity mismatch")
    funcs=getattr(res,"funcs",None)
    counts=Counter(dict.fromkeys(KEYS,0));rows=[];truncated=False;total=0
    if not isinstance(funcs,dict) or not callable(getattr(res,"disasm_function",None)):
        return {"counts":dict(counts),"truncated":True,"rows":[],"interpretation":"Function analysis unavailable."}
    selected=[(va,f) for va,f in sorted(funcs.items()) if any(name(res,t) for _,t in f.calls)]
    if len(selected)>MAX_FUNCTIONS:truncated=True
    def emit(kind,fn,va,**data):
        nonlocal truncated
        if len(rows)>=LIMIT:truncated=True;return
        rows.append({"kind":kind,"function_va":fn,"call_va":va,**data});counts[kind]+=1
    for fn,f in selected[:MAX_FUNCTIONS]:
        if f.size>MAX_INSNS*15:truncated=True;continue
        ins=res.disasm_function(fn)
        if len(ins)>MAX_INSNS or total+len(ins)>MAX_TOTAL:truncated=True;continue
        total+=len(ins)
        joins=set(getattr(res,"branch_destinations",()))
        joins.update(t for _,_,m,o in ins if m!="call" and (t:=branch_target(m,o)) is not None)
        tex=None;quad=None;args=[];prev=None
        for i,(va,n,m,o) in enumerate(ins):
            if (prev is not None and prev!=va) or va in joins:tex=quad=None;args=[]
            prev=va+n
            if m=="nop":continue
            if m=="push" and len(args)<16:args.append(o.strip());continue
            if m!="call" or n!=5:tex=quad=None;args=[];continue
            api=name(res,branch_target(m,o))
            if api==SCALE:
                factors=literal_pair(x,ins,i,joins) if len(args)==2 else None
                emit("scale_calls",fn,va,factors=factors)
                if factors is not None:
                    emit("literal_scale_pairs",fn,va,factors=factors)
                    emit("unit_scale_pairs" if factors==[1.,1.] else "nonunit_scale_pairs",fn,va)
                tex=quad=None
            elif api==TEXTURE and len(args)==2 and parse_imm(args[-1])==0:
                # A non-null/unknown handle argument is a binding lead, not
                # proof of a render texture, or even of a successful binding.
                tex=va if parse_imm(args[0])!=0 else None;quad=None
            elif api==DRAW and tex is not None and len(args)==4:
                count=parse_imm(args[-2]);stride=parse_imm(args[0])
                # Four or six vertices only: no assumptions about topology,
                # vertex format, UVs or screen coverage.
                quad=va if count in (4,6) and type(stride)==int and 16<=stride<=128 else None
                if quad is None:tex=None
            elif api in PRESENT and len(args)==(4 if api=="D3DDevice_Present" else 1):
                if tex is not None and quad is not None:
                    emit("textured_quad_leads",fn,va,texture_call=tex,draw_call=quad)
                tex=quad=None
            else:tex=quad=None
            args=[]
    return {"counts":dict(counts),"truncated":truncated,"rows":rows,
            "interpretation":"Existing scale API and short textured-draw sequences only. No verified offscreen texture ownership, fullscreen geometry, scaling behavior, allocation savings or executable edits."}

def summary(x,res):
    v=scan(x,res)
    return {"counts":v["counts"],"truncated":v["truncated"]}

def clean(v):
    if not isinstance(v,dict) or type(v.get("truncated"))!=bool:return None
    c=v.get("counts")
    if not isinstance(c,dict) or any(type(c.get(k))!=int or not 0<=c[k]<=LIMIT for k in KEYS) or sum(c[k] for k in KEYS)>LIMIT:return None
    if c["literal_scale_pairs"]>c["scale_calls"] or c["unit_scale_pairs"]+c["nonunit_scale_pairs"]>c["literal_scale_pairs"]:return None
    return {"counts":{k:c[k] for k in KEYS},"truncated":v["truncated"]}
