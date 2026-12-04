"""Conservative built-in computed camera and screen-coordinate discovery.

Recognizes unsigned integer conversion guards and a narrow separate
perspective builder. A candidate is a lead, never authority to remove
a guard, infer a display mode, or modify coordinate offsets.
"""
import math,struct
from .disasm import parse_mem,split_ops,branch_target

MAX_BUILDERS=64
MAX_CALLERS=256
MAX_BYTES=32768
MAX_OFFSET_REFS=2048
MAX_COORD_LEADS=128

def _mem(i,mn,width="dword"):
    if i[2]!=mn or not i[3].startswith(width+" ptr "):return None
    m=parse_mem(i[3])
    if m is None or m[1] is not None:return None
    return (m[0],m[3])

def _constant(x,addr):
    if addr is None:return None
    data=x.read_va(addr,4)
    if data is None or len(data)!=4:return None
    v=struct.unpack("<f",data)[0]
    return v if math.isfinite(v) else None

def _ordered(ins,patterns):
    """Match an ordered subsequence with a bounded gap, not raw bytes."""
    j=0;last=-1
    for k,i in enumerate(ins):
        if patterns[j](i):
            if last>=0 and k-last>16:return False
            last=k;j+=1
            if j==len(patterns):return True
    return False

def builder(ins):
    # Frame-pointer stdcall perspective builder: vertical FOV trig,
    # aspect arg divides cotangent, independent m11, near/far depth
    # terms and characteristic perspective layout. Recognition only.
    if not ins or len(ins)>160:return False
    if ins[0][2:]!=("push","ebp") or len(ins)<2 or ins[1][2:]!=("mov","ebp, esp"):return False
    if any(i[2] in ("call","jmp") or i[2].startswith("j") for i in ins):return False
    if ins[-1][2:]!=("ret","0x14"):return False
    return _ordered(ins,[
        lambda i:_mem(i,"fld")==("ebp",12),
        lambda i:i[2]=="fsincos",
        lambda i:_mem(i,"fld")==("ebp",16),
        lambda i:i[2:] == ("fdivr","st(1)"),
        lambda i:_mem(i,"fstp")==("eax",0),
        lambda i:_mem(i,"fstp")==("eax",20),
        lambda i:_mem(i,"fld")==("ebp",24),
        lambda i:_mem(i,"fsub")==("ebp",20),
        lambda i:_mem(i,"fdivr")==("ebp",24),
        lambda i:_mem(i,"fst")==("eax",40),
        lambda i:i[2]=="fld1",
        lambda i:_mem(i,"fstp")==("eax",44),
        lambda i:_mem(i,"fmul")==("ebp",20),
        lambda i:_mem(i,"fstp")==("eax",56),
        lambda i:i[2]=="fldz",
        lambda i:_mem(i,"fstp")==("eax",60),
    ])

def _mov_field(i):
    if i[2]!="mov":return None
    p=split_ops(i[3])
    if len(p)!=2 or p[0]!="eax" or not p[1].startswith("dword ptr "):return None
    m=parse_mem(p[1])
    return (m[0],m[3]) if m and m[0] and m[1] is None else None

def guarded_ratios(x,ins,target,branches=()):
    """Exact local unsigned width/height conversion shape feeding a call.

    An actual dimension source still needs provenance. Neither guard is
    an available injection site. Preserve original arithmetic and ABI.
    """
    rows=[];branches=set(branches)
    for k in range(len(ins)-17):
        v=ins[k:k+18]
        if not all(a[0]+a[1]==b[0] for a,b in zip(v,v[1:])):continue
        w=_mov_field(v[0]);h=_mov_field(v[7])
        if not w or not h or w[0]!=h[0] or h[1]!=w[1]+4:continue
        if v[1][2:]!=("test","eax, eax") or _mem(v[2],"fild")!=w:continue
        if v[3][2]!="push" or v[4][2]!="push":continue
        if v[5][2]!="jge" or branch_target(*v[5][2:])!=v[7][0]:continue
        if _mem(v[8],"fild")!=h or v[9][2:]!=("test","eax, eax"):continue
        if v[10][2]!="jge" or branch_target(*v[10][2:])!=v[12][0]:continue
        a,b=_mem(v[6],"fadd"),_mem(v[11],"fadd")
        if not a or a!=b or a[0] is not None or _constant(x,a[1])!=4294967296.0:continue
        if v[12][2:]!=("fdivp","st(1)"):continue
        if v[13][2]!="push" or v[14][2]!="mov" or _mem(v[15],"fstp")!=("esp",0) or v[16][2]!="push" or v[17][2]!="push":continue
        if k+18>=len(ins):continue
        call=ins[k+18]
        if call[0]!=v[17][0]+v[17][1] or call[2]!="call" or branch_target(*call[2:])!=target:continue
        if any(i[0] in branches for j,i in enumerate(v[1:],1) if j not in (7,12)):continue
        rows.append({"ratio_va":v[12][0],"call_va":call[0],"builder_va":target,
                     "source_fields":[w[1],h[1]],"source_register":w[0],
                     "unsigned_conversion_guards":[v[5][0],v[10][0]],
                     "conversion_bias_va":a[1],"kind":"guarded_computed_perspective_ratio",
                     "dimension_roles_verified":False,"active_camera_verified":False,
                     "candidate_eligible":False,"preserve_conversion_guards":True})
        if len(rows)>=16:break
    return rows

def inspect(res):
    x=res.xbe;builders=[];ratios=[];truncated=False;seen=0
    funcs=getattr(res,"funcs",{})
    for va,f in sorted(funcs.items()):
        if not 40<=f.size<=512:continue
        raw=x.read_va(va,f.size)
        if not raw or b"\xd9\xfb" not in raw or b"\xc2\x14\x00" not in raw:continue
        if len(builders)>=MAX_BUILDERS:truncated=True;break
        ins=res.disasm_function(va)
        # Disassembly may include alignment padding after RET.
        ends=[i for i,v in enumerate(ins) if v[2]=="ret"]
        if not ends or not builder(ins[:ends[0]+1]):continue
        builders.append(va)
        for parent in sorted(getattr(res,"callers",{}).get(va,())):
            if seen>=MAX_CALLERS:truncated=True;break
            seen+=1
            f=funcs.get(parent)
            if f is None or not 0<f.size<=MAX_BYTES:continue
            for row in guarded_ratios(x,res.disasm_function(parent),va,getattr(res,"branch_destinations",())):
                row["function_va"]=parent;ratios.append(row)
    return {"builders":builders,"guarded_ratios":ratios[:MAX_COORD_LEADS],
            "truncated":truncated or len(ratios)>MAX_COORD_LEADS,"runtime_verified":False}

def coordinate_offsets(res):
    """Screen-coordinate offset evidence, never proof of HUD-only use.

    Collect bounded decoded floating additions/subtractions to a common
    positive offset. Distinguish arithmetic roles, preserve shared uses.
    """
    x=res.xbe;groups=[];cache={};refs_seen=0;truncated=False
    for va,refs in sorted(getattr(res,"xrefs",{}).items()):
        if len(refs)<2:continue
        value=_constant(x,va)
        if value is None or not 4<=value<=256 or value!=int(value):continue
        adds=[];subs=[]
        for site in sorted(set(refs)):
            if refs_seen>=MAX_OFFSET_REFS:truncated=True;break
            refs_seen+=1
            f=res.func_at(site)
            if f is None or not 0<f.size<=MAX_BYTES:continue
            if f.va not in cache:
                cache[f.va]={i[0]:i for i in res.disasm_function(f.va)}
            i=cache[f.va].get(site)
            if not i:continue
            if _mem(i,"fadd")== (None,va):adds.append(site)
            elif _mem(i,"fsub")== (None,va):subs.append(site)
        if adds and subs:
            groups.append({"constant_va":va,"value":value,"add_sites":adds[:32],"subtract_sites":subs[:32],
                           "decoded_add_count":len(adds),"decoded_subtract_count":len(subs),
                           "reference_count":len(set(refs)),"coordinate_roles_verified":False,
                           "removal_eligible":False,"warning":"Both additive and subtractive consumers; may be paired coordinate mappings or unrelated shared arithmetic."})
        if truncated or len(groups)>=MAX_COORD_LEADS:truncated=True;break
    return {"shared_add_subtract_constants":groups,"truncated":truncated,"runtime_verified":False}
