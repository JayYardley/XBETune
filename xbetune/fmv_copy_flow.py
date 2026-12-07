"""Local decoder destination provenance, never an FMV patch authorization.

Only a conventional D3DSurface_LockRect call followed by a bounded direct
BinkCopyToBuffer argument sequence is recognized. No invented Xbox ABI,
inferred pitch from width, or decoder-format replacement.
"""
import re
import struct
from .disasm import split_ops,parse_mem,parse_imm,branch_target
from .fmv_selector import REGS, _contiguous

MAX_FUNCTIONS=65536
MAX_EDGES=131072
MAX_DECODE_BYTES=2*1024*1024
MAX_FUNCTION_BYTES=8192
MAX_INSNS=2048
MAX_LEADS=32
COPY_NAME=re.compile(r"^_?binkcopytobuffer(?:@28)?$",re.I)
CONVERSIONS={3:"bink_surface32",10:"bink_surface565"}
LOCK_ARGS=("pThis","pLockedRect","pRect","Flags")

def _copy_name(name):
    return isinstance(name,str) and COPY_NAME.fullmatch(name) is not None

def _lock_api(res,target):
    sym=getattr(res,"symbols",{}).get(target)
    sig=getattr(sym,"sig",None) or {}
    return (sym is not None and not getattr(sym,"ltcg",True)
        and sym.base=="D3DSurface_LockRect" and sig.get("conv")=="stdcall"
        and tuple(p["name"] for p in sig.get("params",()))==LOCK_ARGS)

def _local(op):
    if not op.startswith("dword ptr [") or ":" in op:return None
    a=parse_mem(op)
    if not a or a[:2]!=("ebp",None) or not -4096<=a[3]<=-4 or a[3]%4:return None
    return a[3]

def _lea(i):
    if i[2]!="lea":return None
    p=split_ops(i[3])
    if len(p)!=2 or p[0] not in REGS:return None
    a=parse_mem(p[1])
    if not a or a[:2]!=("ebp",None) or ":" in p[1] or not -4096<=a[3]<=-8 or a[3]%4:return None
    return p[0],a[3]

def _call(i,target):
    return i[1:3]==(5,"call") and branch_target("call",i[3])==target

def _copy_cleanup(ins):
    returns=[i[3] for i in ins if i[2]=="ret"]
    if not returns:return None
    if all(v in ("0x1c","28") for v in returns):return "callee_28"
    if all(v in ("","0","0x0") for v in returns):return "caller_28"
    return None

def _raw_call(x,va,target):
    raw=x.read_va(va,5)
    return bool(raw and len(raw)==5 and raw[0]==0xe8
        and va+5+struct.unpack_from("<i",raw,1)[0]==target)

def flow(ins,copy_va,lock_target,copy_target,cleanup,*,external_joins=()):
    """Strict same-frame local leads; successful lock and object identity unproven."""
    if len(ins)>MAX_INSNS or cleanup not in ("caller_28","callee_28"):return None
    if len(ins)<2 or ins[0][2:]!=("push","ebp") or ins[1][2:]!=("mov","ebp, esp"):return None
    pos={v[0]:i for i,v in enumerate(ins)}
    i=pos.get(copy_va,-1)
    # exact LEA, 4 lock pushes, lock call, 7 copy pushes, copy call
    if i<15 or not _call(ins[i],copy_target):return None
    p=ins[i-13:i+1]
    if not all(_contiguous(a,b) for a,b in zip(p,p[1:])):return None
    l=_lea(p[0])
    if not l:return None
    reg,offset=l
    if any(v[2]!="push" for v in p[1:5]+p[6:13]):return None
    if parse_imm(p[1][3])!=0 or parse_imm(p[2][3])!=0 or p[3][3]!=reg:return None
    if not _call(p[5],lock_target):return None
    # Bink args are pushed right-to-left: flags,y,x,height,pitch,dest,handle.
    # Only exact unadorned conversion values; other flag combinations unresolved.
    flags=parse_imm(p[6][3])
    if flags not in CONVERSIONS or parse_imm(p[7][3])!=0 or parse_imm(p[8][3])!=0:return None
    if _local(p[10][3])!=offset or _local(p[11][3])!=offset+4:return None
    if cleanup=="caller_28":
        if i+1>=len(ins) or not _contiguous(ins[i],ins[i+1]) or ins[i+1][2]!="add" or split_ops(ins[i+1][3]) not in (["esp","0x1c"],["esp","28"]):return None
    elif i+1<len(ins) and ins[i+1][2]=="add" and split_ops(ins[i+1][3]) in (["esp","0x1c"],["esp","28"]):return None
    local_joins={t for _,_,m,o in ins if m!="call" and (t:=branch_target(m,o)) is not None}
    if any(v[0] in local_joins or v[0] in external_joins for v in p[1:]):return None
    return {"lock_call_va":p[5][0],"copy_call_va":copy_va,"locked_rect_frame_offset":offset,
        "pitch_push_va":p[10][0],"destination_push_va":p[11][0],"conversion_push_va":p[6][0],
        "conversion_value":flags,"conversion_name":CONVERSIONS[flags],
        "same_local_pitch_and_pointer_lead":True,"lock_success_verified":False,
        "texture_identity_verified":False,"selector_conversion_link_verified":False,
        "unlock_and_release_verified":False,"patch_eligible":False}

def inspect(x,res,*,stopped=lambda:False):
    out={"schema":"xbetune-fmv-copy-flow-v1","leads":[],"decoded_bytes":0,"truncated":False,
         "patch_eligible":False}
    funcs=getattr(res,"funcs",{})
    owner=getattr(res,"xbe",None)
    if owner is None or owner.sha256()!=x.sha256() or not isinstance(funcs,dict):
        out["status"]="analysis_identity_unavailable";return out
    cache={}
    def decode(va):
        if va in cache:return cache[va]
        f=funcs.get(va)
        if not f or not 0<f.size<=MAX_FUNCTION_BYTES:return []
        if stopped() or out["decoded_bytes"]+f.size>MAX_DECODE_BYTES:
            out["truncated"]=True;return []
        out["decoded_bytes"]+=f.size
        ins=res.disasm_function(va)
        if len(ins)>MAX_INSNS:out["truncated"]=True;ins=[]
        cache[va]=ins
        return ins
    edges=0
    for index,(va,f) in enumerate(funcs.items()):
        if index>=MAX_FUNCTIONS or stopped():out["truncated"]=True;break
        copies=[];locks=[]
        for call,target in f.calls:
            if edges>=MAX_EDGES:out["truncated"]=True;break
            edges+=1
            dest=funcs.get(target)
            if dest and _copy_name(getattr(dest,"name",None)):copies.append((call,target))
            if _lock_api(res,target):locks.append((call,target))
        if out["truncated"]:break
        if not copies or not locks:continue
        ins=decode(va)
        lock_by_target={t for _,t in locks}
        # Only one recognized lock target in this bounded function. The
        # exact local sequence determines the particular call.
        if len(lock_by_target)!=1:continue
        lock_target=next(iter(lock_by_target))
        for call,target in copies:
            if stopped():out["truncated"]=True;break
            cleanup=_copy_cleanup(decode(target))
            if not cleanup:continue
            row=flow(ins,call,lock_target,target,cleanup,external_joins=getattr(res,"branch_destinations",()))
            if not row or not _raw_call(x,call,target) or not _raw_call(x,row["lock_call_va"],lock_target):continue
            if (row["lock_call_va"],lock_target) not in locks:continue
            out["leads"].append({"function_va":va,**row})
            if len(out["leads"])>=MAX_LEADS:out["truncated"]=True;break
        if out["truncated"]:break
    out["root_scan_edges"]=edges
    out["status"]="local_copy_leads" if out["leads"] else "no_supported_copy_shape"
    return out

def review(selector,copy):
    # Separate inventories may belong to unrelated textures or decoder paths.
    # Even matching conversion literals cannot close the cross-function link.
    s=selector.get("leads",[]);c=copy.get("leads",[])
    return {"format_selector_leads":len(s),"local_texture_consumers":sum(bool(v.get("local_format_consumer")) for v in s),
        "locked_rect_copy_leads":len(c),"conversion_values":sorted({v["conversion_value"] for v in c}),
        "status":"cross_function_format_link_required" if s and c else "additional_structural_evidence_required",
        "cross_function_format_link_verified":False,"physical_savings_verified":False,"patch_eligible":False}
