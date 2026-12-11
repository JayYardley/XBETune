"""Conditional same-object initialization-to-movie-copy linkage.

Recognize a bounded caller-provided object initializer that selects both
native texture format and decoder conversion, creates a texture and
stores a level-zero surface in a distinct object field. Link only a
same-caller, adjacent, guarded invocation to the already reconstructed
object-relative lock/copy sequence. Equal offsets alone never link
objects. No patch generation, runtime memory dereference, allocation
recovery, lifetime proof or implicit engine ABI inference.
"""
from . import fmv_wrapper_flow as W,fmv_copy_flow as C
from .disasm import split_ops,parse_mem,parse_imm,branch_target,disasm
from .fmv_format_trial import full_push
from .texture_composite_paths import api

MAX_BYTES=1024*1024
MAX_LEADS=32
MAX_FUNCTION_BYTES=8192
MAX_INSNS=2048

def exact(x,ins):
    if not ins or not W.contiguous(ins) or not W.mapped(x,ins):return False
    va=ins[0][0];n=ins[-1][0]+ins[-1][1]-va
    return 0<n<=MAX_FUNCTION_BYTES and disasm(x.read_va(va,n),va)==ins

def branch(row,m,target):
    return row[2] in m and branch_target(row[2],row[3])==target

def cmp_zero(row,reg):
    p=split_ops(row[3])
    return row[2]=="cmp" and len(p)==2 and W.field(p[0],reg) and parse_imm(p[1])==0

def mode_arm(rows,reg,table=None):
    p,q=map(W.mov,rows)
    if not p or not q or p[0]!="eax":return None
    fmt,mode=parse_imm(p[1]),parse_imm(q[1]);field=W.field(q[0],reg)
    if mode is None:return None
    conversion=mode if table is None else table[mode] if 0<=mode<len(table) else None
    if not field or (fmt,conversion) not in ((0x1e,3),(0x11,10)):return None
    return fmt,conversion,field[1],mode

def abi(rows,n):
    ret=[o for _,_,m,o in rows if m=="ret"]
    return bool(ret and all((parse_imm(o) if o else 0)==n for o in ret))

def initializer(x,res,ins,decode,table=None):
    if len(ins)!=33 or not exact(x,ins):return None
    if [v[2:] for v in ins[:2]]!=[("push","ebp"),("mov","ebp, esp")]:return None
    reg=ins[2][3];p=W.mov(ins[3])
    if reg not in W.PRESERVED or not W.push(ins[2],reg) or not p or p[0]!=reg or not W.arg(p[1],8):return None
    p=split_ops(ins[4][3]);selector=parse_imm(p[1]) if len(p)==2 else None
    if ins[4][2]!="cmp" or len(p)!=2 or not W.arg(p[0],20) or selector is None or selector>15:return None
    if not branch(ins[5],("je","jz"),ins[9][0]) or not branch(ins[8],("jmp",),ins[11][0]):return None
    a,b=mode_arm(ins[6:8],reg,table),mode_arm(ins[9:11],reg,table)
    if not a or not b or a[2]!=b[2] or a[:2]!=(0x1e,3) or b[:2]!=(0x11,10):return None
    p=split_ops(ins[11][3])
    if ins[11][2]!="lea" or len(p)!=2 or p[0]!="ecx" or ":" in p[1]:return None
    tex=parse_mem(p[1])
    if not tex or tex[:3]!=(reg,None,1) or not 4<=tex[3]<=1024 or tex[3]%4 or tex[3]==a[2]:return None
    if not all(full_push(x,v) for v in ins[2:3]+ins[12:19]+ins[24:26]):return None
    if not W.push(ins[12],"ecx") or not W.push(ins[14],"eax"):return None
    if [parse_imm(ins[i][3]) for i in (13,15,16)]!=[0,0,1]:return None
    if not W.arg(ins[17][3],16) or not W.arg(ins[18][3],12):return None
    create=branch_target(ins[19][2],ins[19][3])
    if create is None or api(res,create)!="D3DDevice_CreateTexture" or not C._call(ins[19],create) or not C._raw_call(x,ins[19][0],create) or not abi(decode(create),28):return None
    if ins[20][2:]!=("test","eax, eax") or not branch(ins[21],("js",),ins[29][0]):return None
    p=split_ops(ins[22][3])
    if not cmp_zero(ins[22],reg) or W.field(p[0],reg)!=(reg,tex[3]) or not branch(ins[23],("je","jz"),ins[29][0]):return None
    if parse_imm(ins[24][3])!=0 or W.field(ins[25][3],reg)!=(reg,tex[3]):return None
    access=branch_target(ins[26][2],ins[26][3])
    if access is None or api(res,access)!="D3DTexture_GetSurfaceLevel2" or not C._call(ins[26],access) or not C._raw_call(x,ins[26][0],access) or not abi(decode(access),8):return None
    p=W.mov(ins[27]);surface=W.field(p[0],reg) if p and p[1]=="eax" else None
    if not surface or surface[1] in (a[2],tex[3]):return None
    if not branch(ins[28],("jmp",),ins[30][0]) or ins[29][2:]!=("xor","eax, eax"):return None
    if [v[2:] for v in ins[30:]]!=[("pop",reg),("pop","ebp"),("ret","")]:return None
    allowed={ins[i][0] for i in (9,11,29,30)}
    if any(v[0] in W.joins(ins,getattr(res,"branch_destinations",()))-allowed for v in ins[1:]):return None
    if any(v[0] in getattr(res,"xrefs",{}) for v in ins[1:]):return None
    return {"initializer_va":ins[0][0],"selector_compare_va":ins[4][0],"alternate_selector_value":selector,
            "texture_field_offset":tex[3],"mode_field_offset":a[2],"surface_field_offset":surface[1],
            "creation_call_va":ins[19][0],"accessor_call_va":ins[26][0],
            "format_pairs":[{"selector_relation":"not_equal","native_format":a[0],"decoder_conversion":a[1],"stored_mode":a[3]},
                            {"selector_relation":"equal","native_format":b[0],"decoder_conversion":b[1],"stored_mode":b[3]}],
            "negative_hresult_branch_present":True,"texture_null_branch_present":True}

def link(x,res,ins,row,decode):
    if len(ins)>MAX_INSNS or not exact(x,ins):return None
    i=next((i for i,v in enumerate(ins) if v[0]==row["copy_call_va"]),-1)
    offsets={"inline_object_lock":13,"object_lock_adapter":14,"table_inline_object_lock":17}
    if row["shape"] not in offsets:return None
    start=i-offsets[row["shape"]]
    # Four pushes, direct cdecl initializer call, cleanup, test, null branch.
    if start<11:return None
    p=ins[start-8:start]
    if not all(full_push(x,v) for v in p[:4]) or not W.push(p[3],row["object_register"]):return None
    selector=parse_imm(p[0][3]);height=parse_imm(p[1][3]);width=parse_imm(p[2][3])
    if selector is None or selector>15 or height is None or width is None or not 1<=height<=4096 or not 1<=width<=4096:return None
    target=branch_target(p[4][2],p[4][3])
    if target is None or not C._call(p[4],target) or not C._raw_call(x,p[4][0],target) or not W.cleanup(p,4,16):return None
    if p[6][2:]!=("test","eax, eax"):return None
    end=i+2 if W.cleanup(ins,i,28) else i+1
    if end>=len(ins) or not branch(p[7],("je","jz"),ins[end][0]):return None
    # No intervening clobber or alternate indexed entry into guarded region.
    joins=W.joins(ins,getattr(res,"branch_destinations",()))
    if any(v[0] in joins or v[0] in getattr(res,"xrefs",{}) for v in ins[start-7:end]):return None
    a=initializer(x,res,decode(target),decode,row.get("conversion_table_values"))
    if not a or a["surface_field_offset"]!=row["surface_field_offset"] or a["mode_field_offset"]!=row["mode_field_offset"]:return None
    if parse_imm(ins[i-4][3])!=height:return None
    pair=a["format_pairs"][int(selector==a["alternate_selector_value"])]
    return {**a,"function_va":row["function_va"],"initializer_call_va":p[4][0],"copy_call_va":row["copy_call_va"],
            "lock_call_va":row["lock_call_va"],"object_register":row["object_register"],
            "selector_value":selector,"selected_native_format":pair["native_format"],"selected_decoder_conversion":pair["decoder_conversion"],"selected_stored_mode":pair["stored_mode"],
            "literal_width":width,"literal_height":height,
            "same_caller_object_argument_lead":True,"null_return_guard_present":True,
            "lock_success_verified":False,"runtime_object_identity_verified":False,
            "alias_closure_verified":False,"complete_consumer_coverage_verified":False,
            "physical_savings_verified":False,"patch_eligible":False}

def inspect(x,res,wrapper=None,*,stopped=lambda:False):
    out={"schema":"xbetune-fmv-wrapper-creation-v1","links":[],"decoded_bytes":0,"truncated":False,
         "patch_eligible":False,"physical_savings_verified":False}
    owner=getattr(res,"xbe",None)
    if owner is None or owner.sha256()!=x.sha256():
        out["status"]="analysis_identity_unavailable";return out
    if wrapper is None:wrapper=W.inspect(x,res,stopped=stopped)
    if stopped() or wrapper.get("truncated"):
        out.update(status="incomplete_wrapper_inventory",truncated=True);return out
    cache={}
    def decode(fn):
        if fn in cache:return cache[fn]
        f=res.funcs.get(fn)
        if not f or not 0<f.size<=MAX_FUNCTION_BYTES:return []
        if stopped() or out["decoded_bytes"]+f.size>MAX_BYTES:out["truncated"]=True;return []
        out["decoded_bytes"]+=f.size
        ins=res.disasm_function(fn)
        if len(ins)>MAX_INSNS:out["truncated"]=True;return []
        cache[fn]=ins;return ins
    for row in wrapper.get("leads",[])[:MAX_LEADS]:
        if stopped() or out["truncated"]:out["truncated"]=True;break
        v=link(x,res,decode(row["function_va"]),row,decode)
        if v:out["links"].append(v)
    if len(wrapper.get("leads",[]))>MAX_LEADS:out["truncated"]=True
    out["status"]="conditional_wrapper_initialization_links" if out["links"] else "no_supported_same_caller_initializer"
    out["note"]="Static same-caller provenance only; object validity, hidden aliases, lock result, cleanup, other consumers and physical savings unresolved."
    return out
