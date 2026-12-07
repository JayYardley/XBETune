"""Read-only object-relative FMV lock and conversion leads.

Two explicit local forms: direct surface lock + same preserved base mode
field, or a narrow cdecl lock adapter returning mode through a separate
local output. No inferred object type, creation pairing, alias closure,
runtime dereference, injection or automatic format change.
"""
from . import fmv_copy_flow as C
from .disasm import split_ops,parse_mem,parse_imm,branch_target
from .fmv_format_trial import full_push
from .engine_experiments import stack_abi
from .patch import PatchError

MAX_FUNCTIONS=65536
MAX_EDGES=131072
MAX_BYTES=2*1024*1024
MAX_FUNCTION_BYTES=8192
MAX_INSNS=2048
MAX_LEADS=32
PRESERVED=("ebx","esi","edi")

def field(op,reg=None):
    if not op.startswith("dword ptr [") or ":" in op:return None
    m=parse_mem(op)
    if not m or m[0] not in PRESERVED or (reg is not None and m[0]!=reg) or m[1] is not None or not 4<=m[3]<=1024 or m[3]%4:return None
    return m[0],m[3]

def contiguous(rows):
    return all(a[0]+a[1]==b[0] for a,b in zip(rows,rows[1:]))

def joins(ins,external):
    return set(external)|{t for _,_,m,o in ins if m!="call" and (t:=branch_target(m,o)) is not None}

def mapped(x,rows):
    for va,n,_,_ in rows:
        sec=x.section_of_va(va)
        if not sec or not sec.executable or not sec.flags&2 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size):return False
        b=x.read_va(va,n)
        if not b or len(b)!=n:return False
    return True

def push(row,op=None):
    return row[2]=="push" and (op is None or row[3]==op)

def mov(row):
    if row[2]!="mov":return []
    p=split_ops(row[3])
    return p if len(p)==2 else []

def arg(op,offset):
    return op.startswith("dword ptr [") and ":" not in op and parse_mem(op)==("ebp",None,1,offset)

def cleanup(ins,i,n):
    return i+1<len(ins) and contiguous(ins[i:i+2]) and ins[i+1][2]=="add" and split_ops(ins[i+1][3]) in (["esp",hex(n)],["esp",str(n)])

def adapter(x,res,ins,target,*,external=()):
    """Exactly one saved nonvolatile base and one named surface lock.
    Mode returned through distinct third cdecl argument, HRESULT left in EAX.
    No other call, branch, or implicit register-based parameter.
    """
    if len(ins)!=15 or ins[0][0]!=target or not contiguous(ins) or not mapped(x,ins):return None
    if ins[0][2:]!=("push","ebp") or ins[1][2:]!=("mov","ebp, esp"):return None
    reg=ins[2][3]
    if reg not in PRESERVED or not push(ins[2],reg):return None
    p=mov(ins[3])
    if not p or p[0]!=reg or not arg(p[1],8):return None
    if any(not push(v) for v in ins[4:8]) or not all(full_push(x,v) for v in ins[2:3]+ins[4:8]):return None
    if any(parse_imm(v[3])!=0 for v in ins[4:6]) or not arg(ins[6][3],12):return None
    surface=field(ins[7][3],reg)
    lock=branch_target(ins[8][2],ins[8][3])
    if not surface or lock is None or not C._lock_api(res,lock) or not C._raw_call(x,ins[8][0],lock):return None
    p,q,r=map(mov,ins[9:12])
    if not p or not q or not r or p[0] not in ("ecx","edx") or q[0] not in ("ecx","edx") or p[0]==q[0] or not arg(p[1],16):return None
    mode=field(q[1],reg)
    if not mode or mode==surface or r[1]!=q[0] or not r[0].startswith("dword ptr [") or ":" in r[0] or parse_mem(r[0])!=(p[0],None,1,0):return None
    if [v[2:] for v in ins[12:]]!=[("pop",reg),("pop","ebp"),("ret","")]:return None
    if any(v[0] in joins(ins,external) for v in ins[1:]):return None
    try:stack_abi(res,lock,16)
    except (PatchError,ValueError,KeyError):return None
    return {"adapter_va":target,"lock_call_va":ins[8][0],"surface_field_offset":surface[1],"mode_field_offset":mode[1],
            "mode_store_va":ins[11][0]}

def copy_tail(x,res,ins,i,target,abi,external):
    if i<7 or not C._call(ins[i],target) or not C._raw_call(x,ins[i][0],target):return None
    p=ins[i-7:i+1]
    if not contiguous(p) or not mapped(x,p) or not all(full_push(x,v) for v in p[:7]):return None
    if parse_imm(p[1][3])!=0 or parse_imm(p[2][3])!=0:return None
    pitch,dest=C._local(p[4][3]),C._local(p[5][3])
    if pitch is None or dest!=pitch+4:return None
    if abi=="caller_28":
        if not cleanup(ins,i,28):return None
    elif abi=="callee_28":
        if cleanup(ins,i,28):return None
    else:return None
    if any(v[0] in joins(ins,external) for v in p):return None
    return p,pitch

def frame_capacity(ins):
    # Explicit standard frame allocation, before any other instructions.
    if len(ins)<3 or [v[2:] for v in ins[:2]]!=[("push","ebp"),("mov","ebp, esp")] or not contiguous(ins[:3]):return 0
    if ins[2][2]!="sub":return 0
    p=split_ops(ins[2][3]);n=parse_imm(p[1]) if len(p)==2 and p[0]=="esp" else None
    return n if n is not None and 8<=n<=4096 and n%4==0 else 0

def flow(x,res,ins,call,target,abi,adapters,*,external=()):
    if len(ins)>MAX_INSNS:return None
    capacity=frame_capacity(ins)
    if not capacity:return None
    i=next((i for i,v in enumerate(ins) if v[0]==call),-1)
    tail=copy_tail(x,res,ins,i,target,abi,external)
    if not tail:return None
    p,pitch=tail
    if pitch < -capacity:return None
    common={"copy_call_va":call,"conversion_push_va":p[0][0],"pitch_push_va":p[4][0],
            "destination_push_va":p[5][0],"locked_rect_frame_offset":pitch,
            "local_pitch_pointer_flow":True,"dynamic_conversion_lead":True,
            "creation_identity_verified":False,"lock_success_verified":False,
            "runtime_object_identity_verified":False,"all_field_accesses_verified":False,
            "physical_savings_verified":False,"patch_eligible":False}
    # Direct lock: the same nonvolatile base supplies surface and mode.
    if i>=16:
        q=ins[i-13:i-7]
        lea=C._lea(q[0]);lock=branch_target(q[5][2],q[5][3])
        sf=field(q[4][3]);mf=field(p[0][3])
        if (lea and lea[0] in ("eax","ecx","edx") and lea[1]==pitch and lock is not None and C._lock_api(res,lock)
            and C._raw_call(x,q[5][0],lock) and all(full_push(x,v) for v in q[1:5])
            and all(parse_imm(v[3])==0 for v in q[1:3]) and push(q[3],lea[0])
            and sf and mf and sf[0]==mf[0] and sf!=mf and contiguous(q+p) and mapped(x,q)
            and not any(v[0] in joins(ins,external) for v in q[1:])):
            try:stack_abi(res,lock,16)
            except (PatchError,ValueError,KeyError):return None
            return {**common,"shape":"inline_object_lock","lock_call_va":q[5][0],
                    "surface_field_offset":sf[1],"mode_field_offset":mf[1],"object_register":sf[0]}
    # Adapter: two distinct frame-local output addresses and a single
    # preserved wrapper base passed as the first cdecl parameter.
    if i>=17:
        q=ins[i-14:i-7]
        mode,rect=C._lea(q[0]),C._lea(q[1])
        dest=branch_target(q[5][2],q[5][3]);a=adapters.get(dest)
        if (a and mode and rect and mode[0] in ("eax","ecx","edx") and rect[0] in ("eax","ecx","edx") and mode[0]!=rect[0] and rect[1]==pitch
            and mode[1] not in (pitch,pitch+4) and -capacity<=mode[1]<=-4
            and C._local(p[0][3])==mode[1] and push(q[2],mode[0]) and push(q[3],rect[0])
            and q[4][3] in PRESERVED and all(full_push(x,v) for v in q[2:5])
            and C._raw_call(x,q[5][0],dest) and cleanup(q,5,12)
            and contiguous(q+p) and mapped(x,q) and not any(v[0] in joins(ins,external) for v in q[1:])):
            return {**common,**a,"shape":"object_lock_adapter","adapter_call_va":q[5][0],
                    "mode_frame_offset":mode[1],"object_register":q[4][3]}
    return None

def inspect(x,res,*,stopped=lambda:False):
    out={"schema":"xbetune-fmv-wrapper-flow-v1","leads":[],"decoded_bytes":0,"truncated":False,
         "patch_eligible":False,"physical_savings_verified":False}
    funcs=getattr(res,"funcs",{})
    owner=getattr(res,"xbe",None)
    if owner is None or owner.sha256()!=x.sha256() or not isinstance(funcs,dict):
        out["status"]="analysis_identity_unavailable";return out
    external=getattr(res,"branch_destinations",())
    roots=[];edges=0
    for n,(fn,f) in enumerate(funcs.items()):
        if stopped() or n>=MAX_FUNCTIONS:out["truncated"]=True;break
        for call,target in f.calls:
            if stopped() or edges>=MAX_EDGES:out["truncated"]=True;break
            edges+=1
            if C._copy_name(getattr(funcs.get(target),"name",None)):roots.append((fn,call,target))
            if len(roots)>=MAX_LEADS*4:out["truncated"]=True;break
        if out["truncated"]:break
    cache={};adapters={}
    def decode(fn):
        if fn in cache:return cache[fn]
        f=funcs.get(fn)
        if not f or not 0<f.size<=MAX_FUNCTION_BYTES:return []
        if stopped() or out["decoded_bytes"]+f.size>MAX_BYTES:out["truncated"]=True;return []
        out["decoded_bytes"]+=f.size
        ins=res.disasm_function(fn)
        if len(ins)>MAX_INSNS:out["truncated"]=True;return []
        cache[fn]=ins;return ins
    for fn,call,target in roots:
        if stopped() or out["truncated"]:out["truncated"]=True;break
        ins=decode(fn);abi=C._copy_cleanup(decode(target))
        if getattr(funcs[target],"name","").lower().endswith("@28") and abi!="callee_28":continue
        i=next((i for i,v in enumerate(ins) if v[0]==call),-1)
        if i>=17:
            a=branch_target(ins[i-9][2],ins[i-9][3])
            if a in funcs and a not in adapters:
                adapters[a]=adapter(x,res,decode(a),a,external=external)
        row=flow(x,res,ins,call,target,abi,adapters,external=external)
        if row:out["leads"].append({"function_va":fn,**row})
        if len(out["leads"])>=MAX_LEADS:out["truncated"]=True;break
    out["root_scan_edges"]=edges
    out["status"]="object_relative_copy_leads" if out["leads"] else "no_supported_wrapper_flow"
    out["note"]="Local field and output provenance only; object creation, mode mapping, aliases and actual playback unresolved."
    return out
