"""Bounded immutable movie conversion-table leads.

Only a decoded unsigned range guard and exact scale-four lookup immediately
before Bink copy, fed from the same nonvolatile object as the direct lock.
No table edits, speculative table lengths, runtime object identity or
authorization of optimization. Separate-function links are slot-origin
leads, not evidence of unchanged object generation.
"""
import struct
from . import fmv_wrapper_flow as W,fmv_wrapper_creation as R,fmv_copy_flow as C
from .disasm import parse_mem,parse_imm,split_ops,branch_target
from .fmv_format_trial import full_push
from .surface_provenance import slot

MAX_BYTES=2*1024*1024
MAX_FUNCTIONS=65536
MAX_EDGES=131072
MAX_LEADS=32
MAX_TABLE_ENTRIES=16
MAX_LITERAL_SCAN=32*1024*1024
MAX_SLOT_CANDIDATE_CHECKS=65536

def table(x,va,count):
    if type(va)!=int or type(count)!=int or va%4 or not 2<=count<=MAX_TABLE_ENTRIES:return None
    sec=x.section_of_va(va)
    if not sec or sec.writable or sec.executable or not sec.flags&2 or va+4*count>sec.vaddr+min(sec.vsize,sec.raw_size):return None
    if any(va<a+4 and a<va+4*count for a in x.kernel_imports):return None
    data=x.read_va(va,4*count)
    if not data or len(data)!=4*count:return None
    values=list(struct.unpack("<"+"I"*count,data))
    if 3 not in values or 10 not in values:return None
    return values

def flow(x,res,ins,call,target,abi,decode):
    if len(ins)>W.MAX_INSNS or not R.exact(x,ins):return None
    cap=W.frame_capacity(ins)
    if not cap:return None
    i=next((j for j,v in enumerate(ins) if v[0]==call),-1)
    if i<20:return None
    ext=getattr(res,"branch_destinations",())
    t=W.copy_tail(x,res,ins,i,target,abi,ext)
    if not t:return None
    p,pitch=t
    if pitch< -cap or not W.push(p[0],"eax"):return None
    q=ins[i-17:i-11];r=ins[i-11:i-7]
    lea=C._lea(q[0]);lock=branch_target(q[5][2],q[5][3])
    sf=W.field(q[4][3])
    if (not lea or lea[0] not in ("eax","ecx","edx") or lea[1]!=pitch
        or not sf or lock is None or not C._lock_api(res,lock)
        or not C._call(q[5],lock) or not C._raw_call(x,q[5][0],lock)
        or not R.abi(decode(lock),16) or not all(full_push(x,v) for v in q[1:5])
        or any(parse_imm(v[3])!=0 for v in q[1:3]) or not W.push(q[3],lea[0])):return None
    m=W.mov(r[0]);mf=W.field(m[1],sf[0]) if m and m[0]=="eax" else None
    if not mf or mf==sf:return None
    cmp=split_ops(r[1][3]);limit=parse_imm(cmp[1]) if len(cmp)==2 else None
    if r[1][2]!="cmp" or len(cmp)!=2 or cmp[0]!="eax" or limit is None or not 1<=limit<MAX_TABLE_ENTRIES:return None
    end=i+2 if W.cleanup(ins,i,28) else i+1
    if end>=len(ins) or not R.branch(r[2],("ja","jnbe"),ins[end][0]):return None
    m=W.mov(r[3]);address=parse_mem(m[1]) if m and m[0]=="eax" and m[1].startswith("dword ptr [") and ":" not in m[1] else None
    if not address or address[:3]!=(None,"eax",4):return None
    values=table(x,address[3],limit+1)
    if values is None:return None
    if not W.contiguous(q+r+p) or any(v[0] in W.joins(ins,ext) or v[0] in getattr(res,"xrefs",{}) for v in q+r+p):return None
    return {"shape":"table_inline_object_lock","copy_call_va":call,"lock_call_va":q[5][0],
        "object_register":sf[0],"surface_field_offset":sf[1],"mode_field_offset":mf[1],
        "locked_rect_frame_offset":pitch,"conversion_push_va":p[0][0],"pitch_push_va":p[4][0],
        "destination_push_va":p[5][0],"conversion_table_va":address[3],
        "conversion_table_values":values,"maximum_guarded_index":limit,
        "local_unsigned_range_guard":True,"local_pitch_pointer_flow":True,
        "runtime_object_identity_verified":False,"lock_success_verified":False,
        "physical_savings_verified":False,"patch_eligible":False}

def slot_load(x,row,reg):
    p=W.mov(row)
    return slot(x,p[1]) if p and p[0]==reg else None

def slot_guard(ins,load,reg,end,external):
    if load<0 or load+2>=len(ins):return False
    return (ins[load+1][2:]==("test",reg+", "+reg)
        and R.branch(ins[load+2],("je","jz"),end)
        and not any(v[0] in W.joins(ins,external) for v in ins[load+1:load+3]))

def separate_playback(x,res,ins,row):
    i=next((j for j,v in enumerate(ins) if v[0]==row["copy_call_va"]),-1)
    start=i-17;end=i+2 if W.cleanup(ins,i,28) else i+1
    reg=row["object_register"]
    if start!=7 or end>=len(ins) or not W.push(ins[3],reg):return None
    origin=slot_load(x,ins[4],reg)
    if origin is None or not slot_guard(ins,4,reg,ins[end][0],getattr(res,"branch_destinations",())):return None
    if any(v[0] in W.joins(ins,getattr(res,"branch_destinations",())) or v[0] in getattr(res,"xrefs",{}) for v in ins[1:end]):return None
    height=parse_imm(ins[i-4][3])
    if height is None or not 1<=height<=4096:return None
    return origin,height,ins[4][0]

def separate_initializer(x,res,ins,call,target,decode,row,origin,height):
    # exact cdecl wrapper caller: saved object register, guarded slot
    # load, four pushes, call, cleanup and epilogue. No other writes.
    if len(ins)!=15 or not R.exact(x,ins):return None
    if [v[2:] for v in ins[:2]]!=[("push","ebp"),("mov","ebp, esp")]:return None
    reg=ins[2][3]
    if reg not in W.PRESERVED or not W.push(ins[2],reg) or slot_load(x,ins[3],reg)!=origin:return None
    if not slot_guard(ins,3,reg,ins[12][0],getattr(res,"branch_destinations",())):return None
    if not all(full_push(x,v) for v in ins[6:10]) or not W.push(ins[9],reg):return None
    selector,h,w=(parse_imm(v[3]) for v in ins[6:9])
    if selector is None or selector>15 or h!=height or w is None or not 1<=w<=4096:return None
    if ins[10][0]!=call or not C._call(ins[10],target) or not C._raw_call(x,call,target) or not W.cleanup(ins,10,16):return None
    if [v[2:] for v in ins[12:]]!=[("pop",reg),("pop","ebp"),("ret","")]:return None
    if any(v[0] in W.joins(ins,getattr(res,"branch_destinations",())) or v[0] in getattr(res,"xrefs",{}) for v in ins[1:12]):return None
    a=R.initializer(x,res,decode(target),decode,row["conversion_table_values"])
    if not a or a["surface_field_offset"]!=row["surface_field_offset"] or a["mode_field_offset"]!=row["mode_field_offset"]:return None
    pair=a["format_pairs"][int(selector==a["alternate_selector_value"])]
    return {**a,"initializer_function_va":ins[0][0],"initializer_call_va":call,"initializer_slot_load_va":ins[3][0],
        "selector_value":selector,"literal_width":w,"literal_height":h,"selected_native_format":pair["native_format"],
        "selected_decoder_conversion":pair["decoder_conversion"],"selected_stored_mode":pair["stored_mode"]}

def literal_references(x,va,*,stopped=lambda:False):
    count=0;total=0;word=struct.pack("<I",va)
    for sec in x.sections:
        if stopped():return None
        n=min(sec.vsize,sec.raw_size)
        if n<=0:continue
        total+=n
        if total>MAX_LITERAL_SCAN:return None
        raw=x.read_va(sec.vaddr,n)
        if raw is None or len(raw)!=n:return None
        i=0
        while (j:=raw.find(word,i))>=0:
            count+=1;i=j+1
            if count>4096 or stopped():return None
    return count

def inspect(x,res,*,stopped=lambda:False):
    out={"schema":"xbetune-fmv-wrapper-table-v1","leads":[],"same_caller_links":[],"separate_slot_links":[],
        "decoded_bytes":0,"truncated":False,"patch_eligible":False,"physical_savings_verified":False}
    owner=getattr(res,"xbe",None);funcs=getattr(res,"funcs",{})
    if owner is None or owner.sha256()!=x.sha256() or not isinstance(funcs,dict):
        out["status"]="analysis_identity_unavailable";return out
    cache={};roots=[];edges=0;direct=[];slot_checks=0
    def decode(fn):
        if fn in cache:return cache[fn]
        f=funcs.get(fn)
        if not f or not 0<f.size<=W.MAX_FUNCTION_BYTES:return []
        if stopped() or out["decoded_bytes"]+f.size>MAX_BYTES:out["truncated"]=True;return []
        out["decoded_bytes"]+=f.size
        ins=res.disasm_function(fn)
        if len(ins)>W.MAX_INSNS:out["truncated"]=True;return []
        cache[fn]=ins;return ins
    for n,(fn,f) in enumerate(funcs.items()):
        if stopped() or n>=MAX_FUNCTIONS:out["truncated"]=True;break
        for call,target in f.calls:
            if stopped() or edges>=MAX_EDGES:out["truncated"]=True;break
            edges+=1
            if C._copy_name(getattr(funcs.get(target),"name",None)):roots.append((fn,call,target))
            # Only small wrapper callers can match the exact split shape.
            if 20<=f.size<=128 and target in funcs:direct.append((fn,call,target))
            if len(roots)>=MAX_LEADS*4:out["truncated"]=True;break
        if out["truncated"]:break
    for fn,call,target in roots:
        if stopped() or out["truncated"]:out["truncated"]=True;break
        ins=decode(fn);abi=C._copy_cleanup(decode(target))
        if getattr(funcs[target],"name","").lower().endswith("@28") and abi!="callee_28":continue
        row=flow(x,res,ins,call,target,abi,decode)
        if not row:continue
        row={"function_va":fn,**row};out["leads"].append(row)
        linked=R.link(x,res,ins,row,decode)
        if linked:
            out["same_caller_links"].append({**linked,"conversion_table_va":row["conversion_table_va"],
                "conversion_table_values":row["conversion_table_values"]})
        else:
            origin=separate_playback(x,res,ins,row)
            if origin:
                address,height,load=origin
                # Filter by exact little-endian slot literal before decoding.
                word=struct.pack("<I",address)
                candidates=[]
                for parent,site,callee in direct:
                    if stopped() or out["truncated"] or slot_checks>=MAX_SLOT_CANDIDATE_CHECKS:out["truncated"]=True;break
                    slot_checks+=1
                    f=funcs[parent];raw=x.read_va(parent,f.size)
                    if raw is None or word not in raw:continue
                    v=separate_initializer(x,res,decode(parent),site,callee,decode,row,address,height)
                    if v:candidates.append(v)
                    if len(candidates)>1:break
                if len(candidates)==1 and not out["truncated"]:
                    refs=literal_references(x,address,stopped=stopped)
                    if refs is not None and refs>=2:
                        out["separate_slot_links"].append({**row,**candidates[0],
                            "object_pointer_slot_va":address,"playback_slot_load_va":load,
                            "mapped_slot_literal_occurrences":refs,"unclassified_slot_literal_occurrences":refs-2,
                            "conditional_shared_slot_origin":True,"same_runtime_generation_verified":False,
                            "complete_consumer_coverage_verified":False})
                    elif refs is None:out["truncated"]=True
        if len(out["leads"])>=MAX_LEADS:out["truncated"]=True;break
    out["root_scan_edges"]=edges;out["slot_candidate_checks"]=slot_checks
    out["status"]="guarded_table_conversion_leads" if out["leads"] else "no_supported_table_flow"
    out["note"]="Immutable table and local range guard only. Shared slots do not prove object generation, ordering, ownership or successful lock/copy. Never authorizes edits."
    return out
