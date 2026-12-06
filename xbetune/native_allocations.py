"""Observe existing allocator calls without adding kernel imports or drawing.

One independent counter block per exact pool, contiguous or virtual allocation call.
No argument changes, no release/ownership claims, no live pointer export.
"""
import struct
from .allocation_probe import ORDINAL_ARGS,blob,SAMPLE_BYTES
from . import native_bootstrap as B
from .allocation_inventory import inventory
from .runtime_graphics import Code,u32,_rel32,checked_session
from .patch import Recipe,PatchError
from .workspace_reuse import reservation,subregion,fits

MAX_SITES=24
MAX_AV=4
VIRTUAL=184  # NtAllocateVirtualMemory: five DWORD arguments, NTSTATUS return.

def virtual_blob(cave,slot,state):
    # Do not read the caller-owned base-address/size pointers. The fourth
    # argument is AllocationType, not a byte count. Never conflate NTSTATUS
    # failure with a null-returning allocator.
    c=Code(cave)
    c.emit(b"\x9c\x50\xf0\xff\x05"+u32(state))
    c.emit(b"\x8b\x44\x24\x18\xa3"+u32(state+4)+b"\x58\x9d")
    for _ in range(5):c.emit(b"\xff\x74\x24\x14")
    c.emit(b"\xff\x15"+u32(slot)+b"\x9c\xf0\xff\x05"+u32(state+8)+b"\x85\xc0")
    c.jump(b"\x0f\x89","done")
    c.emit(b"\xf0\xff\x05"+u32(state+12))
    c.label("done");c.emit(b"\x9d\xc2\x14\x00")
    return c.finish()

def call_identity(x,call):
    raw=x.read_va(call,6)
    if raw and len(raw)==6 and raw[:2]==b"\xff\x15":old=raw;slot=struct.unpack_from("<I",raw,2)[0]
    elif raw and len(raw)>=5 and raw[:1]==b"\xe8":
        old=raw[:5];target=call+5+struct.unpack_from("<i",old,1)[0]
        stub=x.read_va(target,6);sec=x.section_of_va(target)
        if not stub or len(stub)!=6 or stub[:2]!=b"\xff\x25" or not sec or not sec.executable or not sec.flags&2:raise PatchError("Unverified allocator JMP stub")
        slot=struct.unpack_from("<I",stub,2)[0]
    else:raise PatchError("Unsupported allocator call encoding")
    ordinal=x.kernel_imports.get(slot)
    if ordinal not in ORDINAL_ARGS and ordinal!=VIRTUAL:raise PatchError("Unsupported allocator ABI")
    return old,slot,ordinal

def import_at(x,res,call):
    old,slot,ordinal=call_identity(x,call)
    sec=x.section_of_va(call);data=x.section_of_va(slot)
    if not sec or not sec.executable or not sec.flags&2 or not data or not data.flags&2 or x.read_va(slot,4) is None:raise PatchError("Allocator call or import is not preloaded")
    if not any(a==call and n==len(old) and m=="call" for a,n,m,_ in res.disasm_function(call)):raise PatchError("Allocator call not decoded")
    if any(call<v<call+len(old) for v in set(res.branch_destinations)|set(res.xrefs)):raise PatchError("Interior allocator call reference")
    return old,slot,ordinal

def record_size(calls,av_calls):return len(calls)*SAMPLE_BYTES+len(av_calls)*B.AV_STATE_BYTES

def candidates(x,res):
    leads,_=inventory(x,res)
    # Hardware-facing contiguous allocations first.
    leads=sorted(leads,key=lambda v:(v.ordinal not in (165,166),v.call))
    sites=[]
    for lead in leads:
        try:import_at(x,res,lead.call)
        except PatchError:continue
        if lead.call not in sites:sites.append(lead.call)
        if len(sites)>=MAX_SITES:break
    return sites

def session(parent,res,cave,state,calls,*,av_calls=None,sub=False):
    av_calls=[] if av_calls is None else av_calls
    pair=reservation(parent)
    if not pair or (not subregion(pair,cave,state) if sub else (cave,state)!=(pair[0].vaddr,pair[1].vaddr)):raise PatchError("Allocation probe needs dedicated storage")
    if res.xbe.sha256()!=parent.sha256():raise PatchError("Allocation analysis identity differs")
    if not isinstance(calls,list) or not 1<=len(calls)<=MAX_SITES or any(type(v)!=int for v in calls) or len(set(calls))!=len(calls):raise PatchError("Invalid allocation call list")
    if not isinstance(av_calls,list) or len(av_calls)>MAX_AV or any(type(v)!=int for v in av_calls) or len(set(calls+av_calls))!=len(calls)+len(av_calls):raise PatchError("Invalid combined AV call list")
    if record_size(calls,av_calls)>pair[1].raw_size:raise PatchError("Diagnostic records exceed reservation")
    code=bytearray();hooks=[];rows=[]
    for i,call in enumerate(calls):
        old,slot,ordinal=import_at(parent,res,call)
        sec=parent.section_of_va(call)
        if not sec or not sec.flags&2 or sec in pair or call+len(old)>sec.vaddr+min(sec.vsize,sec.raw_size):raise PatchError("Allocation call not in original preloaded code")
        if any(call<v<call+len(old) for v in getattr(res,"xrefs",{})):raise PatchError("Interior allocation call reference")
        code.extend(bytes((-len(code))%16))
        address=cave+len(code)
        code.extend(virtual_blob(address,slot,state+i*SAMPLE_BYTES) if ordinal==VIRTUAL else blob(address,slot,state+i*SAMPLE_BYTES,ordinal))
        hooks.append((call,b"\xe8"+_rel32(call,address)+(b"\x90" if len(old)==6 else b"")))
        rows.append(Recipe(f"native-allocation-hook-{i}","Observe existing allocator call",call,old,hooks[-1][1],category="diagnostics"))
    verified={call:(old,slot) for call,old,slot in B.av_sites(parent,res)} if av_calls else {}
    for i,call in enumerate(av_calls):
        if call not in verified:raise PatchError("Combined AV call is not verified")
        old,slot=verified[call];code.extend(bytes((-len(code))%16));address=cave+len(code)
        code.extend(B.av_payload(address,state+len(calls)*SAMPLE_BYTES+i*B.AV_STATE_BYTES,slot))
        hook=b"\xe8"+_rel32(call,address)+(b"\x90" if len(old)==6 else b"");hooks.append((call,hook))
        rows.append(Recipe(f"native-allocation-av-{i}","Observe display-mode request",call,old,hook,category="diagnostics"))
    if not fits(pair,cave,state,len(code),record_size(calls,av_calls)) or parent.read_va(cave,len(code))!=bytes(len(code)) or parent.read_va(state,record_size(calls,av_calls))!=bytes(record_size(calls,av_calls)):raise PatchError("Combined probe reservation unavailable")
    rows.insert(0,Recipe("native-allocation-code","Independent allocation counters",cave,bytes(len(code)),bytes(code),category="diagnostics"))
    return checked_session(parent,rows),bytes(code),hooks

def decode(parent,calls,first,second,*,av_calls=None):
    av_calls=[] if av_calls is None else av_calls
    if len(first)!=len(second) or len(first)!=record_size(calls,av_calls):raise PatchError("Invalid allocation record size")
    rows=[]
    for i,call in enumerate(calls):
        _,slot,ordinal=call_identity(parent,call)
        a=first[i*SAMPLE_BYTES:(i+1)*SAMPLE_BYTES];b=second[i*SAMPLE_BYTES:(i+1)*SAMPLE_BYTES]
        entries,size,returns,failures=struct.unpack("<4I",b)
        stable=a==b and failures<=returns<=entries
        row={"call_va":call,"ordinal":ordinal,"stable_sample":stable,"entries":entries if stable else None,"returns":returns if stable else None}
        if ordinal==VIRTUAL:
            row.update(last_allocation_type=size if stable and entries else None,failed_ntstatus_returns=failures if stable else None,request_bytes_observed=False)
        else:
            row.update(last_request_bytes=size if stable and entries else None,null_returns=failures if stable else None)
        rows.append(row)
    modes=[]
    for i,call in enumerate(av_calls):
        start=len(calls)*SAMPLE_BYTES+i*B.AV_STATE_BYTES;end=start+B.AV_STATE_BYTES
        if first[start:end]!=second[start:end]:continue
        obs=B.decode_av(second[start:end])
        if obs["last_completed_request"]:
            request=dict(obs["last_completed_request"]);request.pop("framebuffer_value",None)
            modes.append({"call_va":call,"last_completed_request":request,"completed_observations":obs["completed_observations"]})
    return {"allocation_sites":rows,"display_mode_observations":modes,"observed_site_count":sum(v["stable_sample"] and bool(v["entries"]) for v in rows),
            "scope":"independent counters; no allocation lifetime, peak memory or reclaimable RAM established"}
