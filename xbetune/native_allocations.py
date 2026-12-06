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

DETAIL_BYTES=24

def virtual_blob(cave,slot,state,*,detail=None,frame_offset=None):
    # Do not read the caller-owned base-address/size pointers. The fourth
    # argument is AllocationType, not a byte count. Never conflate NTSTATUS
    # failure with a null-returning allocator.
    c=Code(cave)
    c.emit(b"\x9c\x50\xf0\xff\x05"+u32(state))
    c.emit(b"\x8b\x44\x24\x18\xa3"+u32(state+4)+b"\x58\x9d")
    for _ in range(5):c.emit(b"\xff\x74\x24\x14")
    c.emit(b"\xff\x15"+u32(slot)+b"\x9c\xf0\xff\x05"+u32(state+8)+b"\x85\xc0")
    c.jump(b"\x0f\x89","success")
    c.emit(b"\xf0\xff\x05"+u32(state+12));c.jump(b"\xe9","done")
    c.label("success")
    if detail is not None:
        if type(frame_offset)!=int or not -4096<=frame_offset<=-4 or frame_offset%4:raise PatchError("Invalid proven frame slot")
        # After successful NTSTATUS only. Verify the original third
        # argument still names the exact statically recovered EBP local.
        # No probing arbitrary pointers and no dereference on failure.
        c.emit(b"\x60\x8b\x54\x24\x30") # original arg3 at ESP+48
        c.emit(b"\x8d\x8d"+struct.pack("<i",frame_offset)+b"\x39\xca")
        c.jump(b"\x0f\x85","restore")
        c.emit(b"\x8d\x4c\x24\x38\x39\xca");c.jump(b"\x0f\x82","restore")
        c.emit(b"\x8b\x4a\x00\x85\xc9");c.jump(b"\x0f\x84","restore")
        c.emit(b"\x81\xf9"+u32(0x08000000));c.jump(b"\x0f\x87","restore")
        c.emit(b"\xb8"+u32(1)+b"\x87\x05"+u32(detail)+b"\x85\xc0")
        c.jump(b"\x0f\x85","restore")
        c.emit(b"\x83\x3d"+u32(detail+4)+b"\xff");c.jump(b"\x0f\x84","unlock")
        c.emit(b"\x8b\x44\x24\x34\xa3"+u32(detail+8)+b"\x89\x0d"+u32(detail+12))
        # Record largest successful kernel-returned region size by commit
        # and reserve flag. These are not cumulative or physical bytes.
        for flag,off,label in ((0x1000,16,"reserve"),(0x2000,20,"publish")):
            c.emit(b"\xa9"+u32(flag));c.jump(b"\x0f\x84",label)
            c.emit(b"\x3b\x0d"+u32(detail+off));c.jump(b"\x0f\x86",label)
            c.emit(b"\x89\x0d"+u32(detail+off));c.label(label)
        c.emit(b"\xff\x05"+u32(detail+4))
        c.label("unlock");c.emit(b"\xc7\x05"+u32(detail)+u32(0))
        c.label("restore");c.emit(b"\x61")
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

def record_size(calls,av_calls,*,extended=False):
    return len(calls)*(SAMPLE_BYTES+(DETAIL_BYTES if extended else 0))+len(av_calls)*B.AV_STATE_BYTES

def frame_slot(res,call):
    """Recover an EBP-local third argument from the decoded call setup."""
    from .disasm import split_ops,parse_mem,REG32
    ins=res.disasm_function(call)
    if not ins:return None
    index=next((i for i,v in enumerate(ins) if v[0]==call),None)
    if index is None or not any(v[2]=="mov" and v[3].replace(" ","")=="ebp,esp" for v in ins[:4]):return None
    # Work backwards only over the contiguous straight-line argument block.
    pushes=[];end=call;window=[]
    for v in reversed(ins[max(0,index-24):index]):
        a,n,m,o=v
        if a+n!=end or m in ("call","ret","jmp","pop","leave","enter") or m.startswith("j"):break
        if a in res.branch_destinations:break
        end=a;window.append(v)
        if m=="push":
            pushes.append(v)
            if len(pushes)==3:break
    if len(pushes)!=3 or pushes[2][3] not in REG32:return None
    reg=pushes[2][3];j=index-len(window)
    end=pushes[2][0]
    for a,n,m,o in reversed(ins[max(0,j-8):j]):
        if a+n!=end or a in res.branch_destinations or m in ("call","ret","jmp","pop","leave") or m.startswith("j"):break
        end=a
        args=split_ops(o)
        if args and args[0]==reg:
            if m!="lea" or len(args)!=2:break
            ptr=parse_mem(args[1])
            if ptr and ptr[0]=="ebp" and ptr[1] is None and -4096<=ptr[3]<=-4 and ptr[3]%4==0:return ptr[3]
            break
    return None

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
    if record_size(calls,av_calls,extended=True)>pair[1].raw_size:raise PatchError("Diagnostic records exceed reservation")
    code=bytearray();hooks=[];rows=[]
    for i,call in enumerate(calls):
        old,slot,ordinal=import_at(parent,res,call)
        sec=parent.section_of_va(call)
        if not sec or not sec.flags&2 or sec in pair or call+len(old)>sec.vaddr+min(sec.vsize,sec.raw_size):raise PatchError("Allocation call not in original preloaded code")
        if any(call<v<call+len(old) for v in getattr(res,"xrefs",{})):raise PatchError("Interior allocation call reference")
        code.extend(bytes((-len(code))%16))
        address=cave+len(code)
        if ordinal==VIRTUAL:
            frame=frame_slot(res,call)
            detail=state+len(calls)*SAMPLE_BYTES+len(av_calls)*B.AV_STATE_BYTES+i*DETAIL_BYTES if frame is not None else None
            code.extend(virtual_blob(address,slot,state+i*SAMPLE_BYTES,detail=detail,frame_offset=frame))
        else:code.extend(blob(address,slot,state+i*SAMPLE_BYTES,ordinal))
        hooks.append((call,b"\xe8"+_rel32(call,address)+(b"\x90" if len(old)==6 else b"")))
        rows.append(Recipe(f"native-allocation-hook-{i}","Observe existing allocator call",call,old,hooks[-1][1],category="diagnostics"))
    verified={call:(old,slot) for call,old,slot in B.av_sites(parent,res)} if av_calls else {}
    for i,call in enumerate(av_calls):
        if call not in verified:raise PatchError("Combined AV call is not verified")
        old,slot=verified[call];code.extend(bytes((-len(code))%16));address=cave+len(code)
        code.extend(B.av_payload(address,state+len(calls)*SAMPLE_BYTES+i*B.AV_STATE_BYTES,slot))
        hook=b"\xe8"+_rel32(call,address)+(b"\x90" if len(old)==6 else b"");hooks.append((call,hook))
        rows.append(Recipe(f"native-allocation-av-{i}","Observe display-mode request",call,old,hook,category="diagnostics"))
    n=record_size(calls,av_calls,extended=True)
    if not fits(pair,cave,state,len(code),n) or parent.read_va(cave,len(code))!=bytes(len(code)) or parent.read_va(state,n)!=bytes(n):raise PatchError("Combined probe reservation unavailable")
    rows.insert(0,Recipe("native-allocation-code","Independent allocation counters",cave,bytes(len(code)),bytes(code),category="diagnostics"))
    return checked_session(parent,rows),bytes(code),hooks

def decode(parent,calls,first,second,*,av_calls=None):
    av_calls=[] if av_calls is None else av_calls
    extended=len(first)==record_size(calls,av_calls,extended=True)
    if len(first)!=len(second) or (not extended and len(first)!=record_size(calls,av_calls)):raise PatchError("Invalid allocation record size")
    rows=[]
    for i,call in enumerate(calls):
        _,slot,ordinal=call_identity(parent,call)
        a=first[i*SAMPLE_BYTES:(i+1)*SAMPLE_BYTES];b=second[i*SAMPLE_BYTES:(i+1)*SAMPLE_BYTES]
        entries,size,returns,failures=struct.unpack("<4I",b)
        stable=a==b and failures<=returns<=entries
        row={"call_va":call,"ordinal":ordinal,"stable_sample":stable,"entries":entries if stable else None,"returns":returns if stable else None}
        if ordinal==VIRTUAL:
            row.update(last_allocation_type=size if stable and entries else None,failed_ntstatus_returns=failures if stable else None,request_bytes_observed=False)
            if extended:
                off=len(calls)*SAMPLE_BYTES+len(av_calls)*B.AV_STATE_BYTES+i*DETAIL_BYTES
                raw=second[off:off+DETAIL_BYTES]
                lock,count,typ,n,commit,reserve=struct.unpack("<6I",raw)
                if raw==first[off:off+DETAIL_BYTES] and not lock and 0<count<=returns and 0<n<=0x08000000 and max(commit,reserve)<=0x08000000:
                    row.update(completed_region_bytes_observed=True,completed_region_samples=count,
                               last_completed_region_bytes=n,last_completed_region_type=typ,
                               largest_commit_region_bytes=commit,largest_reserve_region_bytes=reserve)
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
