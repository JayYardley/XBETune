"""SDK-independent XBE loader-entry control and AV mode observation.

The loader invokes the encoded XBE entry, not a guessed instruction cave.
The bootstrap never calls a graphics or kernel function, and touches only
its own reservation. This is not yet an on-screen overlay. AV observation
records a request/return without following the supplied framebuffer pointer.
"""
import struct
from .xbe import Xbe,ENTRY_KEYS
from .patch import Recipe,PatchError
from .runtime_graphics import Code,u32,_rel32,checked_session
from .workspace_reuse import reservation

AV_ORDINAL=3
AV_STATE_BYTES=40
AV_MAX_SITES=16
ENTRY_OFF=0x128

def entry_payload(cave,state,target):
    # No GPR, FP, direction flag, import or stack-argument changes.
    return b"\x9c\xf0\xff\x05"+u32(state)+b"\x9d\xe9"+_rel32(cave+9,target)

def entry_session(parent,cave,state):
    pair=reservation(parent)
    if not pair or (cave,state)!=(pair[0].vaddr,pair[1].vaddr):
        raise PatchError("Bootstrap requires exact empty RX/RW workspace")
    key=ENTRY_KEYS.get(parent.build_type)
    if parent.build_type not in ("retail","debug") or key is None:
        raise PatchError("Unsupported loader entry encoding")
    old=parent.read_va(parent.base+ENTRY_OFF,4)
    target=parent.entry_point
    sec=parent.section_of_va(target)
    if old!=u32(target^key) or not sec or sec in pair or not sec.executable or not sec.flags&2 or parent.read_va(target,1) is None:
        raise PatchError("Original entry is not uniquely verified preloaded code")
    # Refuse ambiguous retail/debug/arcade XOR candidates before and after.
    def decoded(raw,x):
        return [(k,raw^v) for k,v in ENTRY_KEYS.items() if x.section_of_va(raw^v) is not None]
    if decoded(target^key,parent)!=[(parent.build_type,target)] or decoded(cave^key,parent)!=[(parent.build_type,cave)]:
        raise PatchError("Ambiguous XBE loader entry encoding")
    code=entry_payload(cave,state,target)
    recs=[Recipe("native-entry-code","SDK-independent entry counter",cave,bytes(len(code)),code,category="diagnostics"),
          Recipe("native-entry-header","Redirect encoded XBE loader entry",parent.base+ENTRY_OFF,old,u32(cave^key),category="diagnostics")]
    session=checked_session(parent,recs)
    parsed=Xbe(session.xbe.data)
    if (parsed.entry_point!=cave or parsed.build_type!=parent.build_type or parsed.kernel_imports!=parent.kernel_imports
        or parsed.thunk_addr!=parent.thunk_addr or parsed.cert!=parent.cert or parsed.libs!=parent.libs
        or parsed.read_va(cave,len(code))!=code
        or any(parent.section_bytes(s)!=parsed.section_bytes(t) for s,t in zip(parent.sections[:-2],parsed.sections[:-2]))):
        raise PatchError("Bootstrap loader replay changed original executable")
    return session,code

def av_site(x,call):
    # Recognise both the absolute imported CALL and exact six-byte JMP
    # thunk reached by a five-byte direct CALL. Never guess a register call.
    sec=x.section_of_va(call)
    if not sec or not sec.executable or not sec.flags&2:raise PatchError("AV call is not preloaded executable code")
    raw=x.read_va(call,6)
    if raw and raw[:2]==b"\xff\x15":
        old=raw;slot=struct.unpack_from("<I",raw,2)[0]
    elif raw and raw[:1]==b"\xe8":
        old=raw[:5];target=call+5+struct.unpack_from("<i",old,1)[0]
        stub=x.read_va(target,6);s=x.section_of_va(target)
        if not stub or stub[:2]!=b"\xff\x25" or not s or not s.executable or not s.flags&2:raise PatchError("AV thunk stub differs")
        slot=struct.unpack_from("<I",stub,2)[0]
    else:raise PatchError("Unsupported AV import instruction")
    s=x.section_of_va(slot)
    if x.kernel_imports.get(slot)!=AV_ORDINAL or not s or not s.flags&2 or x.read_va(slot,4) is None:
        raise PatchError("AV kernel import identity differs")
    return old,slot

def av_sites(x,res):
    candidates=sorted({call for f in res.funcs.values() for call,o,_ in getattr(f,"kernel_calls",()) if o==AV_ORDINAL})
    if len(candidates)>AV_MAX_SITES:raise PatchError("Too many display-mode import call sites")
    rows=[]
    for call in candidates:
        try:
            old,slot=av_site(x,call)
            if not any(a==call and n==len(old) and m=="call" for a,n,m,_ in res.disasm_function(call)):continue
            if any(call<v<call+len(old) for v in set(res.xrefs)|set(res.branch_destinations)):continue
            rows.append((call,old,slot))
        except PatchError:continue
    return rows

def av_payload(cave,state,slot):
    # state: entries, nonblocking lock, returned calls, step return,
    # RegisterBase, Step, DisplayMode, SourceColorFormat, Pitch, FrameBuffer.
    # Source contract: Xbox kernel ordinal 3, stdcall, six DWORD arguments,
    # ULONG return (nxdk xboxkrnl.h). No interpretation as a surface lease.
    c=Code(cave)
    c.emit(b"\x9c\x60\xf0\xff\x05"+u32(state))
    c.emit(b"\x31\xc0\xba\x01\x00\x00\x00\xf0\x0f\xb1\x15"+u32(state+4))
    c.jump(b"\x0f\x85","busy")
    for i in range(6):
        c.emit(b"\x8b\x44\x24"+bytes([40+4*i])+b"\xa3"+u32(state+16+4*i))
    c.emit(b"\x61\x9d")
    # Copy arguments and invoke original. ESP displacement stays constant.
    for _ in range(6):c.emit(b"\xff\x74\x24\x18")
    c.emit(b"\xff\x15"+u32(slot))
    c.emit(b"\x9c\xa3"+u32(state+12)+b"\xf0\xff\x05"+u32(state+8))
    c.emit(b"\xc7\x05"+u32(state+4)+u32(0)+b"\x9d\xc2\x18\x00")
    c.label("busy");c.emit(b"\x61\x9d\xff\x25"+u32(slot))
    return c.finish()

def av_session(parent,call,cave,state):
    pair=reservation(parent)
    if not pair or (cave,state)!=(pair[0].vaddr,pair[1].vaddr):raise PatchError("AV observer requires exact empty RX/RW workspace")
    old,slot=av_site(parent,call);code=av_payload(cave,state,slot)
    if len(code)>pair[0].raw_size or AV_STATE_BYTES>pair[1].raw_size or parent.section_of_va(call) in pair:raise PatchError("Invalid AV observer extent")
    hook=b"\xe8"+_rel32(call,cave)+(b"\x90" if len(old)==6 else b"")
    recs=[Recipe("native-av-code","Display mode observation wrapper",cave,bytes(len(code)),code,category="diagnostics"),
          Recipe("native-av-hook","Redirect verified AV import",call,old,hook,category="diagnostics")]
    return checked_session(parent,recs),code,hook

def decode_av(raw):
    if len(raw)!=AV_STATE_BYTES:raise PatchError("Incomplete AV observation")
    entries,lock,returns,result,register,step,mode,fmt,pitch,fb=struct.unpack("<10I",raw)
    # Publish coherent completed observations only; return is a step value,
    # not a generic HRESULT. Never mark these as CPU-writable surfaces.
    return {"mode_calls":entries,"completed_observations":returns,
            "last_completed_request":({"step":step,"mode":mode,"format":fmt,"pitch":pitch,"framebuffer_value":fb,"return_value":result} if returns and lock==0 else None),
            "surface_binding_verified":False,"synchronization_verified":False,"visible_pixels_verified":False}

def av_entry_payload(cave,state,slot):
    """Record entry arguments only, then tail-jump to the real AV import."""
    c=Code(cave)
    c.emit(b"\x9c\x60\xf0\xff\x05"+u32(state))
    c.emit(b"\x31\xc0\xba\x01\x00\x00\x00\xf0\x0f\xb1\x15"+u32(state+4))
    c.jump(b"\x0f\x85","done")
    for i in range(6):
        c.emit(b"\x8b\x44\x24"+bytes([40+4*i])+b"\xa3"+u32(state+16+4*i))
    c.emit(b"\xf0\xff\x05"+u32(state+8))
    c.emit(b"\xc7\x05"+u32(state+4)+u32(0))
    c.label("done");c.emit(b"\x61\x9d\xff\x25"+u32(slot))
    return c.finish()

def av_entry_session(parent,call,cave,state):
    pair=reservation(parent)
    if not pair or (cave,state)!=(pair[0].vaddr,pair[1].vaddr):raise PatchError("AV entry observer requires dedicated workspace")
    old,slot=av_site(parent,call);code=av_entry_payload(cave,state,slot)
    if len(code)>pair[0].raw_size or AV_STATE_BYTES>pair[1].raw_size or parent.section_of_va(call) in pair:raise PatchError("Invalid AV entry extent")
    hook=b"\xe8"+_rel32(call,cave)+(b"\x90" if len(old)==6 else b"")
    return checked_session(parent,[Recipe("native-av-entry-code","Record AV request then tail transfer",cave,bytes(len(code)),code,category="diagnostics"),Recipe("native-av-entry-hook","Redirect exact AV import entry",call,old,hook,category="diagnostics")]),code,hook

def decode_av_entry(raw):
    if len(raw)!=AV_STATE_BYTES:raise PatchError("Incomplete AV entry observation")
    entries,lock,captured,_,register,step,mode,fmt,pitch,fb=struct.unpack("<10I",raw)
    valid=bool(captured and captured<=entries and lock==0)
    return {"mode_calls":entries,"captured_requests":captured,
            "last_entered_request":{"step":step,"mode":mode,"format":fmt,"pitch":pitch} if valid else None,
            "last_completed_request":None,"surface_binding_verified":False,"visible_pixels_verified":False,
            "scope":"Entry arguments only; original kernel return, mode acceptance and framebuffer ownership unverified."}
