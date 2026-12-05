"""Reviewed guest kernel export discovery, independent of game graphics ABI.

Uses the documented Xbox PE image base, not fixed per-build export addresses.
One existing loader-resolved MmIsAddressValid import is the trust anchor.
Every PE DWORD read is range- and page-validated. No discovered service is
called; candidates are evidence, not authority. Does not move original imports.
"""
import struct
from .runtime_graphics import Code,u32,_rel32,checked_session
from .patch import PatchError,Recipe
from .xbe import Xbe,ENTRY_KEYS
from .sdk_profile import kernel_slot

BASE=0x80010000
MAX_IMAGE=16*1024*1024
ORDINALS=(125,126,127,181,103,187,202,219,326)
STATUS,VERSION_LO,VERSION_HI=0,4,8
SLOTS={v:12+4*i for i,v in enumerate(ORDINALS)}
SIZE,PE,EXP,EXP_END,ORD_BASE,ORD_COUNT,TABLE=range(48,76,4)
STATE_BYTES=80

def blob(va,target,state,anchor):
    if any(type(v)!=int or not 0x10000<=v<0x80000000 for v in (va,target,state,anchor)) or state%4 or anchor%4:
        raise PatchError("Invalid guest resolver layout")
    c=Code(va)
    def emit(b):c.emit(b)
    def j(op,label):c.jump(bytes.fromhex(op),label)
    def fail(op):j(op,"failed")
    def imm(n):emit(b"\xb8"+u32(n))
    def load(k):emit(b"\xa1"+u32(state+k))
    def store(k):emit(b"\xa3"+u32(state+k))
    def setword(k,n):emit(b"\xc7\x05"+u32(state+k)+u32(n))
    def add(n):emit(b"\x05"+u32(n))
    def cmp(n):emit(b"\x3d"+u32(n))
    def read():j("e8","read_rva");fail("0f82")
    def read_at(k,n):load(k);add(n);read()
    def ordinal(o):imm(o);j("e8","ordinal")
    # Preserve complete integer state and original stack. No FP instructions.
    emit(b"\x9c\x60\xfc")
    setword(STATUS,1)
    setword(SIZE,MAX_IMAGE)
    # The only callable pointer is a unique existing loader-resolved import.
    emit(b"\xa1"+u32(anchor));cmp(BASE);fail("0f82")
    cmp(BASE+MAX_IMAGE);fail("0f83")
    imm(0);read();emit(b"\x25\xff\xff\x00\x00");cmp(0x5a4d);fail("0f85")
    imm(60);read();cmp(64);fail("0f82");cmp(4096);fail("0f87")
    emit(b"\xa9\x03\x00\x00\x00");fail("0f85");store(PE)
    read_at(PE,0);cmp(0x4550);fail("0f85")
    read_at(PE,4);emit(b"\x25\xff\xff\x00\x00");cmp(0x14c);fail("0f85")
    read_at(PE,20);emit(b"\x25\xff\xff\x00\x00");cmp(104);fail("0f82")
    read_at(PE,24);emit(b"\x25\xff\xff\x00\x00");cmp(0x10b);fail("0f85")
    read_at(PE,80);cmp(4096);fail("0f82");cmp(MAX_IMAGE);fail("0f87");store(SIZE)
    read_at(PE,116);cmp(1);fail("0f82")
    read_at(PE,120);cmp(0);fail("0f84");store(EXP)
    read_at(PE,124);cmp(40);fail("0f82")
    emit(b"\x03\x05"+u32(state+EXP));fail("0f82")
    emit(b"\x3b\x05"+u32(state+SIZE));fail("0f87");store(EXP_END)
    read_at(EXP,16);store(ORD_BASE)
    read_at(EXP,20);cmp(1);fail("0f82");cmp(4096);fail("0f87");store(ORD_COUNT)
    read_at(EXP,28);cmp(0);fail("0f84");store(TABLE)
    emit(b"\x8b\x0d"+u32(state+ORD_COUNT)+b"\xc1\xe1\x02\x01\xc8");fail("0f82")
    emit(b"\x3b\x05"+u32(state+SIZE));fail("0f87")
    # Correlate the candidate export table against the live loader slot.
    ordinal(174);fail("0f82")
    emit(b"\x3b\x05"+u32(anchor));fail("0f85")
    # Version data is not a function. Never CALL this export.
    ordinal(324);fail("0f82")
    emit(b"\x2d"+u32(BASE));emit(b"\x89\xc3");read()
    emit(b"\x89\xc1\x25\xff\xff\x00\x00");cmp(1);fail("0f85")
    emit(b"\x89\xc8\xc1\xe8\x10");cmp(99);fail("0f87")
    emit(b"\x89\xc8");store(VERSION_LO)
    emit(b"\x89\xd8");add(4);read();emit(b"\x89\xc1\x25\xff\xff\x00\x00")
    cmp(1000);fail("0f82");cmp(32767);fail("0f87")
    emit(b"\x89\xc8");store(VERSION_HI)
    for o,k in SLOTS.items():
        ordinal(o);j("0f82","skip"+str(o));store(k);c.label("skip"+str(o))
    setword(STATUS,2);j("e9","done")
    c.label("failed")
    for k in (VERSION_LO,VERSION_HI,*SLOTS.values()):setword(k,0)
    setword(STATUS,3)
    c.label("done")
    emit(b"\x61\x9d\xe9"+_rel32(va+len(c.data)+2,target))
    # EAX = ordinal -> EAX = mapped absolute export address, CF on failure.
    c.label("ordinal")
    emit(b"\x2b\x05"+u32(state+ORD_BASE));j("0f82","bad")
    emit(b"\x3b\x05"+u32(state+ORD_COUNT));j("0f83","bad")
    emit(b"\xc1\xe0\x02\x03\x05"+u32(state+TABLE));j("0f82","bad")
    j("e8","read_rva");j("0f82","bad")
    cmp(0);j("0f84","bad")
    emit(b"\x3b\x05"+u32(state+EXP));j("0f82","not_forward")
    emit(b"\x3b\x05"+u32(state+EXP_END));j("0f82","bad")
    c.label("not_forward")
    emit(b"\x50");j("e8","read_rva");emit(b"\x58");j("0f82","bad")
    add(BASE);emit(b"\xf8\xc3")
    # EAX = RVA -> DWORD. Bounds plus same-page check, then validate the
    # first byte's mapping. Preserve caller's ECX/EDX across stdcall.
    c.label("read_rva")
    emit(b"\x51\x8b\x0d"+u32(state+SIZE)+b"\x83\xe9\x04\x39\xc8\x59");j("0f87","bad")
    emit(b"\x51\x89\xc1\x81\xe1\xff\x0f\x00\x00\x81\xf9\xfc\x0f\x00\x00\x59");j("0f87","bad")
    add(BASE)
    emit(b"\x51\x52\x50\x50\xff\x15"+u32(anchor)+b"\x84\xc0\x58\x5a\x59");j("0f84","bad")
    emit(b"\x8b\x00\xf8\xc3")
    c.label("bad");emit(b"\xf9\xc3")
    result=c.finish()
    if len(result)>4096:raise PatchError("Guest resolver code exceeds one page")
    return result

def decode(raw):
    if len(raw)!=STATE_BYTES:raise PatchError("Invalid guest kernel record size")
    status,lo,hi=struct.unpack_from("<III",raw)
    if status not in (0,1,2,3):raise PatchError("Invalid guest kernel status")
    if status!=2:return {"status":("pending","running","resolved","unavailable")[status],"version":None,"candidates":{}}
    major,minor,build,qfe=struct.unpack("<4H",struct.pack("<II",lo,hi))
    if major!=1 or minor>99 or not 1000<=build<=32767:raise PatchError("Invalid running kernel version")
    size=struct.unpack_from("<I",raw,SIZE)[0]
    if not 4096<=size<=MAX_IMAGE:raise PatchError("Invalid guest kernel extent")
    values={o:struct.unpack_from("<I",raw,k)[0] for o,k in SLOTS.items()}
    if any(v and not BASE<=v<=BASE+size-4 for v in values.values()):raise PatchError("Guest kernel candidate outside image")
    return {"status":"resolved","version":{"major":major,"minor":minor,"build":build,"qfe_raw":qfe},
            "candidates":{o:v for o,v in values.items() if v},"runtime_calls_verified":False}

def prepare(path,*,helper=None,runner=None,reviewed=False,stopped=lambda:False):
    """Produce a separate storage control and entry-probe session, never auto-install."""
    if reviewed is not True:raise PatchError("Explicit guest startup review required")
    x=Xbe.load(str(path))
    anchor=kernel_slot(x,174)
    if anchor is None or x.read_va(anchor,4)!=u32(0x80000000|174):
        raise PatchError("Requires one preloaded loader-resolved MmIsAddressValid import")
    sec=x.section_of_va(x.entry_point)
    if x.build_type not in ("retail","debug") or not sec or not sec.executable or not sec.flags&2 or not x.read_va(x.entry_point,1):
        raise PatchError("Requires a preloaded executable entry point")
    from .diagnostic_workspace import allocate
    # Exact upper allocation, one RX page; layout remains 32 KiB total.
    parent,e,j=allocate(path,x,[("kernel-resolver","code",4096),("kernel-record","data",STATE_BYTES)],helper,runner=runner,stopped=stopped)
    loc={v["name"]:v["va"] for v in e["layout"]["components"]}
    entry,state=loc["kernel-resolver"],loc["kernel-record"]
    payload=blob(entry,x.entry_point,state,anchor)
    recs=[Recipe("guest-kernel-code","Kernel export discovery",entry,bytes(len(payload)),payload),
          Recipe("guest-kernel-entry","Run probe before original entry point",parent.base+0x128,u32(x.entry_point^ENTRY_KEYS[x.build_type]),u32(entry^ENTRY_KEYS[x.build_type]),depends_on=["guest-kernel-code"])]
    session=checked_session(parent,recs)
    out=Xbe(session.xbe.data)
    if (out.entry_point!=entry or out.kernel_imports!=x.kernel_imports or out.thunk_addr!=x.thunk_addr or
        any(out.section_bytes(a)!=x.section_bytes(b) for a,b in zip(out.sections,x.sections))):
        raise PatchError("Guest kernel probe changed original game section bytes or imports")
    if stopped():raise PatchError("Guest kernel probe cancelled")
    return parent,session,{"schema":"xbetune-guest-kernel-probe-v1","source_sha256":x.sha256(),
        "patched_sha256":out.sha256(),"original_entry":x.entry_point,"probe_entry":entry,
        "record_va":state,"record_bytes":STATE_BYTES,"anchor_slot":anchor,
        "workspace_journal":j,"patch_journal":session.journal(),"guest_verified":False}
