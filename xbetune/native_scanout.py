"""Correlate an observed successful AV mode sequence with recurring scanout.
No framebuffer access, GPU writes, resource allocation, or PVIDEO ownership.
MMIO reads occur only after the original kernel AV call has returned step 0
with its exact standard NV2A register base. This is an experimental observer,
not permission to rasterize into the reported memory address.
"""
import struct
from . import native_bootstrap as B
from .patch import PatchError,Recipe
from .runtime_graphics import Code,u32,_rel32,checked_session
from .workspace_reuse import reservation,subregion,fits
from .engine_experiments import direct_target

BASE=0xfd000000
REGS=(BASE+0x600800,BASE+0x8700,BASE+0x8704)
STATE_BYTES=96
ENTRIES,SAMPLES,UNSTABLE,CHANGES,VIDEO_ACTIVE,FIRST,LAST,VIDEO,STOP=range(40,76,4)
WRAP=512
MAX_SAMPLE=0xffffffff

def present_blob(cave,state,target):
    c=Code(cave)
    def m(off):return u32(state+off)
    def cmp(off,v):c.emit(b"\x81\x3d"+m(off)+u32(v))
    def inc(off):c.emit(b"\xff\x05"+m(off))
    def setv(off,v):c.emit(b"\xc7\x05"+m(off)+u32(v))
    def jne(l):c.jump(b"\x0f\x85",l)
    def je(l):c.jump(b"\x0f\x84",l)
    c.emit(b"\x9c\x60\xf0\xff\x05"+m(ENTRIES))
    # Share the AV observer's nonblocking lock. A display-mode transition
    # cannot concurrently overwrite the observed request in this wrapper.
    c.emit(b"\x31\xc0\xba\x01\x00\x00\x00\xf0\x0f\xb1\x15"+m(4));jne("done")
    cmp(8,0);je("unlock")
    cmp(12,0);jne("unlock")
    cmp(16,BASE);jne("unlock")
    cmp(32,0);je("unlock")
    cmp(SAMPLES,MAX_SAMPLE);je("unlock")
    # Fixed read-only registers. No index/port writes or interrupt ack.
    c.emit(b"\xa1"+u32(REGS[0])+b"\x89\xc3\x8b\x0d"+u32(REGS[1])+b"\x8b\x15"+u32(REGS[2]))
    c.emit(b"\x3b\x1d"+u32(REGS[0]));jne("unstable")
    c.emit(b"\x3b\x0d"+u32(REGS[1]));jne("unstable")
    c.emit(b"\x3b\x15"+u32(REGS[2]));jne("unstable")
    cmp(SAMPLES,0);jne("compare")
    c.emit(b"\x89\x1d"+m(FIRST));c.jump(b"\xe9","record")
    c.label("compare");c.emit(b"\x3b\x1d"+m(LAST));je("record");inc(CHANGES)
    c.label("record")
    c.emit(b"\x89\x1d"+m(LAST)+b"\x89\x0d"+m(VIDEO)+b"\x89\x15"+m(STOP));inc(SAMPLES)
    c.emit(b"\xf7\xc1\x11\x00\x00\x00");je("unlock");inc(VIDEO_ACTIVE);c.jump(b"\xe9","unlock")
    c.label("unstable");inc(UNSTABLE)
    c.label("unlock");setv(4,0)
    c.label("done");c.emit(b"\x61\x9d\xe9"+_rel32(cave+len(c.data)+2,target))
    return c.finish()

def session(parent,cave,state,av_calls,present_calls,*,sub=False):
    pair=reservation(parent)
    if not pair or (not subregion(pair,cave,state) if sub else (cave,state)!=(pair[0].vaddr,pair[1].vaddr)):raise PatchError("Scanout observer requires exact empty workspace")
    if (not isinstance(av_calls,list) or not isinstance(present_calls,list) or not 1<=len(av_calls)<=16 or not 1<=len(present_calls)<=16
        or any(type(v)!=int for v in av_calls+present_calls) or len(set(av_calls+present_calls))!=len(av_calls)+len(present_calls)):
        raise PatchError("Invalid scanout hook identities")
    av=[(call,*B.av_site(parent,call)) for call in av_calls]
    if len({slot for _,_,slot in av})!=1:raise PatchError("Multiple AV import slots")
    target=None;rows=[]
    for call in present_calls:
        old=parent.read_va(call,5);sec=parent.section_of_va(call)
        if not old or old[0]!=0xe8 or not sec or not sec.executable or not sec.flags&2 or sec in pair:raise PatchError("Invalid presentation call")
        dest=call+5+struct.unpack_from("<i",old,1)[0]
        t=parent.section_of_va(dest)
        if not t or not t.executable or not t.flags&2 or t in pair:raise PatchError("Invalid presentation target")
        if target is not None and target!=dest:raise PatchError("Mixed presentation targets")
        target=dest;rows.append((call,old))
    first=B.av_payload(cave,state,av[0][2])
    if len(first)>WRAP:raise PatchError("AV wrapper exceeds reservation")
    code=first+bytes(WRAP-len(first))+present_blob(cave+WRAP,state,target)
    if not fits(pair,cave,state,len(code),STATE_BYTES) or STATE_BYTES>pair[1].raw_size:raise PatchError("Scanout workspace capacity insufficient")
    recs=[Recipe("native-scanout-code","Observe AV and recurring scanout",cave,bytes(len(code)),code,category="diagnostics")]
    hooks=[]
    for i,(call,old,_) in enumerate(av):
        hook=b"\xe8"+_rel32(call,cave)+(b"\x90" if len(old)==6 else b"")
        recs.append(Recipe(f"native-scanout-av-{i}","Observe AV request",call,old,hook,category="diagnostics"));hooks.append((call,hook))
    for i,(call,old) in enumerate(rows):
        hook=b"\xe8"+_rel32(call,cave+WRAP)
        recs.append(Recipe(f"native-scanout-present-{i}","Read fixed scanout registers",call,old,hook,category="diagnostics"));hooks.append((call,hook))
    return checked_session(parent,recs),code,hooks

def decode(raw):
    if len(raw)!=STATE_BYTES:raise PatchError("Invalid scanout state")
    av=B.decode_av(raw[:40])
    entries,samples,unstable,changes,active,first,last,video,stop=struct.unpack_from("<9I",raw,40)
    valid=bool(samples and active<=samples and changes<samples)
    return {**av,"presentation_entries":entries,"stable_scanout_samples":samples,"unstable_samples":unstable,
            "scanout_address_changes":changes,"first_scanout":first if valid else None,"last_scanout":last if valid else None,
            "pvideo_active_samples":active,"last_pvideo_buffer":video if valid else None,"last_pvideo_stop":stop if valid else None,
            "scanout_observed":valid,"pvideo_conflict_observed":bool(active),"surface_binding_verified":False,
            "synchronization_verified":False,"visible_pixels_verified":False}
