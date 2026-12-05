"""Continuous selected-site nominal surface ledger; no physical GPU accounting.

Reuses 16 live slots indefinitely until a sticky coverage fault or 32-bit
event counter saturation. No locks span the original call. Overlapping
calls invalidate the ledger; the original engine call always proceeds.
Only a reviewed fixed output slot is read, never the resource itself.
"""
import struct
from .runtime_graphics import Code,u32,_rel32
from .patch import PatchError
from .display_compatibility import COLOR,DEPTH

CAPACITY=16
HEADER=40
SIZE=HEADER+CAPACITY*8
ACTIVE,FAULT,EVENTS,CREATED,FAILED,RELEASED,LIVE,CURRENT,PEAK,RESERVED=range(0,HEADER,4)
FORMATS={**COLOR,**DEPTH}
FAULTS={1:"overlap",2:"identity",4:"capacity",8:"format_or_dimensions",16:"arithmetic_or_saturation",32:"device_boundary_invalidated"}
MAX_BYTES=CAPACITY*4096*4096*4

def blob(cave,target,state,kind,output_slot):
    if kind not in (1,2) or state%4 or output_slot%4:raise PatchError("Invalid ledger layout")
    c=Code(cave)
    def a(off):return u32(state+off)
    def jump(op,label):c.jump(bytes.fromhex(op),label)
    def fault(n):c.emit(b"\xf0\x83\x0d"+a(FAULT)+bytes([n]))
    def inc(off):c.emit(b"\xff\x05"+a(off))
    # Atomic fetch-add detects overlap even if the prior invocation finishes
    # before this invocation can inspect the shared word.
    c.emit(b"\x9c\x50\xb8\x01\x00\x00\x00\xf0\x0f\xc1\x05"+a(ACTIVE)+b"\x85\xc0")
    jump("0f84","entry");fault(1);c.label("entry");c.emit(b"\x58\x9d")
    if kind==1:c.emit(b"\xff\x35"+u32(output_slot)+b"\xff\x74\x24\x14"*4)
    else:c.emit(b"\xff\x74\x24\x04")
    c.emit(b"\xe8"+_rel32(cave+len(c.data),target)+b"\x9c\x60")
    c.emit(b"\x83\x3d"+a(FAULT)+b"\x00");jump("0f85","done")
    c.emit(b"\x83\x3d"+a(ACTIVE)+b"\x01");jump("0f85","overlap")
    c.emit(b"\x83\x3d"+a(EVENTS)+b"\xff");jump("0f84","arithmetic")
    if kind==1:
        c.emit(b"\x81\x7c\x24\x38"+u32(output_slot));jump("0f85","identity")
        c.emit(b"\x83\x7c\x24\x1c\x00");jump("0f88","failed")
        c.emit(b"\x8b\x35"+u32(output_slot)+b"\x85\xf6");jump("0f84","identity")
        c.emit(b"\x3b\x74\x24\x24");jump("0f84","identity")
        # Calculate nominal pixel bytes from supported format and dimensions.
        c.emit(b"\x8b\x44\x24\x2c\x85\xc0");jump("0f84","format")
        c.emit(b"\x3d"+u32(4096));jump("0f87","format")
        c.emit(b"\x8b\x54\x24\x30\x85\xd2");jump("0f84","format")
        c.emit(b"\x81\xfa"+u32(4096));jump("0f87","format")
        c.emit(b"\x0f\xaf\xc2\x89\xc2\x8b\x44\x24\x34")
        for fmt,bpp in sorted(FORMATS.items()):
            c.emit(b"\x3d"+u32(fmt));jump("0f84","bpp"+str(bpp))
        jump("e9","format")
        c.label("bpp2");c.emit(b"\xd1\xe2");jump("e9","scan")
        c.label("bpp4");c.emit(b"\xc1\xe2\x02")
        # ESI pointer, EDX bytes, EBP first free slot.
        c.label("scan");c.emit(b"\xbf"+u32(state+HEADER)+b"\xb9"+u32(CAPACITY)+b"\x31\xed")
        c.label("loop");c.emit(b"\x39\x37");jump("0f84","identity")
        c.emit(b"\x83\x3f\x00");jump("0f85","next")
        c.emit(b"\x85\xed");jump("0f85","next");c.emit(b"\x89\xfd")
        c.label("next");c.emit(b"\x83\xc7\x08\x49");jump("0f85","loop")
        c.emit(b"\x85\xed");jump("0f84","capacity")
        c.emit(b"\xa1"+a(CURRENT)+b"\x01\xd0");jump("0f82","arithmetic")
        c.emit(b"\x3d"+u32(MAX_BYTES));jump("0f87","arithmetic")
        c.emit(b"\x89\x75\x00\x89\x55\x04\xa3"+a(CURRENT))
        c.emit(b"\x3b\x05"+a(PEAK));jump("0f86","no_peak")
        c.emit(b"\xa3"+a(PEAK));c.label("no_peak");inc(LIVE);inc(CREATED);jump("e9","publish")
        c.label("failed");inc(FAILED);jump("e9","publish")
    else:
        c.emit(b"\x8b\x74\x24\x28\x85\xf6");jump("0f84","identity")
        c.emit(b"\xbf"+u32(state+HEADER)+b"\xb9"+u32(CAPACITY))
        c.label("loop");c.emit(b"\x39\x37");jump("0f84","matched")
        c.emit(b"\x83\xc7\x08\x49");jump("0f85","loop");jump("e9","identity")
        c.label("matched");c.emit(b"\x83\x7c\x24\x1c\x00");jump("0f85","publish")
        c.emit(b"\x83\x3d"+a(LIVE)+b"\x00");jump("0f84","arithmetic")
        c.emit(b"\xa1"+a(CURRENT)+b"\x2b\x47\x04");jump("0f82","arithmetic")
        c.emit(b"\xa3"+a(CURRENT)+b"\xc7\x07"+u32(0)+b"\xc7\x47\x04"+u32(0))
        c.emit(b"\xff\x0d"+a(LIVE));inc(RELEASED)
    c.label("publish");inc(EVENTS);jump("e9","done")
    for label,n in (("overlap",1),("identity",2),("capacity",4),("format",8),("arithmetic",16)):
        c.label(label);fault(n);jump("e9","done")
    c.label("done");c.emit(b"\xf0\xff\x0d"+a(ACTIVE)+b"\x61\x9d")
    c.emit(b"\x8d\x64\x24\x04\xc2\x10\x00" if kind==1 else b"\xc2\x04\x00")
    return c.finish()

def summarize(raw):
    if len(raw)!=SIZE:raise PatchError("Invalid continuous surface ledger size")
    active,fault,events,created,failed,released,live,current,peak,reserved=struct.unpack_from("<10I",raw)
    if active or reserved or fault&~sum(FAULTS):raise PatchError("Busy or invalid surface ledger")
    slots=list(struct.iter_unpack("<2I",raw[HEADER:]))
    if not fault:
        pointers=[p for p,n in slots if p]
        if (created+failed+released>events or released>created or live!=created-released
            or live!=len(pointers) or len(set(pointers))!=live or not 0<=current<=peak<=MAX_BYTES
            or any(bool(p)!=bool(n) or n>4096*4096*4 for p,n in slots)
            or sum(n for _,n in slots)!=current):
            raise PatchError("Inconsistent surface ledger totals")
    result={"mode":"surface_ledger","events":events,"successful_creations":created,
            "failed_creations":failed,"matched_zero_release_returns":released,"fault_flags":fault,
            "coverage_incomplete":bool(fault),"observed_live_resources":live if not fault else None,
            "nominal_live_pixel_bytes":current if not fault else None,
            "nominal_peak_pixel_bytes":peak if not fault else None,
            "actual_gpu_bytes_verified":False,"complete_lifetime_verified":False}
    if clean(result) is None:raise PatchError("Invalid surface ledger summary")
    return result

def clean(v):
    if not isinstance(v,dict) or v.get("mode")!="surface_ledger":return None
    keys=("events","successful_creations","failed_creations","matched_zero_release_returns","fault_flags")
    if any(type(v.get(k))!=int or not 0<=v[k]<=0xffffffff for k in keys):return None
    events,created,failed,released,fault=(v[k] for k in keys)
    if (fault&~sum(FAULTS) or v.get("coverage_incomplete") is not bool(fault)
        or v.get("actual_gpu_bytes_verified") is not False or v.get("complete_lifetime_verified") is not False):return None
    live,current,peak=(v.get(k) for k in ("observed_live_resources","nominal_live_pixel_bytes","nominal_peak_pixel_bytes"))
    if fault:
        if any(a is not None for a in (live,current,peak)):return None
    elif (created+failed+released>events or released>created or type(live)!=int or live!=created-released or not 0<=live<=CAPACITY
          or type(current)!=int or type(peak)!=int or not 0<=current<=peak<=MAX_BYTES or bool(live)!=bool(current)):return None
    out={k:v.get(k) for k in ("mode",*keys,"coverage_incomplete","observed_live_resources",
            "nominal_live_pixel_bytes","nominal_peak_pixel_bytes","actual_gpu_bytes_verified","complete_lifetime_verified")}
    if any(k in v for k in ("lifecycle_boundary_entries","boundary_invalidated","generation_coverage_verified")):
        n=v.get("lifecycle_boundary_entries")
        if (type(n)!=int or not 0<=n<=0xffffffff or v.get("boundary_invalidated") is not bool(fault&32)
            or v.get("generation_coverage_verified") is not False or (n>1 and not fault&32)):
            return None
        out.update(lifecycle_boundary_entries=n,boundary_invalidated=bool(fault&32),generation_coverage_verified=False)
    return out

def capture(read,state):
    raw=read(state,SIZE)
    if raw!=read(state,SIZE):raise PatchError("Surface ledger changed during capture")
    return summarize(raw)
