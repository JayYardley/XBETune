"""Bounded local event trace of selected allocator and release calls.

Runtime pointers exist only in temporary instrumentation storage; capture
reduces them to numeric summaries. The order is wrapper observation order.
"""
import struct
from .runtime_graphics import Code,u32
from .allocation_probe import ORDINAL_ARGS
from .patch import PatchError
from .xbdm_reader import DebugError

CAPACITY=32
HEADER_BYTES=8
RECORD_BYTES=16
SAMPLE_BYTES=HEADER_BYTES+CAPACITY*RECORD_BYTES

def wrapper(cave,slot,storage,n,kind):
    if kind not in (1,2) or n not in (1,2,5) or (kind==2 and n!=1):
        raise PatchError("Unsupported trace ABI")
    c=Code(cave)
    # Duplicate stdcall args; original args remain after the nested return.
    for _ in range(n):c.emit(b"\xff\x74\x24"+bytes([4*n]))
    c.emit(b"\xff\x15"+u32(slot))
    # Preserve GPRs and callee flags. Original arg at ESP+40; EAX at ESP+28.
    c.emit(b"\x9c\x60")
    c.label("retry")
    c.emit(b"\xa1"+u32(storage)+b"\x83\xf8"+bytes([CAPACITY]))
    c.jump(b"\x0f\x83","full")
    c.emit(b"\x8d\x48\x01\xf0\x0f\xb1\x0d"+u32(storage))
    c.jump(b"\x0f\x85","retry")
    # EAX holds a unique reserved index. No lock spans the kernel call.
    c.emit(b"\xc1\xe0\x04\x05"+u32(storage+HEADER_BYTES))
    if kind==1:
        c.emit(b"\x8b\x54\x24\x1c\x89\x50\x04\x8b\x54\x24\x28\x89\x50\x08")
    else:
        c.emit(b"\x8b\x54\x24\x28\x89\x50\x04\xc7\x40\x08"+u32(0))
    # Commit marker last. Never reuse a record.
    c.emit(b"\xc7\x00"+u32(kind))
    c.jump(b"\xe9","done")
    c.label("full")
    c.emit(b"\xc7\x05"+u32(storage+4)+u32(1))
    c.label("done")
    c.emit(b"\x61\x9d\xc2"+struct.pack("<H",4*n))
    return c.finish()

def blobs(cave,slot,free_slot,storage,ordinal):
    n=ORDINAL_ARGS.get(ordinal)
    if n is None:raise PatchError("Unsupported trace allocator")
    a=wrapper(cave,slot,storage,n,1)
    return a,wrapper(cave+len(a),free_slot,storage,1,2)

def header(raw):
    if len(raw)!=HEADER_BYTES:raise DebugError("Invalid trace header length")
    count,overflow=struct.unpack("<II",raw)
    if count>CAPACITY or overflow not in (0,1) or (overflow and count!=CAPACITY):
        raise DebugError("Invalid trace header")
    return count,bool(overflow)

def summarize(raw,count,overflow):
    if type(count)!=int or not 0<=count<=CAPACITY or type(overflow)!=bool or (overflow and count!=CAPACITY) or len(raw)!=count*RECORD_BYTES:
        raise DebugError("Invalid bounded memory trace")
    live={};current=peak=attempts=failed=releases=matched=unmatched=duplicates=0
    for kind,pointer,size,reserved in struct.iter_unpack("<IIII",raw):
        if kind not in (1,2) or reserved or (kind==2 and size):
            raise DebugError("Incomplete or invalid memory trace record; capture again")
        if kind==1:
            attempts+=1
            if not pointer:failed+=1;continue
            if pointer in live:duplicates+=1;continue
            live[pointer]=size;current+=size;peak=max(peak,current)
        else:
            releases+=1
            if pointer not in live:unmatched+=1;continue
            current-=live.pop(pointer);matched+=1
    valid=not (overflow or unmatched or duplicates)
    return {"events":count,"overflow":overflow,"allocation_returns":attempts,"null_returns":failed,
            "release_returns":releases,"matched_releases":matched,"unmatched_releases":unmatched,
            "duplicate_allocations":duplicates,"observed_current_requested_bytes":current if valid else None,
            "observed_peak_requested_bytes":peak if valid else None,
            "interpretation":"Selected call sites in recorded completion order only; not total heap usage, physical pages, or proof of leaks."}

def capture(read,storage):
    first=read(storage,HEADER_BYTES);count,overflow=header(first)
    raw=read(storage+HEADER_BYTES,count*RECORD_BYTES) if count else b""
    if read(storage,HEADER_BYTES)!=first:
        raise DebugError("Memory trace changed during capture; capture again")
    return summarize(raw,count,overflow)
