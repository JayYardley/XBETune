"""Continuous scoped requested-byte ledger with bounded reusable live slots.

The selected allocator and release wrappers record completion observations.
No allocator parameters are changed. A nonblocking lock protects only the
ledger, never spans a kernel call, and a collision permanently invalidates
the measurement. RDTSC deltas are approximate cycles, not wall-clock time.
Only a stable 48-byte aggregate header is read by the host; pointers remain
in temporary title memory. The ledger starts fresh on title restart.
"""
import struct
from .runtime_graphics import u32
from .allocation_probe import ORDINAL_ARGS
from .patch import PatchError
from .xbdm_reader import DebugError

CAPACITY=16
HEADER_BYTES=48
SAMPLE_BYTES=HEADER_BYTES+CAPACITY*16
# Header: lock, sticky faults, sequence, allocation returns, null returns,
# release returns, matched releases, live slots, requested bytes, peak bytes,
# longest matched lifetime (low/high TSC ticks). Slots: pointer, size, TSC lo/hi.
FAULTS={1:"contended",2:"counter_saturated",4:"duplicate_pointer",8:"table_full",
        16:"unmatched_release",32:"byte_arithmetic",64:"clock_regressed"}

# Assembled 32-bit x86 routines. Each body starts after the original stdcall
# returns, with original arguments at ESP+4. PUSHFD/PUSHAD make original arg
# ESP+40 and returned EAX ESP+28. MOV EBP,imm32 is the sole relocation.
# The relative jumps remain valid irrespective of the wrapper's address.
# Allocation: try lock; stop on prior fault/saturation; count null; find
# duplicate or first free slot; update bytes/peak; store timestamp; unlock.
_ALLOC=bytes.fromhex(
    "9c60bd44332211b80100000087450085c00f858f000000837d04007579837d08ff747c"
    "ff450c8b74241c85f67505ff4510eb608d7d30b91000000031db3937743f833f00750685db750289fb83c7104975eb85db7431"
    "8b452003442428722f8945203b4524760389452489338b4424288943040f3189430889530cff451ceb13"
    "f0834d0404eb0cf0834d0408eb05f0834d0420ff4508c7450000000000eb0cf0834d0402ebf0f0834d0401619d")
# Release: try lock; locate exact pointer; check subtraction and timestamp;
# update longest completed duration, clear slot, decrement bytes/count.
_FREE=bytes.fromhex(
    "9c60bd44332211b80100000087450085c00f8584000000837d0400756e837d08ff7471"
    "ff45148b74242885f674128d7d30b9100000003937740d83c7104975f6f0834d0410eb41"
    "8b5d202b5f04722d0f312b47081b570c722a3b552c7707720b3b4528760689452889552c"
    "c70700000000895d20ff4d1cff4518eb0cf0834d0420eb05f0834d0440ff4508c7450000000000eb0cf0834d0402ebf0f0834d0401619d")

def wrapper(slot,storage,n,kind,*,capacity=CAPACITY):
    if kind not in (1,2) or n not in (1,2,5) or (kind==2 and n!=1):
        raise PatchError("Unsupported ledger ABI")
    if type(capacity)!=int or not 1<=capacity<=128:raise PatchError("Unsupported ledger capacity")
    body=_ALLOC if kind==1 else _FREE
    # Both templates contain exactly one MOV ECX,16 slot-loop bound.
    marker=b"\xb9\x10\x00\x00\x00"
    if body.count(marker)!=1:raise PatchError("Ledger template capacity marker differs")
    body=body.replace(marker,b"\xb9"+u32(capacity))
    # Nested kernel stdcall consumes copied arguments; original args survive.
    return (b"\xff\x74\x24"+bytes([4*n]))*n+b"\xff\x15"+u32(slot)+body[:3]+u32(storage)+body[7:]+b"\xc2"+struct.pack("<H",4*n)

def blobs(cave,slot,free_slot,storage,ordinal):
    n=ORDINAL_ARGS.get(ordinal)
    if n is None:raise PatchError("Unsupported ledger allocator")
    return wrapper(slot,storage,n,1),wrapper(free_slot,storage,1,2)

def summarize(raw,*,capacity=CAPACITY):
    if len(raw)!=HEADER_BYTES:raise DebugError("Invalid ledger header length")
    lock,fault,seq,alloc,null,free,matched,live,current,peak,lo,hi=struct.unpack("<12I",raw)
    if lock:raise DebugError("Memory ledger is busy; capture again")
    if fault&~sum(FAULTS) or seq!=alloc+free or null>alloc or matched>free or live>capacity:
        raise DebugError("Invalid memory ledger counters")
    if not fault and (free!=matched or alloc-null-matched!=live or current>peak or (not live and current) or (not matched and (lo or hi))):
        raise DebugError("Inconsistent memory ledger totals")
    return {"events":seq,"allocation_returns":alloc,"null_returns":null,"release_returns":free,
            "matched_releases":matched,"fault_flags":fault,"live_allocations":live if not fault else None,
            "observed_current_requested_bytes":current if not fault else None,
            "observed_peak_requested_bytes":peak if not fault else None,
            "longest_completed_tsc_ticks":(hi<<32)|lo if not fault and matched else None,
            "interpretation":"Selected call sites only; approximate completion-order TSC deltas, not physical memory usage or wall-clock duration."}

def capture(read,storage):
    first=read(storage,HEADER_BYTES)
    if first!=read(storage,HEADER_BYTES):raise DebugError("Memory ledger changed during capture; capture again")
    return summarize(first)
