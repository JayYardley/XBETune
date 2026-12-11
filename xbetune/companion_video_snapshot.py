"""XBV1 qualified video snapshot decoder for Companion observations.

Not a framebuffer capture, source of game FPS or crypto/session verifier.
Caller MUST authenticate an independently paired and fresh title epoch
before accepting any XBV1 payload. This only verifies fields/provenance.
"""
from __future__ import annotations
from dataclasses import dataclass
import struct

MAGIC=b"XBV1"
LENGTH=112
HEADER=struct.Struct("<4s4B")
VALUES=struct.Struct("<25I")
OUTPUT=1
BACKBUFFER=2
PACING=4
AA=8
ASPECT=16
FPS=32
SWAP=64
MONITOR=128
ALL=255

FIELDS=(
    "epoch","sample_ms","valid",
    "output_source","output_width","output_height","output_millihz","output_scan",
    "surface_source","backbuffer_width","backbuffer_height",
    "present_interval","msaa_samples",
    "aspect_source","aspect_flags",
    "fps_source","fps_milli","fps_window_ms",
    "swap_source","swap_rate_milli","swap_window_ms",
    "monitor_source","monitor_width","monitor_height","monitor_millihz",
)

@dataclass(frozen=True)
class VideoSnapshot:
    epoch: int=0
    sample_ms: int=0
    valid: int=0
    output_source: int=0
    output_width: int=0
    output_height: int=0
    output_millihz: int=0
    output_scan: int=0
    surface_source: int=0
    backbuffer_width: int=0
    backbuffer_height: int=0
    present_interval: int=0
    msaa_samples: int=0
    aspect_source: int=0
    aspect_flags: int=0
    fps_source: int=0
    fps_milli: int=0
    fps_window_ms: int=0
    swap_source: int=0
    swap_rate_milli: int=0
    swap_window_ms: int=0
    monitor_source: int=0
    monitor_width: int=0
    monitor_height: int=0
    monitor_millihz: int=0

def validate(v):
    if not isinstance(v,VideoSnapshot) or any(
        type(getattr(v,k)) is not int or not 0<=getattr(v,k)<=0xffffffff for k in FIELDS):
        return False
    if not v.epoch or v.valid & ~ALL:
        return False
    if v.valid & OUTPUT:
        if (v.output_source!=1 or not 1<=v.output_width<=4096 or
            not 1<=v.output_height<=4096 or
            not 1<=v.output_millihz<=240000 or v.output_scan not in (1,2)):
            return False
    elif any((v.output_source,v.output_width,v.output_height,v.output_millihz,v.output_scan)):
        return False
    if v.valid & BACKBUFFER:
        if (v.surface_source!=1 or not 1<=v.backbuffer_width<=4096 or
            not 1<=v.backbuffer_height<=4096):
            return False
    elif any((v.surface_source,v.backbuffer_width,v.backbuffer_height)):
        return False
    if v.valid & PACING:
        if not(v.valid & BACKBUFFER) or v.present_interval>4:return False
    elif v.present_interval:return False
    if v.valid & AA:
        if not(v.valid & BACKBUFFER) or v.msaa_samples not in (0,2,4):return False
    elif v.msaa_samples:return False
    if v.valid & ASPECT:
        if v.aspect_source not in (1,2) or v.aspect_flags & ~3:return False
    elif v.aspect_source or v.aspect_flags:return False
    if v.valid & FPS:
        if v.fps_source!=1 or not 1<=v.fps_milli<=480000 or not 100<=v.fps_window_ms<=2000:
            return False
    elif any((v.fps_source,v.fps_milli,v.fps_window_ms)):
        return False
    if v.valid & SWAP:
        if v.swap_source!=1 or not 0<=v.swap_rate_milli<=480000 or not 100<=v.swap_window_ms<=2000:
            return False
    elif any((v.swap_source,v.swap_rate_milli,v.swap_window_ms)):
        return False
    if v.valid & MONITOR:
        if (v.monitor_source!=2 or not 1<=v.monitor_width<=16384 or
            not 1<=v.monitor_height<=16384 or not 1<=v.monitor_millihz<=360000):
            return False
    elif any((v.monitor_source,v.monitor_width,v.monitor_height,v.monitor_millihz)):
        return False
    return True

def decode(wire: bytes) -> VideoSnapshot:
    if not isinstance(wire,(bytes,bytearray,memoryview)) or len(wire)!=LENGTH:
        raise ValueError("Invalid video snapshot size")
    if HEADER.unpack_from(wire)!=(MAGIC,1,0,LENGTH,0) or wire[108:]!=bytes(4):
        raise ValueError("Invalid video snapshot header or reserved values")
    v=VideoSnapshot(*VALUES.unpack_from(wire,8))
    if not validate(v):
        raise ValueError("Video snapshot fields/provenance unavailable or invalid")
    return v

def encode(v: VideoSnapshot) -> bytes:
    """Host test/fixture use; cannot qualify real telemetry provenance."""
    if not validate(v):
        raise ValueError("Invalid video snapshot")
    return HEADER.pack(MAGIC,1,0,LENGTH,0)+VALUES.pack(*(getattr(v,k) for k in FIELDS))+bytes(4)

def display(v:VideoSnapshot) -> dict[str,str]:
    """UI labels never collapse unknown AA/aspect/monitor into false/off."""
    if not validate(v):raise ValueError("Invalid video snapshot")
    text=lambda n:f"{n/1000:.2f}"
    result={
        "render":f"{v.backbuffer_width} × {v.backbuffer_height}" if v.valid & BACKBUFFER else "Unavailable",
        "output":(f"{v.output_width} × {v.output_height} @ {text(v.output_millihz)} Hz "
                  f"({'progressive' if v.output_scan==1 else 'interlaced'})") if v.valid & OUTPUT else "Unavailable",
        "fps":text(v.fps_milli)+" FPS (verified frame source)" if v.valid & FPS else "FPS unavailable",
        "swap":text(v.swap_rate_milli)+" Swap/s (diagnostic)" if v.valid & SWAP else "Swap/s unavailable",
        "aa":("Off" if v.msaa_samples==0 else f"{v.msaa_samples}× MSAA") if v.valid & AA else "Unknown",
        "interval":str(v.present_interval) if v.valid & PACING else "Unknown",
        "anamorphic":("Requested" if v.aspect_flags&2 else "Not requested") if v.valid & ASPECT else "Unknown",
        "wide":("16:9 requested" if v.aspect_flags&1 else "4:3 requested") if v.valid & ASPECT else "Unknown",
        "monitor":(f"{v.monitor_width} × {v.monitor_height} @ {text(v.monitor_millihz)} Hz "
                   "(external observer)") if v.valid & MONITOR else "Unknown (not reported by console)",
        "screenshot":"Unavailable (not captured)",
    }
    return result
