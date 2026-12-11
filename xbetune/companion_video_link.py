"""XVD1: boot-bound HMAC application video snapshots for authored research.

Mirrors Companion native xbt_video_link.c and xbt_video_snapshot.c exactly.
No screen pixels, GPU reads or remote control. All fields represent
authenticated PRODUCER DECLARATIONS, not independent retail measurements.
The guest is forbidden from declaring external monitor dimensions/aspect.
"""
from __future__ import annotations

from dataclasses import dataclass
import hmac
import struct
import time

from .overlay_companion import CompanionError

DOMAIN = b"XBETune Companion XVD1 video snapshot v1"
HEADER = struct.Struct("<4sHHIQIII")
SNAPSHOT = struct.Struct("<4sHH26I")
BODY_BYTES = HEADER.size + SNAPSHOT.size
WIRE_BYTES = BODY_BYTES + 32
assert HEADER.size == 32 and SNAPSHOT.size == 112 and BODY_BYTES == 144 and WIRE_BYTES == 176

OUTPUT, BACKBUFFER, PACING, AA, ASPECT, FPS, SWAP, MONITOR = (
    1, 2, 4, 8, 16, 32, 64, 128
)
RUNTIME, EXTERNAL = 1, 2
RATE_FRESH_SECONDS = 1.5
SETUP_FRESH_SECONDS = 5.0

FIELDS = (
    "title_epoch", "sample_ms", "valid",
    "output_source", "output_width", "output_height", "output_millihz", "output_scan",
    "surface_source", "backbuffer_width", "backbuffer_height",
    "present_interval", "msaa_samples", "aspect_source", "aspect_flags",
    "fps_source", "fps_milli", "fps_window_ms",
    "swap_source", "swap_rate_milli", "swap_window_ms",
    "monitor_source", "monitor_width", "monitor_height", "monitor_millihz"
)


def _require(ok, why):
    if not ok:
        raise CompanionError(why)


@dataclass(frozen=True)
class VideoRecord:
    sequence: int
    values: dict


def _validate_fields(fields, *, guest=True):
    """Mirror native xbt_video_snapshot.checked() and the guest-only rules."""
    v = dict(zip(FIELDS, fields))
    flags = v["valid"]
    _require(v["title_epoch"] != 0 and flags <= 255,
             "Invalid XBV1 title epoch or validity flags")
    _require((flags & OUTPUT and
             v["output_source"] == RUNTIME and
             1 <= v["output_width"] <= 4096 and
             1 <= v["output_height"] <= 4096 and
             1 <= v["output_millihz"] <= 240000 and
             v["output_scan"] in (1,2)) or
             (not flags & OUTPUT and
              not any(v[k] for k in ("output_source","output_width","output_height","output_millihz","output_scan"))),
             "Invalid scanout provenance or setup")
    _require((flags & BACKBUFFER and
             v["surface_source"] == RUNTIME and
             1 <= v["backbuffer_width"] <= 4096 and
             1 <= v["backbuffer_height"] <= 4096) or
             (not flags & BACKBUFFER and
              not any(v[k] for k in ("surface_source","backbuffer_width","backbuffer_height"))),
             "Invalid internal rendering dimensions")
    _require((flags & PACING and flags & BACKBUFFER and
              v["present_interval"] <= 4) or
             (not flags & PACING and v["present_interval"] == 0),
             "Invalid presentation-interval provenance")
    _require((flags & AA and flags & BACKBUFFER and
              v["msaa_samples"] in (0,2,4)) or
             (not flags & AA and v["msaa_samples"] == 0),
             "Invalid anti-aliasing provenance")
    _require((flags & ASPECT and v["aspect_source"] in (RUNTIME,EXTERNAL) and
              v["aspect_flags"] <= 3) or
             (not flags & ASPECT and
              v["aspect_source"] == 0 and v["aspect_flags"] == 0),
             "Invalid aspect provenance")
    _require((flags & FPS and v["fps_source"] == RUNTIME and
              1 <= v["fps_milli"] <= 480000 and
              100 <= v["fps_window_ms"] <= 2000) or
             (not flags & FPS and
              not any(v[k] for k in ("fps_source","fps_milli","fps_window_ms"))),
             "Invalid game-frame-rate measurement")
    _require((flags & SWAP and v["swap_source"] == RUNTIME and
              0 <= v["swap_rate_milli"] <= 480000 and
              100 <= v["swap_window_ms"] <= 2000) or
             (not flags & SWAP and
              not any(v[k] for k in ("swap_source","swap_rate_milli","swap_window_ms"))),
             "Invalid Swap-rate provenance")
    _require((flags & MONITOR and v["monitor_source"] == EXTERNAL and
              1 <= v["monitor_width"] <= 16384 and
              1 <= v["monitor_height"] <= 16384 and
              1 <= v["monitor_millihz"] <= 360000) or
             (not flags & MONITOR and
              not any(v[k] for k in ("monitor_source","monitor_width",
                                     "monitor_height","monitor_millihz"))),
             "Invalid external-display provenance")
    if guest:
        _require(not flags & MONITOR, "Guest cannot assert external-monitor data")
        _require(not flags & ASPECT or v["aspect_source"] == RUNTIME,
                 "Guest cannot assert external aspect")
    return v


def encode_video(key, session, epoch, sequence, values):
    """Author-only fixture encoder, NOT a retail video observer."""
    _require(type(key) is bytes and len(key)==32 and any(key),
             "Invalid XVD1 authentication key")
    _require(type(session) is int and 1<=session<=0xFFFFFFFFFFFFFFFF,
             "Invalid XVD1 session")
    _require(type(sequence) is int and 1<=sequence<=0xFFFFFFFF,
             "Invalid XVD1 sequence")
    _require(isinstance(values, dict) and set(values) <= set(FIELDS)
             and all(type(x) is int and 0<=x<=0xFFFFFFFF for x in values.values()),
             "Invalid authored XBV1 fields")
    fields = [values.get(k, 0) for k in FIELDS]
    _require(fields[0] == epoch, "XVD1 epoch differs from boot prelude")
    _validate_fields(fields)
    payload = SNAPSHOT.pack(b"XBV1",1,112,*fields,0)
    header = HEADER.pack(b"XVD1",1,1,BODY_BYTES,session,sequence,0,0)
    body = header+payload
    return body+hmac.digest(key,DOMAIN+body,"sha256")


def open_video(key, packet, *, session, epoch):
    _require(type(key) is bytes and len(key)==32 and any(key),
             "Invalid XVD1 session key")
    _require(type(packet) is bytes and len(packet)==WIRE_BYTES,
             "Incorrect XVD1 frame length")
    body, tag = packet[:-32], packet[-32:]
    _require(hmac.compare_digest(tag,hmac.digest(key,DOMAIN+body,"sha256")),
             "XVD1 authentication failed")
    magic, version, kind, length, sid, seq, reserved_a, reserved_b = HEADER.unpack(body[:32])
    _require(magic==b"XVD1" and version==1 and kind==1
             and length==BODY_BYTES and sid==session and seq!=0
             and reserved_a==reserved_b==0, "Invalid XVD1 header or session")
    snap=SNAPSHOT.unpack(body[32:])
    _require(snap[:3] == (b"XBV1",1,112) and snap[-1]==0,
             "Invalid XBV1 nested video snapshot")
    v=_validate_fields(snap[3:-1])
    _require(v["title_epoch"]==epoch, "Video snapshot belongs to another boot epoch")
    return VideoRecord(seq,v)


def present_video(record, age_seconds):
    """Only producer-claimed, provenance-scoped data, never game compatibility."""
    if not isinstance(record,VideoRecord) or not 0<=age_seconds<SETUP_FRESH_SECONDS:
        return None
    v=record.values
    flags=v["valid"]
    rates_fresh=age_seconds<RATE_FRESH_SECONDS
    return {
        "schema":"xbetune-companion-xvd1-video-v1",
        "source":"authenticated_guest_claim_not_independently_verified",
        "age_seconds":round(age_seconds,3),
        "title_epoch":v["title_epoch"],
        "sequence":record.sequence,
        "internal_backbuffer":(
            {"width":v["backbuffer_width"],"height":v["backbuffer_height"]}
            if flags & BACKBUFFER else None),
        "console_scanout":(
            {"width":v["output_width"],"height":v["output_height"],
             "refresh_hz":v["output_millihz"]/1000,
             "interlaced":v["output_scan"]==2}
            if flags & OUTPUT else None),
        "present_interval":v["present_interval"] if flags & PACING else None,
        "anti_aliasing_samples":v["msaa_samples"] if flags & AA else None,
        "aspect":(
            {"wide_requested":bool(v["aspect_flags"]&1),
             "anamorphic_requested":bool(v["aspect_flags"]&2)}
            if flags & ASPECT else None),
        "reported_game_frame_fps":(
            v["fps_milli"]/1000 if rates_fresh and flags & FPS else None),
        "reported_swap_calls_per_second":(
            v["swap_rate_milli"]/1000 if rates_fresh and flags & SWAP else None),
        "reported_game_frame_window_ms":(
            v["fps_window_ms"] if rates_fresh and flags & FPS else None),
        "reported_swap_window_ms":(
            v["swap_window_ms"] if rates_fresh and flags & SWAP else None),
        # An Xbox guest does not know an external TV, scaler or HDMI
        # converter's final physical mode/aspect.
        "external_monitor":None,
        "external_monitor_verified":False,
        "independent_actual_gameplay_fps_verified":False,
        "rendering_improvement_verified":False,
        "memory_optimization_authorised":False,
        "automatic_patch_authorised":False,
    }


class VideoLatch:
    """Boot-scoped sequence/freshness gate. Fatal invalid frames close it."""
    def __init__(self,clock=None):
        self.clock=clock if clock is not None else time.monotonic
        self.record=None
        self.received=None
        self.active=True

    def accept(self, record):
        _require(self.active and isinstance(record,VideoRecord),
                 "XVD1 video link is not active")
        _require(self.record is None or record.sequence>self.record.sequence,
                 "Repeated, stale or wrapped XVD1 video sequence")
        now=self.clock()
        if self.received is not None:
            _require(now>=self.received, "Host monotonic video time reversed")
        self.record=record;self.received=now

    def snapshot(self):
        if not self.active or self.received is None:
            return None
        age=self.clock()-self.received
        return present_video(self.record,age)

    def close(self):
        self.active=False;self.record=None;self.received=None
