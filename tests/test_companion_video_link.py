"""XVD1 native wire parity, guest-only provenance and stale-field boundaries."""
import hashlib
import hmac
import struct

import pytest

from xbetune.companion_video_link import (
    SNAPSHOT, HEADER, WIRE_BYTES, BODY_BYTES, DOMAIN, OUTPUT,
    BACKBUFFER, PACING, AA, ASPECT, FPS, SWAP, MONITOR,
    VideoLatch, encode_video, open_video, present_video,
)
from xbetune.companion_boot_identity import (
    BoundTelemetrySession, PreparedTarget, seal_claim
)
from xbetune.overlay_companion import CompanionError

KEY=bytes(range(1,33))
SESSION=0x1122334455667788
TITLE=0x4B550001
NONCE=bytes(range(0xA0,0xB0))
XBE="ab"*32
INI="cd"*32
REL="Levels/Game.xbe"


class FakeTime:
    def __init__(self):self.now=0.
    def __call__(self):return self.now


def boot_bound(clock=None):
    bound=BoundTelemetrySession(
        KEY,SESSION,[PreparedTarget(REL,TITLE,XBE,INI)],clock=clock)
    claim=seal_claim(KEY,SESSION,TITLE,7,NONCE,XBE,REL,INI)
    bound.accept_identity(claim)
    return bound


def video(*,epoch=7,seq=1,values=None,session=SESSION):
    fields = {
        "title_epoch":epoch, "sample_ms":500,
        "valid":BACKBUFFER|AA|SWAP,
        "surface_source":1,"backbuffer_width":640,"backbuffer_height":480,
        "msaa_samples":0,
        "swap_source":1,"swap_rate_milli":60000,"swap_window_ms":500,
    }
    if values:fields.update(values)
    return encode_video(KEY,session,epoch,seq,fields)


def test_independent_native_xvd1_struct_and_hmac_vector():
    raw=video()
    assert len(raw)==WIRE_BYTES==176
    assert HEADER.size==32 and SNAPSHOT.size==112 and BODY_BYTES==144
    native_fields=[7,500,BACKBUFFER|AA|SWAP,0,0,0,0,0,
                   1,640,480,0,0,0,0,0,0,0,1,60000,500,0,0,0,0]
    expected_body=struct.pack("<4sHHIQIII",b"XVD1",1,1,144,SESSION,1,0,0)
    expected_body+=struct.pack("<4sHH26I",b"XBV1",1,112,*native_fields,0)
    assert raw[:144]==expected_body
    assert raw[144:]==hmac.digest(KEY,DOMAIN+expected_body,"sha256")
    got=open_video(KEY,raw,session=SESSION,epoch=7)
    assert got.sequence==1
    assert got.values["msaa_samples"]==0
    assert got.values["swap_rate_milli"]==60000
    assert not got.values["fps_milli"]
    summary=present_video(got,0.1)
    assert summary["anti_aliasing_samples"]==0
    assert summary["reported_game_frame_fps"] is None
    assert summary["reported_swap_calls_per_second"]==60.0
    assert summary["console_scanout"] is None
    assert summary["external_monitor"] is None
    assert not summary["independent_actual_gameplay_fps_verified"]


def test_video_rejects_every_changed_wire_byte_and_wrong_session_epoch():
    packet=video()
    for i in range(len(packet)):
        altered=bytearray(packet);altered[i]^=1
        with pytest.raises(CompanionError):
            open_video(KEY,bytes(altered),session=SESSION,epoch=7)
    for trial in (packet[:175],packet+b"\x00",b"XBC1"+packet[4:]):
        with pytest.raises(CompanionError):
            open_video(KEY,trial,session=SESSION,epoch=7)
    with pytest.raises(CompanionError):
        open_video(KEY,packet,session=SESSION+1,epoch=7)
    with pytest.raises(CompanionError):
        open_video(KEY,packet,session=SESSION,epoch=8)
    with pytest.raises(CompanionError):
        open_video(b"\x88"*32,packet,session=SESSION,epoch=7)


def resigned(raw):
    body=bytes(raw)
    return body+hmac.digest(KEY,DOMAIN+body,"sha256")


@pytest.mark.parametrize("offset,value", [
    (0,ord("Q")),(4,2),(6,2),(8,0),(12,0),(20,0),(24,1),(28,1),
    (32,ord("Z")),(36,2),(38,111),(140,1),
])
def test_still_rejects_semantically_invalid_mac_authenticated_packet(offset,value):
    b=bytearray(video()[:144]);b[offset]=value
    with pytest.raises(CompanionError):
        open_video(KEY,resigned(b),session=SESSION,epoch=7)


@pytest.mark.parametrize("values",[
    {"valid":FPS,"fps_source":1,"fps_milli":60000,"fps_window_ms":500},
    {"valid":AA,"msaa_samples":0},
    {"valid":PACING,"present_interval":1},
    {"valid":BACKBUFFER,"surface_source":2,"backbuffer_width":640,"backbuffer_height":480},
    {"valid":BACKBUFFER|AA,"surface_source":1,"backbuffer_width":640,
     "backbuffer_height":480,"msaa_samples":8},
    {"valid":BACKBUFFER,"surface_source":1,"backbuffer_width":5000,
     "backbuffer_height":480},
    {"valid":OUTPUT,"output_source":1,"output_width":720,"output_height":480,
     "output_millihz":59940,"output_scan":3},
    {"valid":ASPECT,"aspect_source":2,"aspect_flags":1},
    {"valid":MONITOR,"monitor_source":2,"monitor_width":1920,
     "monitor_height":1080,"monitor_millihz":60000},
])
def test_authored_encoder_refuses_unsourced_or_guest_forbidden_facts(values):
    with pytest.raises(CompanionError):
        video(values=values)


def test_provenance_grouping_and_scanout_differ_from_render():
    fields={
        "title_epoch":7,"valid":OUTPUT|BACKBUFFER|PACING|AA|ASPECT|SWAP,
        "output_source":1,"output_width":720,"output_height":480,
        "output_millihz":59940,"output_scan":1,
        "surface_source":1,"backbuffer_width":640,"backbuffer_height":480,
        "present_interval":1,"msaa_samples":4,
        "aspect_source":1,"aspect_flags":3,
        "swap_source":1,"swap_rate_milli":59400,"swap_window_ms":500,
    }
    result=present_video(open_video(KEY,video(values=fields),session=SESSION,epoch=7),0)
    assert result["console_scanout"]=={
        "width":720,"height":480,"refresh_hz":59.94,"interlaced":False}
    assert result["internal_backbuffer"]=={"width":640,"height":480}
    assert result["aspect"]=={"wide_requested":True,"anamorphic_requested":True}
    assert result["anti_aliasing_samples"]==4
    assert result["present_interval"]==1
    assert result["reported_game_frame_fps"] is None
    assert result["reported_swap_calls_per_second"]==59.4
    assert result["external_monitor_verified"] is False
    assert not result["automatic_patch_authorised"]


def test_claimed_fps_distinct_from_swap_and_aa_unknown_distinct_from_off():
    fps_video = {
        "valid":BACKBUFFER|FPS|SWAP,
        "msaa_samples":0,
        "fps_source":1,"fps_milli":59000,"fps_window_ms":500,
    }
    report=present_video(
        open_video(KEY,video(values=fps_video),session=SESSION,epoch=7),0)
    assert report["reported_game_frame_fps"]==59
    assert report["reported_swap_calls_per_second"]==60
    assert report["anti_aliasing_samples"] is None
    assert report["independent_actual_gameplay_fps_verified"] is False
    assert report["external_monitor"] is None
    assert not report["memory_optimization_authorised"]


def test_rate_fields_expire_earlier_than_scanout_and_independent_of_guest_clock():
    t=FakeTime()
    b=boot_bound(clock=t)
    live=b.accept_video(video())
    assert live["video"]["reported_swap_calls_per_second"]==60
    assert live["video"]["internal_backbuffer"]["width"]==640
    t.now=1.499
    assert b.snapshot()["video"]["reported_swap_calls_per_second"]==60
    t.now=1.501
    assert b.snapshot()["video"]["reported_swap_calls_per_second"] is None
    assert b.snapshot()["video"]["internal_backbuffer"]["width"]==640
    t.now=4.999
    assert b.snapshot()["video"] is not None
    t.now=5
    assert b.snapshot()["video"] is None
    assert b.snapshot()["automatic_patch_authorised"] is False


def test_replay_wrong_epoch_and_wrong_session_fatally_clear_video():
    t=FakeTime()
    b=boot_bound(clock=t)
    b.accept_video(video(seq=1))
    b.accept_video(video(seq=2))
    assert b.snapshot()["video"]["sequence"]==2
    with pytest.raises(CompanionError,match="stale|Repeated"):
        b.accept_video(video(seq=2))
    assert b.state=="failed"
    assert b.snapshot()["video"] is None
    assert not b.snapshot()["fresh_authenticated_telemetry"]
    b2=boot_bound()
    with pytest.raises(CompanionError):
        b2.accept_video(video(epoch=8))
    assert b2.state=="failed"
    b3=boot_bound()
    with pytest.raises(CompanionError):
        b3.accept_video(video(session=SESSION+1))
    assert b3.state=="failed"


def test_video_never_opens_unbound_or_after_new_title_epoch():
    b=BoundTelemetrySession(KEY,SESSION,[PreparedTarget(REL,TITLE,XBE,INI)])
    with pytest.raises(CompanionError,match="before video"):
        b.accept_video(video())
    assert b.state=="failed"
    b=boot_bound()
    b.accept_video(video())
    b.close("stale")
    assert b.snapshot()["video"] is None
    with pytest.raises(CompanionError):
        b.accept_video(video(seq=3))
    assert b.state=="failed"
