from dataclasses import replace
import pytest
from xbetune import companion_video_snapshot as V

def sample():
    return V.VideoSnapshot(
        epoch=7,sample_ms=1200,
        valid=V.OUTPUT|V.BACKBUFFER|V.AA|V.ASPECT|V.SWAP|V.PACING,
        output_source=1,output_width=720,output_height=480,
        output_millihz=59940,output_scan=1,
        surface_source=1,backbuffer_width=640,backbuffer_height=480,
        present_interval=1,msaa_samples=0,aspect_source=1,aspect_flags=3,
        swap_source=1,swap_rate_milli=59000,swap_window_ms=1000)

def test_native_video_contract_wire_and_provenance():
    s=sample()
    b=V.encode(s)
    assert len(b)==112 and b[:8]==b"XBV1\x01\x00\x70\x00"
    assert V.decode(b)==s
    assert b[8:12]==b"\x07\x00\x00\x00"
    values=V.display(s)
    assert "640 × 480"==values["render"]
    assert "720 × 480" in values["output"]
    assert values["fps"]=="FPS unavailable"
    assert values["swap"]=="59.00 Swap/s (diagnostic)"
    assert values["aa"]=="Off" and values["anamorphic"]=="Requested"
    assert values["monitor"].startswith("Unknown")
    assert values["screenshot"].startswith("Unavailable")

def test_unknown_distinct_from_disabled_and_monitor_is_external_only():
    s=replace(sample(),valid=V.OUTPUT|V.BACKBUFFER|V.SWAP,
              aspect_source=0,aspect_flags=0,present_interval=0,
              msaa_samples=0)
    assert V.display(s)["aa"]=="Unknown"
    assert V.display(s)["anamorphic"]=="Unknown"
    s=replace(s,valid=s.valid|V.MONITOR)
    assert not V.validate(s)
    s=replace(s,monitor_source=2,monitor_width=1920,
              monitor_height=1080,monitor_millihz=60000)
    assert V.validate(s)
    assert "external observer" in V.display(s)["monitor"]
    assert not V.validate(replace(s,monitor_source=1))

def test_swap_cannot_be_passed_off_as_fps():
    s=sample()
    for broken in (replace(s,valid=s.valid|V.FPS),
                   replace(s,valid=s.valid|V.FPS,fps_source=2,
                           fps_milli=60000,fps_window_ms=1000),
                   replace(s,valid=s.valid|V.FPS,fps_source=1,
                           fps_milli=60000,fps_window_ms=50)):
        assert not V.validate(broken)
    real=replace(s,valid=s.valid|V.FPS,fps_source=1,
                 fps_milli=30000,fps_window_ms=1000)
    assert V.display(real)["fps"]=="30.00 FPS (verified frame source)"
    assert V.display(real)["swap"]=="59.00 Swap/s (diagnostic)"

def test_reject_noncanonical_wire_bad_group_and_invalid_dimensions():
    original=V.encode(sample())
    for n in range(112):
        with pytest.raises(ValueError):
            V.decode(original[:n])
    for idx in (0,4,5,6,7,108,111):
        b=bytearray(original);b[idx]^=1
        with pytest.raises(ValueError):
            V.decode(b)
    for kw in (dict(epoch=0),dict(output_width=0),
               dict(output_width=8192),dict(output_scan=0),
               dict(aa_source=1),dict(valid=256)):
        if "aa_source" in kw:
            with pytest.raises(TypeError):
                replace(sample(),**kw)
        else:
            assert not V.validate(replace(sample(),**kw))
    with pytest.raises(ValueError):
        V.decode(None)
    with pytest.raises(ValueError):
        V.display(V.VideoSnapshot())
