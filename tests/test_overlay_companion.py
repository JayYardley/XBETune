import io
import struct

import pytest

from xbetune import overlay_companion as c


def wire(seq=0, title=0x12345678, flags=15, clock=0, total=16384,
         free=1000, low=900, image=200, pool=20, stack=10, cache=5,
         frame=33333, kernel=5838, reserved=4096):
    # Independent wire fixture; explicit LE header and field order.
    return b"XBT1" + struct.pack("<HH14I", 1, 64, seq, title, flags,
        clock, total, free, low, image, pool, stack, cache, frame, kernel, reserved)


def report(*records, **kwargs):
    return c.summarize(io.BytesIO(b"".join(records)), **kwargs)


def test_record_layout_and_units():
    s = c.decode(wire())
    assert (s.title_id, s.physical_pages, s.frame_us, s.kernel_build) == (
        0x12345678, 16384, 33333, 5838)
    r = report(wire(), wire(seq=2, clock=50, free=800, low=700, frame=16667),
               expected_title_id=0x12345678)
    assert r["memory"]["physical_bytes"] == 64 * 1024**2
    assert r["memory"]["lowest_sampled_free_bytes"] == 800 * 4096
    assert r["memory"]["lowest_reported_free_bytes"] == 700 * 4096
    assert r["frame"]["mean_sampled_frame_us"] == 25000
    assert r["missing_sequence_records"] == 1
    assert r["title_id_matched"]
    for flag in ("candidate_identity_verified", "live_connection_verified",
                 "memory_reclamation_authorized", "native_720p_verified",
                 "timing_compatibility_verified"):
        assert not r[flag]


def test_absence_not_zero():
    r = report(wire(flags=0, total=0, free=0, low=0, image=0,
                    pool=0, stack=0, cache=0, frame=0, kernel=0))
    assert r["memory"]["physical_bytes"] is None
    assert r["frame"]["mean_sampled_frame_us"] is None
    assert r["kernel_build"] is None
    assert not r["title_id_matched"]


def test_measured_zero_free_memory_is_not_absent():
    r = report(wire(free=0, low=0))
    assert r["memory"]["last_free_bytes"] == 0


@pytest.mark.parametrize("raw", [
    b"", wire()[:-1], wire()+b"x", b"BAD!"+wire()[4:],
    wire()[:4]+b"\x02"+wire()[5:], wire(flags=32), wire(total=0),
    wire(free=16385), wire(low=1001), wire(image=16385),
    wire(flags=14), wire(flags=13, clock=1), wire(flags=11),
    wire(flags=7), wire(frame=0), wire(kernel=0),
])
def test_bad_record(raw):
    with pytest.raises(c.CompanionError):
        c.decode(raw)


def test_wrap_and_gap():
    r = report(wire(seq=0xfffffffe, clock=0xfffffff0),
               wire(seq=1, clock=25))
    assert r["missing_sequence_records"] == 2
    assert r["last_sequence"] == 1


@pytest.mark.parametrize("records", [
    (wire(), wire()), (wire(seq=2), wire(seq=1)),
    (wire(), wire(seq=1, title=2)),
    (wire(), wire(seq=1, total=32768)),
    (wire(), wire(seq=1, kernel=5713)),
    (wire(clock=50), wire(seq=1, clock=49)),
    (wire(), b"XBT1"), (),
])
def test_invalid_capture(records):
    with pytest.raises(c.CompanionError):
        report(*records)


def test_reject_expected_title_mismatch():
    with pytest.raises(c.CompanionError):
        report(wire(), expected_title_id=1)


def test_minimum_regression_is_visible():
    r = report(wire(), wire(seq=1, low=950))
    assert r["memory"]["minimum_counter_regressed"]
    assert not r["memory_reclamation_authorized"]


def test_bounded_import(monkeypatch):
    monkeypatch.setattr(c, "MAX_RECORDS", 1)
    with pytest.raises(c.CompanionError, match="limit"):
        report(wire(), wire(seq=1))


def test_cli(tmp_path, capsys):
    path = tmp_path / "capture.xbt"
    path.write_bytes(wire())
    c.main([str(path), "--title-id", "0x12345678"])
    import json
    assert json.loads(capsys.readouterr().out)["record_count"] == 1
    path.write_bytes(b"bad")
    with pytest.raises(SystemExit) as e:
        c.main([str(path)])
    assert e.value.code == 2
