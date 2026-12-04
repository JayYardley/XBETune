import pytest
from xbetune.reference_ips import reconstruct,study_ips
from xbetune.reference_patch import ReferencePatchError
from xbetune.xbe import Xbe
from tests.synth import build

def record(off,data):return off.to_bytes(3,"big")+len(data).to_bytes(2,"big")+data
def test_literal_rle_and_unchanged_bytes():
    source=b"abcdef"
    patch=b"PATCH"+record(0,b"aZ")+b"\x00\x00\x03\x00\x00\x00\x02XEOF"
    new,meta=reconstruct(source,patch)
    assert new==b"aZcXXf"
    assert meta["record_count"]==2 and meta["rle_records"]==1
    assert meta["record_bytes"]==4 and meta["actual_changed_bytes"]==3
    assert not meta["source_match_authenticated"]

@pytest.mark.parametrize("patch",[
    b"PATCH"+record(6,b"x")+b"EOF",
    b"PATCH"+record(0,b"ab")+record(1,b"c")+b"EOF",
    b"PATCH\x00\x00\x01\x00\x02a",
    b"PATCH\x00\x00\x01\x00\x00\x00\x00xEOF",
    b"PATCH"+record(0,b"x")+b"EOF\x00\x00\x02",
    b"PATCH"+record(0,b"x")+b"EOFtrailing",
    b"PATCHxxx",
])
def test_malformed_or_resize_or_overlap_refused(patch):
    with pytest.raises(ReferencePatchError):reconstruct(b"abcdef",patch)

def test_xbe_reference_no_promotion():
    x=Xbe(build());original=bytes(x.data)
    patch=b"PATCH"+record(0x1100,bytes([original[0x1100]^1]))+b"EOF"
    report=study_ips(x,patch)
    assert report["changed_bytes"]==1 and report["reference_patch"]["record_count"]==1
    assert not report["verified_in_game"] and not report["automatic_promotion_allowed"]
    assert bytes(x.data)==original
