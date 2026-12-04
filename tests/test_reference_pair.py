import struct
import pytest
from tests.synth import build
from xbetune.xbe import Xbe
from xbetune.reference_pair import study_pair
from xbetune.reference_patch import ReferencePatchError

def test_pair_reports_only_changed_bytes_and_table():
    raw=bytearray(build())
    rec=struct.pack("<IHH4B",0x1234,640,480,1,7,7,0)
    raw[0x3100:0x310c]=rec
    new=bytearray(raw)
    new[0x3100:0x310c]=struct.pack("<IHH4B",0x1234,1280,720,2,10,11,0)
    new[0x1100]^=1
    a,b=Xbe(raw),Xbe(new)
    r=study_pair(a,b,mode_table=(a.off_to_va(0x3100),1))
    assert r["changed_bytes"]==sum(x!=y for x,y in zip(raw,new))
    assert r["reviewed_mode_table"]["dimension_transitions"]==[{"before":[640,480],"after":[1280,720],"count":1}]
    assert r["reviewed_mode_table"]["control_fields_changed_records"]==1
    assert not r["verified_in_game"] and not r["automatic_promotion_allowed"]
    assert bytes(a.data)==raw and bytes(b.data)==new
    with pytest.raises(ReferencePatchError):study_pair(a,a)
    with pytest.raises(ReferencePatchError):study_pair(a,b,mode_table=(0xffffffff,1))
