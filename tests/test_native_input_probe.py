import struct
import pytest
from xbetune.native_input_probe import FIELDS,SIZE,decode,blob
from xbetune.xbdm_reader import DebugError
def test_input_counter_schema():
    raw=struct.pack("<10I",10,9,1,2,3,1,0,0,0,0)
    v=decode(raw)
    assert len(raw)==SIZE and v["forward_polls"]==3
    assert v["gameplay_verified"] is False
def test_invalid_input_counter_rejected():
    with pytest.raises(DebugError):decode(struct.pack("<10I",1,2,0,0,0,0,0,0,0,0))
def test_wrapper_call_and_return():
    data=blob(0x10000,0x12000,0x30000)
    assert data[:8]==b"\xff\x74\x24\x08"*2
    assert 0x10000+13+struct.unpack_from("<i",data,9)[0]==0x12000
    assert data.endswith(b"\x61\x9d\xc2\x08\x00")

def test_poll_only_does_not_read_device_buffer():
    data=blob(0x10000,0x12000,0x30000,poll_only=True)
    assert b"\x8b\x54\x24\x2c" not in data
    assert data.endswith(b"\x61\x9d\xc2\x08\x00")
    v=decode(struct.pack("<10I",10,9,*([0]*8)),poll_only=True)
    assert v["poll_only"] and not v["standard_layout_assumed"]
    with pytest.raises(DebugError):decode(struct.pack("<10I",10,9,1,*([0]*7)),poll_only=True)
