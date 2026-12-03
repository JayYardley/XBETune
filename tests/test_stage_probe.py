from io import BytesIO
from types import SimpleNamespace
import pytest
from xbetune.xbdm_reader import Monitor,DebugError
from xbetune import stage_probe,reports

def test_bounded_probe_read():
    m=Monitor("127.0.0.1");sent=[];m.sock=SimpleNamespace(sendall=sent.append)
    regions=[(0x10000,0x1000,4)]
    with pytest.raises(DebugError):m.read_probe_bytes(0x20000,4,regions)
    assert not sent
    m.stream=BytesIO(b"202- follows\r\n01000000\r\n.\r\n")
    assert m.read_probe_bytes(0x10100,4,regions)==b"\x01\x00\x00\x00"
    assert sent==[b"getmem addr=0x00010100 length=0x00000004\r\n"]
    m.stream=BytesIO(b"202- follows\r\n????????\r\n.\r\n")
    with pytest.raises(DebugError):m.read_probe_bytes(0x10100,4,regions)
    m.stream=BytesIO(b"202- follows\r\n01\r\n.\r\n")
    with pytest.raises(DebugError):m.read_probe_bytes(0x10100,4,regions)

def test_return_probe_structure():
    import struct
    cave,target,storage=0x20000,0x30000,0x40000
    b=stage_probe.return_blob(cave,target,storage)
    assert b[:9]==b"\x9c\xf0\xff\x05"+struct.pack("<I",storage)+b"\x9d"
    assert b[9:14]==b"\xff\x74\x24\x04\xe8"
    assert cave+18+struct.unpack_from("<i",b,14)[0]==target
    assert b.endswith(b"\x9d\xc2\x04\x00")

def test_report_sample_hash_and_privacy():
    r={"patched_sha256":"a"*64}
    s={"schema":"xbetune-stage-sample-v1","patched_sha256":"b"*64,"mode":"return","entered":4,"returned":3,"last_hresult":0x80004005,"ip":"192.168.1.2"}
    assert not reports.add_probe_sample(r,s)
    s["patched_sha256"]="a"*64
    assert reports.add_probe_sample(r,s)
    assert r["stage_probe"]=={"mode":"return","entered":4,"returned":3,"last_hresult":0x80004005}
