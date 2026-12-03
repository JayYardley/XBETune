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


def test_capture_checks_remote_hook_and_records_status(tmp_path):
    from tests.test_engine_experiments import fixture
    from tests.synth import DATA
    from xbetune.runtime_graphics import checked_session
    import json,struct
    x,analysis,call,cave=fixture("CreateDevice")
    storage=DATA+0xf00;off=x.va_to_off(storage);x.data[off:off+12]=bytes(12)
    recipes=stage_probe.return_recipes(x,analysis,call,cave,storage)
    session=checked_session(x,recipes)
    output=tmp_path/"probe.xbe";output.write_bytes(session.xbe.data)
    desc=stage_probe.descriptor(x,session.xbe,output,call,cave,storage,"return")
    path=tmp_path/"probe.xbe.xbetune-probe.json";path.write_text(json.dumps(desc))
    class FakeMonitor:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):
            if va==storage:return struct.pack("<III",5,4,0x80004005)
            return session.xbe.read_va(va,n)
    result=stage_probe.capture(path,FakeMonitor())
    assert result["entered"]==5 and result["returned"]==4 and result["last_hresult"]==0x80004005
    class Wrong(FakeMonitor):
        def read_probe_bytes(self,va,n,regions):return bytes(n)
    with pytest.raises(DebugError,match="exact probe"):stage_probe.capture(path,Wrong())
