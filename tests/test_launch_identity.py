import hashlib
import io
import struct
import pytest
from xbetune.launch_identity import path_relation
from xbetune.xbdm_reader import Monitor, DebugError

def test_path_relation():
    assert path_relation(r"F:\Games\Test\default.xbe",r"f:\games\test\DEFAULT.XBE")=="exact"
    assert path_relation(r"F:\Games\Test\default.xbe",r"\Device\Harddisk0\Partition6\Games\Test\default.xbe")=="device"
    assert path_relation(r"F:\Games\Test\default.xbe",r"E:\Games\Test\default.xbe")=="different"
    assert path_relation(r"F:\Games\Test\default.xbe",r"F:\Games\Other\default.xbe")=="different"

class Socket:
    def __init__(self):self.sent=[]
    def sendall(self,data):self.sent.append(data)
    def close(self):pass

def test_hash_running_file(monkeypatch):
    path=r"F:\Games\Test\default.xbe";raw=b"synthetic-xbe"*6000
    m=Monitor("192.168.1.10");m.sock=Socket();m.stream=io.BytesIO(struct.pack("<I",len(raw))+raw)
    monkeypatch.setattr(m,"running_image",lambda:path)
    monkeypatch.setattr(m,"status",lambda:(203,"binary"))
    assert m.hash_running_xbe(path,len(raw))==hashlib.sha256(raw).hexdigest()
    assert m.sock.sent==[b'getfile name="F:\\Games\\Test\\default.xbe"\r\n']

def test_not_running_or_oversized_never_reads(monkeypatch):
    m=Monitor("192.168.1.10");m.sock=Socket()
    monkeypatch.setattr(m,"running_image",lambda:r"F:\Games\Other\default.xbe")
    with pytest.raises(DebugError):m.hash_running_xbe(r"F:\Games\Test\default.xbe",100)
    with pytest.raises(DebugError):m.hash_running_xbe(r"F:\Games\Test\default.xbe",33*1024*1024)
    assert not m.sock.sent
