import struct,pytest
from xbetune.live_overlay import encode,decode
from xbetune.reviewed_heartbeat import ReviewedHeartbeat
from xbetune.xbdm_reader import DebugError

def test_live_control_bound_to_verified_guest_word():
    obj=ReviewedHeartbeat.__new__(ReviewedHeartbeat);obj.live_mode_va=0x12000
    obj.console_path=r"E:\Games\Test\default.xbe";obj.signatures=((0x11000,b"code"),)
    class Monitor:
        def __init__(self):
            self.sock=self;self.path=obj.console_path;self.code=b"code";self.word=struct.pack("<III",0xffffffff,1,35);self.writes=[];self.protect=4
        def running_image(self):return self.path
        def readable_regions(self):return [(0x12000,4096,self.protect)]
        def read_probe_bytes(self,a,n,regions):
            return self.code[:n] if a==0x11000 else self.word[a-0x12000:a-0x12000+n]
        def sendall(self,data):
            self.writes.append(data);self.word=bytes.fromhex(data.decode().split("data=")[1].strip())+self.word[4:]
        def status(self):return 200,"OK"
        def close(self):pass
    m=Monitor()
    r=obj.set_overlay_mode(m,2);assert r["write_readback_verified"] and not r["guest_applied"]
    assert m.writes==[b"setmem addr=0x00012000 data=02000000\r\n"]
    assert decode(m.word)["status"]=="pending"
    m.word=struct.pack("<III",2,2,63);assert decode(m.word)["status"]=="applied"
    m.protect=2
    with pytest.raises(DebugError):obj.set_overlay_mode(m,0)
    m.protect=4;m.code=b"fail"
    with pytest.raises(DebugError):obj.set_overlay_mode(m,0)
    m.code=b"code";m.path=r"E:\Games\Other\default.xbe"
    with pytest.raises(DebugError):obj.set_overlay_mode(m,0)
    with pytest.raises(ValueError):obj.set_overlay_mode(m,3)
    assert len(m.writes)==1

def test_mode_values_are_bounded():
    for n in range(3):assert encode(n)==struct.pack("<I",n)
    for n in (-1,3,True,0xffffffff):
        with pytest.raises(ValueError):encode(n)
