import hashlib
import hmac
import socket
import struct
import pytest
from xbetune import companion_live_wire as c
from xbetune import companion_video_snapshot as v

KEY=bytes(range(1,33))
KEY2=bytes(range(33,65))
KEY3=bytes(range(65,97))
TITLE=0x4b550001
ROOT=c.Member(TITLE,hashlib.sha256(b"root").digest(),c.relative_path_sha256("default.xbe"))
CHILD=c.Member(TITLE,hashlib.sha256(b"child").digest(),c.relative_path_sha256("nested/game.xbe"))


class Clock:
    now=0
    def __call__(self):return self.now


def sign(domain,body,key=KEY):
    return body+hmac.digest(key,domain+body,"sha256")


def boot(sid=42,member=ROOT,epoch=7,nonce=b"a"*16,*,key=KEY):
    return sign(b"XBETune Companion XBI1 boot identity v1",
        struct.pack("<4sHHIQII16s32s32s32sI16s",b"XBI1",1,1,160,sid,
        member.title_id,epoch,nonce,member.xbe_sha256,member.path_sha256,
        member.ini_sha256,int(any(member.ini_sha256)),bytes(16)),key)


def telem(sid=42,seq=1,title=TITLE,clock=100,*,key=KEY):
    sample=struct.pack("<4sHH14I",b"XBT1",1,64,seq,title,3,clock,16384,15000,
                       14900,0,0,0,0,0,0,0)
    return sign(b"XBETune Companion XBC1 auth v1",
        struct.pack("<4sHHIQIII",b"XBC1",1,1,96,sid,seq,0,0)+sample,key)


def video(sid=42,epoch=7,seq=1,external=False,*,key=KEY):
    fields=[epoch,500,2|64,0,0,0,0,0,1,640,480,0,0,0,0,0,0,0,1,60000,500,0,0,0,0]
    if external:fields[2]|=128;fields[21:25]=[2,1920,1080,60000]
    raw=struct.pack("<4sHH26I",b"XBV1",1,112,*fields,0)
    return sign(b"XBETune Companion XVD1 video snapshot v1",
        struct.pack("<4sHHIQIII",b"XVD1",1,1,144,sid,seq,0,0)+raw,key)


def ack(sid,seq,*,key=KEY):
    return sign(b"XBETune Companion XBC1 auth v1",
                struct.pack("<4sHHIQIII",b"XBC1",1,2,32,sid,seq,0,0),key)


def test_reboot_handover_and_rate_expiry():
    clock=Clock()
    h=c.Handover()
    a=h.begin(42,KEY,[ROOT,CHILD],clock=clock)
    assert a.accept(boot())==ack(42,0)
    assert a.accept(video()) is None
    assert a.snapshot()["video"] is None
    assert a.accept(telem())==ack(42,1)
    assert a.snapshot()["video"].swap_rate_milli==60000
    assert not a.snapshot()["video"].valid&v.FPS
    clock.now=1.5
    assert a.snapshot()["video"].valid==v.BACKBUFFER
    clock.now=2.0
    a.accept(telem(seq=2,clock=200))
    b=h.begin(43,KEY2,[ROOT,CHILD],clock=clock)
    assert a.snapshot()["state"]=="closed" and a.snapshot()["video"] is None
    assert b.snapshot()["video"] is None
    assert b.accept(boot(43,CHILD,8,b"b"*16,key=KEY2))==ack(43,0,key=KEY2)
    assert b.accept(telem(43,key=KEY2))==ack(43,1,key=KEY2)
    assert b.snapshot()["member"]==CHILD
    assert b.snapshot()["video"] is None
    b.accept(video(43,8,key=KEY2))
    assert b.snapshot()["video"].epoch==8
    assert not b.snapshot()["loaded_xbe_attested"] and not b.snapshot()["transfer_authorized"]
    clock.now=5.0
    assert b.snapshot()["state"]=="stale" and b.snapshot()["video"] is None


@pytest.mark.parametrize("packet",[telem(),video(),boot(member=c.Member(TITLE,b"x"*32,b"y"*32)),
                                  boot()[:-1]+b"\x00",boot(sid=43)])
def test_boot_required_and_tuple(packet):
    s=c.Handover().begin(42,KEY,[ROOT],clock=Clock())
    with pytest.raises(c.CompanionError):s.accept(packet)
    assert s.snapshot()["state"]=="failed"


@pytest.mark.parametrize("packet",[video(epoch=8),video(sid=43),video(external=True),boot(),
                                  telem(title=TITLE+1),video()[:-1]+b"\x00"])
def test_video_and_telemetry_refusal(packet):
    s=c.Handover().begin(42,KEY,[ROOT],clock=Clock())
    s.accept(boot());s.accept(telem())
    with pytest.raises(c.CompanionError):s.accept(packet)
    assert s.snapshot()["video"] is None and s.snapshot()["sample"] is None


def test_replay_and_heartbeat():
    clock=Clock()
    h=c.Handover()
    s=h.begin(42,KEY,[ROOT],clock=clock)
    s.accept(boot());s.accept(telem());s.accept(video())
    with pytest.raises(c.CompanionError):s.accept(video())
    with pytest.raises(c.CompanionError,match="Reused session or"):h.begin(42,KEY2,[ROOT],clock=clock)
    s=h.begin(43,KEY2,[ROOT],clock=clock)
    with pytest.raises(c.CompanionError,match="Reused boot nonce"):s.accept(boot(43,key=KEY2))
    s=h.begin(44,KEY3,[ROOT],clock=clock)
    s.accept(boot(44,nonce=b"z"*16,key=KEY3));s.accept(telem(44,key=KEY3))
    clock.now=2.9;s.accept(video(44,key=KEY3))
    clock.now=3.0
    assert s.snapshot()["state"]=="stale"


def test_bounded_socket_and_relative_identity():
    assert c.relative_path_sha256("Levels\\Engine.XBE")==hashlib.sha256(b"levels/engine.xbe").digest()
    assert c.relative_path_sha256("default.xbe")!=c.relative_path_sha256("demo/default.xbe")
    for bad in ("../game.xbe","D:/game.xbe","/game.xbe","x//game.xbe","x./game.xbe","a\x00.xbe"):
        with pytest.raises(c.CompanionError):c.relative_path_sha256(bad)
    s=c.Handover().begin(42,KEY,[ROOT],clock=Clock())
    a,b=socket.socketpair()
    with a,b:
        b.settimeout(2)
        wire=boot()+telem()+video()
        b.sendall(wire[:9]);b.sendall(wire[9:])
        assert c.read_one(a,s)["state"]=="awaiting_telemetry"
        assert b.recv(64)==ack(42,0)
        assert c.read_one(a,s)["authenticated_telemetry"]
        assert b.recv(64)==ack(42,1)
        assert c.read_one(a,s)["video"].backbuffer_width==640
        b.sendall(b"XXXX")
        with pytest.raises(c.CompanionError):c.read_one(a,s)
        assert s.snapshot()["video"] is None


def test_reused_key_refused_even_with_fresh_session_and_nonce():
    h=c.Handover()
    first=h.begin(42,KEY,[ROOT],clock=Clock())
    first.accept(boot());first.accept(telem());first.accept(video())
    with pytest.raises(c.CompanionError,match="Reused session key"):
        h.begin(43,KEY,[CHILD],clock=Clock())
    assert h.current is None
    assert first.snapshot()["state"]=="closed" and first.snapshot()["video"] is None
    second=h.begin(43,KEY2,[CHILD],clock=Clock())
    second.accept(boot(43,CHILD,8,b"b"*16,key=KEY2))
    second.accept(telem(43,key=KEY2))
    assert second.snapshot()["authenticated_telemetry"]
    assert KEY not in h.ledger._key_fingerprints and KEY2 not in h.ledger._key_fingerprints


def test_key_reserved_even_before_boot_and_after_failure():
    h=c.Handover(c.ReplayLedger(capacity=2))
    first=h.begin(42,KEY,[ROOT],clock=Clock())
    first.close()
    with pytest.raises(c.CompanionError,match="Reused session key"):
        h.begin(43,KEY,[ROOT],clock=Clock())
    second=h.begin(43,KEY2,[ROOT],clock=Clock())
    with pytest.raises(c.CompanionError):second.accept(b"bad packet")
    with pytest.raises(c.CompanionError,match="ledger full"):
        h.begin(44,KEY3,[ROOT],clock=Clock())
    assert len(h.ledger._sessions)==len(h.ledger._key_fingerprints)==2


@pytest.mark.parametrize("fail_at",["gettimeout","restore","ack"])
def test_transport_failure_never_returns_live_snapshot(fail_at):
    s=c.Handover().begin(42,KEY,[ROOT],clock=Clock())
    s.accept(boot());s.accept(telem());s.accept(video())
    a,b=socket.socketpair()
    class FailingSocket:
        def gettimeout(self):
            if fail_at=="gettimeout":raise OSError("socket unavailable")
            return a.gettimeout()
        def settimeout(self,value):
            if fail_at=="restore" and value is None:raise OSError("restore failed")
            a.settimeout(value)
        def recv(self,size):return a.recv(size)
        def sendall(self,data):
            if fail_at=="ack":raise OSError("ack failed")
            a.sendall(data)
    with a,b:
        b.sendall(telem(seq=2,clock=200))
        with pytest.raises(c.CompanionError,match="transport failed"):
            c.read_one(FailingSocket(),s)
        snapshot=s.snapshot()
        assert not snapshot["authenticated_telemetry"]
        assert snapshot["video"] is None and snapshot["sample"] is None
