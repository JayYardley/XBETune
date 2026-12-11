import hashlib
import hmac
import socket
import struct
import pytest
from xbetune import companion_live_wire as c
from xbetune import companion_video_snapshot as v

KEY=bytes(range(1,33))
TITLE=0x4b550001
ROOT=c.Member(TITLE,hashlib.sha256(b"root").digest(),c.relative_path_sha256("default.xbe"))
CHILD=c.Member(TITLE,hashlib.sha256(b"child").digest(),c.relative_path_sha256("nested/game.xbe"))


class Clock:
    now=0
    def __call__(self):return self.now


def sign(domain,body):
    return body+hmac.digest(KEY,domain+body,"sha256")


def boot(sid=42,member=ROOT,epoch=7,nonce=b"a"*16):
    return sign(b"XBETune Companion XBI1 boot identity v1",
        struct.pack("<4sHHIQII16s32s32s32sI16s",b"XBI1",1,1,160,sid,
        member.title_id,epoch,nonce,member.xbe_sha256,member.path_sha256,
        member.ini_sha256,int(any(member.ini_sha256)),bytes(16)))


def telem(sid=42,seq=1,title=TITLE,clock=100):
    sample=struct.pack("<4sHH14I",b"XBT1",1,64,seq,title,3,clock,16384,15000,
                       14900,0,0,0,0,0,0,0)
    return sign(b"XBETune Companion XBC1 auth v1",
        struct.pack("<4sHHIQIII",b"XBC1",1,1,96,sid,seq,0,0)+sample)


def video(sid=42,epoch=7,seq=1,external=False):
    fields=[epoch,500,2|64,0,0,0,0,0,1,640,480,0,0,0,0,0,0,0,1,60000,500,0,0,0,0]
    if external:fields[2]|=128;fields[21:25]=[2,1920,1080,60000]
    raw=struct.pack("<4sHH26I",b"XBV1",1,112,*fields,0)
    return sign(b"XBETune Companion XVD1 video snapshot v1",
        struct.pack("<4sHHIQIII",b"XVD1",1,1,144,sid,seq,0,0)+raw)


def ack(sid,seq):
    return sign(b"XBETune Companion XBC1 auth v1",
                struct.pack("<4sHHIQIII",b"XBC1",1,2,32,sid,seq,0,0))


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
    b=h.begin(43,KEY,[ROOT,CHILD],clock=clock)
    assert a.snapshot()["state"]=="closed" and a.snapshot()["video"] is None
    assert b.snapshot()["video"] is None
    assert b.accept(boot(43,CHILD,8,b"b"*16))==ack(43,0)
    assert b.accept(telem(43))==ack(43,1)
    assert b.snapshot()["member"]==CHILD
    assert b.snapshot()["video"] is None
    b.accept(video(43,8))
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
    with pytest.raises(c.CompanionError):h.begin(42,KEY,[ROOT],clock=clock)
    s=h.begin(43,KEY,[ROOT],clock=clock)
    with pytest.raises(c.CompanionError):s.accept(boot(43))
    s=h.begin(44,KEY,[ROOT],clock=clock)
    s.accept(boot(44,nonce=b"z"*16));s.accept(telem(44))
    clock.now=2.9;s.accept(video(44))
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
