import hashlib,hmac,socket,struct
import pytest
from xbetune import companion_live_wire as c
from xbetune import companion_thumbnail_wire as t
from test_companion_live_wire import KEY,KEY2,ROOT,CHILD,Clock,boot,telem,video,ack

IMAGE=bytes((i*37)&255 for i in range(t.BYTES))
REQUEST=0x12345678


def chunk(index,*,request=REQUEST,epoch=7,sample=100,session=42,reserved=0):
    raw=struct.pack("<4sHHIQIIIII",b"XTC1",1,1,1000,session,epoch,request,sample,index,reserved)
    raw+=IMAGE[index*960:(index+1)*960]
    return raw+hmac.digest(KEY,b"XBETune Companion XTC1 thumbnail chunk v1"+raw,"sha256")


def live(enabled=True):
    clock=Clock()
    h=c.Handover()
    s=h.begin(42,KEY,[ROOT,CHILD],clock=clock,loopback_thumbnail_research=enabled)
    s.accept(boot());s.accept(telem())
    return h,s,clock


def test_one_shot_complete_digest_and_erase():
    h,s,clock=live()
    s.authorize_thumbnail(REQUEST)
    slot=s._thumbnail
    for i in range(40):
        assert s.accept(chunk(i)) is None
        if i<39:assert s.snapshot()["thumbnail_metadata"] is None
    assert s.snapshot()["thumbnail_metadata"]=={
        "title_epoch":7,"sample_ms":100,"width":160,"height":120,"bytes":38400,
        "sha256":hashlib.sha256(IMAGE).hexdigest()}
    assert not slot.active and not any(slot.pixels)
    with pytest.raises(c.CompanionError):s.authorize_thumbnail(REQUEST+1)
    h.begin(43,KEY2,[CHILD],clock=clock)
    assert s.snapshot()["thumbnail_metadata"] is None


@pytest.mark.parametrize("raw",[chunk(1),chunk(0,request=1),chunk(0,epoch=8),chunk(0,session=43),
                                chunk(0,reserved=1),chunk(0)[:-1],chunk(0)[:-1]+bytes([chunk(0)[-1]^1])])
def test_refusal(raw):
    _,s,_=live()
    s.authorize_thumbnail(REQUEST)
    slot=s._thumbnail
    with pytest.raises(c.CompanionError):s.accept(raw)
    assert s.snapshot()["state"]=="failed" and not any(slot.pixels)
    assert s.snapshot()["thumbnail_metadata"] is None


def test_replay_and_sample_change_clear_partial():
    for second in (chunk(0),chunk(1,sample=101)):
        _,s,_=live()
        s.authorize_thumbnail(REQUEST)
        slot=s._thumbnail
        s.accept(chunk(0))
        assert any(slot.pixels)
        with pytest.raises(c.CompanionError):s.accept(second)
        assert not any(slot.pixels)


def test_consent_timeout_and_heartbeat():
    _,s,clock=live()
    s.authorize_thumbnail(REQUEST)
    slot=s._thumbnail
    s.accept(chunk(0))
    clock.now=2.5
    assert s.snapshot()["thumbnail_metadata"] is None and not any(slot.pixels)
    with pytest.raises(c.CompanionError):s.authorize_thumbnail(REQUEST+1)
    clock.now=3
    assert s.snapshot()["state"]=="stale"
    _,s,_=live()
    s.authorize_thumbnail(REQUEST);slot=s._thumbnail;s.accept(chunk(0))
    s.cancel_thumbnail()
    assert not any(slot.pixels)
    with pytest.raises(c.CompanionError):s.accept(chunk(1))
    _,s,clock=live()
    clock.now=1.0
    s.authorize_thumbnail(REQUEST);slot=s._thumbnail
    clock.now=2.9;s.accept(chunk(0))
    clock.now=3.0
    assert s.snapshot()["state"]=="stale" and not any(slot.pixels)


def test_default_disabled_and_before_heartbeat():
    _,s,_=live(False)
    with pytest.raises(c.CompanionError):s.authorize_thumbnail(REQUEST)
    with pytest.raises(c.CompanionError):s.accept(chunk(0))
    s=c.Handover().begin(42,KEY,[ROOT],clock=Clock(),loopback_thumbnail_research=True)
    s.accept(boot())
    with pytest.raises(c.CompanionError):s.authorize_thumbnail(REQUEST)


def test_real_loopback_bounded_reader():
    _,s,_=live()
    s.authorize_thumbnail(REQUEST)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1",0));listener.listen(1)
        with socket.create_connection(listener.getsockname(),timeout=2) as client:
            server,_=listener.accept()
            with server:
                for i in range(40):
                    raw=chunk(i)
                    client.sendall(raw[:17]);client.sendall(raw[17:])
                    snap=c.read_one(server,s)
                    if i<39:assert snap["thumbnail_metadata"] is None
                assert snap["thumbnail_metadata"]["sha256"]==hashlib.sha256(IMAGE).hexdigest()
    _,s,_=live()
    s.authorize_thumbnail(REQUEST)
    a,b=socket.socketpair()
    with a,b:
        b.sendall(chunk(0))
        with pytest.raises(c.CompanionError):c.read_one(a,s)
        assert not s.snapshot()["authenticated_telemetry"]
