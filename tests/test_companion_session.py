import hashlib
import hmac
import socket
import struct

import pytest

from xbetune import companion_session as c, companion_transport as t

KEY = bytes(range(32))
DIGEST = "ab" * 32
TITLE = 0x12345678


class Clock:
    now = 0
    def __call__(self):
        return self.now


def make(clock=None):
    return c.Session(c.Expected(TITLE, DIGEST), KEY, clock=clock or Clock())


def frame(s, kind, seq, payload=b""):
    # Independent fixture, not the production encoder.
    body = struct.pack("<4sHHII", b"XBS1", 1, kind, len(payload), seq) + payload
    return body + hmac.new(KEY, b"XBETune/XBS1/guest\0" + s.challenge + body,
                           hashlib.sha256).digest()


def hello(s, caps=1, title=TITLE, digest=DIGEST):
    return frame(s, 1, 0, struct.pack("<I32sI", title, bytes.fromhex(digest), caps))


def sample(seq=0, title=TITLE, flags=15, clock=0, total=16384,
           free=1000, minimum=900, frame_us=33333, kernel=5838):
    return struct.pack("<4sHH14I", b"XBT1", 1, 64, seq, title, flags,
        clock, total, free, minimum, 200 if flags & 1 else 0,
        20 if flags & 1 else 0, 10 if flags & 1 else 0, 5 if flags & 1 else 0,
        frame_us, kernel, 4096)


def test_reference_encoder_and_challenge():
    s = make()
    magic, version, length, nonce, title, digest = struct.unpack("<4sHH32sI32s", s.challenge)
    assert (magic, version, length, title, digest.hex()) == (b"XBC1", 1, 76, TITLE, DIGEST)
    assert nonce != make().challenge[8:40]
    assert c.encode_frame(KEY, s.challenge, 2, 1) == frame(s, 2, 1)


def test_authenticated_heartbeat_and_telemetry_are_not_candidate_proof():
    clock = Clock()
    s = make(clock)
    assert not s.snapshot()["authenticated_peer_live"]
    r = s.accept(hello(s))
    assert r["authenticated_peer_live"] and r["producer_claim_matches"]
    assert not r["telemetry_fresh"]
    r = s.accept(frame(s, 3, 1, sample()))
    assert r["telemetry_fresh"] and r["current_free_bytes"] == 4096000
    assert r["reported_physical_bytes"] == 64*1024**2
    assert r["current_frame_us"] == 33333
    for flag in ("candidate_identity_verified", "guest_connected_verified",
                 "memory_reclamation_authorized", "native_720p_verified",
                 "timing_compatibility_verified"):
        assert not r[flag]
    clock.now = 4
    s.accept(frame(s, 2, 2))
    clock.now = 5
    r = s.snapshot()
    assert r["authenticated_peer_live"] and not r["telemetry_fresh"]
    assert r["current_free_bytes"] is None and r["current_frame_us"] is None
    clock.now = 9
    assert s.snapshot()["state"] == "stale"
    with pytest.raises(c.CompanionError):
        s.accept(frame(s, 2, 3))


@pytest.mark.parametrize("kind,seq,payload", [(2,0,b""),(1,1,bytes(40)),(3,0,bytes(64))])
def test_hello_required(kind, seq, payload):
    s = make()
    with pytest.raises(c.CompanionError):
        s.accept(frame(s, kind, seq, payload))
    assert s.snapshot()["state"] == "failed"


@pytest.mark.parametrize("kwargs", [{"caps":2},{"title":4},{"digest":"cd"*32}])
def test_mismatch(kwargs):
    s = make()
    with pytest.raises(c.CompanionError):
        s.accept(hello(s, **kwargs))


def test_replay_and_other_session():
    a,b = make(),make()
    with pytest.raises(c.CompanionError):
        b.accept(hello(a))
    a.accept(hello(a))
    packet = frame(a, 2, 1)
    a.accept(packet)
    with pytest.raises(c.CompanionError):
        a.accept(packet)


def test_corrupt_tag_and_oversize():
    for corrupt in (lambda x:x[:-1]+bytes([x[-1]^1]), lambda x:x+bytes(300)):
        s=make()
        with pytest.raises(c.CompanionError):
            s.accept(corrupt(hello(s)))


def test_capability_and_sample_identity():
    for caps, title in [(0,TITLE),(1,5)]:
        s=make()
        s.accept(hello(s,caps=caps))
        with pytest.raises(c.CompanionError):
            s.accept(frame(s,3,1,sample(title=title)))


def test_sample_wrap_gap_and_missing_fields():
    s=make()
    s.accept(hello(s))
    s.accept(frame(s,3,1,sample(seq=0xfffffffe, clock=0xfffffff0)))
    r=s.accept(frame(s,3,2,sample(seq=1,clock=10,flags=2,total=0,free=0,
                                 minimum=0,frame_us=0,kernel=0)))
    assert r["missing_samples"]==2
    assert r["current_free_bytes"] is None and r["current_frame_us"] is None


@pytest.mark.parametrize("kwargs", [{"total":32768},{"kernel":5713},{"minimum":950},
                                      {"clock":1},{"seq":0}])
def test_sample_regression(kwargs):
    s=make()
    s.accept(hello(s))
    s.accept(frame(s,3,1,sample(clock=2)))
    args=dict(seq=1,clock=3)
    args.update(kwargs)
    with pytest.raises(c.CompanionError):
        s.accept(frame(s,3,2,sample(**args)))


def test_closed_and_initial_timeout():
    clock=Clock()
    s=make(clock)
    clock.now=5
    assert s.snapshot()["state"]=="stale"
    a=make()
    a.close()
    with pytest.raises(c.CompanionError):
        a.accept(hello(a))


def test_socket_pair_fragmented_and_coalesced_frames():
    s=make()
    a,b=socket.socketpair()
    with a,b:
        t.send_challenge(a,s)
        assert b.recv(76)==s.challenge
        packet=hello(s)
        b.sendall(packet[:9])
        b.sendall(packet[9:]+frame(s,2,1))
        assert t.read_one(a,s)["authenticated_peer_live"]
        assert t.read_one(a,s)["authenticated_peer_live"]
        b.shutdown(socket.SHUT_WR)
        with pytest.raises(c.CompanionError):
            t.read_one(a,s)
        assert not s.snapshot()["authenticated_peer_live"]


def test_invalid_header_never_reads_claimed_length():
    s=make()
    a,b=socket.socketpair()
    with a,b:
        b.sendall(struct.pack("<4sHHII", b"XBS1",1,3,0xffffffff,0))
        with pytest.raises(c.CompanionError):
            t.read_one(a,s)
        assert s.snapshot()["state"]=="closed"
