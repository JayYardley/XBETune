import struct

import pytest

from xbetune import companion_discovery as D
from xbetune.overlay_companion import CompanionError

# Exact public 32-byte vectors from XBETune-Companion tests/test_discovery.c.
# The C request contains six zero reserved bytes after the port (not five).
REQUEST = bytes([
    88, 66, 68, 49, 1, 0, 1, 0, 32, 0, 0, 0,
    0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
    0, 0, 0, 0, 0x36, 0x49, 0, 0, 0, 0, 0, 0])
CANDIDATE = bytes([
    88, 66, 68, 49, 1, 0, 2, 0, 32, 0, 0, 0,
    0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])


def test_companion_c_exact_vectors_and_response_constructor():
    req = D.Hint(D.REQUEST, 0x1122334455667788, 0, 0x4936)
    assert D.encode(req) == REQUEST
    assert D.decode(REQUEST) == req
    assert D.reply_request(REQUEST) == CANDIDATE
    assert D.encode(D.decode(CANDIDATE)) == CANDIDATE
    assert D.correlate(REQUEST, CANDIDATE)
    assert D.new_request().challenge > 0
    assert not D.correlate(D.encode(D.new_request()), CANDIDATE)


def test_replay_or_malformed_reply_never_establishes_identity():
    changed = bytearray(CANDIDATE)
    struct.pack_into("<Q", changed, 12, 0x1122334455667789)
    assert not D.correlate(REQUEST, bytes(changed))
    with pytest.raises(CompanionError):
        D.reply_request(CANDIDATE)
    for field in (0, 4, 6, 8, 20, 24, 26, 31):
        packet = bytearray(CANDIDATE)
        packet[field] ^= 0x80
        with pytest.raises(CompanionError):
            D.decode(bytes(packet))
    for size in range(32):
        with pytest.raises(CompanionError):
            D.decode(CANDIDATE[:size])
    with pytest.raises(CompanionError):
        D.decode(CANDIDATE + b"?")


@pytest.mark.parametrize("invalid", [
    (1, 0, 0, 0),
    (1, 1, 1, 0),
    (2, 1, 0, 0),
    (2, 1, 1, 1),
    (3, 1, 0, 0),
    (2, 1, 2, 0),
])
def test_reject_invalid_capabilities_challenge_or_kind(invalid):
    with pytest.raises(CompanionError):
        D.Hint(*invalid)


def test_candidate_is_not_a_verified_connection():
    reply = D.decode(CANDIDATE)
    assert reply.kind == D.CANDIDATE
    assert reply.capabilities == D.LIVE_HINT
    assert not hasattr(reply, "authenticated")
    assert not hasattr(reply, "pairing_key")
