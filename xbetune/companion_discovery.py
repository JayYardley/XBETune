"""Pure XBD1 discovery hint codec, aligned to XBETune Companion's C ABI.

No listener or broadcaster is installed here. A challenge reply is NOT
authentication, pairing, console identity, live telemetry or FTP approval.
"""
from __future__ import annotations

import secrets
import struct
from dataclasses import dataclass

from .overlay_companion import CompanionError

DISCOVERY = struct.Struct("<4sHHIQIH6s")
REQUEST = 1
CANDIDATE = 2
LIVE_HINT = 1
U64 = 0xFFFFFFFFFFFFFFFF


@dataclass(frozen=True)
class Hint:
    kind: int
    challenge: int
    capabilities: int = 0
    port: int = 0

    def __post_init__(self):
        if type(self.challenge) is not int or not 1 <= self.challenge <= U64:
            raise CompanionError("Discovery needs a nonzero unsigned 64-bit challenge")
        if type(self.port) is not int or not 0 <= self.port <= 65535:
            raise CompanionError("Invalid discovery port")
        if not ((self.kind == REQUEST and self.capabilities == 0)
                or (self.kind == CANDIDATE and self.capabilities == LIVE_HINT and self.port == 0)):
            raise CompanionError("Unsupported XBD1 hint kind, capability or port")


def encode(hint):
    if not isinstance(hint, Hint):
        raise CompanionError("Expected an XBD1 hint")
    return DISCOVERY.pack(b"XBD1", 1, hint.kind, DISCOVERY.size, hint.challenge,
                          hint.capabilities, hint.port, b"\x00" * 6)


def decode(packet):
    if type(packet) is not bytes or len(packet) != DISCOVERY.size:
        raise CompanionError("Wrong XBD1 hint size")
    magic, version, kind, length, challenge, caps, port, reserved = DISCOVERY.unpack(packet)
    if magic != b"XBD1" or version != 1 or length != DISCOVERY.size or reserved != b"\x00" * 6:
        raise CompanionError("Invalid XBD1 header or reserved bytes")
    return Hint(kind, challenge, caps, port)


def new_request(port=0):
    if type(port) is not int or not 0 <= port <= 65535:
        raise CompanionError("Invalid requested listener port")
    challenge = 0
    while not challenge:
        challenge = secrets.randbits(64)
    return Hint(REQUEST, challenge, 0, port)


def reply_request(packet):
    """Reference pairing-free guest reply; parity with Companion C helper."""
    request = decode(packet)
    if request.kind != REQUEST:
        raise CompanionError("Cannot reply to an XBD1 candidate")
    return encode(Hint(CANDIDATE, request.challenge, LIVE_HINT, 0))


def correlate(request, candidate):
    """Return only an untrusted candidate hint; never grant access."""
    original = decode(request)
    reply = decode(candidate)
    return (original.kind == REQUEST and reply.kind == CANDIDATE
            and original.challenge == reply.challenge)
