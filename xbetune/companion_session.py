"""Proposed XBS1 host-side session contract. No Xbox implementation yet.

This is a read-only protocol: there are no write, execute or control frames.
A per-pairing random key is supplied out of band; no hardcoded credentials.
Authenticated producer claims do not independently verify a loaded XBE.
"""
from __future__ import annotations
import hashlib
import hmac
import math
import secrets
import struct
import time
from dataclasses import dataclass

from .overlay_companion import decode, CompanionError, MEMORY, FRAME, CLOCK, KERNEL

CHALLENGE = struct.Struct("<4sHH32sI32s")
HEADER = struct.Struct("<4sHHII")
HELLO = struct.Struct("<I32sI")
TAG_BYTES = 32
HELLO_KIND, HEARTBEAT_KIND, SAMPLE_KIND = 1, 2, 3
CAP_XBT1 = 1
SIZES = {HELLO_KIND: HELLO.size, HEARTBEAT_KIND: 0, SAMPLE_KIND: 64}
MAX_FRAME = HEADER.size + 64 + TAG_BYTES
U32 = 0xffffffff
SCHEMA = "xbetune-companion-session-v1"


def _key(key):
    if not isinstance(key, bytes) or len(key) != 32:
        raise CompanionError("Pairing requires a 32-byte random key")
    return key


def _digest(value):
    if not isinstance(value, str) or len(value) != 64 or any(
            c not in "0123456789abcdef" for c in value):
        raise CompanionError("Expected lowercase SHA-256")
    return bytes.fromhex(value)


def _u32(value):
    if type(value) is not int or not 0 <= value <= U32:
        raise CompanionError("Expected unsigned 32-bit integer")
    return value


def new_pairing_key():
    return secrets.token_bytes(32)


def _tag(key, challenge, message):
    return hmac.digest(_key(key), b"XBETune/XBS1/guest\0" + challenge + message, "sha256")


def encode_frame(key, challenge, kind, sequence, payload=b""):
    """Reference guest encoder for independent host testing, not guest code."""
    if kind not in SIZES or not isinstance(payload, bytes) or len(payload) != SIZES[kind]:
        raise CompanionError("Unsupported frame kind or payload length")
    if not isinstance(challenge, bytes) or len(challenge) != CHALLENGE.size:
        raise CompanionError("Invalid challenge")
    frame = HEADER.pack(b"XBS1", 1, kind, len(payload), _u32(sequence)) + payload
    return frame + _tag(key, challenge, frame)


def frame_size(header):
    if len(header) != HEADER.size:
        raise CompanionError("Truncated frame header")
    magic, version, kind, size, _ = HEADER.unpack(header)
    if magic != b"XBS1" or version != 1 or kind not in SIZES or size != SIZES[kind]:
        raise CompanionError("Unsupported frame header")
    return HEADER.size + size + TAG_BYTES


@dataclass(frozen=True)
class Expected:
    title_id: int
    candidate_sha256: str

    def __post_init__(self):
        _u32(self.title_id)
        _digest(self.candidate_sha256)


class Session:
    """Single owner, single title, single connection; use a new nonce on reconnect.

    Only authenticated, ordered frames refresh liveness. Stale/failed
    sessions are terminal. Evidence remains observation-only, including
    when a claim matches an expected candidate digest.
    """
    def __init__(self, expected: Expected, pairing_key: bytes, *,
                 clock=time.monotonic, timeout=5.0):
        if not isinstance(expected, Expected):
            raise CompanionError("Expected title and candidate identity required")
        if not isinstance(timeout, (float, int)) or not math.isfinite(timeout) or not 1 <= timeout <= 60:
            raise CompanionError("Timeout must be 1–60 seconds")
        self.expected = expected
        self._key = _key(pairing_key)
        self.clock = clock
        self.timeout = timeout
        self.challenge = CHALLENGE.pack(b"XBC1", 1, CHALLENGE.size,
            secrets.token_bytes(32), expected.title_id, _digest(expected.candidate_sha256))
        self._last = clock()
        self.state = "awaiting_hello"
        self._next = 0
        self._caps = 0
        self._claimed = False
        self._sample_seq = self._sample_clock = None
        self._memory_total = self._kernel = self._min_free = self._last_free = None
        self._frame_us = self._last_sample_time = None
        self.samples = self.missing_samples = 0

    def close(self):
        if self.state not in ("failed", "stale"):
            self.state = "closed"
        self._key = b""

    def _expire(self):
        if self.state in ("awaiting_hello", "connected"):
            elapsed = self.clock() - self._last
            if not math.isfinite(elapsed) or elapsed < 0 or elapsed >= self.timeout:
                self.state = "stale"
                self._key = b""

    def accept(self, frame):
        self._expire()
        if self.state not in ("awaiting_hello", "connected"):
            raise CompanionError("Session is not active; pair again")
        try:
            self._accept(frame)
        except CompanionError:
            self.state = "failed"
            self._key = b""
            raise
        self._last = self.clock()
        return self.snapshot()

    def _accept(self, frame):
        if not isinstance(frame, bytes) or not HEADER.size + TAG_BYTES <= len(frame) <= MAX_FRAME:
            raise CompanionError("Invalid frame size")
        if frame_size(frame[:HEADER.size]) != len(frame):
            raise CompanionError("Frame length mismatch")
        body, tag = frame[:-TAG_BYTES], frame[-TAG_BYTES:]
        if not hmac.compare_digest(_tag(self._key, self.challenge, body), tag):
            raise CompanionError("Frame authentication failed")
        _, _, kind, _, seq = HEADER.unpack_from(body)
        if seq != self._next:
            raise CompanionError("Replayed or out-of-order session frame")
        payload = body[HEADER.size:]
        if self.state == "awaiting_hello":
            if kind != HELLO_KIND:
                raise CompanionError("Authenticated hello required")
            title, digest, caps = HELLO.unpack(payload)
            if title != self.expected.title_id or digest != _digest(self.expected.candidate_sha256):
                raise CompanionError("Producer identity claim mismatch")
            if caps & ~CAP_XBT1:
                raise CompanionError("Unsupported capability bits")
            self._caps = caps
            self._claimed = True
            self.state = "connected"
        elif kind == HELLO_KIND:
            raise CompanionError("Repeated hello")
        elif kind == SAMPLE_KIND:
            if not self._caps & CAP_XBT1:
                raise CompanionError("Telemetry capability not negotiated")
            self._sample(payload)
        self._next += 1  # Session sequence never wraps; reconnect at exhaustion.

    def _sample(self, payload):
        sample = decode(payload)
        if sample.title_id != self.expected.title_id:
            raise CompanionError("Sample title mismatch")
        if self._sample_seq is not None:
            delta = (sample.sequence - self._sample_seq) & U32
            if not 0 < delta < 0x80000000:
                raise CompanionError("Duplicate or backwards sample")
            self.missing_samples += delta - 1
        if sample.valid & CLOCK:
            if self._sample_clock is not None and (
                    (sample.uptime_ms - self._sample_clock) & U32) >= 0x80000000:
                raise CompanionError("Sample clock regression")
            self._sample_clock = sample.uptime_ms
        if sample.valid & MEMORY:
            if self._memory_total is not None and sample.physical_pages != self._memory_total:
                raise CompanionError("Sample physical page total changed")
            if self._min_free is not None and sample.minimum_free_pages > self._min_free:
                raise CompanionError("Sample minimum-free counter regressed")
            self._memory_total = sample.physical_pages
            self._min_free = sample.minimum_free_pages
        self._last_free = sample.free_pages if sample.valid & MEMORY else None
        if sample.valid & KERNEL:
            if self._kernel is not None and sample.kernel_build != self._kernel:
                raise CompanionError("Sample kernel changed")
            self._kernel = sample.kernel_build
        self._frame_us = sample.frame_us if sample.valid & FRAME else None
        self._sample_seq = sample.sequence
        self._last_sample_time = self.clock()
        self.samples += 1

    def snapshot(self):
        self._expire()
        live = self.state == "connected"
        recent = live and self._last_sample_time is not None and 0 <= (
            self.clock() - self._last_sample_time) < self.timeout
        def pages(n):
            return None if n is None else n * 4096
        return {
            "schema": SCHEMA, "state": self.state,
            "title_id": self.expected.title_id,
            "producer_claim_matches": self._claimed,
            "authenticated_peer_live": live,
            "telemetry_fresh": recent,
            "samples": self.samples, "missing_samples": self.missing_samples,
            "reported_kernel_build": self._kernel,
            "reported_physical_bytes": pages(self._memory_total),
            "minimum_reported_free_bytes": pages(self._min_free),
            "current_free_bytes": pages(self._last_free) if recent else None,
            "current_frame_us": self._frame_us if recent else None,
            "candidate_identity_verified": False,
            "guest_connected_verified": False,
            "memory_reclamation_authorized": False,
            "native_720p_verified": False,
            "timing_compatibility_verified": False,
        }
