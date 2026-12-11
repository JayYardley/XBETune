"""XBETune Companion XBC1 v1: authenticated, read-only PC observation.

This is the ACTUAL Companion XBC1 telemetry/ACK wire format, not Suite's old
proposed XBS1 challenge format. Independent public protocol implementation:
Companion include/xbt_transport.h, src/auth.c, and include/xbt_telemetry.h.
Authentication is HMAC integrity, NOT encryption, pairing or executable
attestation. A title ID is never a candidate XBE identity.
"""
from __future__ import annotations

import hmac
import math
import struct
import time

from .overlay_companion import (
    CompanionError, decode as decode_xbt1, MEMORY, CLOCK, FRAME, KERNEL,
)

HEADER = struct.Struct("<4sHHIQIII")
AUTH_DOMAIN = b"XBETune Companion XBC1 auth v1"
TAG_SIZE = 32
TELEMETRY_KIND = 1
ACK_KIND = 2
TELEMETRY_WIRE = 128
ACK_WIRE = 64
U32 = 0xFFFFFFFF
U64 = 0xFFFFFFFFFFFFFFFF


def _key(key):
    if type(key) is not bytes or len(key) != 32 or not any(key):
        raise CompanionError("A nonzero raw 32-byte session key is required")
    return key


def _u32(value):
    if type(value) is not int or not 0 <= value <= U32:
        raise CompanionError("Expected an unsigned 32-bit field")
    return value


def _u64(value):
    if type(value) is not int or not 1 <= value <= U64:
        raise CompanionError("Expected a nonzero unsigned 64-bit session ID")
    return value


def _sign(key, body):
    return hmac.digest(_key(key), AUTH_DOMAIN + body, "sha256")


def _header(kind, session, sequence, dropped=0):
    _u64(session)
    _u32(sequence)
    _u32(dropped)
    if kind not in (TELEMETRY_KIND, ACK_KIND):
        raise CompanionError("Unsupported Companion frame kind")
    if kind == ACK_KIND and dropped:
        raise CompanionError("ACK cannot advertise overwritten records")
    return HEADER.pack(b"XBC1", 1, kind, 96 if kind == TELEMETRY_KIND else 32,
                       session, sequence, dropped, 0)


def seal_telemetry(key, session, sample, *, dropped=0):
    """Fixture/interop encoder; never authorizes Xbox-side code injection."""
    decoded = decode_xbt1(sample)
    body = _header(TELEMETRY_KIND, session, decoded.sequence, dropped) + sample
    return body + _sign(key, body)


def seal_ack(key, session, sequence):
    body = _header(ACK_KIND, session, sequence)
    return body + _sign(key, body)


def open_packet(key, packet, *, session, kind):
    """Validate entire fixed-length HMAC packet before parsing any sample."""
    _u64(session)
    _key(key)
    if kind not in (TELEMETRY_KIND, ACK_KIND):
        raise CompanionError("Unsupported Companion frame kind")
    size = TELEMETRY_WIRE if kind == TELEMETRY_KIND else ACK_WIRE
    if type(packet) is not bytes or len(packet) != size:
        raise CompanionError("Wrong Companion packet length")
    body, mac = packet[:-TAG_SIZE], packet[-TAG_SIZE:]
    if not hmac.compare_digest(mac, _sign(key, body)):
        raise CompanionError("Companion packet authentication failed")
    magic, version, actual_kind, declared, peer_session, sequence, dropped, reserved = HEADER.unpack_from(body)
    if (magic != b"XBC1" or version != 1 or actual_kind != kind
            or declared != len(body) or peer_session != session or reserved
            or kind == ACK_KIND and dropped):
        raise CompanionError("Invalid Companion packet header or session")
    if kind == ACK_KIND:
        return sequence, dropped, None
    sample = decode_xbt1(body[HEADER.size:])
    if sample.sequence != sequence:
        raise CompanionError("Telemetry sequence differs from transport header")
    return sequence, dropped, sample


class ObservationSession:
    """Single authenticated session, strict scope, limited retrospective metrics.

    After invalid traffic or expiry this instance is terminal; reconnect with a
    fresh, separately provisioned session and key. No candidate XBE digest is
    in XBC1 v1; even a matching title and HMAC never certify an active game.
    """

    def __init__(self, key, session, expected_title_id, *, clock=time.monotonic, idle_timeout=5):
        self._key = _key(key)
        self.session = _u64(session)
        self.expected_title_id = _u32(expected_title_id)
        if (isinstance(idle_timeout, bool) or not isinstance(idle_timeout, (int, float))
                or not math.isfinite(idle_timeout) or not 1 <= idle_timeout <= 60):
            raise CompanionError("Idle timeout must be 1 to 60 seconds")
        self.clock = clock
        self.idle_timeout = idle_timeout
        self.state = "waiting"
        self.count = 0
        self.missing_records = 0
        self._last_seen = None
        self._sequence = None
        self._uptime = None
        self._physical = None
        self._kernel = None
        self._minimum = None
        self._free = None
        self._frame_us = None
        self._overwritten = 0

    def expire(self):
        if self.state == "authenticated" and (
                self._last_seen is None or not 0 <= self.clock() - self._last_seen < self.idle_timeout):
            self.close("stale")

    def close(self, reason="closed"):
        if self.state not in ("failed", "stale"):
            self.state = reason if reason in ("closed", "stale", "failed") else "closed"
        self._key = b""

    def accept(self, packet):
        self.expire()
        if self.state not in ("waiting", "authenticated"):
            raise CompanionError("Companion session is no longer active")
        try:
            sequence, dropped, sample = open_packet(
                self._key, packet, session=self.session, kind=TELEMETRY_KIND)
            if sample.title_id != self.expected_title_id:
                raise CompanionError("Authenticated telemetry title differs from expected")
            if self._sequence is not None:
                delta = (sequence - self._sequence) & U32
                if not 0 < delta < 0x80000000:
                    raise CompanionError("Duplicate or backwards telemetry")
                self.missing_records += delta - 1
            if sample.valid & CLOCK:
                if self._uptime is not None and (
                        (sample.uptime_ms - self._uptime) & U32) >= 0x80000000:
                    raise CompanionError("Telemetry clock regressed")
            if sample.valid & MEMORY:
                if self._physical is not None and self._physical != sample.physical_pages:
                    raise CompanionError("Physical page total changed")
                if self._minimum is not None and sample.minimum_free_pages > self._minimum:
                    raise CompanionError("Minimum free-page counter regressed")
            if sample.valid & KERNEL and self._kernel is not None and sample.kernel_build != self._kernel:
                raise CompanionError("Telemetry kernel build changed")
            if sample.valid & CLOCK:
                self._uptime = sample.uptime_ms
            if sample.valid & MEMORY:
                self._physical = sample.physical_pages
                self._minimum = sample.minimum_free_pages
            if sample.valid & KERNEL:
                self._kernel = sample.kernel_build
            self._free = sample.free_pages if sample.valid & MEMORY else None
            self._frame_us = sample.frame_us if sample.valid & FRAME else None
            self._sequence = sequence
            self._overwritten = dropped
            self.count += 1
            self._last_seen = self.clock()
            self.state = "authenticated"
            # ACK only after all authentication, title and counter checks.
            ack = seal_ack(self._key, self.session, sequence)
            return ack, self.snapshot()
        except CompanionError:
            self.close("failed")
            raise

    def snapshot(self):
        self.expire()
        fresh = self.state == "authenticated"
        return {
            "schema": "xbetune-companion-xbc1-research-v1",
            "state": self.state,
            "hmac_authenticated": fresh,
            "encrypted": False,
            "telemetry_fresh": fresh,
            "title_id": self.expected_title_id,
            "samples": self.count,
            "missing_records": self.missing_records,
            "producer_overwritten_records": self._overwritten,
            "reported_kernel_build": self._kernel,
            "reported_physical_bytes": None if self._physical is None else self._physical * 4096,
            "current_free_bytes": self._free * 4096 if fresh and self._free is not None else None,
            "current_frame_us": self._frame_us if fresh else None,
            "candidate_identity_verified": False,
            "guest_gameplay_verified": False,
            "memory_reclamation_authorized": False,
            "native_720p_verified": False,
            "transfer_authorized": False,
        }
