"""XBI1 v1: opt-in authenticated *boot declaration* before XBC1 telemetry.

Cross-language companion implementation: include/xbt_boot_identity.h and
src/boot_identity.c. A matching HMAC binds a producer's claim to one fresh
pre-provisioned session and an exact prepared path/XBE/INI tuple. It cannot
independently attest loaded code, INI consumption, Xbox hardware or gameplay.

This is deliberately a separate protocol prelude, not a change to the
legacy 128-byte XBC1 telemetry frames or the ordinary FTP/patch workflow.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import re
import struct

from .companion_xbc1 import ObservationSession, seal_ack
from .companion_video_link import VideoLatch, open_video
from .overlay_companion import CompanionError

DOMAIN = b"XBETune Companion XBI1 boot identity v1"
BODY = struct.Struct("<4sHHIQII16s32s32s32sI16s")
WIRE = BODY.size + 32
assert BODY.size == 160 and WIRE == 192
BOOT_KIND = 1
HAS_INI = 1
ZERO32 = bytes(32)
ZERO16 = bytes(16)
HEX = re.compile(r"[0-9a-f]{64}\Z")
RELPATH_MAX = 230


def _require(value, why):
    if not value:
        raise CompanionError(why)


def _hexsha(value):
    _require(type(value) is str and HEX.fullmatch(value),
             "Expected lowercase exact SHA-256 digest")
    _require(value != "0" * 64, "Empty or zero SHA-256 identity")
    return bytes.fromhex(value)


def _u32(value):
    _require(type(value) is int and 0 <= value <= 0xFFFFFFFF,
             "Invalid 32-bit boot identity field")
    return value


def _session(value):
    _require(type(value) is int and 1 <= value <= 0xFFFFFFFFFFFFFFFF,
             "A fresh nonzero 64-bit session is required")
    return value


def _key(key):
    _require(type(key) is bytes and len(key) == 32 and any(key),
             "An out-of-band nonzero 32-byte XBC1 session key is required")
    return key


def path_digest(relative):
    """Same ASCII, lowercase slash-normalized path hash as C, not basename."""
    _require(type(relative) is str and 1 <= len(relative) <= RELPATH_MAX,
             "Invalid relative Xbox executable path")
    path = relative.replace("\\", "/")
    _require(path.lower().endswith(".xbe")
             and all(32 <= ord(ch) <= 126 and ch not in '<>"|?*:' for ch in path),
             "Unsupported executable path")
    parts = path.split("/")
    _require(all(part not in ("", ".", "..") and
                 not part.endswith((" ", ".")) for part in parts),
             "Untrusted executable path component")
    return hashlib.sha256(path.lower().encode("ascii")).digest()


@dataclass(frozen=True)
class BootClaim:
    session: int
    title_id: int
    boot_epoch: int
    nonce: bytes
    xbe_sha256: bytes
    path_sha256: bytes
    ini_sha256: bytes
    ini_present: bool


def seal_claim(key, session, title_id, boot_epoch, nonce, executable_sha256,
               relative, ini_sha256=None):
    """Fixture/reference encoder. Does not run in retail games or attach code."""
    key = _key(key)
    session = _session(session)
    title_id = _u32(title_id)
    boot_epoch = _u32(boot_epoch)
    _require(title_id != 0 and boot_epoch != 0, "Missing title/boot epoch")
    _require(type(nonce) is bytes and len(nonce) == 16 and any(nonce),
             "A fresh secure 16-byte per-boot nonce is required")
    xbe = _hexsha(executable_sha256)
    path = path_digest(relative)
    ini = _hexsha(ini_sha256) if ini_sha256 is not None else ZERO32
    flags = HAS_INI if ini_sha256 is not None else 0
    body = BODY.pack(b"XBI1", 1, BOOT_KIND, BODY.size, session,
                     title_id, boot_epoch, nonce, xbe, path, ini, flags, ZERO16)
    return body + hmac.digest(key, DOMAIN + body, "sha256")


def open_claim(key, packet, *, session):
    """Authenticate before reading any field. No permissive future flags."""
    key = _key(key)
    session = _session(session)
    _require(type(packet) is bytes and len(packet) == WIRE,
             "Wrong XBI1 boot identity packet length")
    body, tag = packet[:-32], packet[-32:]
    _require(hmac.compare_digest(tag, hmac.digest(key, DOMAIN + body, "sha256")),
             "XBI1 boot identity authentication failed")
    (magic, version, kind, declared, actual_session, title, epoch,
     nonce, xbe, path, ini, flags, reserved) = BODY.unpack(body)
    _require(magic == b"XBI1" and version == 1 and kind == BOOT_KIND
             and declared == BODY.size and actual_session == session
             and title > 0 and epoch > 0 and flags in (0, HAS_INI)
             and reserved == ZERO16 and nonce != ZERO16
             and xbe != ZERO32 and path != ZERO32
             and ((flags == HAS_INI and ini != ZERO32)
                  or (flags == 0 and ini == ZERO32)),
             "Invalid XBI1 boot identity fields or session")
    return BootClaim(session, title, epoch, nonce, xbe, path, ini,
                     bool(flags & HAS_INI))


@dataclass(frozen=True)
class PreparedTarget:
    """A single *verified local file*, not an independently verified runtime."""
    relative: str
    title_id: int
    executable_sha256: str
    ini_sha256: str | None = None
    role: str = "patched"

    def __post_init__(self):
        path_digest(self.relative)
        _require(_u32(self.title_id) != 0, "Unknown XBE title ID")
        _hexsha(self.executable_sha256)
        if self.ini_sha256 is not None:
            _hexsha(self.ini_sha256)
        _require(self.role in ("patched", "unchanged", "entry_only"), "Unknown XBE role")

    @property
    def path_sha256(self):
        return path_digest(self.relative)


class EpochLedger:
    """Connection-local or explicitly shared bounded replay ledger.

    The application owns this ledger, retaining it across approved reconnects.
    Tokens are stored as one-way hashes; neither key nor nonce is exported.
    It cannot establish nonce entropy or durable anti-replay after restart.
    """
    def __init__(self, maximum=128):
        _require(type(maximum) is int and 1 <= maximum <= 1024,
                 "Invalid epoch ledger capacity")
        self.maximum = maximum
        self._used_sessions = set()
        self._used_nonces = set()
        self._used_keys = set()
        self._order = []

    def accept(self, session, nonce, key):
        _session(session)
        key = _key(key)
        _require(type(nonce) is bytes and len(nonce) == 16 and any(nonce),
                 "Invalid boot nonce")
        session_token = hashlib.sha256(b"XBI1/s/" + session.to_bytes(8, "little")).digest()
        nonce_token = hashlib.sha256(b"XBI1/n/" + nonce).digest()
        key_token = hashlib.sha256(b"XBI1/k/" + key).digest()
        _require(session_token not in self._used_sessions and
                 nonce_token not in self._used_nonces and
                 key_token not in self._used_keys,
                 "Reused XBI1 boot epoch, session or session key")
        if len(self._order) >= self.maximum:
            oldest_s, oldest_n, oldest_k = self._order.pop(0)
            self._used_sessions.remove(oldest_s)
            self._used_nonces.remove(oldest_n)
            self._used_keys.remove(oldest_k)
        self._order.append((session_token, nonce_token, key_token))
        self._used_sessions.add(session_token)
        self._used_nonces.add(nonce_token)
        self._used_keys.add(key_token)


class BoundTelemetrySession:
    """One boot claim, then normal XBC1 records; child XBE needs NEW session.

    This module is a research host gate. Candidate patch decisions are
    expressly outside its authority, even after matching telemetry.
    """
    def __init__(self, key, session, targets, *, ledger=None, clock=None):
        self._key = _key(key)
        self.session = _session(session)
        _require(type(targets) in (list, tuple) and 1 <= len(targets) <= 128,
                 "A bounded prepared XBE whitelist is required")
        _require(all(isinstance(t, PreparedTarget) for t in targets),
                 "Prepared target list must contain exact verified members")
        self.targets = {}
        for target in targets:
            keypath = target.path_sha256
            _require(keypath not in self.targets, "Ambiguous prepared XBE path")
            self.targets[keypath] = target
        self.ledger = ledger if ledger is not None else EpochLedger()
        _require(isinstance(self.ledger, EpochLedger), "Invalid epoch guard")
        self.clock = clock
        self.state = "waiting_identity"
        self._obs = None
        self.target = None
        self._boot_epoch = None
        self._video = VideoLatch(clock=clock)

    def close(self, reason="closed"):
        if self._obs is not None:
            self._obs.close(reason)
        self._video.close()
        self.state = ("failed" if reason == "failed" else "stale" if
                      reason == "stale" else "closed")
        self._key = b""

    def accept_identity(self, packet):
        if self.state != "waiting_identity":
            self.close("failed")
            raise CompanionError("Boot identity may only occur once at connection start")
        try:
            claim = open_claim(self._key, packet, session=self.session)
            target = self.targets.get(claim.path_sha256)
            _require(target is not None, "Unrecognised prepared XBE path claim")
            _require(claim.xbe_sha256 == _hexsha(target.executable_sha256)
                     and claim.title_id == target.title_id,
                     "Boot title or executable differs from prepared candidate")
            expected_ini = (_hexsha(target.ini_sha256)
                            if target.ini_sha256 is not None else ZERO32)
            _require(claim.ini_present == (target.ini_sha256 is not None)
                     and claim.ini_sha256 == expected_ini,
                     "INI boot claim differs from prepared configuration")
            self.ledger.accept(claim.session, claim.nonce, self._key)
            self.target = target
            self._boot_epoch = claim.boot_epoch
            args = {} if self.clock is None else {"clock": self.clock}
            self._obs = ObservationSession(self._key, self.session,
                                           target.title_id, **args)
            self.state = "identity_claim_accepted"
            # Sequence 0 acknowledges ONLY the verified boot prelude, not
            # a future telemetry frame. A different boot needs fresh keys.
            return seal_ack(self._key, self.session, 0), self.snapshot()
        except CompanionError:
            self.close("failed")
            raise

    def accept_telemetry(self, packet):
        if self.state not in ("identity_claim_accepted", "telemetry_live"):
            self.close("failed")
            raise CompanionError("Authenticated boot identity required before telemetry")
        try:
            ack, _ = self._obs.accept(packet)
            self.state = "telemetry_live"
            return ack, self.snapshot()
        except CompanionError:
            self.close("failed")
            raise

    def accept_video(self, packet):
        """XVD1 one-way video frame, only after authenticated XBI1.

        It has no ACK. A wrong session/epoch, altered HMAC, forbidden
        guest-monitor claim or repeated video sequence terminates
        this producer-bound connection and clears stale video.
        """
        if self.state not in ("identity_claim_accepted", "telemetry_live"):
            self.close("failed")
            raise CompanionError("Authenticated boot identity required before video")
        try:
            record = open_video(
                self._key, packet, session=self.session, epoch=self._boot_epoch)
            self._video.accept(record)
            return self.snapshot()
        except CompanionError:
            self.close("failed")
            raise

    def snapshot(self):
        if self._obs is not None:
            metrics = self._obs.snapshot()
            if metrics["state"] == "stale":
                self.close("stale")
        else:
            metrics = {}
        fresh = self.state == "telemetry_live" and metrics.get("telemetry_fresh") is True
        return {
            "schema": "xbetune-companion-xbi1-research-v1",
            "state": self.state,
            "session_authenticated": (self.state in
                ("identity_claim_accepted", "telemetry_live")),
            "identity_claim_matched_prepared_file": self.target is not None
                and self.state in ("identity_claim_accepted", "telemetry_live"),
            "member_path": self.target.relative if self.target else None,
            "member_role": self.target.role if self.target else None,
            "claimed_title_id": self.target.title_id if self.target else None,
            "boot_epoch_reported": self._boot_epoch,
            "fresh_authenticated_telemetry": fresh,
            "samples": metrics.get("samples", 0),
            "missing_records": metrics.get("missing_records", 0),
            "current_free_bytes": metrics.get("current_free_bytes") if fresh else None,
            "current_frame_us": metrics.get("current_frame_us") if fresh else None,
            "video": self._video.snapshot() if self.state in (
                "identity_claim_accepted", "telemetry_live") else None,
            "loaded_executable_independently_verified": False,
            "ini_consumption_verified": False,
            "console_pairing_verified": False,
            "gameplay_verified": False,
            "memory_optimisation_authorised": False,
            "hd_rendering_verified": False,
            "automatic_patch_authorised": False,
        }
