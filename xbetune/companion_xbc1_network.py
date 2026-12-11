"""Single-owner opt-in XBC1 research TCP receiver for a trusted local network.

No discovery, pairing, remote commands, guest writes, retries, TLS, or game
patches. Exactly one preapproved peer and exact session key/ID/title. Source
network address is a route restriction, not a cryptographic console identity.
"""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import select
import socket
import time

from .companion_xbc1 import ObservationSession, TELEMETRY_WIRE
from .companion_boot_identity import BoundTelemetrySession, WIRE as BOOT_WIRE
from .companion_video_link import WIRE_BYTES as VIDEO_WIRE
from .overlay_companion import CompanionError


def _address(value):
    if type(value) is not str or value.strip() != value:
        raise CompanionError("A numeric local IPv4 address is required")
    try:
        return ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as exc:
        raise CompanionError("A numeric local IPv4 address is required") from exc


def _trusted(ip):
    # Explicit RFC1918 or directly connected link-local only. Python's
    # is_private also includes some IANA special-use space, so it is not a
    # sufficient allowlist for opening a plaintext LAN receiver.
    ranges = ("10.0.0.0/8", "172.16.0.0/12",
              "192.168.0.0/16", "169.254.0.0/16")
    return (any(ip in ipaddress.IPv4Network(net) for net in ranges)
            and not (ip.is_multicast or ip.is_reserved or ip.is_unspecified)
            and ip.packed[-1] not in (0, 255))


@dataclass(frozen=True)
class Listener:
    bind_ip: str = "127.0.0.1"
    peer_ip: str = "127.0.0.1"
    port: int = 18742
    allow_private_lan: bool = False
    accept_seconds: float = 30.0
    frame_seconds: float = 3.0
    limit: int = 4096

    def __post_init__(self):
        own, peer = _address(self.bind_ip), _address(self.peer_ip)
        if type(self.port) is not int or not 0 <= self.port <= 65535:
            raise CompanionError("Invalid listener port")
        if type(self.limit) is not int or not 1 <= self.limit <= 4096:
            raise CompanionError("Receiver limit must be 1 to 4096 frames")
        for value, minimum, maximum in (
                (self.accept_seconds, 1, 180), (self.frame_seconds, 1, 10)):
            if (type(value) not in (float, int) or not minimum <= value <= maximum):
                raise CompanionError("Invalid receiver deadline")
        if own == ipaddress.IPv4Address("127.0.0.1"):
            if peer != own or self.allow_private_lan:
                raise CompanionError("Loopback mode only accepts 127.0.0.1")
        elif (self.allow_private_lan is not True or not _trusted(own)
              or not _trusted(peer) or peer == own):
            raise CompanionError("LAN mode needs two distinct trusted local IPv4 addresses and explicit approval")


def _wait(sock, read, deadline, stopped):
    while True:
        if stopped():
            raise CompanionError("Companion receiver cancelled")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CompanionError("Companion network deadline expired")
        try:
            ready, writable, _ = select.select([sock] if read else [],
                                               [] if read else [sock],
                                               [], min(.1, remaining))
        except (OSError, ValueError) as exc:
            raise CompanionError("Companion socket wait failed") from exc
        if ready or writable:
            return


def read_exact(sock, length, seconds, *, stopped=lambda: False):
    if type(length) is not int or not 0 < length <= BOOT_WIRE:
        raise CompanionError("Invalid bounded receive length")
    deadline = time.monotonic() + seconds
    data = bytearray()
    while len(data) < length:
        _wait(sock, True, deadline, stopped)
        try:
            chunk = sock.recv(length - len(data))
        except (OSError, TimeoutError) as exc:
            raise CompanionError("Companion receive failed") from exc
        if not chunk:
            if not data:
                return None
            raise CompanionError("Truncated Companion packet")
        data.extend(chunk)
    return bytes(data)


def send_exact(sock, packet, seconds, *, stopped=lambda: False):
    deadline = time.monotonic() + seconds
    view = memoryview(packet)
    while view:
        _wait(sock, False, deadline, stopped)
        try:
            count = sock.send(view)
        except (OSError, TimeoutError) as exc:
            raise CompanionError("Companion ACK send failed") from exc
        if count <= 0:
            raise CompanionError("Companion disconnected before ACK")
        view = view[count:]


def run_listener(config, key, session_id, title_id, *,
                 on_listening=lambda port: None, on_sample=lambda snapshot: None,
                 stopped=lambda: False, socket_factory=socket.socket):
    """Run one approved receiver; return terminal research summary only.

    on_listening fires after successful bind, for the local UI's progress.
    Caller must run off the GUI thread and never mistake sample receipt for
    executable identity, framebuffer validation or deployment authority.
    """
    if not isinstance(config, Listener):
        raise CompanionError("Expected explicit receiver configuration")
    observation = ObservationSession(key, session_id, title_id)
    try:
        if stopped():
            raise CompanionError("Companion receiver cancelled")
        with socket_factory(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((config.bind_ip, config.port))
            server.listen(1)
            server.setblocking(False)
            on_listening(server.getsockname()[1])
            _wait(server, True, time.monotonic() + config.accept_seconds, stopped)
            try:
                client, remote = server.accept()
            except OSError as exc:
                raise CompanionError("Could not accept Companion peer") from exc
            with client:
                if remote[0] != config.peer_ip:
                    raise CompanionError("Unapproved network peer")
                client.setblocking(False)
                for _ in range(config.limit):
                    raw = read_exact(client, TELEMETRY_WIRE, config.frame_seconds,
                                     stopped=stopped)
                    if raw is None:
                        break
                    ack, snapshot = observation.accept(raw)
                    # Deliver only validated HMAC/title-scoped telemetry.
                    on_sample(snapshot)
                    send_exact(client, ack, config.frame_seconds, stopped=stopped)
    except OSError as exc:
        observation.close("failed")
        raise CompanionError("Could not bind or operate Companion listener") from exc
    except CompanionError:
        observation.close("failed")
        raise
    finally:
        observation.close()
    result = observation.snapshot()
    result["end_state"] = "closed"
    return result



def run_identity_bound_listener(config, key, session_id, prepared_targets, *,
                                ledger=None,
                                on_listening=lambda port: None,
                                on_identity=lambda claim: None,
                                on_sample=lambda snapshot: None,
                                on_video=lambda snapshot: None,
                                stopped=lambda: False,
                                socket_factory=socket.socket):
    """Explicit research mode: HMAC XBI1 must precede all XBC1 telemetry.

    No listener opens without an approved interface, peer and preprovisioned
    key/session. No fallback to unbound legacy telemetry on a failed prelude.
    A new XBE requires a fresh caller-provisioned session/key and new socket.
    """
    if not isinstance(config, Listener):
        raise CompanionError("Expected explicit receiver configuration")
    session = BoundTelemetrySession(key, session_id, prepared_targets, ledger=ledger)
    try:
        if stopped():
            raise CompanionError("Companion receiver cancelled")
        with socket_factory(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((config.bind_ip, config.port))
            server.listen(1)
            server.setblocking(False)
            on_listening(server.getsockname()[1])
            _wait(server, True, time.monotonic() + config.accept_seconds, stopped)
            try:
                client, remote = server.accept()
            except OSError as exc:
                raise CompanionError("Could not accept Companion peer") from exc
            with client:
                if remote[0] != config.peer_ip:
                    raise CompanionError("Unapproved network peer")
                client.setblocking(False)
                prelude = read_exact(client, BOOT_WIRE, config.frame_seconds,
                                     stopped=stopped)
                if prelude is None:
                    raise CompanionError("Companion boot identity prelude missing")
                ack, identity = session.accept_identity(prelude)
                send_exact(client, ack, config.frame_seconds, stopped=stopped)
                on_identity(identity)
                for _ in range(config.limit):
                    # XBC1 and XVD1 share one authenticated, boot-bound
                    # connection. Inspect only the 4-byte magic before
                    # reading the bounded exact-format remainder. XVD1
                    # video is best-effort/one-way with no ACK; XBC1 keeps
                    # its original ACK and serial sequence rules.
                    magic = read_exact(client, 4, config.frame_seconds,
                                       stopped=stopped)
                    if magic is None:
                        break
                    if magic == b"XBC1":
                        remaining = TELEMETRY_WIRE - 4
                        payload = read_exact(client, remaining, config.frame_seconds,
                                             stopped=stopped)
                        if payload is None:
                            raise CompanionError("Truncated XBC1 telemetry frame")
                        ack, snap = session.accept_telemetry(magic + payload)
                        # A stale title or replay is rejected before callback/ACK.
                        on_sample(snap)
                        send_exact(client, ack, config.frame_seconds, stopped=stopped)
                    elif magic == b"XVD1":
                        remaining = VIDEO_WIRE - 4
                        payload = read_exact(client, remaining, config.frame_seconds,
                                             stopped=stopped)
                        if payload is None:
                            raise CompanionError("Truncated XVD1 video frame")
                        snap = session.accept_video(magic + payload)
                        on_video(snap)
                    else:
                        raise CompanionError("Unrecognized identity-bound frame kind")
    except OSError as exc:
        session.close("failed")
        raise CompanionError("Could not bind or operate Companion listener") from exc
    except CompanionError:
        session.close("failed")
        raise
    finally:
        session.close()
    result = session.snapshot()
    result["end_state"] = "closed"
    return result
