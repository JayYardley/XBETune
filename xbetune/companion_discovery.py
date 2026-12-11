"""XBD1 local Companion discovery candidates (never pairing or authentication).

Packet bytes match the portable C codec in XBETune-Companion. Only a
user-initiated local scan should call probe_adapter. Never automatically
trust a UDP response, connect to the advertised host or enable file writes.
"""
from __future__ import annotations
from contextlib import closing
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import secrets
import socket
import struct
import time
from .xbox_discovery import LocalAdapter, MAX_LOCAL_ADAPTERS

FRAME = struct.Struct("<4sHHIQIH6s")
FRAME_BYTES = FRAME.size
MAGIC = b"XBD1"
REQUEST = 1
CANDIDATE = 2
LIVE_CAPABILITY = 1
DEFAULT_UDP_PORT = 18743
MAX_DATAGRAMS = 32
MAX_CANDIDATES = 8

@dataclass(frozen=True)
class DiscoveryFrame:
    kind: int
    challenge: int
    capabilities: int = 0
    listener_port: int = 0

@dataclass(frozen=True)
class CompanionLead:
    host: str
    source_address: str
    interface: str
    network: str
    kind: str = "unverified_companion_hint"

@dataclass(frozen=True)
class DiscoveryScan:
    leads: tuple[CompanionLead, ...]
    failed_interfaces: tuple[str, ...]

def _valid(f):
    if not isinstance(f, DiscoveryFrame):
        return False
    if not all(type(n) is int for n in (f.kind, f.challenge, f.capabilities, f.listener_port)):
        return False
    if not 1 <= f.challenge <= 0xffffffffffffffff or not 0 <= f.listener_port <= 65535:
        return False
    if f.kind == REQUEST:
        return f.capabilities == 0
    if f.kind == CANDIDATE:
        return f.capabilities == LIVE_CAPABILITY and f.listener_port == 0
    return False

def encode(frame: DiscoveryFrame) -> bytes:
    if not _valid(frame):
        raise ValueError("Invalid XBD1 discovery frame")
    return FRAME.pack(MAGIC, 1, frame.kind, FRAME_BYTES, frame.challenge,
                      frame.capabilities, frame.listener_port, bytes(6))

def decode(wire: bytes) -> DiscoveryFrame:
    if not isinstance(wire, (bytes, bytearray, memoryview)) or len(wire) != FRAME_BYTES:
        raise ValueError("Invalid XBD1 frame length")
    magic, version, kind, length, nonce, capabilities, port, reserved = FRAME.unpack(wire)
    frame = DiscoveryFrame(kind, nonce, capabilities, port)
    if magic != MAGIC or version != 1 or length != FRAME_BYTES or reserved != bytes(6) or not _valid(frame):
        raise ValueError("Invalid XBD1 discovery frame")
    return frame

def matches(request: DiscoveryFrame, candidate: DiscoveryFrame) -> bool:
    """Challenge correlation only, NOT proof of Xbox identity."""
    return (_valid(request) and _valid(candidate) and
            request.kind == REQUEST and candidate.kind == CANDIDATE and
            request.challenge == candidate.challenge)

def new_challenge() -> int:
    """Caller is responsible for protecting subsequent paired session keys."""
    return secrets.randbits(64) or secrets.randbits(64) or 1

def probe_adapter(adapter: LocalAdapter, *, socket_factory=socket.socket,
                  clock=time.monotonic, challenge=None, timeout=0.5,
                  udp_port=DEFAULT_UDP_PORT, stopped=lambda: False) -> tuple[CompanionLead, ...]:
    """Send exactly one bounded UDP discovery query from the Xbox-facing NIC.

    No TCP connection, credentials, trust or pairing. A reply must match the
    fresh challenge and the directly attached source subnet. Failures to bind
    or send propagate so a manager can report a truthful adapter diagnostic.
    """
    if not isinstance(adapter, LocalAdapter) or not 0 < timeout <= 2.0 or not 1 <= udp_port <= 65535:
        raise ValueError("Invalid local discovery interface or limits")
    if stopped():
        return ()
    nonce = new_challenge() if challenge is None else challenge
    request = DiscoveryFrame(REQUEST, nonce)
    packet = encode(request)
    matches_seen = set()
    found = []
    with closing(socket_factory(socket.AF_INET, socket.SOCK_DGRAM)) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind((adapter.address, 0))
        sock.settimeout(timeout)
        sock.sendto(packet, (str(adapter.network.broadcast_address), udp_port))
        deadline = clock() + timeout
        for _ in range(MAX_DATAGRAMS):
            if stopped() or len(found) >= MAX_CANDIDATES:
                break
            remaining = deadline - clock()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                wire, peer = sock.recvfrom(128)
            except socket.timeout:
                break
            try:
                response = decode(wire)
                host = ipaddress.IPv4Address(peer[0])
            except (ValueError, TypeError, IndexError):
                continue
            if not matches(request, response):
                continue
            if (host not in adapter.network or str(host) == adapter.address or
                host in (adapter.network.broadcast_address, adapter.network.network_address) or
                host in matches_seen):
                continue
            matches_seen.add(host)
            found.append(CompanionLead(str(host), adapter.address, adapter.name, str(adapter.network)))
    return tuple(found)

def discover_all(adapters, *, stopped=lambda: False, probe=probe_adapter) -> DiscoveryScan:
    """Source-bound local probes; a failed NIC does not hide other results."""
    adapters = tuple(adapters)
    if len(adapters) > MAX_LOCAL_ADAPTERS or not all(isinstance(a, LocalAdapter) for a in adapters):
        raise ValueError("Invalid discovery interface plan")
    if not adapters or stopped():
        return DiscoveryScan((), ())
    def each(adapter):
        if stopped():
            return (), None
        try:
            return tuple(probe(adapter, stopped=stopped)), None
        except OSError as exc:
            return (), f"{adapter.name}: {type(exc).__name__}"
    with ThreadPoolExecutor(max_workers=min(len(adapters), 3)) as pool:
        answers = tuple(pool.map(each, adapters))
    return DiscoveryScan(tuple(lead for leads, _ in answers for lead in leads),
                         tuple(error for _, error in answers if error))
