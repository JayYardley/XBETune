"""Bounded, opt-in XBD1 guest-initiated discovery for authored Companion tests.

This matches Companion's research-only nxdk UDP announcement and response
constructor. A validated nonce response identifies only an untrusted network
candidate, never a paired console, authenticated telemetry or FTP permission.

No broadcast, no default listener, no discovery outside an explicitly chosen
directly attached private subnet. Operates on one socket and one worker owner.
"""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import select
import socket
import time

from .companion_discovery import CANDIDATE, REQUEST, decode, encode, new_request, correlate
from .overlay_companion import CompanionError
from .xbox_discovery import scan_network

MAX_PACKETS = 64
MAX_CHALLENGES = 16
MAX_CANDIDATES = 8


@dataclass(frozen=True)
class AnnouncementListener:
    """An owned local adapter, never wildcard or the OS default route."""

    bind_ip: str
    prefix: int
    port: int = 18743
    seconds: int = 20
    allow_loopback_research: bool = False

    def __post_init__(self):
        if type(self.bind_ip) is not str or self.bind_ip != self.bind_ip.strip():
            raise CompanionError("Choose one numerical PC interface address")
        if type(self.port) is not int or not 0 <= self.port <= 65535:
            raise CompanionError("Invalid research UDP listener port")
        if type(self.seconds) is not int or not 1 <= self.seconds <= 60:
            raise CompanionError("Discovery time must be 1 to 60 seconds")
        if self.allow_loopback_research:
            if self.bind_ip != "127.0.0.1" or self.prefix != 8:
                raise CompanionError("Loopback research is restricted to 127.0.0.1/8")
        else:
            try:
                scan_network(self.bind_ip, self.prefix)
            except ValueError as exc:
                raise CompanionError("Choose a connected, directly attached private IPv4 interface") from exc

    @property
    def network(self):
        if self.allow_loopback_research:
            return ipaddress.IPv4Network("127.0.0.0/8")
        return scan_network(self.bind_ip, self.prefix)


def run_discovery(config, *, on_listening=lambda port: None,
                  on_candidate=lambda ip: None, stopped=lambda: False,
                  socket_factory=socket.socket, clock=time.monotonic):
    """Listen for an authored XBD1 guest announcement, issue fresh challenge.

    The caller must have explicitly approved the selected binding interface.
    Emit ONLY untrusted candidate IP hints, never claimed secure connection.
    Reply to an announcement with one fresh XBD1 REQUEST on the same UDP
    4-tuple, then accept CANDIDATE only when the echoed nonce matches.
    A guest cannot turn this callback into a TCP session or file transfer.
    """
    if not isinstance(config, AnnouncementListener):
        raise CompanionError("Expected a bounded XBD1 listener")
    if stopped():
        return {"schema": "xbetune-xbd1-discovery-research-v1",
                "state": "cancelled", "candidates": [], "received": 0,
                "refused": 0, "challenge_sent": 0,
                "authenticated": False, "encrypted": False}
    network = config.network
    local = ipaddress.IPv4Address(config.bind_ip)
    received = refused = challenge_sent = 0
    pending = {}
    seen_announcements = set()
    candidates = []
    state = "finished"
    try:
        with socket_factory(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((config.bind_ip, config.port))
            sock.setblocking(False)
            on_listening(sock.getsockname()[1])
            deadline = clock() + config.seconds
            while clock() < deadline and received < MAX_PACKETS:
                if stopped():
                    state = "cancelled"
                    candidates = []
                    break
                remaining = deadline - clock()
                try:
                    readable, _, _ = select.select([sock], [], [], min(0.1, max(0.0, remaining)))
                except (OSError, ValueError) as exc:
                    raise CompanionError("XBD1 UDP listener failed") from exc
                if not readable:
                    continue
                try:
                    packet, addr = sock.recvfrom(128)
                except BlockingIOError:
                    continue
                except OSError as exc:
                    raise CompanionError("XBD1 UDP receive failed") from exc
                received += 1
                try:
                    if len(addr) != 2 or not isinstance(addr[1], int) or not 1 <= addr[1] <= 65535:
                        raise CompanionError("Invalid discovery source")
                    peer = ipaddress.IPv4Address(addr[0])
                    if peer not in network or (peer == local and not config.allow_loopback_research) or (
                        config.allow_loopback_research and str(peer) != "127.0.0.1"):
                        raise CompanionError("Discovery source not on approved interface")
                    hint = decode(packet)
                    if hint.kind == REQUEST:
                        # A guest announcement has no TCP listener port; it
                        # never authorizes connection to a port it advertises.
                        if hint.port or challenge_sent >= MAX_CHALLENGES:
                            raise CompanionError("Unapproved discovery announcement")
                        claim = (addr[0], addr[1], hint.challenge)
                        if claim in seen_announcements:
                            raise CompanionError("Duplicate discovery announcement")
                        seen_announcements.add(claim)
                        challenge = encode(new_request())
                        # Do not reflect more bytes than we received.
                        if sock.sendto(challenge, addr) != len(challenge):
                            raise CompanionError("XBD1 UDP challenge send failed")
                        pending[addr] = (challenge, clock() + 3.0)
                        challenge_sent += 1
                    elif hint.kind == CANDIDATE:
                        item = pending.get(addr)
                        if item is None or clock() > item[1] or not correlate(item[0], packet):
                            raise CompanionError("Unsolicited, expired or mismatched discovery hint")
                        del pending[addr]
                        if addr[0] not in candidates:
                            if len(candidates) >= MAX_CANDIDATES:
                                raise CompanionError("Too many discovery candidates")
                            candidates.append(addr[0])
                            on_candidate(addr[0])
                    else:
                        raise CompanionError("Invalid discovery frame kind")
                except (CompanionError, ValueError, OSError):
                    refused += 1
                if len(candidates) == MAX_CANDIDATES:
                    break
    except OSError as exc:
        raise CompanionError("Could not open XBD1 research UDP listener") from exc
    return {
        "schema": "xbetune-xbd1-discovery-research-v1",
        "state": state,
        "candidates": [] if state == "cancelled" else candidates,
        "received": received,
        "refused": refused,
        "challenge_sent": challenge_sent,
        "authenticated": False,
        "encrypted": False,
    }


def interface_prefix(bind_ip, adapters):
    """Verify selected PC IP is assigned before exposing a LAN UDP socket."""
    if bind_ip == "127.0.0.1":
        return 8
    for address, prefix in adapters:
        if address == bind_ip:
            network = scan_network(address, prefix)
            return network.prefixlen
    raise CompanionError("The selected PC IPv4 is not on an active local adapter")
