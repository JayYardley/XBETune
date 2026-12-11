"""Opt-in, bounded discovery of possible Xbox dashboard FTP services.

The FTP banner is only a lead, never authenticated Xbox or Companion identity.
Probes are bound to each selected PC adapter so a Wi-Fi default route does not
silently become the source of an ICS/Ethernet probe.
"""
import ipaddress
import socket
import re
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor
from .xbox_deploy import local_address, DeploymentError

MAX_LOCAL_ADAPTERS = 12
# Clearly labelled remote/tunnel interfaces need separate user approval.
# This is a UX heuristic, not a security or routing guarantee.
_REMOTE_NAMES = ("tailscale", "zerotier", "wireguard", "openvpn", "tun adapter",
                 "tap-windows", "vpn", "hamachi", "nordlynx")

@dataclass(frozen=True)
class LocalAdapter:
    name: str
    address: str
    prefix: int
    network: ipaddress.IPv4Network

@dataclass(frozen=True)
class FtpLead:
    host: str
    source_address: str
    interface: str
    network: str
    kind: str = "unverified_ftp_banner"

def scan_network(address, prefix):
    ip = ipaddress.IPv4Address(local_address(address))
    if ip.is_loopback or type(prefix) is not int or not 1 <= prefix <= 30:
        raise DeploymentError("Choose a connected private IPv4 adapter")
    # Never expand beyond the actual interface network or a /24.
    network = ipaddress.IPv4Network((ip, max(24, prefix)), strict=False)
    local_address(str(network.network_address))
    local_address(str(network.broadcast_address))
    return network

def local_adapters(entries):
    """Plan bounded scans from (adapter name, IP, prefix) supplied by the OS.

    Does not authenticate or connect, and intentionally retains independent
    adapters in different subnets (e.g. Wi-Fi .8 and Ethernet/ICS .137).
    """
    result = []
    seen = set()
    for name, address, prefix in entries:
        if not isinstance(name, str) or any(term in name.casefold() for term in _REMOTE_NAMES):
            continue
        try:
            net = scan_network(address, prefix)
            ip = ipaddress.IPv4Address(local_address(address))
        except (ValueError, TypeError):
            continue
        if ip in (net.network_address, net.broadcast_address):
            continue
        identity = (str(ip), str(net))
        if identity in seen:
            continue
        seen.add(identity)
        result.append(LocalAdapter(name[:120], str(ip), prefix, net))
        if len(result) > MAX_LOCAL_ADAPTERS:
            raise DeploymentError("Too many local adapters to scan safely; enter the Xbox IP manually")
    return result

def probe(host, source_ip=None):
    try:
        args = {"timeout": .45}
        if source_ip is not None:
            args["source_address"] = (local_address(source_ip), 0)
        with socket.create_connection((host, 21), **args) as sock:
            sock.settimeout(.45)
            raw = sock.recv(512)
        banner = raw.decode("ascii", "replace")
        if banner.startswith("220") and re.search(
            r"\b(xbox|unleashx|evox|evolutionx|xbmc|avalaunch|xboxftp)\b", banner, re.I
        ):
            return host
    except OSError:
        pass
    return None

def discover(address, prefix, *, stopped=lambda: False, probe_host=probe):
    """Legacy single-interface FTP scan, kept for existing integrations."""
    network = scan_network(address, prefix)
    hosts = [str(ip) for ip in network.hosts() if str(ip) != address]
    result = []
    with ThreadPoolExecutor(max_workers=16) as pool:
        for i in range(0, len(hosts), 16):
            if stopped():
                break
            for found in pool.map(probe_host, hosts[i:i + 16]):
                if found:
                    result.append(found)
    return result

def discover_all(adapters, *, stopped=lambda: False, probe_host=probe):
    """Probe all planned directly reachable private interfaces.

    Only invoked after a user requests discovery. Source-bind each probe;
    return an unverified route-scoped FTP lead, not a paired identity. Scans
    at most three independent /24-or-smaller networks concurrently.
    """
    adapters = tuple(adapters)
    if len(adapters) > MAX_LOCAL_ADAPTERS:
        raise DeploymentError("Too many local adapters to scan safely")
    if not all(isinstance(a, LocalAdapter) for a in adapters):
        raise DeploymentError("Invalid local adapter plan")
    if not adapters or stopped():
        return []
    def check(adapter):
        if stopped():
            return []
        def bound(host):
            if stopped():
                return None
            return probe_host(host, source_ip=adapter.address)
        return [FtpLead(host, adapter.address, adapter.name, str(adapter.network))
                for host in discover(adapter.address, adapter.prefix,
                                     stopped=stopped, probe_host=bound)]
    # map() preserves interface order so the displayed interface is stable.
    with ThreadPoolExecutor(max_workers=min(3, len(adapters))) as pool:
        result = [lead for group in pool.map(check, adapters) for lead in group]
    return result
