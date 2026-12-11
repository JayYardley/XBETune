"""Opt-in, bounded FTP-greeting discovery on attached private IPv4 networks.

The user clicks Find Xbox to start a read-only scan. A greeting is a lead,
not proof of console identity, pairing, Companion telemetry, or a game test.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import ipaddress
import re
import socket

from .xbox_deploy import DeploymentError, local_address

MAX_NETWORKS = 8
BATCH_SIZE = 32
_ICS = ipaddress.IPv4Network("192.168.137.0/24")


@dataclass(frozen=True)
class NetworkPlan:
    network: ipaddress.IPv4Network
    local_addresses: tuple[str, ...]


def scan_network(address, prefix):
    ip = ipaddress.IPv4Address(local_address(address))
    if ip.is_loopback or type(prefix) is not int or not 1 <= prefix <= 30:
        raise DeploymentError("Choose a connected private IPv4 adapter")
    # A /16 host network must never turn into a 65,000-host scan.
    network = ipaddress.IPv4Network((ip, max(24, prefix)), strict=False)
    local_address(str(network.network_address))
    local_address(str(network.broadcast_address))
    return network


def plan_networks(adapters):
    """Deduplicate connected subnets; search a common Windows ICS LAN first.

    Invalid/non-private adapter entries are ignored, not treated as network
    targets. Excessive network counts fail closed instead of silently skipping
    potential consoles or probing an unexpectedly large host collection.
    """
    found = {}
    for entry in adapters:
        try:
            address, prefix = entry
            network = scan_network(address, prefix)
            own_ip = local_address(address)
        except (TypeError, ValueError):
            continue
        found.setdefault(network, set()).add(own_ip)
    if len(found) > MAX_NETWORKS:
        raise DeploymentError("Too many active private networks for a safe automatic search. Disconnect unused virtual adapters or enter the Xbox IP manually.")

    def priority(network):
        return (0 if network.subnet_of(_ICS) else
                2 if network.network_address.is_link_local else 1,
                int(network.network_address), network.prefixlen)

    return tuple(NetworkPlan(network, tuple(sorted(found[network])))
                 for network in sorted(found, key=priority))


def probe(host):
    """Read at most one short FTP welcome; never send login or FTP commands."""
    try:
        with socket.create_connection((host, 21), timeout=.45) as sock:
            sock.settimeout(.45)
            raw = sock.recv(512)
        banner = raw.decode("ascii", "replace")
        if banner.startswith("220") and re.search(
                r"\b(xbox|unleashx|evox|evolutionx|xbmc|avalaunch|xboxftp)\b",
                banner, re.I):
            return host
    except OSError:
        pass
    return None


def discover_many(adapters, *, stopped=lambda: False, probe_host=probe):
    """Scan every planned private subnet once, excluding all PC adapter IPs.

    Only a matching probed address may be returned. Cancellation is checked
    between batches, with at most BATCH_SIZE short socket attempts in flight.
    """
    plans = plan_networks(adapters)
    own = {address for plan in plans for address in plan.local_addresses}
    hosts = []
    for plan in plans:
        hosts.extend(str(ip) for ip in plan.network.hosts() if str(ip) not in own)
    results = []
    with ThreadPoolExecutor(max_workers=BATCH_SIZE) as pool:
        for start in range(0, len(hosts), BATCH_SIZE):
            if stopped():
                return []
            batch = hosts[start:start + BATCH_SIZE]
            responses = pool.map(probe_host, batch)
            for address, response in zip(batch, responses):
                if response == address:
                    results.append(address)
    return [] if stopped() else results


def discover(address, prefix, *, stopped=lambda: False, probe_host=probe):
    """Backward-compatible single-adapter scan used by older tooling."""
    # Maintain the old invalid-input error behavior before planning.
    scan_network(address, prefix)
    return discover_many(((address, prefix),), stopped=stopped, probe_host=probe_host)
