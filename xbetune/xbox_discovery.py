"""Opt-in discovery of Xbox-like FTP greetings on one directly attached subnet.

No credentials, authentication attempts, service commands, or public addresses.
A matching banner is a lead, not authenticated console identity.
"""
import ipaddress,socket,re
from concurrent.futures import ThreadPoolExecutor
from .xbox_deploy import local_address,DeploymentError

def scan_network(address,prefix):
    ip=ipaddress.IPv4Address(local_address(address))
    if ip.is_loopback or type(prefix)!=int or not 1<=prefix<=30:
        raise DeploymentError("Choose a connected private IPv4 adapter")
    # Never expand beyond the actual interface network or a /24.
    network=ipaddress.IPv4Network((ip,max(24,prefix)),strict=False)
    local_address(str(network.network_address));local_address(str(network.broadcast_address))
    return network

def probe(host):
    try:
        with socket.create_connection((host,21),timeout=.45) as sock:
            sock.settimeout(.45);raw=sock.recv(512)
        banner=raw.decode("ascii","replace")
        if banner.startswith("220") and re.search(r"\b(xbox|unleashx|evox|evolutionx|xbmc|avalaunch|xboxftp)\b",banner,re.I):return host
    except OSError:pass
    return None

def discover(address,prefix,*,stopped=lambda:False,probe_host=probe):
    network=scan_network(address,prefix)
    hosts=[str(ip) for ip in network.hosts() if str(ip)!=address]
    result=[]
    # Batches limit simultaneous connections and cancellation latency.
    with ThreadPoolExecutor(max_workers=16) as pool:
        for i in range(0,len(hosts),16):
            if stopped():break
            for found in pool.map(probe_host,hosts[i:i+16]):
                if found:result.append(found)
    return result
