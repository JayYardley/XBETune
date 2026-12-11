import pytest
import socket
from xbetune import companion_discovery as D
from xbetune.xbox_discovery import local_adapters

def test_xbd1_wire_matches_portable_c_vectors():
    q=D.DiscoveryFrame(D.REQUEST, 0x1122334455667788, 0, 0x4936)
    c=D.DiscoveryFrame(D.CANDIDATE, q.challenge, D.LIVE_CAPABILITY, 0)
    request=bytes.fromhex("58 42 44 31 01 00 01 00 20 00 00 00 88 77 66 55 44 33 22 11 00 00 00 00 36 49 00 00 00 00 00 00")
    candidate=bytes.fromhex("58 42 44 31 01 00 02 00 20 00 00 00 88 77 66 55 44 33 22 11 01 00 00 00 00 00 00 00 00 00 00 00")
    assert D.FRAME_BYTES==32
    assert D.encode(q)==request and D.encode(c)==candidate
    assert D.decode(request)==q and D.decode(candidate)==c
    assert D.matches(q,c)
    assert not D.matches(q,D.DiscoveryFrame(D.CANDIDATE,q.challenge+1,1,0))
    assert not D.matches(c,q)

def test_refuse_malformed_unknown_or_reserved_packets():
    response=D.encode(D.DiscoveryFrame(D.CANDIDATE,19,1))
    for n in range(32):
        with pytest.raises(ValueError):D.decode(response[:n])
    for at in list(range(12))+list(range(20,32)):
        b=bytearray(response);b[at]^=128
        with pytest.raises(ValueError):D.decode(b)
    for x in (D.DiscoveryFrame(D.REQUEST,0),D.DiscoveryFrame(D.CANDIDATE,1,0),
              D.DiscoveryFrame(D.CANDIDATE,1,1,443),D.DiscoveryFrame(D.REQUEST,1,1),
              D.DiscoveryFrame(3,1),D.DiscoveryFrame(D.REQUEST,1,0,-1)):
        with pytest.raises(ValueError):D.encode(x)
    with pytest.raises(ValueError):D.decode(None)

def test_udp_probe_only_on_xbox_facing_adapter_and_no_trust():
    adapters=local_adapters([("Wi-Fi","192.168.8.11",24),
                             ("Ethernet (ICS)","192.168.137.1",24)])
    eth=adapters[1]
    nonce=0x123456789
    valid=D.encode(D.DiscoveryFrame(D.CANDIDATE,nonce,1))
    wrong=D.encode(D.DiscoveryFrame(D.CANDIDATE,nonce+1,1))
    sockets=[]
    class FakeSocket:
        def __init__(self):
            self.bound=None;self.sent=None;self.options=[]
            self.replies=[
                (wrong,("192.168.137.42",18743)),
                (valid,("192.168.8.13",18743)),
                (valid,("192.168.137.42",18743)),
                (valid,("192.168.137.42",18743)),
            ]
        def setsockopt(self,*args):self.options.append(args)
        def bind(self,address):self.bound=address
        def settimeout(self,timeout):assert timeout>0
        def sendto(self,data,target):self.sent=(data,target)
        def recvfrom(self,n):
            if self.replies:return self.replies.pop(0)
            raise socket.timeout()
        def close(self):pass
    def make_socket(*args):
        sock=FakeSocket();sockets.append(sock);return sock
    leads=D.probe_adapter(eth,socket_factory=make_socket,challenge=nonce,timeout=.5)
    assert len(leads)==1
    assert leads[0].host=="192.168.137.42"
    assert leads[0].kind=="unverified_companion_hint"
    sock=sockets[0]
    assert sock.bound==("192.168.137.1",0)
    assert sock.sent[1]==("192.168.137.255",D.DEFAULT_UDP_PORT)
    assert D.decode(sock.sent[0])==D.DiscoveryFrame(D.REQUEST,nonce)

def test_interface_failure_does_not_hide_other_ics_candidate():
    adapters=local_adapters([("Wi-Fi","192.168.8.11",24),
                             ("Ethernet","192.168.137.1",24)])
    def probe(adapter,*,stopped):
        if adapter.name=="Wi-Fi":raise OSError("not bound")
        return (D.CompanionLead("192.168.137.7",adapter.address,adapter.name,str(adapter.network)),)
    result=D.discover_all(adapters,probe=probe)
    assert len(result.leads)==1 and result.leads[0].host=="192.168.137.7"
    assert result.failed_interfaces==("Wi-Fi: OSError",)
    assert D.discover_all(adapters,stopped=lambda: True,probe=probe)==D.DiscoveryScan((),())
