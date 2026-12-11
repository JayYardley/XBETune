import pytest
from xbetune import xbox_discovery as D

def test_bounded_local_network():
    assert str(D.scan_network("192.168.4.12",16))=="192.168.4.0/24"
    assert str(D.scan_network("192.168.4.12",28))=="192.168.4.0/28"
    for ip in ("8.8.8.8","127.0.0.1"):
        with pytest.raises(ValueError):D.scan_network(ip,24)

def test_discovery_is_bounded_and_opt_in():
    checked=[]
    def probe(ip):
        checked.append(ip)
        return ip if ip.endswith(".13") else None
    assert D.discover("192.168.4.12",28,probe_host=probe)==["192.168.4.13"]
    assert len(checked)==13 and "192.168.4.12" not in checked
    checked.clear()
    assert D.discover("192.168.4.12",24,probe_host=probe,stopped=lambda:True)==[]
    assert not checked

def test_dual_subnet_ics_discovery_is_bound_to_ethernet():
    entries=[
        ("Wi-Fi", "192.168.8.12", 24),
        ("Ethernet (Windows ICS)", "192.168.137.1", 24),
        ("Tailscale", "100.77.3.10", 24),
        ("Ethernet (Windows ICS)", "192.168.137.1", 24),
        ("Loopback", "127.0.0.1", 8),
    ]
    adapters=D.local_adapters(entries)
    assert [(str(a.network),a.address) for a in adapters]==[
        ("192.168.8.0/24","192.168.8.12"),
        ("192.168.137.0/24","192.168.137.1")]
    seen=set()
    def on_interface(host,*,source_ip):
        seen.add(source_ip)
        return host if host=="192.168.137.42" and source_ip=="192.168.137.1" else None
    leads=D.discover_all(adapters,probe_host=on_interface)
    assert len(leads)==1
    lead=leads[0]
    assert (lead.host,lead.source_address,lead.kind)==(
        "192.168.137.42","192.168.137.1","unverified_ftp_banner")
    assert seen=={"192.168.8.12","192.168.137.1"}

def test_scan_remains_bounded_and_does_not_scan_public_networks():
    entries=[("Public","8.8.8.8",24),("Downstream","192.168.137.1",28),
             ("Broken","192.168.137.1",32),("Wi-Fi","10.8.1.12",8)]
    a=D.local_adapters(entries)
    assert [str(x.network) for x in a]==["192.168.137.0/28","10.8.1.0/24"]
    assert D.discover_all(a,stopped=lambda:True,probe_host=lambda *_a,**_kw:1)==[]
    with pytest.raises(ValueError):
        D.discover_all([object()])

def test_source_binding_of_ftp_probe(monkeypatch):
    calls=[]
    class FakeSocket:
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def settimeout(self,value):calls.append(("timeout",value))
        def recv(self,count):return b"220 Welcome to UnleashX FTP\r\n"
    def dial(host,**kwargs):
        calls.append(("dial",host,kwargs));return FakeSocket()
    monkeypatch.setattr(D.socket,"create_connection",dial)
    assert D.probe("192.168.137.42",source_ip="192.168.137.1")=="192.168.137.42"
    assert calls[0]==("dial",("192.168.137.42",21),
                      {"timeout":.45,"source_address":("192.168.137.1",0)})
    calls.clear()
    assert D.probe("192.168.8.55")=="192.168.8.55"
    assert calls[0]==("dial",("192.168.8.55",21),{"timeout":.45})

def test_discovery_requires_explicit_plan_and_never_authenticates_ftp():
    adapters=D.local_adapters([("Ethernet","192.168.137.1",30)])
    leads=D.discover_all(adapters,probe_host=lambda host,*,source_ip:host)
    assert len(leads)==1 and leads[0].kind=="unverified_ftp_banner"
    assert leads[0].source_address=="192.168.137.1"
    assert "authenticated" not in leads[0].kind
