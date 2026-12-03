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
