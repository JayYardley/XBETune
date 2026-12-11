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


def test_ics_first_with_router_and_duplicate_adapter_entries():
    plans = D.plan_networks((("192.168.8.10", 24), ("192.168.137.1", 24),
                             ("192.168.8.11", 24), ("8.8.8.8", 24),
                             ("fe80::1", 64), ("127.0.0.1", 8)))
    assert [str(plan.network) for plan in plans] == [
        "192.168.137.0/24", "192.168.8.0/24"]
    assert plans[1].local_addresses == ("192.168.8.10", "192.168.8.11")


def test_scan_all_eligible_networks_without_self_scans():
    checked = []
    def probe(ip):
        checked.append(ip)
        return ip if ip in ("192.168.137.2", "192.168.8.2") else None
    results = D.discover_many((("192.168.8.1", 30), ("192.168.137.1", 30),
                               ("192.168.8.1", 30)), probe_host=probe)
    assert results == ["192.168.137.2", "192.168.8.2"]
    assert checked == results


def test_scan_does_not_trust_unrelated_probe_claim():
    assert D.discover_many((("192.168.137.1", 30),),
                           probe_host=lambda _: "192.168.137.200") == []


def test_link_local_is_scanned_last_and_large_prefix_is_bounded():
    plans = D.plan_networks((("169.254.4.1", 30), ("192.168.8.20", 16)))
    assert [str(p.network) for p in plans] == [
        "192.168.8.0/24", "169.254.4.0/30"]


def test_no_public_targets_or_unbounded_adapter_count():
    assert not D.plan_networks((("8.8.8.8", 24), ("127.0.0.1", 8)))
    with pytest.raises(ValueError, match="Too many active"):
        D.plan_networks((f"192.168.{i}.1", 30) for i in range(1, 10))


def test_cancel_between_batches_never_returns_partial_results():
    calls = []
    def probe(ip):
        calls.append(ip)
        return ip
    def stopped():
        return len(calls) >= D.BATCH_SIZE
    assert D.discover_many((("192.168.1.1", 24),),
                           probe_host=probe, stopped=stopped) == []
    assert len(calls) == D.BATCH_SIZE
