"""Research-only XBD1 discovery: real UDP loopback with a simulated guest."""
import queue
import socket
import threading

import pytest

from xbetune import companion_discovery as D
from xbetune import companion_xbd1_network as N
from xbetune.overlay_companion import CompanionError


def start(listener, *, stopped=lambda: False):
    endpoints = queue.Queue()
    results = queue.Queue()
    hints = []
    def worker():
        try:
            results.put(N.run_discovery(listener, on_listening=endpoints.put,
                                        on_candidate=hints.append, stopped=stopped))
        except Exception as exc:
            results.put(exc)
    thread = threading.Thread(target=worker)
    thread.start()
    return thread, endpoints, results, hints


def test_authored_guest_announcement_challenge_and_untrusted_candidate():
    listener = N.AnnouncementListener("127.0.0.1", 8, port=0, seconds=2,
                                      allow_loopback_research=True)
    thread, endpoints, results, hints = start(listener)
    try:
        port = endpoints.get(timeout=3)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as guest:
            guest.bind(("127.0.0.1", 0))
            guest.settimeout(3)
            guest.sendto(D.encode(D.Hint(D.REQUEST, 0x1122334455667788)), ("127.0.0.1", port))
            request, sender = guest.recvfrom(128)
            issued = D.decode(request)
            assert issued.kind == D.REQUEST
            assert issued.challenge != 0x1122334455667788
            assert issued.port == 0
            assert sender == ("127.0.0.1", port)
            # A valid wire reply does not establish authenticated pairing.
            guest.sendto(D.reply_request(request), sender)
        thread.join(timeout=5)
        assert not thread.is_alive()
        report = results.get_nowait()
        assert isinstance(report, dict), report
        assert report["state"] == "finished"
        assert report["candidates"] == ["127.0.0.1"]
        assert hints == ["127.0.0.1"]
        assert report["challenge_sent"] == 1
        assert report["authenticated"] is False
        assert report["encrypted"] is False
    finally:
        thread.join(timeout=5)


def test_wrong_nonce_unsolicited_reply_and_invalid_request_never_pair():
    listener = N.AnnouncementListener("127.0.0.1", 8, port=0, seconds=2,
                                      allow_loopback_research=True)
    thread, endpoints, results, hints = start(listener)
    try:
        port = endpoints.get(timeout=3)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as guest:
            guest.bind(("127.0.0.1", 0))
            guest.settimeout(3)
            destination = ("127.0.0.1", port)
            guest.sendto(D.encode(D.Hint(D.CANDIDATE, 2, 1)), destination)
            guest.sendto(b"malformed", destination)
            guest.sendto(D.encode(D.Hint(D.REQUEST, 3)), destination)
            request, source = guest.recvfrom(128)
            issued = D.decode(request)
            guest.sendto(D.encode(D.Hint(D.CANDIDATE, issued.challenge ^ 1, 1)), source)
            # Never return the correct nonce in this test.
        thread.join(timeout=5)
        assert not thread.is_alive()
        report = results.get_nowait()
        assert report["candidates"] == []
        assert not hints and report["refused"] >= 3
        assert report["challenge_sent"] == 1
    finally:
        thread.join(timeout=5)


def test_cancellation_before_any_network_bind():
    cfg = N.AnnouncementListener("127.0.0.1", 8, allow_loopback_research=True)
    reported = N.run_discovery(cfg, stopped=lambda: True,
                                on_listening=lambda _: pytest.fail("opened socket"))
    assert reported["state"] == "cancelled"
    assert reported["candidates"] == []


def test_only_actual_private_or_explicit_loopback_interface():
    for address, prefix in (
        ("8.8.8.8", 24), ("0.0.0.0", 24),
        ("127.0.0.1", 8), ("192.0.2.1", 24),
        ("192.168.137.1", 0), ("192.168.137.1", 31)):
        with pytest.raises(CompanionError):
            N.AnnouncementListener(address, prefix)
    assert str(N.AnnouncementListener("192.168.137.1", 24).network) == "192.168.137.0/24"
    assert str(N.AnnouncementListener("192.168.8.24", 16).network) == "192.168.8.0/24"
    for config in (
        dict(bind_ip="127.0.0.1", prefix=24, allow_loopback_research=True),
        dict(bind_ip="127.0.0.1", prefix=8, allow_loopback_research=True, port=65536),
        dict(bind_ip="127.0.0.1", prefix=8, allow_loopback_research=True, seconds=0)):
        with pytest.raises(CompanionError):
            N.AnnouncementListener(**config)


def test_selected_binding_requires_active_adapter():
    adapters = (("192.168.8.22", 24), ("192.168.137.1", 24))
    assert N.interface_prefix("192.168.137.1", adapters) == 24
    assert N.interface_prefix("127.0.0.1", adapters) == 8
    with pytest.raises(CompanionError):
        N.interface_prefix("192.168.137.99", adapters)
    with pytest.raises(CompanionError):
        N.interface_prefix("8.8.8.8", adapters)
