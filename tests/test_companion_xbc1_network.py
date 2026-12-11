import hmac
import hashlib
import queue
import socket
import struct
import threading

import pytest

from xbetune.companion_xbc1 import ObservationSession, AUTH_DOMAIN, open_packet, seal_telemetry
from xbetune.companion_xbc1_network import Listener, run_listener, read_exact
from xbetune.overlay_companion import CompanionError

KEY = bytes(range(32))
SESSION = 0x1122334455667788
TITLE = 0x12345678
RECORD = struct.Struct("<4s15I")


def sample(sequence):
    return RECORD.pack(b"XBT1", 0x00400001, sequence, TITLE, 11,
                       (sequence * 500) & 0xFFFFFFFF, 16384, 1000, 900, 0, 0, 0, 0, 0, 5838, 0)


def test_ics_and_loopback_restrictions():
    assert Listener("192.168.137.1", "192.168.137.42", allow_private_lan=True).port == 18742
    assert Listener("192.168.8.23", "192.168.8.4", allow_private_lan=True).peer_ip == "192.168.8.4"
    assert Listener("169.254.10.1", "169.254.10.2", allow_private_lan=True).allow_private_lan
    for kwargs in (
        {"bind_ip": "0.0.0.0"},
        {"bind_ip": "8.8.8.8", "peer_ip": "8.8.8.4", "allow_private_lan": True},
        {"bind_ip": "192.168.137.1", "peer_ip": "192.168.137.42"},
        {"bind_ip": "192.168.137.1", "peer_ip": "192.168.137.1", "allow_private_lan": True},
        {"bind_ip": "192.168.137.1", "peer_ip": "1.1.1.1", "allow_private_lan": True},
        {"bind_ip": "127.0.0.1", "peer_ip": "192.168.1.2"},
        {"bind_ip": "127.0.0.1", "peer_ip": "127.0.0.1", "allow_private_lan": True},
        {"bind_ip": "192.168.137.1", "peer_ip": "192.168.137.42", "port": 65536, "allow_private_lan": True},
    ):
        with pytest.raises(CompanionError):
            Listener(**kwargs)


def test_loopback_end_to_end_partial_tcp_frames_hmac_ack_and_clean_disconnect():
    config = Listener(port=0, accept_seconds=3, frame_seconds=2)
    events, port = [], queue.Queue()
    result = queue.Queue()
    def task():
        try:
            result.put(run_listener(config, KEY, SESSION, TITLE,
                on_listening=port.put, on_sample=events.append))
        except Exception as exc:
            result.put(exc)
    thread = threading.Thread(target=task)
    thread.start()
    try:
        endpoint = port.get(timeout=3)
        with socket.create_connection(("127.0.0.1", endpoint), timeout=3) as client:
            for n in (0xFFFFFFFE, 1):
                body = seal_telemetry(KEY, SESSION, sample(n), dropped=2)
                for i in range(0, len(body), 11):
                    client.sendall(body[i:i + 11])
                client.setblocking(False)
                ack = read_exact(client, 64, 2)
                assert open_packet(KEY, ack, session=SESSION, kind=2)[0] == n
        thread.join(timeout=5)
        assert not thread.is_alive()
        report = result.get_nowait()
        assert isinstance(report, dict), report
        assert report["samples"] == 2 and report["missing_records"] == 2
        assert report["candidate_identity_verified"] is False
        assert report["end_state"] == "closed"
        assert not report["hmac_authenticated"]
        assert len(events) == 2 and events[0]["telemetry_fresh"]
    finally:
        thread.join(timeout=5)


def test_bad_mac_receives_no_ack_and_fails_closed():
    listener = Listener(port=0, accept_seconds=3, frame_seconds=2)
    port, outcome = queue.Queue(), queue.Queue()
    def task():
        try:
            run_listener(listener, KEY, SESSION, TITLE, on_listening=port.put)
        except Exception as exc:
            outcome.put(exc)
    thread = threading.Thread(target=task)
    thread.start()
    try:
        endpoint = port.get(timeout=3)
        with socket.create_connection(("127.0.0.1", endpoint), timeout=3) as client:
            pkt = bytearray(seal_telemetry(KEY, SESSION, sample(1)))
            pkt[-1] ^= 1
            client.sendall(pkt)
            client.shutdown(socket.SHUT_WR)
            client.setblocking(False)
            assert read_exact(client, 64, 2) is None
        thread.join(timeout=5)
        assert isinstance(outcome.get_nowait(), CompanionError)
    finally:
        thread.join(timeout=5)


def test_cancellation_before_binding_does_not_open_listener():
    with pytest.raises(CompanionError, match="cancelled"):
        run_listener(Listener(), KEY, SESSION, TITLE, stopped=lambda: True)


def test_no_implicit_confirmation_of_running_xbe():
    snap = ObservationSession(KEY, SESSION, TITLE).snapshot()
    assert snap["candidate_identity_verified"] is False
    assert snap["transfer_authorized"] is False
    assert snap["encrypted"] is False
