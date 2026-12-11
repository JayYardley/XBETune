"""Research discovery UI is never an automatic pairing or file transfer."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")
from PySide6 import QtWidgets as W
from xbetune import companion_xbd1_ui as UI
from xbetune import companion_xbc1_ui as TCP
from xbetune.overlay_companion import CompanionError


def app():
    return W.QApplication.instance() or W.QApplication([])


def interfaces(monkeypatch, addresses=None):
    from xbetune import xbox_deploy_ui as deploy
    items = addresses if addresses is not None else (
        ("192.168.8.23", 24), ("192.168.137.1", 24))
    monkeypatch.setattr(deploy, "connected_adapters", lambda: items)


def test_ics_is_first_and_research_never_listens_automatically(monkeypatch):
    app()
    interfaces(monkeypatch)
    dialog = UI.CompanionDiscoveryDialog()
    try:
        assert dialog.worker is None
        assert dialog.mode.currentIndex() == 0
        assert not dialog.adapter.isEnabled()
        assert dialog.adapter.itemData(0) == ("192.168.137.1", 24)
        dialog.mode.setCurrentIndex(1)
        cfg = dialog.configuration()
        assert cfg.bind_ip == "192.168.137.1"
        assert cfg.port == 18743
        assert not cfg.allow_loopback_research
        assert not dialog.choose.isEnabled()
        assert "NOT identify or pair" in dialog.findChild(W.QLabel).text()
    finally:
        dialog.close()
        dialog.deleteLater()


def test_untrusted_hint_requires_explicit_selection_and_no_tcp_connect(monkeypatch):
    app()
    interfaces(monkeypatch)
    receiver = TCP.CompanionResearchDialog()
    try:
        receiver.open_discovery()
        dialog = receiver.discovery_dialog
        assert dialog.worker is None and receiver.worker is None
        dialog.mode.setCurrentIndex(1)
        dialog.record_candidate("192.168.137.42")
        assert receiver.peer_ip.text() == "127.0.0.1"
        assert not dialog.choose.isEnabled()
        dialog.candidates.setCurrentRow(0)
        assert dialog.choose.isEnabled()
        dialog.use_selection()
        assert receiver.mode.currentIndex() == 1
        assert receiver.bind_ip.text() == "192.168.137.1"
        assert receiver.peer_ip.text() == "192.168.137.42"
        assert "Untrusted" in receiver.status.text()
        assert receiver.worker is None
    finally:
        receiver.close()
        receiver.deleteLater()


def test_removed_adapter_blocks_reusing_stale_discovery_route(monkeypatch):
    app()
    interfaces(monkeypatch)
    dialog = UI.CompanionDiscoveryDialog()
    try:
        dialog.mode.setCurrentIndex(1)
        interfaces(monkeypatch, (("192.168.8.23", 24),))
        with pytest.raises(CompanionError, match="not on an active"):
            dialog.configuration()
    finally:
        dialog.close()
        dialog.deleteLater()


def test_no_adapters_keeps_loopback_research_and_existing_manual_ftp(monkeypatch):
    app()
    interfaces(monkeypatch, ())
    dialog = UI.CompanionDiscoveryDialog()
    try:
        assert dialog.configuration().allow_loopback_research
        dialog.mode.setCurrentIndex(1)
        with pytest.raises(CompanionError, match="No eligible"):
            dialog.configuration()
        assert dialog.worker is None
        assert "Offline/FTP" in dialog.status.text()
    finally:
        dialog.close()
        dialog.deleteLater()
