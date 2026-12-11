import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")
from PySide6 import QtCore, QtWidgets as W
from xbetune import companion_xbc1_ui as UI


def test_research_receiver_requires_explicit_credentials_and_never_stores_keys(tmp_path):
    app = W.QApplication.instance() or W.QApplication([])
    dialog = UI.CompanionResearchDialog()
    try:
        assert dialog.mode.currentIndex() == 0
        assert dialog.bind_ip.text() == "127.0.0.1"
        assert dialog.peer_ip.text() == "127.0.0.1"
        assert not dialog.worker
        dialog.toggle()
        assert "key" in dialog.status.text().lower()
        assert not dialog.worker
        key = tmp_path / "ephemeral.key"
        key.write_bytes(bytes(range(32)))
        dialog.key_path.setText(str(key))
        dialog.session_id.setText("1122334455667788")
        dialog.title_id.setText("12345678")
        config, path, session, title = dialog.configuration()
        assert config.allow_private_lan is False
        assert path == str(key)
        assert session == 0x1122334455667788
        assert title == 0x12345678
        assert "NOT TLS" in dialog.security.text()
    finally:
        dialog.close()
        dialog.deleteLater()
        app.processEvents()


def test_trusted_lan_is_explicit_and_does_not_use_default_wifi(tmp_path, monkeypatch):
    monkeypatch.setattr(UI, 'suggested_bind_ip', lambda: '192.168.137.1')
    app = W.QApplication.instance() or W.QApplication([])
    dialog = UI.CompanionResearchDialog()
    try:
        dialog.mode.setCurrentIndex(1)
        assert dialog.bind_ip.text() == "192.168.137.1"
        assert dialog.peer_ip.text() == ""
        key = tmp_path / "ephemeral.key"
        key.write_bytes(bytes(range(32)))
        dialog.key_path.setText(str(key))
        dialog.session_id.setText("10")
        dialog.title_id.setText("12345678")
        with pytest.raises(ValueError):
            dialog.configuration()
        dialog.peer_ip.setText("192.168.137.42")
        cfg, _, _, _ = dialog.configuration()
        assert cfg.allow_private_lan is True
        assert cfg.bind_ip == "192.168.137.1"
        dialog.on_observed({
            "samples": 2,
            "current_free_bytes": 4096 * 1000,
            "missing_records": 0,
            "current_frame_us": 16667,
        })
        assert "identity and gameplay remain unverified" in dialog.status.text()
    finally:
        dialog.close()
        dialog.deleteLater()
        app.processEvents()


def test_bind_suggestion_uses_real_ics_interface_before_router_wifi(monkeypatch):
    from xbetune import xbox_deploy_ui as D
    monkeypatch.setattr(D, "connected_adapters", lambda: (
        ("192.168.8.27", 24),
        ("192.168.137.1", 24),
        ("192.168.8.28", 24)))
    assert UI.suggested_bind_ip() == "192.168.137.1"


def test_bind_suggestion_does_not_invent_an_interface(monkeypatch):
    from xbetune import xbox_deploy_ui as D
    monkeypatch.setattr(D, "connected_adapters", lambda: ())
    assert UI.suggested_bind_ip() == ""
