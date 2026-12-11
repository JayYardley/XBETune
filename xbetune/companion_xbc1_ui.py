"""Advanced-only, explicitly approved Companion XBC1 receiver UI.

This is a PC research tool for PREPAIRED experimental nxdk clients. It is
not automatic discovery, pairing, executable attestation or a retail hook.
"""
from pathlib import Path
import re

from PySide6 import QtCore as C, QtWidgets as W

from .companion_xbc1_network import Listener, run_listener
from .companion_xbc1_capture import ResearchCapture, STAGES, save_new
from .overlay_companion import CompanionError


def _hex(text, max_value, label):
    value = text.strip()
    if not re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{1,16}", value):
        raise CompanionError(label + " must be a hexadecimal number")
    result = int(value, 16)
    if not 0 < result <= max_value:
        raise CompanionError(label + " is outside the supported range")
    return result


def suggested_bind_ip():
    """Prefer an actual Xbox-facing PC adapter, not the default Wi-Fi route.

    This is only a helpful local interface suggestion, not a verified Xbox
    endpoint or authorization to listen. LAN mode remains an explicit choice.
    """
    try:
        from .xbox_deploy_ui import connected_adapters
        from .xbox_discovery import plan_networks
        for plan in plan_networks(connected_adapters()):
            if plan.local_addresses:
                return plan.local_addresses[0]
    except (OSError, ValueError, ImportError):
        pass
    return ""


class ResearchWorker(C.QThread):
    listening = C.Signal(int)
    observed = C.Signal(object)
    completed = C.Signal(object)
    failed = C.Signal(str)

    def __init__(self, config, key_path, session, title_id, parent=None):
        super().__init__(parent)
        self.config = config
        self.key_path = key_path
        self.session = session
        self.title_id = title_id

    def run(self):
        try:
            with Path(self.key_path).open("rb") as f:
                key = f.read(33)
            if len(key) != 32 or not any(key):
                raise CompanionError("Session key must contain exactly 32 nonzero raw bytes")
            report = run_listener(
                self.config, key, self.session, self.title_id,
                on_listening=self.listening.emit, on_sample=self.observed.emit,
                stopped=self.isInterruptionRequested)
            self.completed.emit(report)
        except (CompanionError, OSError, ValueError) as exc:
            # Paths and raw filesystem exceptions may contain personal data;
            # never log credentials, session keys or local paths in messages.
            self.failed.emit(
                str(exc) if isinstance(exc, CompanionError)
                else "Could not open the selected key file or network interface")


class CompanionResearchDialog(W.QDialog):
    """Research diagnostics are deliberately outside the normal four steps."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("XBETune Companion — local telemetry research")
        self.resize(650, 620)
        self.setMinimumWidth(480)
        self.worker = None
        self.discovery_dialog = None
        self.samples = 0
        self.capture = None
        layout = W.QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(10)

        heading = W.QLabel("Receive Companion telemetry")
        heading.setObjectName("heading")
        layout.addWidget(heading)
        explanation = W.QLabel(
            "For explicitly prepared Companion network experiments only. "
            "No debug kernel is needed. This cannot attach itself to an arbitrary "
            "game, discover or pair an Xbox, or verify that a patched XBE is running.")
        explanation.setWordWrap(True)
        layout.addWidget(explanation)

        form = W.QFormLayout()
        form.setFieldGrowthPolicy(W.QFormLayout.AllNonFixedFieldsGrow)
        form.setRowWrapPolicy(W.QFormLayout.WrapLongRows)
        self.mode = W.QComboBox()
        self.mode.addItems(("This PC only (loopback)", "Trusted local Xbox / ICS (HMAC only)"))
        self.mode.currentIndexChanged.connect(self.change_mode)
        form.addRow("Connection", self.mode)
        self.bind_ip = W.QLineEdit("127.0.0.1")
        self.peer_ip = W.QLineEdit("127.0.0.1")
        self.port = W.QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(18742)
        self.key_path = W.QLineEdit()
        self.key_path.setPlaceholderText("Choose the raw 32-byte session key for an authored test")
        self.key_path.setReadOnly(True)
        key_row = W.QWidget()
        key_layout = W.QHBoxLayout(key_row)
        key_layout.setContentsMargins(0, 0, 0, 0)
        key_layout.addWidget(self.key_path, 1)
        choose_key = W.QPushButton("Choose…")
        choose_key.clicked.connect(self.choose_key)
        key_layout.addWidget(choose_key)
        self.session_id = W.QLineEdit()
        self.session_id.setPlaceholderText("64-bit session ID in hex")
        self.title_id = W.QLineEdit()
        self.title_id.setPlaceholderText("Expected title ID in hex")
        for title, control in (
            ("PC listening IPv4", self.bind_ip),
            ("Approved Xbox peer IPv4", self.peer_ip),
            ("TCP port", self.port),
            ("Ephemeral session key", key_row),
            ("Session ID", self.session_id),
            ("Expected title ID", self.title_id)):
            form.addRow(title, control)
        layout.addLayout(form)

        self.security = W.QLabel(
            "Security: XBC1 uses HMAC-SHA256 for integrity, NOT TLS or "
            "encryption. Select trusted LAN mode only for a network you control. "
            "A matching title ID and authenticated frame do not verify executable "
            "identity, a game boot, memory savings or successful HD rendering.")
        self.security.setWordWrap(True)
        layout.addWidget(self.security)
        self.find_sender = W.QPushButton("Find authored Companion sender…")
        self.find_sender.clicked.connect(self.open_discovery)
        layout.addWidget(self.find_sender)
        self.status = W.QLabel("Stopped. Normal FTP transfer works independently.")
        self.status.setWordWrap(True)
        self.status.setTextInteractionFlags(C.Qt.TextSelectableByMouse)
        layout.addWidget(self.status)
        self.metrics = W.QLabel("No authenticated telemetry received.")
        self.metrics.setWordWrap(True)
        self.metrics.setTextInteractionFlags(C.Qt.TextSelectableByMouse)
        layout.addWidget(self.metrics)
        self.research_toggle = W.QPushButton(
            "Scene labels and local research capture (optional)")
        self.research_toggle.setCheckable(True)
        layout.addWidget(self.research_toggle)
        self.research_options = W.QWidget()
        capture_layout = W.QVBoxLayout(self.research_options)
        capture_layout.setContentsMargins(0, 0, 0, 0)
        stage_note = W.QLabel(
            "Choose the scene you are testing. These are your own labels, "
            "NOT detected Xbox game stages. Live samples cannot be attributed "
            "to a patched XBE until its identity is independently verified.")
        stage_note.setWordWrap(True)
        capture_layout.addWidget(stage_note)
        self.stage_selector = W.QComboBox()
        for name, stage in (
            ("Unlabelled / other", "other"),
            ("Boot and intro", "startup"),
            ("Menu navigation", "menu"),
            ("Loading", "loading"),
            ("Gameplay", "gameplay"),
            ("Cinematic / FMV", "fmv"),
            ("Busy effects", "heavy_effects"),
            ("Paused", "pause"),
            ("Mission end / transition", "mission_end")):
            self.stage_selector.addItem(name, stage)
        self.stage_selector.setMinimumWidth(0)
        self.stage_selector.setEnabled(False)
        self.stage_selector.currentIndexChanged.connect(self.mark_stage)
        capture_layout.addWidget(self.stage_selector)
        self.export_button = W.QPushButton("Save unattributed research locally…")
        self.export_button.setEnabled(False)
        self.export_button.clicked.connect(self.export_capture)
        capture_layout.addWidget(self.export_button)
        self.research_options.setVisible(False)
        self.research_toggle.toggled.connect(self.research_options.setVisible)
        layout.addWidget(self.research_options)
        layout.addStretch(1)

        footer = W.QHBoxLayout()
        self.start_button = W.QPushButton("Start approved local receiver")
        self.start_button.setObjectName("primaryButton")
        self.start_button.clicked.connect(self.toggle)
        footer.addWidget(self.start_button)
        close = W.QPushButton("Close")
        close.clicked.connect(self.close)
        footer.addWidget(close)
        layout.addLayout(footer)

    def change_mode(self, index):
        if index == 0:
            self.bind_ip.setText("127.0.0.1")
            self.peer_ip.setText("127.0.0.1")
        elif self.bind_ip.text() == "127.0.0.1":
            self.bind_ip.setText(suggested_bind_ip())
            self.bind_ip.setPlaceholderText("Actual Xbox-facing PC IPv4, e.g. 192.168.137.1")
            self.peer_ip.setText("")
            self.peer_ip.setPlaceholderText("Xbox IPv4 on this link, e.g. 192.168.137.42")

    def open_discovery(self):
        """Optional XBD1 candidate search; never auto-connects the TCP stream."""
        if self.discovery_dialog is None:
            from .companion_xbd1_ui import CompanionDiscoveryDialog
            self.discovery_dialog = CompanionDiscoveryDialog(self)
            self.discovery_dialog.selected.connect(self.use_untrusted_candidate)
        self.discovery_dialog.show()
        self.discovery_dialog.raise_()
        self.discovery_dialog.activateWindow()

    @C.Slot(str, str)
    def use_untrusted_candidate(self, local_ip, peer_ip):
        if self.worker is not None:
            return
        self.mode.setCurrentIndex(0 if local_ip == "127.0.0.1" else 1)
        self.bind_ip.setText(local_ip)
        self.peer_ip.setText(peer_ip)
        self.status.setText(
            "Untrusted discovery address selected. Confirm the console and "
            "provide pre-provisioned XBC1 credentials. No authenticated "
            "session or FTP transfer has started.")

    def choose_key(self):
        chosen, _ = W.QFileDialog.getOpenFileName(
            self, "Select existing ephemeral 32-byte session key", "",
            "Binary key files (*.bin *.key);;All files (*)")
        if chosen:
            self.key_path.setText(chosen)

    def configuration(self):
        config = Listener(
            bind_ip=self.bind_ip.text().strip(),
            peer_ip=self.peer_ip.text().strip(),
            port=self.port.value(),
            allow_private_lan=bool(self.mode.currentIndex()))
        path = self.key_path.text()
        if not path or not Path(path).is_file():
            raise CompanionError("Select the existing experimental session key file")
        session = _hex(self.session_id.text(), 0xFFFFFFFFFFFFFFFF, "Session ID")
        title = _hex(self.title_id.text(), 0xFFFFFFFF, "Expected title ID")
        return config, path, session, title

    def toggle(self):
        if self.worker is not None:
            self.worker.requestInterruption()
            self.status.setText("Stopping read-only reception…")
            self.start_button.setEnabled(False)
            return
        try:
            config, path, session, title = self.configuration()
        except (CompanionError, ValueError) as exc:
            self.status.setText(str(exc))
            return
        self.samples = 0
        self.metrics.setText("No authenticated telemetry received.")
        self.capture = ResearchCapture(title)
        self.stage_selector.blockSignals(True)
        self.stage_selector.setCurrentIndex(0)
        self.stage_selector.blockSignals(False)
        self.stage_selector.setEnabled(True)
        self.export_button.setEnabled(False)
        self.worker = ResearchWorker(config, path, session, title, self)
        self.worker.listening.connect(self.on_listening)
        self.worker.observed.connect(self.on_observed)
        self.worker.completed.connect(self.on_completed)
        self.worker.failed.connect(self.on_failed)
        self.worker.finished.connect(self.ready)
        self.start_button.setText("Stop receiving")
        self.status.setText("Starting bounded receiver; no game or FTP writes…")
        self.worker.start()

    @C.Slot(int)
    def on_listening(self, port):
        self.status.setText(
            "Listening on the approved PC address, TCP port "
            + str(port) + ". Waiting for one preauthorized Companion client…")

    def mark_stage(self, *_):
        if self.capture is None or self.worker is None:
            return
        try:
            self.capture.mark(self.stage_selector.currentData())
        except CompanionError:
            self.status.setText(
                "Research stage annotations are unavailable. Live reception "
                "is independent; no candidate identity is verified.")

    def export_capture(self):
        if self.worker is not None or self.capture is None or not self.capture.rows:
            return
        path, _ = W.QFileDialog.getSaveFileName(
            self, "Save unattributed Companion research", "",
            "JSON research capture (*.json)")
        if not path:
            return
        try:
            save_new(path, self.capture.document())
            self.status.setText(
                "Unattributed research saved locally. No running XBE, "
                "configuration, gameplay or patch improvement was certified.")
        except (OSError, CompanionError):
            self.status.setText(
                "Could not save the research capture. Choose a new filename; "
                "existing files are never overwritten.")

    @C.Slot(object)
    def on_observed(self, report):
        if self.sender() is not None and self.sender() is not self.worker:
            return
        if self.capture is not None:
            try:
                self.capture.observe(report)
            except CompanionError:
                self.capture.finish("failed")
                self.stage_selector.setEnabled(False)
                self.status.setText(
                    "Research sample was rejected; its timeline is closed "
                    "without granting patch or gameplay verification.")
                return
        self.samples = report["samples"]
        mib = report["current_free_bytes"]
        free = "Unavailable" if mib is None else f"{mib / 1048576:.2f} MiB"
        self.status.setText(
            "Authenticated XBC1 telemetry received (HMAC only). "
            "Running XBE identity and gameplay remain unverified.")
        self.metrics.setText(
            f"Samples: {self.samples} · Free physical pages: {free} · "
            f"Missed sequence records: {report['missing_records']} · "
            f"Frame interval: {report['current_frame_us'] or 'unavailable'} µs")

    @C.Slot(object)
    def on_completed(self, report):
        if self.sender() is not None and self.sender() is not self.worker:
            return
        if self.capture is not None:
            self.capture.finish("finished")
        self.stage_selector.setEnabled(False)
        self.status.setText(
            f"Receiver ended. {report['samples']} authenticated samples. "
            "No verified running XBE or permission to transfer.")

    @C.Slot(str)
    def on_failed(self, reason):
        if self.sender() is not None and self.sender() is not self.worker:
            return
        if self.capture is not None:
            self.capture.finish("failed")
        self.stage_selector.setEnabled(False)
        self.status.setText(
            "Receiver stopped: " + reason
            + ". Nothing was changed on the Xbox; FTP remains independent.")

    @C.Slot()
    def ready(self):
        worker = self.worker
        self.worker = None
        if worker is not None:
            worker.deleteLater()
        self.start_button.setEnabled(True)
        self.start_button.setText("Start approved local receiver")
        self.stage_selector.setEnabled(False)
        self.export_button.setEnabled(
            self.capture is not None and bool(self.capture.rows))

    def closeEvent(self, event):
        if self.discovery_dialog is not None:
            discovery_worker = self.discovery_dialog.worker
            if discovery_worker is not None:
                discovery_worker.requestInterruption()
                self.status.setText("Stopping research discovery before closing…")
                event.ignore()
                return
            self.discovery_dialog.close()
        if self.worker is not None:
            self.worker.requestInterruption()
            self.status.setText("Stopping receiver before closing…")
            event.ignore()
            return
        super().closeEvent(event)
