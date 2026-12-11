"""Explicit, research-only user interface for authored XBD1 UDP announcements.

This is deliberately NOT "Connect to Xbox": anonymous discovery candidates
are untrusted hints. Only a separate, user-initiated HMAC XBC1 receiver may
later authenticate a pre-provisioned experimental session.
"""
from PySide6 import QtCore as C, QtWidgets as W

from .companion_xbd1_network import AnnouncementListener, run_discovery
from .overlay_companion import CompanionError


class AnnouncementWorker(C.QThread):
    listening = C.Signal(int)
    candidate = C.Signal(str)
    completed = C.Signal(object)
    failed = C.Signal(str)

    def __init__(self, config, parent=None):
        super().__init__(parent)
        self.config = config

    def run(self):
        try:
            result = run_discovery(
                self.config, on_listening=self.listening.emit,
                on_candidate=self.candidate.emit,
                stopped=self.isInterruptionRequested)
            self.completed.emit(result)
        except (CompanionError, OSError) as exc:
            self.failed.emit(
                str(exc) if isinstance(exc, CompanionError)
                else "The local UDP listener was unavailable")


class CompanionDiscoveryDialog(W.QDialog):
    """Opt-in candidate search with an explicit address-selection boundary."""

    selected = C.Signal(str, str)  # PC bind IP, untrusted peer IP

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Companion discovery — authored network research")
        self.resize(640, 520)
        self.setMinimumSize(450, 390)
        self.worker = None
        root = W.QVBoxLayout(self)
        root.setSpacing(10)
        intro = W.QLabel(
            "Listen for a separately prepared XBETune Companion XBD1 research "
            "sender. A reply finds only a possible network address; it does "
            "NOT identify or pair a console, prove gameplay, or connect telemetry.")
        intro.setWordWrap(True)
        root.addWidget(intro)

        form = W.QFormLayout()
        form.setFieldGrowthPolicy(W.QFormLayout.AllNonFixedFieldsGrow)
        form.setRowWrapPolicy(W.QFormLayout.WrapLongRows)
        self.mode = W.QComboBox()
        self.mode.addItems((
            "Authored xemu / this PC only",
            "Trusted Xbox-facing local network (explicit opt-in)",
        ))
        self.mode.currentIndexChanged.connect(self.update_mode)
        form.addRow("Research route", self.mode)
        self.adapter = W.QComboBox()
        self.adapter.setMinimumWidth(0)
        self.adapter.setSizeAdjustPolicy(W.QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.adapter.setMinimumContentsLength(12)
        self.refresh_adapters()
        form.addRow("Listening PC interface", self.adapter)
        self.port = W.QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(18743)
        self.port.setToolTip(
            "The authored Xbox test must send its XBD1 announcement to "
            "this PC address and matching UDP port.")
        form.addRow("Research UDP port", self.port)
        root.addLayout(form)

        self.privacy = W.QLabel(
            "The host uses a fresh random challenge for every candidate. "
            "XBD1 is unencrypted and unauthenticated; it never receives keys, "
            "opens TCP, logs in to FTP, changes game files or proves Xbox identity. "
            "Use only a network you control; do not open a public firewall port.")
        self.privacy.setWordWrap(True)
        root.addWidget(self.privacy)

        self.status = W.QLabel("Stopped. No discovery socket is open.")
        self.status.setWordWrap(True)
        self.status.setTextInteractionFlags(C.Qt.TextSelectableByMouse)
        root.addWidget(self.status)
        self.candidates = W.QListWidget()
        self.candidates.setMinimumHeight(95)
        self.candidates.itemSelectionChanged.connect(self.selection_changed)
        root.addWidget(self.candidates, 1)
        buttons = W.QHBoxLayout()
        self.start = W.QPushButton("Listen for authored Companion…")
        self.start.setObjectName("primaryButton")
        self.start.clicked.connect(self.toggle)
        buttons.addWidget(self.start)
        self.choose = W.QPushButton("Use selected address (unverified)")
        self.choose.setEnabled(False)
        self.choose.clicked.connect(self.use_selection)
        buttons.addWidget(self.choose)
        close = W.QPushButton("Close")
        close.clicked.connect(self.close)
        buttons.addWidget(close)
        root.addLayout(buttons)
        self.update_mode()

    def refresh_adapters(self):
        """Enumerate local NICs; never derive Xbox identity from the default route."""
        self.adapter.clear()
        try:
            from .xbox_deploy_ui import connected_adapters
            from .xbox_discovery import plan_networks
            plans = plan_networks(connected_adapters())
        except (OSError, ValueError, ImportError):
            plans = ()
        for plan in plans:
            for ip in plan.local_addresses:
                self.adapter.addItem(ip + " · " + str(plan.network),
                                     (ip, plan.network.prefixlen))

    def update_mode(self, *_):
        lan = self.mode.currentIndex() == 1
        self.adapter.setEnabled(lan)
        if lan and self.adapter.count() == 0:
            self.status.setText(
                "No connected private PC interface found. Offline/FTP testing "
                "is still available.")
        elif self.worker is None:
            self.status.setText(
                "Stopped. Select a trusted research route, then start listening.")

    def configuration(self):
        if self.mode.currentIndex() == 0:
            return AnnouncementListener("127.0.0.1", 8, port=self.port.value(),
                                        seconds=20, allow_loopback_research=True)
        if self.adapter.count() == 0:
            raise CompanionError("No eligible connected Xbox-facing PC interface")
        from .xbox_deploy_ui import connected_adapters
        from .companion_xbd1_network import interface_prefix
        bind, prefix = self.adapter.currentData()
        actual = interface_prefix(bind, connected_adapters())
        if actual != prefix:
            raise CompanionError("The local interface changed; reopen discovery to recheck")
        return AnnouncementListener(bind, actual, port=self.port.value(), seconds=20)

    def toggle(self):
        if self.worker is not None:
            self.worker.requestInterruption()
            self.status.setText("Stopping experimental UDP listener…")
            self.start.setEnabled(False)
            return
        try:
            config = self.configuration()
        except (CompanionError, ValueError) as exc:
            self.status.setText(str(exc))
            return
        self.candidates.clear()
        self.choose.setEnabled(False)
        self.worker = AnnouncementWorker(config, self)
        self.worker.listening.connect(self.on_listening)
        self.worker.candidate.connect(self.record_candidate)
        self.worker.completed.connect(self.on_completed)
        self.worker.failed.connect(self.on_failed)
        self.worker.finished.connect(self.ready)
        self.start.setText("Stop discovery")
        self.status.setText("Opening one bounded, read-only UDP listener…")
        self.worker.start()

    @C.Slot(int)
    def on_listening(self, port):
        self.status.setText(
            f"Waiting for an authored XBD1 announcement on UDP {port}. "
            "This requires the matching guest research sender; standard "
            "retail games do not automatically announce.")

    @C.Slot(str)
    def record_candidate(self, ip):
        if not any(self.candidates.item(i).data(C.Qt.UserRole) == ip
                   for i in range(self.candidates.count())):
            row = W.QListWidgetItem("Untrusted candidate · " + ip)
            row.setData(C.Qt.UserRole, ip)
            self.candidates.addItem(row)
        self.status.setText(
            "Discovery challenge matched. This address is NOT paired, "
            "authenticated or verified as an Xbox.")

    @C.Slot(object)
    def on_completed(self, report):
        if report["state"] == "cancelled":
            self.candidates.clear()
            self.choose.setEnabled(False)
            self.status.setText("Discovery cancelled. No network identity stored.")
        elif not report["candidates"]:
            self.status.setText(
                "No valid research sender responded. This does not establish "
                "that your Xbox is offline; FTP and manual testing still work.")
        else:
            self.status.setText(
                f"{len(report['candidates'])} untrusted candidate(s) found. "
                "Select the correct address only after checking your console.")

    @C.Slot(str)
    def on_failed(self, reason):
        self.status.setText(
            "Discovery unavailable: " + reason
            + ". Existing FTP and manual testing are unaffected.")

    def selection_changed(self):
        self.choose.setEnabled(self.worker is None and
                               self.candidates.currentItem() is not None)

    def use_selection(self):
        if self.worker is not None:
            return
        item = self.candidates.currentItem()
        if item is None:
            return
        ip = item.data(C.Qt.UserRole)
        if not ip:
            return
        bind = "127.0.0.1" if self.mode.currentIndex() == 0 else self.adapter.currentData()[0]
        # An explicit operator selection may prefill the *research* peer.
        # It never opens the XBC1 receiver or saves a paired console record.
        self.selected.emit(bind, ip)
        self.accept()

    @C.Slot()
    def ready(self):
        worker = self.worker
        self.worker = None
        if worker is not None:
            worker.deleteLater()
        self.start.setEnabled(True)
        self.start.setText("Listen for authored Companion…")
        self.selection_changed()

    def closeEvent(self, event):
        if self.worker is not None:
            self.worker.requestInterruption()
            self.status.setText("Stopping discovery before closing…")
            event.ignore()
            return
        super().closeEvent(event)
