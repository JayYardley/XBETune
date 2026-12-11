"""Advanced XBI1 receiver bound to the currently verified Suite test files.

This is a research-only opt-in, not connected production Companion pairing.
No title, executable filename or INI hash needs manual entry: all are
derived from the sealed test workspace. The user selects ONLY the already
provisioned ephemeral key/session and approved interface/peer.
"""
from __future__ import annotations

from pathlib import Path

from PySide6 import QtCore as C, QtWidgets as W

from .companion_xbc1_ui import CompanionResearchDialog, ResearchWorker
from .companion_xbc1_network import run_identity_bound_listener
from .companion_boot_identity import PreparedTarget, EpochLedger
from .overlay_companion import CompanionError


class BootBoundWorker(ResearchWorker):
    identity = C.Signal(object)
    video = C.Signal(object)

    def __init__(self, config, key_path, session, targets, ledger, parent=None):
        super().__init__(config, key_path, session, targets[0].title_id, parent)
        self.targets = tuple(targets)
        self.ledger = ledger

    def run(self):
        try:
            with Path(self.key_path).open("rb") as f:
                key = f.read(33)
            if len(key) != 32 or not any(key):
                raise CompanionError("Session key must contain exactly 32 nonzero raw bytes")
            result = run_identity_bound_listener(
                self.config, key, self.session, self.targets,
                ledger=self.ledger,
                on_listening=self.listening.emit,
                on_identity=self.identity.emit,
                on_sample=self.observed.emit,
                on_video=self.video.emit,
                stopped=self.isInterruptionRequested)
            self.completed.emit(result)
        except (CompanionError, OSError, ValueError):
            # No raw path, session key, peer details, or binary packet
            # may leak into exported diagnostic or user-facing logs.
            self.failed.emit(
                "The approved identity-bound session ended or was refused. "
                "Check the exact XBE, INI, new session key and boot nonce.")


class CompanionBoundResearchDialog(CompanionResearchDialog):
    """Optional research view using Suite's prepared XBE allowlist."""

    def __init__(self, targets, parent=None):
        if (not isinstance(targets, (list, tuple)) or not 1 <= len(targets) <= 128
            or not all(isinstance(t, PreparedTarget) for t in targets)):
            raise CompanionError("Choose a verified prepared XBETune test")
        super().__init__(parent)
        self.bound_targets = tuple(targets)
        self.entry_candidate_mode = all(t.role=="entry_only" for t in targets)
        # Retain replay history throughout this dialog's approved restarts.
        # Deliberately not a durable pairing/anti-replay database.
        self.epoch_ledger = EpochLedger()
        self.setWindowTitle(
            "Companion — entry-candidate boot identity (research)"
            if self.entry_candidate_mode else
            "Companion — test the prepared XBE identity (research)")
        self.title_id.setText(f"{targets[0].title_id:08X}")
        self.title_id.setReadOnly(True)
        self.title_id.setToolTip(
            "Suite automatically checks the correct title ID of each "
            "prepared executable. This display is only an example member.")
        self.research_toggle.hide()
        self.research_toggle.setEnabled(False)
        self.research_options.hide()
        self.stage_selector.setEnabled(False)
        self.export_button.setEnabled(False)
        self.security.setText(
            "XBI1: a fresh session authenticates a boot declaration for an "
            "exact prepared executable and optional INI before accepting XBC1 "
            "telemetry. HMAC is NOT encryption or physical-Xbox pairing. "
            "A matching declaration is a producer claim—not independent "
            "proof that code runs in RAM or the game read its INI."
            +(" These entry-only candidates do not contain a Companion "
              "sender; native telemetry must come from a separately "
              "qualified and independently started executable."
              if self.entry_candidate_mode else ""))
        self.metrics.setText(
            f"{len(targets)} "
            +("entry-qualified XBE(s) have exact candidate SHA-256 scope."
              if self.entry_candidate_mode else
              "executable(s) checked against this prepared test.")
            +" No boot declaration or telemetry has been received.")
        self.video_metrics = W.QLabel(
            "Video: unknown. Waiting for a separately authenticated XVD1 "
            "sample. Swap calls are not confirmed game frames.")
        self.video_metrics.setWordWrap(True)
        self.video_metrics.setMinimumWidth(0)
        self.video_metrics.setTextInteractionFlags(C.Qt.TextSelectableByMouse)
        self.video_metrics.setToolTip(
            "Game backbuffer and console scanout are different. "
            "Guest-reported AA and frame rates require validated producer "
            "instrumentation; external monitor settings remain unknown.")
        self.layout().insertWidget(self.layout().indexOf(self.metrics)+1,
                                   self.video_metrics)
        self.status.setText(
            "Research only. Normal Xbox transfer and manual gameplay tests "
            "work independently. Select a fresh ephemeral key and session ID.")
        self.start_button.setText("Listen for this prepared game (research)")

    def toggle(self):
        if self.worker is not None:
            self.worker.requestInterruption()
            self.status.setText("Stopping research receiver…")
            self.start_button.setEnabled(False)
            return
        try:
            config, path, session, _ = self.configuration()
        except (CompanionError, ValueError) as exc:
            self.status.setText(str(exc))
            return
        self.capture = None
        self.samples = 0
        self.export_button.setEnabled(False)
        self.worker = BootBoundWorker(
            config, path, session, self.bound_targets, self.epoch_ledger, self)
        self.worker.listening.connect(self.on_listening)
        self.worker.identity.connect(self.on_identity)
        self.worker.video.connect(self.on_video)
        self.worker.observed.connect(self.on_observed)
        self.worker.completed.connect(self.on_completed)
        self.worker.failed.connect(self.on_failed)
        self.worker.finished.connect(self.ready)
        self.start_button.setText("Stop receiving")
        self.video_metrics.setText(
            "Video: unknown. Waiting for boot-bound XVD1.")
        self.status.setText(
            "Listening for XBI1. Telemetry is refused until the exact "
            "prepared executable's identity declaration is authenticated.")
        self.worker.start()

    @C.Slot(object)
    def on_identity(self, report):
        if self.sender() is not None and self.sender() is not self.worker:
            return
        if report.get("schema") != "xbetune-companion-xbi1-research-v1":
            return
        self.status.setText(
            "Authenticated producer declaration matched prepared "
            + (report.get("member_path") or "XBE")
            + ". Loaded code, INI consumption and gameplay remain unverified.")
        self.metrics.setText(
            "Identity claim accepted. Waiting for fresh telemetry. "
            "A new XBE requires a new key, nonce and session.")

    def show_video(self, report):
        """Never conflate render dimensions, scanout, Swap calls and FPS."""
        video = report.get("video") if isinstance(report, dict) else None
        if not isinstance(video,dict) or video.get("schema")!="xbetune-companion-xvd1-video-v1":
            self.video_metrics.setText(
                "Video: unknown or stale. No current XVD1 video evidence.")
            return
        surface = video.get("internal_backbuffer")
        output = video.get("console_scanout")
        aa = video.get("anti_aliasing_samples")
        fps = video.get("reported_game_frame_fps")
        swap = video.get("reported_swap_calls_per_second")
        aspect = video.get("aspect")
        parts = [
            ("Internal render " + str(surface["width"]) + "×" +
             str(surface["height"])) if surface else "Internal render unknown",
            ("Console output " + str(output["width"]) + "×" +
             str(output["height"]) + " @ " +
             f'{output["refresh_hz"]:g} Hz ' +
             ("interlaced" if output["interlaced"] else "progressive"))
             if output else "Console scanout unknown",
            ("AA off" if aa==0 else f"AA {aa}×") if aa is not None
             else "AA unknown",
            (f"Producer-claimed game frames {fps:g}/s (unverified)"
             if fps is not None else "Game-frame FPS unknown"),
            (f"Swap {swap:g}/s (NOT game FPS)"
             if swap is not None else "Swap rate unknown"),
            ("Aspect: " + ("16:9" if aspect["wide_requested"] else "4:3") +
             (" anamorphic" if aspect["anamorphic_requested"] else ""))
             if aspect else "Aspect unknown",
            "External monitor unknown",
        ]
        self.video_metrics.setText(" · ".join(parts))

    @C.Slot(object)
    def on_video(self, report):
        if self.sender() is not None and self.sender() is not self.worker:
            return
        self.show_video(report)

    @C.Slot(object)
    def on_observed(self, report):
        if self.sender() is not None and self.sender() is not self.worker:
            return
        if (report.get("schema") != "xbetune-companion-xbi1-research-v1"
            or not report.get("identity_claim_matched_prepared_file")):
            self.status.setText("Research sample rejected; identity is unverified.")
            return
        self.samples = report["samples"]
        self.show_video(report)
        mib = report["current_free_bytes"]
        free = "Unavailable" if mib is None else f"{mib / 1048576:.2f} MiB"
        self.status.setText(
            "Fresh HMAC-authenticated telemetry for the claimed prepared "
            + (report.get("member_path") or "XBE")
            + ". Code in RAM, gameplay and INI consumption remain unverified.")
        self.metrics.setText(
            f"Samples: {self.samples} · Reported free memory: {free} · "
            f"Missing records: {report['missing_records']} · "
            f"Reported frame interval: {report['current_frame_us'] or 'unavailable'} µs")

    @C.Slot(object)
    def on_completed(self, report):
        if self.sender() is not None and self.sender() is not self.worker:
            return
        self.stage_selector.setEnabled(False)
        self.video_metrics.setText("Video unavailable. Research session ended.")
        self.status.setText(
            f"Identity-bound research session finished: {report.get('samples', 0)} "
            "samples. No automatic patch or gameplay approval. If the game "
            "switched executables, a new authenticated session is required.")

    @C.Slot(str)
    def on_failed(self, reason):
        self.video_metrics.setText("Video unavailable. Research connection failed.")
        super().on_failed(reason)

    @C.Slot()
    def ready(self):
        worker = self.worker
        self.worker = None
        if worker is not None:
            worker.deleteLater()
        self.start_button.setEnabled(True)
        self.start_button.setText("Listen for this prepared game (research)")
        self.export_button.setEnabled(False)
        self.stage_selector.setEnabled(False)
