"""Approachable 720p test lab. Qt views are thin wrappers around test_lab's safe core."""
from __future__ import annotations

import html
from pathlib import Path
import subprocess
from PySide6 import QtCore, QtGui, QtWidgets as W

from .test_lab import experiments, community_clues, preflight, save_experiment, record_test
from .patch import PatchError
from .bridge_xemu import diff_images, build_test_xiso, discover_packers


class DiscPackWorker(QtCore.QThread):
    """Repack a test XISO without blocking the Qt event loop."""
    progress = QtCore.Signal(str, int, int)
    completed = QtCore.Signal(object)
    failed = QtCore.Signal(str)

    def __init__(self, folder, patched_xbe, destination, packer, manifest, parent=None):
        super().__init__(parent)
        self.folder, self.patched_xbe, self.destination = folder, patched_xbe, destination
        self.packer, self.manifest = packer, manifest

    def run(self):
        try:
            result = build_test_xiso(self.folder, self.patched_xbe, self.destination,
                                     self.packer, manifest_path=self.manifest,
                                     progress=self.progress.emit)
            self.completed.emit(result)
        except Exception as exc:
            self.failed.emit(str(exc))


class TestReportDialog(W.QDialog):
    __test__ = False  # QWidget, not a pytest test collection

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("What happened when you tested it?")
        self.resize(530, 410)
        v = W.QVBoxLayout(self)
        v.setSpacing(12)
        title = W.QLabel("Record your observations")
        title.setObjectName("heading")
        v.addWidget(title)
        intro = W.QLabel("Only record results after actually running the patched game. "
                         "This is a user report, not an automatic verification of native 720p.")
        intro.setWordWrap(True)
        v.addWidget(intro)
        self.where = W.QComboBox()
        self.where.addItem("xemu", "xemu")
        self.where.addItem("Original Xbox hardware", "original_xbox")
        v.addWidget(self.where)
        self.boot = W.QCheckBox("Game starts and reaches playable content")
        self.video = W.QCheckBox("Picture appears correctly on screen")
        self.perspective = W.QCheckBox("3D geometry/projection is not visibly stretched")
        self.hud = W.QCheckBox("HUD and menus appear correctly positioned")
        self.internal = W.QCheckBox("I independently measured the internal render-target size")
        self.internal.setToolTip("A 720p output signal or a sharper screenshot alone is insufficient.")
        for c in (self.boot, self.video, self.perspective, self.hud, self.internal):
            v.addWidget(c)
        self.notes = W.QPlainTextEdit()
        self.notes.setPlaceholderText("What happened? Boot problems, flickering, black screens, FPS, image stretching, how you measured resolution…")
        self.notes.setMaximumHeight(110)
        v.addWidget(self.notes)
        bar = W.QDialogButtonBox(W.QDialogButtonBox.Save | W.QDialogButtonBox.Cancel)
        bar.accepted.connect(self.accept)
        bar.rejected.connect(self.reject)
        v.addWidget(bar)


class ScreenshotDialog(W.QDialog):
    def __init__(self, original, patched, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Compare baseline and test screenshots")
        self.resize(1050, 670)
        v = W.QVBoxLayout(self)
        v.addWidget(W.QLabel("Screenshots may reveal stretching or HUD errors, but do not prove the GPU's internal render size."))
        row = W.QHBoxLayout()
        for caption, path in (("Baseline", original), ("Patched", patched)):
            box = W.QGroupBox(caption)
            bv = W.QVBoxLayout(box)
            pix = QtGui.QPixmap(str(path))
            label = W.QLabel()
            label.setAlignment(QtCore.Qt.AlignCenter)
            label.setPixmap(pix.scaled(490, 450, QtCore.Qt.KeepAspectRatio, QtCore.Qt.SmoothTransformation))
            bv.addWidget(label)
            bv.addWidget(W.QLabel(f"{pix.width()} × {pix.height()} captured pixels"))
            row.addWidget(box, 1)
        v.addLayout(row)
        try:
            metrics = diff_images(str(original), str(patched))
            info = (f"Pixel difference (aligned screenshots): {metrics['pct_pixels_changed']:.1f}% changed; "
                    f"mean absolute RGB difference {metrics['mean_abs_diff']:.1f}/255. "
                    "Changes in gameplay camera, animation or timing can dominate this score.")
        except Exception as exc:
            info = "Numerical comparison unavailable: " + str(exc)
        label = W.QLabel(info)
        label.setWordWrap(True)
        v.addWidget(label)
        done = W.QPushButton("Close comparison")
        done.clicked.connect(self.accept)
        v.addWidget(done)


class TestLabTab(W.QWidget):
    """Create only evidence-backed, independently journalled variants; no autopatching."""
    __test__ = False

    def __init__(self, parent=None):
        super().__init__(parent)
        self.xbe = self.analysis = None
        self.candidates = []
        self.last_manifest = None
        self._catalog = []
        self._dirty = False
        self._pack_worker = None
        self._last_iso = None
        # The Lab must remain usable at 480p/720p display sizes rather than
        # clipping its important testing buttons below the window edge.
        outer = W.QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        scroll = W.QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(W.QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(QtCore.Qt.ScrollBarAlwaysOff)
        content = W.QWidget(scroll)
        content.setObjectName("mainContent")
        layout = W.QVBoxLayout(content)
        layout.setContentsMargins(24, 20, 24, 14)
        layout.setSpacing(14)
        scroll.setWidget(content)
        outer.addWidget(scroll, 1)
        header = W.QLabel("720p Test Lab")
        header.setObjectName("heroTitle")
        layout.addWidget(header)
        sub = W.QLabel("Find graphics settings, try a safe sequence of changes, and learn what really works. "
                       "Each test creates a separate XBE. Your original is never modified.")
        sub.setObjectName("mutedText")
        sub.setWordWrap(True)
        layout.addWidget(sub)
        choices = W.QFrame()
        choices.setObjectName("surfaceCard")
        form = W.QGridLayout(choices)
        form.setContentsMargins(18, 16, 18, 16)
        form.setHorizontalSpacing(16)
        self.target = W.QComboBox()
        self.target.addItem("720p · 1280 × 720", (1280, 720))
        self.target.addItem("Widescreen · 720 × 480", (720, 480))
        self.hardware = W.QComboBox()
        self.hardware.addItem("Stock 64 MB", 64)
        self.hardware.addItem("Upgraded 128 MB", 128)
        self.mode = W.QComboBox()
        self.mode.addItem("480p setup path", "480p")
        self.mode.addItem("720p setup path", "720p")
        self.mode.addItem("Widescreen SD path", "sd_wide")
        self.mode.addItem("All paths (advanced)", "any")
        for col, (label, widget) in enumerate((("TARGET", self.target), ("XBOX HARDWARE", self.hardware), ("CURRENT VIDEO PATH", self.mode))):
            form.addWidget(W.QLabel(label), 0, col)
            form.addWidget(widget, 1, col)
        layout.addWidget(choices)
        self.hint = W.QLabel("Open an XBE from Home to discover its video settings.")
        self.hint.setObjectName("mutedText")
        self.hint.setWordWrap(True)
        layout.addWidget(self.hint)
        layout.addWidget(W.QLabel("SMART EXPERIMENTS  ·  Test one change group at a time"))
        self.list = W.QListWidget()
        self.list.setMinimumHeight(150)
        self.list.setAlternatingRowColors(False)
        self.list.currentRowChanged.connect(self._selected)
        layout.addWidget(self.list, 1)
        self.details = W.QTextBrowser()
        self.details.setOpenExternalLinks(False)
        self.details.setMinimumHeight(145)
        layout.addWidget(self.details, 1)
        actions = W.QGridLayout()
        actions.setHorizontalSpacing(12)
        actions.setVerticalSpacing(10)
        self.create_btn = W.QPushButton("Review & create test XBE")
        self.create_btn.setObjectName("primaryButton")
        self.create_btn.setMinimumHeight(44)
        self.create_btn.setEnabled(False)
        self.create_btn.clicked.connect(self.create_variant)
        actions.addWidget(self.create_btn, 0, 0, 1, 2)
        self.report_btn = W.QPushButton("Record test result")
        self.report_btn.clicked.connect(self.record_result)
        actions.addWidget(self.report_btn, 2, 1)
        self.disc_btn = W.QPushButton("Build test disc (XISO)…")
        self.disc_btn.setToolTip("Choose an extracted game folder and an XDVDFS packing tool.\n"
                                     "The original folder stays untouched. Packing runs in the background.")
        self.disc_btn.clicked.connect(self.build_test_disc)
        actions.addWidget(self.disc_btn, 1, 0)
        self.xemu_btn = W.QPushButton("Launch test disc in xemu…")
        self.xemu_btn.clicked.connect(self.open_xemu)
        actions.addWidget(self.xemu_btn, 1, 1)
        self.compare_btn = W.QPushButton("Compare screenshots")
        self.compare_btn.clicked.connect(self.compare_screenshots)
        actions.addWidget(self.compare_btn, 2, 0)
        self.create_btn.setIcon(self.style().standardIcon(W.QStyle.SP_DialogSaveButton))
        self.disc_btn.setIcon(self.style().standardIcon(W.QStyle.SP_DriveDVDIcon))
        self.xemu_btn.setIcon(self.style().standardIcon(W.QStyle.SP_MediaPlay))
        self.compare_btn.setIcon(self.style().standardIcon(W.QStyle.SP_FileDialogDetailedView))
        actions.addWidget(W.QLabel("Each step is optional. Saving a candidate does not claim it works."), 3, 0, 1, 2)
        layout.addLayout(actions)
        self.status = W.QLabel("Ready when you are. All analysis is read-only until you approve a new test XBE.")
        self.status.setObjectName("mutedText")
        self.status.setWordWrap(True)
        self.status.setContentsMargins(24, 9, 24, 9)
        outer.addWidget(self.status)
        for widget in (self.target, self.hardware, self.mode):
            widget.currentIndexChanged.connect(self.refresh)

    def set_analysis(self, xbe, result):
        self.xbe, self.analysis = xbe, result
        self.last_manifest = None
        self._last_iso = None
        self._dirty = True
        # Large analyses should not rebuild hundreds of plan rows three times
        # on the GUI thread at scan completion: do so when the tab is opened.
        if xbe is None:
            self.refresh()
        elif self.isVisible():
            self.refresh()

    def set_catalog(self, definitions):
        definitions = list(definitions or [])
        if definitions != self._catalog:
            self._catalog = definitions
            self._dirty = True
        if self.isVisible() and self._dirty:
            self.refresh()

    def activate(self):
        if self._dirty:
            self.refresh()

    def refresh(self, *_):
        self._dirty = False
        self.list.blockSignals(True)
        self.list.clear()
        self.candidates = []
        self.create_btn.setEnabled(False)
        if self.xbe is None or self.analysis is None:
            self.details.setHtml("<p>Scan an XBE first. XBETune will build experiments from proven code relationships, not filename guesses.</p>")
            self.list.addItem("No game analyzed")
            self.list.blockSignals(False)
            return
        target = self.target.currentData()
        ram = self.hardware.currentData()
        mode = self.mode.currentData()
        try:
            self.candidates = experiments(self.analysis, target=target, ram_mb=ram, active_mode=mode)
        except Exception as exc:
            self.status.setText("Unable to prepare test stages: " + str(exc))
            self.list.blockSignals(False)
            return
        for c in self.candidates:
            symbol = "●" if c.ready else "○"
            suffix = f"{len(c.recipes)} verified-byte edit(s)" if c.ready else "Needs more evidence"
            item = W.QListWidgetItem(f"{symbol}  {c.title}    ·    {suffix}")
            item.setData(QtCore.Qt.UserRole, c.key)
            self.list.addItem(item)
        self.list.blockSignals(False)
        self.list.setCurrentRow(0)
        self.hint.setText(f"{self.xbe.identity().get('title_name') or 'Game'} · {ram} MB console · "
                          "Experiments are hypotheses, not guaranteed HD fixes.")

    def _selected(self, index):
        if index < 0 or index >= len(self.candidates):
            self.create_btn.setEnabled(False)
            return
        c = self.candidates[index]
        self.create_btn.setEnabled(c.ready)
        escaped = lambda s: html.escape(str(s))
        lines = [f"<h3>{escaped(c.title)}</h3><p>{escaped(c.description)}</p>",
                 "<p><b>What this tells us:</b> " + ("A candidate patch can be built, but native rendering is not yet established."
                                                         if c.ready else "There is not enough structurally supported evidence for an automatic patch.") + "</p>",
                 "<p><b>Modified systems:</b> " + escaped(", ".join(c.touched) or "None") + "</p>"]
        if c.evidence:
            lines.append("<p><b>Evidence required / found:</b></p><ul>" + "".join(f"<li>{escaped(x)}</li>" for x in c.evidence) + "</ul>")
        if c.warnings:
            lines.append("<p><b>Things to check:</b></p><ul>" + "".join(f"<li>{escaped(x)}</li>" for x in c.warnings) + "</ul>")
        if self.xbe:
            clues = community_clues(self._catalog, self.xbe)
            if clues:
                lines.append("<p><b>Existing JMP research leads (not validated):</b></p><ul>" + "".join(f"<li>{escaped(x)}</li>" for x in clues[:4]) + "</ul>")
        self.details.setHtml("".join(lines))

    def create_variant(self):
        index = self.list.currentRow()
        if not 0 <= index < len(self.candidates):
            return
        c = self.candidates[index]
        if not c.ready or not self.xbe:
            return
        errors, warnings = preflight(self.xbe, self.analysis, c)
        if errors:
            W.QMessageBox.warning(self, "Cannot safely create test", "\n".join(errors[:15])); return
        origin = Path(self.xbe.path or "default.xbe")
        default = str(origin.with_name(f"{origin.stem}.xbetune-{c.key}-{c.target[0]}x{c.target[1]}.xbe"))
        output, _ = W.QFileDialog.getSaveFileName(self, "Create a NEW test XBE", default, "Xbox Executable (*.xbe)")
        if not output:
            return
        from .gui import PatchReviewDialog
        preview = [f"Original: {self.xbe.path}", f"New test: {output}",
                   f"Stage: {c.title}", f"Hardware: {self.hardware.currentData()} MB",
                   f"Selected source path: {self.mode.currentText()}",
                   f"Changes ({len(c.recipes)}):"]
        preview += [f"  0x{r.va:08X}: {r.description}  [{r.confidence}]" for r in c.recipes]
        dialog = PatchReviewDialog(preview, warnings, self)
        if dialog.exec() != W.QDialog.Accepted:
            return
        try:
            output_info = save_experiment(self.xbe, self.analysis, c, output,
                                          ram_mb=self.hardware.currentData(), active_mode=self.mode.currentData())
        except (OSError, ValueError, RuntimeError, PatchError) as exc:
            W.QMessageBox.warning(self, "Test copy not created", str(exc))
            return
        self.last_manifest = output_info["manifest"]
        self._last_iso = None
        self.status.setText(f"Created {Path(output_info['output']).name} with rollback journal. "
                            "Now repack it into a game disc image or deploy to your Xbox, then record what happened.")
        W.QMessageBox.information(self, "Test copy created", "Your original XBE was not modified.\n\n"
                                 f"Test XBE: {output_info['output']}\n"
                                 f"Rollback journal: {output_info['journal']}\n\n"
                                 "This is not yet a verified working 720p patch.")

    def record_result(self):
        path = self.last_manifest
        if not path:
            path, _ = W.QFileDialog.getOpenFileName(self, "Open a test manifest", "", "XBETune tests (*.xbetune-lab.json)")
        if not path:
            return
        dialog = TestReportDialog(self)
        if dialog.exec() != W.QDialog.Accepted:
            return
        try:
            record_test(path, environment=dialog.where.currentData(), boots=dialog.boot.isChecked(),
                        displayed=dialog.video.isChecked(), perspective_ok=dialog.perspective.isChecked(),
                        hud_ok=dialog.hud.isChecked(), internal_render_measured=dialog.internal.isChecked(),
                        notes=dialog.notes.toPlainText())
        except (OSError, ValueError) as exc:
            W.QMessageBox.warning(self, "Couldn't save report", str(exc)); return
        self.status.setText("Test observations saved locally. Not automatically promoted to verified native 720p.")

    def compare_screenshots(self):
        original, _ = W.QFileDialog.getOpenFileName(self, "Select BASELINE screenshot", "", "Images (*.png *.jpg *.jpeg *.bmp)")
        if not original: return
        patched, _ = W.QFileDialog.getOpenFileName(self, "Select PATCHED screenshot", "", "Images (*.png *.jpg *.jpeg *.bmp)")
        if patched:
            ScreenshotDialog(original, patched, self).exec()

    def is_packing(self):
        return bool(self._pack_worker is not None and self._pack_worker.isRunning())

    def build_test_disc(self):
        """Guide the user from an isolated XBE to an XISO; never modify the original folder."""
        if self.is_packing():
            return
        manifest_path = self.last_manifest
        if not manifest_path:
            manifest_path, _ = W.QFileDialog.getOpenFileName(
                self, "Choose an existing Test Lab manifest", "", "XBETune Lab (*.xbetune-lab.json)")
        if not manifest_path:
            return
        try:
            import json
            record = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
            if record.get("schema") != "xbetune-lab-v1":
                raise ValueError("This file is not an XBETune Lab experiment")
            output_name = record["output_filename"]
            if not isinstance(output_name, str) or Path(output_name).name != output_name:
                raise ValueError("Manifest contains an invalid test XBE filename")
            patched_xbe = Path(manifest_path).parent / output_name
            if not patched_xbe.is_file():
                raise ValueError("The test XBE listed in the manifest is missing")
        except (OSError, ValueError, KeyError) as exc:
            W.QMessageBox.warning(self, "Cannot build disc", str(exc))
            return
        settings = QtCore.QSettings("xbetune", "xbetune")
        initial_dir = str(settings.value("game_folder", "") or
                          (Path(self.xbe.path).parent if self.xbe and self.xbe.path else Path.home()))
        game_dir = W.QFileDialog.getExistingDirectory(self, "Select extracted ORIGINAL game folder (contains default.xbe)", initial_dir)
        if not game_dir:
            return
        game_root = Path(game_dir)
        default_iso = str(game_root.parent / f"{game_root.name}-{record.get('stage','test')}-720p-test.iso")
        destination, _ = W.QFileDialog.getSaveFileName(self, "Create NEW test XISO outside the game folder", default_iso,
                                                       "Xbox disc image (*.iso)")
        if not destination:
            return
        existing_tool = str(settings.value("xiso_packer", ""))
        found = discover_packers()
        best_tool = existing_tool if Path(existing_tool).is_file() else (found[0][0] if found else "")
        if not best_tool:
            best_tool, _ = W.QFileDialog.getOpenFileName(self, "Choose xdvdfs.exe or extract-xiso.exe", "",
                                                        "XISO packing tools (*.exe *);;All files (*)")
            if not best_tool:
                return
        decision = W.QMessageBox.question(
            self, "Build a separate Xbox test disc?",
            f"Original game folder:\n{game_dir}\n\n"
            f"Patched XBE:\n{patched_xbe}\n\n"
            f"New test disc:\n{destination}\n\n"
            "XBETune will check both XBE hashes, copy the game folder into temporary storage, "
            "and pack it. The original files will not be edited.\n\n"
            "This produces a test disc, not proof of native 720p rendering.",
            W.QMessageBox.Yes | W.QMessageBox.No, W.QMessageBox.No)
        if decision != W.QMessageBox.Yes:
            return
        settings.setValue("game_folder", game_dir)
        settings.setValue("xiso_packer", best_tool)
        self.last_manifest = manifest_path
        self._last_iso = None
        self.disc_btn.setEnabled(False)
        self.status.setText("Preparing game files for a separate XISO…")
        worker = DiscPackWorker(game_dir, str(patched_xbe), destination, best_tool, manifest_path, self)
        self._pack_worker = worker
        worker.progress.connect(self._pack_progress)
        worker.completed.connect(self._pack_completed)
        worker.failed.connect(self._pack_failed)
        worker.finished.connect(lambda: self.disc_btn.setEnabled(True))
        worker.start()

    def _pack_progress(self, stage, amount, total):
        if total > 1 and amount:
            self.status.setText(f"{stage} · {amount * 100 // total}%")
        else:
            self.status.setText(stage)

    def _pack_completed(self, result):
        self._last_iso = result["iso"]
        self.status.setText("XISO created. Use 'Launch test disc in xemu' and report what happened.")
        W.QMessageBox.information(self, "Test disc created",
                                  f"New XISO: {result['iso']}\n\n"
                                  "Only packer completion was verified; internal rendering is not confirmed.")

    def _pack_failed(self, message):
        self.status.setText("Disc creation failed. The original game folder was not changed.")
        W.QMessageBox.warning(self, "Test disc not created", message)

    def open_xemu(self):
        if self.is_packing():
            W.QMessageBox.information(self, "Disc still building", "Finish creating the test disc before launching it.")
            return
        settings = QtCore.QSettings("xbetune", "xbetune")
        exe = str(settings.value("xemu_path", ""))
        if not Path(exe).is_file():
            exe, _ = W.QFileDialog.getOpenFileName(self, "Select xemu executable", exe,
                                                   "Executables (*.exe *);;All Files (*)")
        if not exe:
            return
        iso = self._last_iso if self._last_iso and Path(self._last_iso).is_file() else ""
        if not iso:
            iso, _ = W.QFileDialog.getOpenFileName(self, "Select an existing PATCHED XISO", "",
                                                   "Disc images (*.iso *.xiso)")
            if not iso:
                return
            confirm = W.QMessageBox.question(self, "Confirm patched disc image",
                "Has this XISO been created using your patched Test Lab XBE? "
                "Launching the original retail ISO will not test the changes.",
                W.QMessageBox.Yes | W.QMessageBox.No, W.QMessageBox.No)
            if confirm != W.QMessageBox.Yes:
                return
        try:
            subprocess.Popen([exe, "-dvd_path", iso])
            settings.setValue("xemu_path", exe)
            self.status.setText("xemu launched with the selected test disc. Record the results after testing.")
        except OSError as exc:
            W.QMessageBox.warning(self, "Cannot launch xemu", str(exc))
