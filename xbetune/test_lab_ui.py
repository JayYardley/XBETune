"""Approachable 720p test lab. Qt views are thin wrappers around test_lab's safe core."""
from __future__ import annotations

import html
from pathlib import Path
import subprocess
from .localization import tr
from .compact_scroll import configure_vertical_scroller
from PySide6 import QtCore, QtGui, QtWidgets as W

from .test_lab import experiments, community_clues, preflight, save_experiment, record_test
from . import video_goal
from .patch import PatchError
from .bridge_xemu import diff_images, build_test_xiso, discover_packers
from .disc_lab import build_test_xiso_from_image


class DiscPackWorker(QtCore.QThread):
    """Repack a test XISO without blocking the Qt event loop."""
    progress = QtCore.Signal(str, int, int)
    completed = QtCore.Signal(object)
    failed = QtCore.Signal(str)

    def __init__(self, source, patched_xbe, destination, packer, manifest, parent=None, *, is_image=False):
        super().__init__(parent)
        self.source, self.patched_xbe, self.destination = source, patched_xbe, destination
        self.packer, self.manifest, self.is_image = packer, manifest, is_image

    def run(self):
        try:
            builder = build_test_xiso_from_image if self.is_image else build_test_xiso
            result = builder(self.source, self.patched_xbe, self.destination,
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
        self.resize(620, 680);self.setMinimumSize(340,320)
        outer=W.QVBoxLayout(self);scroll=W.QScrollArea();scroll.setWidgetResizable(True);outer.addWidget(scroll)
        scroll.setFrameShape(W.QFrame.NoFrame)
        content=W.QWidget();content.setObjectName("mainContent");scroll.setWidget(content);v=W.QVBoxLayout(content)
        configure_vertical_scroller(scroll,content)
        v.setSpacing(12)
        title = W.QLabel(tr("Record your observations"))
        title.setObjectName("heading")
        v.addWidget(title)
        intro = W.QLabel("Describe what you saw when running this test copy. You can leave measurements unknown.")
        intro.setWordWrap(True)
        v.addWidget(intro)
        self.where = W.QComboBox()
        self.where.addItem("xemu", "xemu")
        self.where.addItem("Original Xbox hardware", "original_xbox")
        v.addWidget(self.where)
        from .report_ui import FailureFields,responsive_form
        self.failure=FailureFields(self);v.addWidget(self.failure)
        seen=W.QGroupBox("What looked correct?");seen_layout=W.QVBoxLayout(seen)
        self.boot = W.QCheckBox("Game reaches gameplay")
        self.video = W.QCheckBox("Picture looks correct")
        self.perspective = W.QCheckBox("3D view has correct proportions")
        self.hud = W.QCheckBox("Menus and HUD look correct")
        for c in (self.boot, self.video, self.perspective, self.hud):seen_layout.addWidget(c)
        v.addWidget(seen)
        self.measurements_toggle=W.QPushButton("Show measurements (optional)");self.measurements_toggle.setCheckable(True)
        v.addWidget(self.measurements_toggle)
        self.measurements=W.QWidget();measurement_layout=W.QVBoxLayout(self.measurements);measurement_layout.setContentsMargins(0,0,0,0)
        self.measurements.hide();v.addWidget(self.measurements)
        self.measurements_toggle.toggled.connect(self.measurements.setVisible)
        self.measurements_toggle.toggled.connect(lambda on:self.measurements_toggle.setText("Hide measurements" if on else "Show measurements (optional)"))
        self.internal = W.QCheckBox("Internal render size measured")
        self.internal.setToolTip("A 720p output signal or a sharper screenshot alone is insufficient.")
        measurement_layout.addWidget(self.internal)
        measured = responsive_form(W.QFormLayout())
        self.internal_width = W.QSpinBox()
        self.internal_width.setRange(1, 8192)
        self.internal_width.setValue(1280)
        self.internal_height = W.QSpinBox()
        self.internal_height.setRange(1, 8192)
        self.internal_height.setValue(720)
        measured.addRow("Render width (pixels)",self.internal_width)
        measured.addRow("Render height (pixels)",self.internal_height)
        self.measurement_method = W.QLineEdit()
        self.measurement_method.setPlaceholderText("How measured? e.g. GPU trace")
        measured.addRow("How measured?",self.measurement_method)
        measurement_layout.addLayout(measured)
        for field in (self.internal_width, self.internal_height, self.measurement_method):
            field.setEnabled(False)
            self.internal.toggled.connect(field.setEnabled)
        performance=responsive_form(W.QFormLayout())
        self.fps=W.QDoubleSpinBox();self.fps.setRange(-1,1000);self.fps.setSpecialValueText(tr("Not measured"));self.fps.setValue(-1);self.fps.setDecimals(1)
        self.ram_free=W.QDoubleSpinBox();self.ram_free.setRange(-1,256);self.ram_free.setSpecialValueText(tr("Not measured"));self.ram_free.setValue(-1);self.ram_free.setDecimals(2)
        self.telemetry_source=W.QComboBox();self.telemetry_source.setEditable(True)
        self.telemetry_source.setSizeAdjustPolicy(W.QComboBox.AdjustToMinimumContentsLengthWithIcon);self.telemetry_source.setMinimumContentsLength(12)
        self.telemetry_source.addItems(["","Cerbios debug","XBDM / external profiler","XBETune diagnostic strip","xemu statistics","Other (describe)"])
        if QtCore.QSettings("xbetune","xbetune").value("external_telemetry",False,type=bool):
            self.telemetry_source.setCurrentText("Cerbios debug")
        performance.addRow(tr("Measured FPS"),self.fps);performance.addRow(tr("Free RAM (MiB)"),self.ram_free)
        performance.addRow(tr("Measurement source"),self.telemetry_source);measurement_layout.addLayout(performance)
        scope=W.QLabel("Measured values stay separate from your visual observations. A 720p TV signal alone does not establish the game's internal rendering size.")
        scope.setWordWrap(True);scope.setObjectName("mutedText");measurement_layout.addWidget(scope)
        self.notes = W.QPlainTextEdit()
        self.notes.setPlaceholderText("What happened? Boot problems, flickering, black screens, FPS, image stretching, how you measured resolution…")
        self.notes.setMaximumHeight(80)
        v.addWidget(self.notes)
        bar = W.QDialogButtonBox(W.QDialogButtonBox.Save | W.QDialogButtonBox.Cancel)
        bar.button(W.QDialogButtonBox.Save).setText("Save result");bar.button(W.QDialogButtonBox.Save).setObjectName("primaryButton")
        bar.accepted.connect(self.accept)
        bar.rejected.connect(self.reject)
        outer.addWidget(bar)


class ScreenshotPreview(W.QWidget):
    """Scale the original image at paint time without imposing a fixed width."""
    def __init__(self,pixmap,parent=None):
        super().__init__(parent);self.image=pixmap
        self.setMinimumSize(0,140);self.setSizePolicy(W.QSizePolicy.Expanding,W.QSizePolicy.Expanding)
    def sizeHint(self):return QtCore.QSize(360,240)
    def paintEvent(self,event):
        painter=QtGui.QPainter(self)
        if self.image.isNull():
            painter.drawText(self.rect(),QtCore.Qt.AlignCenter,"Image unavailable");return
        size=self.image.size().scaled(self.size(),QtCore.Qt.KeepAspectRatio)
        target=QtCore.QRect((self.width()-size.width())//2,(self.height()-size.height())//2,size.width(),size.height())
        painter.setRenderHint(QtGui.QPainter.SmoothPixmapTransform)
        painter.drawPixmap(target,self.image)


class ScreenshotDialog(W.QDialog):
    def __init__(self, original, patched, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Compare baseline and test screenshots")
        self.resize(980, 670);self.setMinimumSize(340,340)
        outer=W.QVBoxLayout(self);scroll=W.QScrollArea();scroll.setWidgetResizable(True);scroll.setFrameShape(W.QFrame.NoFrame)
        content=W.QWidget();content.setObjectName("mainContent");scroll.setWidget(content);outer.addWidget(scroll);v=W.QVBoxLayout(content)
        configure_vertical_scroller(scroll,content)
        intro=W.QLabel("Compare framing, proportions and menus. Captured pixels do not establish the GPU's internal render size.")
        intro.setWordWrap(True);intro.setObjectName("mutedText");v.addWidget(intro)
        self.comparison_row = W.QBoxLayout(W.QBoxLayout.LeftToRight)
        for caption, path in (("Baseline", original), ("Patched", patched)):
            box = W.QGroupBox(caption)
            bv = W.QVBoxLayout(box)
            pix = QtGui.QPixmap(str(path))
            bv.addWidget(ScreenshotPreview(pix),1)
            bv.addWidget(W.QLabel(f"{pix.width()} × {pix.height()} captured pixels"))
            self.comparison_row.addWidget(box,1)
        v.addLayout(self.comparison_row,1)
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
        done = W.QPushButton(tr("Close comparison"))
        done.clicked.connect(self.accept)
        outer.addWidget(done)

    def resizeEvent(self,event):
        super().resizeEvent(event)
        if hasattr(self,"comparison_row"):
            self.comparison_row.setDirection(W.QBoxLayout.LeftToRight if self.width()>=760 else W.QBoxLayout.TopToBottom)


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
        self._last_report = None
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
        configure_vertical_scroller(scroll,content)
        outer.addWidget(scroll, 1)
        header = W.QLabel(tr("Graphics Test Lab"))
        header.setObjectName("heroTitle")
        layout.addWidget(header)
        sub = W.QLabel("Find graphics settings, try a safe sequence of changes, and learn what really works. "
                       "Each test creates a separate XBE. Your original is never modified.")
        sub.setObjectName("mutedText")
        sub.setWordWrap(True)
        layout.addWidget(sub)
        self.steps=W.QButtonGroup(self);self.steps.setExclusive(True)
        nav=W.QGridLayout()
        for i,label in enumerate((tr("1  Setup"),tr("2  Choose patch"),tr("3  Play test"),tr("4  Results"))):
            b=W.QPushButton(label);b.setCheckable(True);self.steps.addButton(b,i);nav.addWidget(b,i//2,i%2)
        layout.addLayout(nav)
        self.stack=W.QStackedWidget()
        self.stack.setMinimumWidth(0)
        self.stack.setSizePolicy(W.QSizePolicy.Ignored,W.QSizePolicy.Expanding)
        layout.addWidget(self.stack,1)
        self.steps.idClicked.connect(self.stack.setCurrentIndex)
        self.stack.currentChanged.connect(lambda i:self.steps.button(i).setChecked(True))
        pages=[]
        for _ in range(4):
            p=W.QWidget();v=W.QVBoxLayout(p);v.setContentsMargins(0,8,0,0);v.setSpacing(10);self.stack.addWidget(p);pages.append(v)
        setup,choose,play,results=pages
        self.steps.button(0).setChecked(True)
        choices = W.QFrame()
        choices.setObjectName("surfaceCard")
        from .report_ui import responsive_form
        form = responsive_form(W.QFormLayout(choices))
        form.setContentsMargins(18, 16, 18, 16)
        form.setHorizontalSpacing(16)
        self.cable = W.QComboBox()
        for code, label in video_goal.CABLES:
            self.cable.addItem(label, code)
        self.target = W.QComboBox()
        self.hardware = W.QComboBox()
        self.hardware.addItem(tr("Stock 64 MB"), 64)
        self.hardware.addItem(tr("Upgraded 128 MB"), 128)
        self.mode = W.QComboBox()
        self.mode.addItem(tr("Automatic · detect old game code"), "auto")
        self.mode.addItem(tr("480p source branch"), "480p")
        self.mode.addItem(tr("720p source branch"), "720p")
        self.mode.addItem(tr("SD widescreen source branch"), "sd_wide")
        self.mode.addItem(tr("All branches (advanced)"), "any")
        for label, widget in ((tr("AV CABLE"), self.cable), (tr("DESIRED RESULT"), self.target), (tr("CONSOLE RAM"), self.hardware)):
            widget.setSizeAdjustPolicy(W.QComboBox.AdjustToMinimumContentsLengthWithIcon);widget.setMinimumContentsLength(12)
            widget.setSizePolicy(W.QSizePolicy.Expanding,W.QSizePolicy.Fixed)
            form.addRow(label,widget)
        self.existing_mode_box = W.QWidget()
        mode_row = W.QVBoxLayout(self.existing_mode_box)
        mode_row.setContentsMargins(0, 0, 0, 0)
        mode_row.addWidget(W.QLabel(tr("Existing game code branch (advanced)")))
        mode_row.addWidget(self.mode, 1)
        self.existing_mode_box.hide()
        self.branch_toggle = W.QCheckBox(tr("Choose source branch manually"))
        self.branch_toggle.toggled.connect(self.existing_mode_box.setVisible)
        form.addRow(self.branch_toggle)
        form.addRow(self.existing_mode_box)
        setup.addWidget(choices)
        self.hint = W.QLabel(tr("Open an XBE from Home to discover its video settings."))
        self.hint.setObjectName("mutedText")
        self.hint.setWordWrap(True)
        setup.addWidget(self.hint)
        self.ram_hint=W.QLabel();self.ram_hint.setWordWrap(True);setup.addWidget(self.ram_hint)
        self.external_telemetry=W.QCheckBox(tr("I have my own FPS / RAM measurements"))
        self.external_telemetry.setToolTip("Optional measurements from a diagnostic overlay or an external profiler.")
        self.external_telemetry.setChecked(QtCore.QSettings("xbetune","xbetune").value("external_telemetry",False,type=bool))
        self.external_telemetry.toggled.connect(lambda on:QtCore.QSettings("xbetune","xbetune").setValue("external_telemetry",on));setup.addWidget(self.external_telemetry)
        self.dependency_hint=W.QLabel(tr("Media dependencies checked before creating a disc."));self.dependency_hint.setWordWrap(True);setup.addWidget(self.dependency_hint)
        b=W.QPushButton(tr("Manage testing tools…"));b.clicked.connect(self.manage_tools);setup.addWidget(b)
        b=W.QPushButton(tr("Hardware profiles…"));b.clicked.connect(lambda:self.open_workbench(1));setup.addWidget(b)
        setup.addStretch()
        b=W.QPushButton(tr("Continue to recommended patches"));b.setObjectName("primaryButton");b.clicked.connect(lambda:self.stack.setCurrentIndex(1));setup.addWidget(b)
        choose.addWidget(W.QLabel(tr("Choose a test · start with the simplest available patch")))
        b=W.QPushButton(tr("Check Xbox HD Patcher by Mulzoffh…"));b.clicked.connect(self.open_hd_catalog);choose.addWidget(b)
        self.list = W.QListWidget()
        self.list.setWordWrap(True);self.list.setTextElideMode(QtCore.Qt.ElideNone);self.list.setResizeMode(W.QListView.Adjust)
        self.list.setMinimumHeight(150)
        self.list.setAlternatingRowColors(False)
        self.list.currentRowChanged.connect(self._selected)
        choose.addWidget(self.list, 1)
        self.details = W.QTextBrowser()
        self.details.setOpenExternalLinks(False)
        self.details.setMinimumHeight(145)
        choose.addWidget(self.details, 1)
        self.create_btn = W.QPushButton(tr("Review && create test XBE"))
        self.create_btn.setObjectName("primaryButton")
        self.create_btn.setMinimumHeight(44)
        self.create_btn.setEnabled(False)
        self.create_btn.clicked.connect(self.create_variant)
        choose.addWidget(self.create_btn)
        b=W.QPushButton(tr("Explore advanced graphics options"));b.clicked.connect(self.open_adaptive);choose.addWidget(b)
        self.report_btn = W.QPushButton(tr("Record test result"))
        self.report_btn.setObjectName("primaryButton")
        self.report_btn.clicked.connect(self.record_result)
        results.addWidget(self.report_btn)
        saved=W.QFrame();saved.setObjectName("surfaceCard");saved_layout=W.QVBoxLayout(saved)
        from .report_ui import plain
        self.saved_heading=plain("No result saved for this test","heading");saved_layout.addWidget(self.saved_heading)
        self.saved_context=plain("","mutedText");saved_layout.addWidget(self.saved_context)
        self.saved_action=plain("Run the test copy, then record what you observed.");saved_layout.addWidget(self.saved_action)
        results.addWidget(saved)
        self.share_btn=W.QPushButton("Share saved result…");self.share_btn.setEnabled(False)
        self.share_btn.clicked.connect(self.share_saved_result);results.addWidget(self.share_btn)
        quick_report=W.QPushButton("Report test result / failure…");quick_report.clicked.connect(self.record_result);play.addWidget(quick_report)
        retry=W.QPushButton("Generate diagnostic alternatives…");retry.clicked.connect(self.recovery_variants);results.addWidget(retry)
        probe=W.QPushButton("Advanced runtime diagnostics…");probe.clicked.connect(self.open_adaptive);results.addWidget(probe)
        self.disc_btn = W.QPushButton(tr("Build test disc from ISO / folder…"))
        self.disc_btn.setToolTip("Choose an original XISO or an extracted game folder.\n"
                                 "The source stays untouched; packing runs in the background.\n"
                                 "Direct ISO import needs xdvdfs, and the finished XBE is verified.")
        self.disc_btn.clicked.connect(self.build_test_disc)
        play.addWidget(self.disc_btn)
        self.xemu_btn = W.QPushButton(tr("Launch test disc in xemu…"))
        self.xemu_btn.clicked.connect(self.open_xemu)
        play.addWidget(self.xemu_btn)
        from .xemu_firmware_ui import configure_firmware
        b=W.QPushButton(tr("xemu testing setup…"));b.clicked.connect(lambda:configure_firmware(self));play.addWidget(b)
        self.compare_btn = W.QPushButton(tr("Compare screenshots"))
        self.compare_btn.clicked.connect(self.compare_screenshots)
        self.coverage_btn = W.QPushButton(tr("Game coverage && unattended checks…"))
        self.coverage_btn.setToolTip("Find every XBE in the whole game, including launcher references and missing files.\n"
                                    "Create independent xemu smoke checks with NV2A surface observations.")
        self.coverage_btn.clicked.connect(self.open_game_coverage)
        results.addWidget(self.compare_btn)
        self.create_btn.setIcon(self.style().standardIcon(W.QStyle.SP_DialogSaveButton))
        self.disc_btn.setIcon(self.style().standardIcon(W.QStyle.SP_DriveDVDIcon))
        self.xemu_btn.setIcon(self.style().standardIcon(W.QStyle.SP_MediaPlay))
        self.compare_btn.setIcon(self.style().standardIcon(W.QStyle.SP_FileDialogDetailedView))
        play.addWidget(self.coverage_btn)
        self.test_file=W.QLabel(tr("No test created yet. Create a test XBE or open a previous manifest."));self.test_file.setWordWrap(True)
        self.test_file.setTextFormat(QtCore.Qt.PlainText);self.test_file.setTextInteractionFlags(QtCore.Qt.TextSelectableByMouse)
        play.insertWidget(0,self.test_file)
        b=W.QPushButton(tr("Open a previously created test…"));b.clicked.connect(self.open_test);play.insertWidget(1,b)
        b=W.QPushButton(tr("Install or locate xemu / disc tools…"));b.clicked.connect(self.manage_tools);play.addWidget(b)
        b=W.QPushButton(tr("Automated test campaigns…"));b.clicked.connect(lambda:self.open_workbench(2));play.addWidget(b)
        b=W.QPushButton(tr("Real Xbox runtime debugger…"));b.clicked.connect(self.open_hardware_debugger);play.addWidget(b)
        play.addStretch()
        b=W.QPushButton(tr("Continue to results"));b.clicked.connect(lambda:self.stack.setCurrentIndex(3));play.addWidget(b)
        b=W.QPushButton(tr("View experiment history"));b.clicked.connect(lambda:self.open_workbench(3));results.addWidget(b)
        note=W.QLabel("Record boot, picture, HUD and internal resolution separately. A saved patch is not a verified result.");note.setWordWrap(True);results.addWidget(note)
        from .online_safety import WARNING
        warning=W.QLabel(tr(WARNING));warning.setWordWrap(True);warning.setStyleSheet("font-weight:600;");results.addWidget(warning)
        results.addStretch()
        b=W.QPushButton(tr("Try another patch"));b.clicked.connect(lambda:self.stack.setCurrentIndex(1));results.addWidget(b)
        self.status = W.QLabel("Ready when you are. All analysis is read-only until you approve a new test XBE.")
        self.status.setObjectName("mutedText")
        self.status.setWordWrap(True)
        self.status.setTextFormat(QtCore.Qt.PlainText)
        self.status.setContentsMargins(24, 9, 24, 9)
        outer.addWidget(self.status)
        for widget in (self.target, self.hardware, self.mode):
            widget.currentIndexChanged.connect(self.refresh)
        self.cable.currentIndexChanged.connect(self._cable_changed)
        self._cable_changed()

    def _cable_changed(self, *_):
        previous = self.target.currentData()
        self.target.blockSignals(True)
        self.target.clear()
        for label, goal in video_goal.available_targets(self.cable.currentData(), lab=True):
            self.target.addItem(label, goal)
        index = video_goal.find_target_index(self.target, previous)
        self.target.setCurrentIndex(index if index >= 0 else 0)
        self.target.blockSignals(False)
        self.refresh()

    def set_analysis(self, xbe, result):
        self.xbe, self.analysis = xbe, result
        self.last_manifest = None
        self._last_iso = None
        self.clear_saved_result()
        self._dirty = True
        self.test_file.setText("No test selected.");self.stack.setCurrentIndex(0)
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
        self.refresh_ram_hint()
        self.refresh_dependency_hint()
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
            self.candidates = experiments(self.analysis, target=target, ram_mb=ram, active_mode=mode,
                                          cable=self.cable.currentData())
            if target==(1280,720):
                from .internal_composite_experiment import variants as composite_variants
                try:
                    from .sd_composite_experiment import variants as sd_variants
                    self.candidates.extend(sd_variants(self.xbe,self.analysis,target=target,cable=self.cable.currentData()))
                    self.candidates.extend(composite_variants(self.xbe,self.analysis,target=target,cable=self.cable.currentData()))
                except (ValueError,KeyError,TypeError,AttributeError,RuntimeError,PatchError):
                    # Optional research variants must not hide normal patches.
                    pass
        except Exception as exc:
            self.status.setText("Unable to prepare test stages: " + str(exc))
            self.list.blockSignals(False)
            return
        for c in self.candidates:
            symbol = "●" if c.ready else "○"
            suffix = f"Ready to prepare · {len(c.recipes)} byte edits" if c.ready else "More evidence needed"
            item = W.QListWidgetItem(f"{symbol}  {c.title}\n{suffix}")
            item.setData(QtCore.Qt.UserRole, c.key)
            self.list.addItem(item)
        self.list.blockSignals(False)
        self.list.setCurrentRow(next((i for i,c in enumerate(self.candidates) if c.ready),0))
        self.hint.setText(f"{self.xbe.identity().get('title_name') or 'Game'} · {ram} MB console · "
                          + video_goal.advice(self.cable.currentData(), target) + " Tests are unverified.")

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
                   f"AV connection: {self.cable.currentText()}",
                   f"Requested result: {self.target.currentText()}",
                   f"Source game branch: {self.mode.currentText()} (heuristic)",
                   f"Changes ({len(c.recipes)}):"]
        preview += [f"  0x{r.va:08X}: {r.description}  [{r.confidence}]" for r in c.recipes]
        dialog = PatchReviewDialog(preview, warnings, self)
        if dialog.exec() != W.QDialog.Accepted:
            return
        try:
            output_info = save_experiment(self.xbe, self.analysis, c, output,
                                          ram_mb=self.hardware.currentData(), active_mode=self.mode.currentData(),
                                          cable=self.cable.currentData())
        except (OSError, ValueError, RuntimeError, PatchError) as exc:
            W.QMessageBox.warning(self, "Test copy not created", str(exc))
            return
        self.last_manifest = output_info["manifest"]
        self._last_iso = None
        self.clear_saved_result()
        self.test_file.setText("Selected test: "+output_info["output"]);self.stack.setCurrentIndex(2)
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
            measured = ((dialog.internal_width.value(), dialog.internal_height.value())
                        if dialog.internal.isChecked() else None)
            observation=record_test(path, environment=dialog.where.currentData(), boots=dialog.boot.isChecked(),
                        displayed=dialog.video.isChecked(), perspective_ok=dialog.perspective.isChecked(),
                        hud_ok=dialog.hud.isChecked(), internal_render_measured=dialog.internal.isChecked(),
                        internal_size=measured, measurement_method=dialog.measurement_method.text(),
                        notes=dialog.notes.toPlainText(),
                        fps=dialog.fps.value() if dialog.fps.value()>=0 else None,
                        ram_free_mib=dialog.ram_free.value() if dialog.ram_free.value()>=0 else None,
                        telemetry_source=dialog.telemetry_source.currentText(),diagnostic=dialog.failure.observation())
        except (OSError, ValueError) as exc:
            W.QMessageBox.warning(self, "Couldn't save report", str(exc)); return
        self.status.setText("Test observations saved locally. Not automatically promoted to verified native 720p.")
        self.stack.setCurrentIndex(3)
        try:
            from . import reports as R
            from .report_ui import report_root,result_overview
            import json
            m=json.loads(Path(path).read_text(encoding="utf-8"))
            report=R.manifest_report(m,observation,dialog.failure.hardware(),{"title_id":m.get("title_id","")})
            sample=Path(str(path).removesuffix(".xbetune-lab.json")+".xbetune-probe-sample.json")
            if sample.is_file() and sample.stat().st_size<16384:
                try:R.add_probe_sample(report,json.loads(sample.read_text(encoding="utf-8")))
                except (OSError,ValueError):pass
            profile=Path(str(path).removesuffix(".xbetune-lab.json")+".xbetune-memory-checkpoints.json")
            if profile.is_file() and profile.stat().st_size<32768:
                try:R.add_memory_checkpoints(report,json.loads(profile.read_text(encoding="utf-8")))
                except (OSError,ValueError):pass
            R.store(report_root(),report)
            host=self.window()
            if hasattr(host,"kb") and not host._scan_running():
                host.kb.add_event("structured_test_report",sha=report["source_sha256"],report=report);host.kb.save()
            self.last_manifest=path
            self._last_report=report;self.share_btn.setEnabled(True)
            heading,context,action=result_overview(report)
            self.saved_heading.setText(heading);self.saved_context.setText(context+" · saved locally")
            self.saved_action.setText(action)
            self.status.setText("Result saved for this test copy. Sharing is available when you choose it.")
        except Exception as exc:W.QMessageBox.warning(self,"Local observation saved",str(exc))

    def clear_saved_result(self):
        self._last_report=None;self.share_btn.setEnabled(False)
        self.saved_heading.setText("No result saved for this test")
        self.saved_context.clear();self.saved_action.setText("Run the test copy, then record what you observed.")

    def share_saved_result(self):
        if self._last_report is not None:
            from .report_ui import preview
            preview(self,self._last_report)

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
        selector = W.QMessageBox(self)
        selector.setWindowTitle("Where is your original game?")
        selector.setText("Choose the original game source to build a separate test disc.")
        selector.setInformativeText("A game ISO is simplest. An extracted game folder also works. "
                                    "Your original files will not be modified.")
        iso_choice = selector.addButton("Existing ISO / XISO", W.QMessageBox.AcceptRole)
        folder_choice = selector.addButton("Extracted game folder", W.QMessageBox.ActionRole)
        selector.addButton(W.QMessageBox.Cancel)
        selector.exec()
        if selector.clickedButton() not in (iso_choice, folder_choice):
            return
        is_image = selector.clickedButton() == iso_choice
        if is_image:
            default_location = str(settings.value("original_iso", "") or Path.home())
            source, _ = W.QFileDialog.getOpenFileName(
                self, "Select your unmodified original game disc image", default_location,
                "Xbox disc images (*.iso *.xiso)")
        else:
            default_location = str(settings.value("game_folder", "") or
                                   (Path(self.xbe.path).parent if self.xbe and self.xbe.path else Path.home()))
            source = W.QFileDialog.getExistingDirectory(
                self, "Select the original extracted game folder", default_location)
        if not source:
            return
        selected = Path(source)
        default_iso = str(selected.parent / f"{selected.stem if is_image else selected.name}-"
                          f"{record.get('stage','test')}-720p-test.iso")
        destination, _ = W.QFileDialog.getSaveFileName(self, "Create NEW test XISO outside the game folder", default_iso,
                                                       "Xbox disc image (*.iso)")
        if not destination:
            return
        existing_tool = str(settings.value("xiso_packer", ""))
        found = discover_packers()
        candidates = ([p for p, backend in found if backend == "xdvdfs"] if is_image
                      else [p for p, _ in found])
        old_is_xdvdfs = Path(existing_tool).stem.lower() in ("xdvdfs", "xdvdfs-cli")
        best_tool = (existing_tool if Path(existing_tool).is_file() and
                     (not is_image or old_is_xdvdfs) else (candidates[0] if candidates else ""))
        if not best_tool:
            from .tool_manager_ui import ensure_tool
            best_tool=ensure_tool(self,"xdvdfs")
            if not best_tool:return
            if is_image and Path(best_tool).stem.lower() not in ("xdvdfs","xdvdfs-cli"):
                return W.QMessageBox.warning(self,"Wrong tool","Direct ISO input requires xdvdfs.")
        step_description = (
            "XBETune will temporarily unpack the ISO, check the original and patched XBE hashes, "
            "repack it, then verify the test XBE inside the new ISO."
            if is_image else
            "XBETune will check both XBE hashes and repack the extracted game "
            "using temporary copied files."
        )
        message = (f"Original game {'ISO' if is_image else 'folder'}:\n{source}\n\n"
                   f"Patched XBE:\n{patched_xbe}\n\n"
                   f"New test disc:\n{destination}\n\n"
                   f"{step_description}\n\n"
                   "Your originals stay untouched. The result is an experiment, "
                   "not proof of native 720p rendering.")
        decision = W.QMessageBox.question(
            self, "Build a separate Xbox test disc?", message,
            W.QMessageBox.Yes | W.QMessageBox.No, W.QMessageBox.No)
        if decision != W.QMessageBox.Yes:
            return
        settings.setValue("original_iso" if is_image else "game_folder", source)
        settings.setValue("xiso_packer", best_tool)
        self.last_manifest = manifest_path
        self._last_iso = None
        self.disc_btn.setEnabled(False)
        self.status.setText("Preparing game files for a separate XISO…")
        worker = DiscPackWorker(source, str(patched_xbe), destination, best_tool, manifest_path,
                                self, is_image=is_image)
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
        check = ("The test XBE inside this XISO passed SHA-256 readback verification. "
                 if result.get("xbe_readback_verified") else
                 "The packer completed, but the XBE inside was not independently read back. ")
        W.QMessageBox.information(self, "Test disc created",
                                  f"New XISO: {result['iso']}\n\n" + check +
                                  "Native 720p rendering remains unverified.")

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
            from .tool_manager_ui import ensure_tool
            exe=ensure_tool(self,"xemu")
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
            from .xemu_firmware_ui import require_firmware
            from .xemu_firmware import launch_private
            firmware=require_firmware(self)
            if firmware is None:return
            ram=self.hardware.currentData()
            launch_private(exe,iso,firmware,128 if ram==128 else 64)
            settings.setValue("xemu_path", exe)
            self.status.setText("xemu launched with the selected test disc. Record the results after testing.")
        except (OSError, ValueError) as exc:
            W.QMessageBox.warning(self, "Cannot launch xemu", str(exc))

    def open_game_coverage(self):
        """Whole-game inventory: do not assume standalone default.xbe is the entire title."""
        from .game_coverage_ui import GameCoverageDialog
        folder = (Path(self.xbe.path).parent if self.xbe and self.xbe.path else None)
        dialog = GameCoverageDialog(self, default_folder=folder, last_iso=self._last_iso)
        dialog.exec()


    def manage_tools(self):
        from .tool_manager_ui import ToolDialog
        ToolDialog(self).exec()

    def open_hardware_debugger(self):
        host=self.window()
        if hasattr(host,"workbench"):
            host.workbench.pages.setCurrentWidget(host.workbench.debugger)
            host.tabs.setCurrentWidget(host.workbench)

    def open_workbench(self,index):
        host=self.window()
        if hasattr(host,"workbench"):
            host.workbench.pages.setCurrentIndex(index)
            host.tabs.setCurrentWidget(host.workbench)

    def open_adaptive(self):
        host=self.window()
        if hasattr(host,"adaptive_graphics"):host.tabs.setCurrentWidget(host.adaptive_graphics)

    def refresh_ram_hint(self):
        from .budget import model
        target=self.target.currentData()
        ram=self.hardware.currentData()
        if not target or not ram:return
        w,h=target
        m=model({"width":w,"height":h},{"width":640,"height":480},self.xbe.size_of_image if self.xbe else 0,(ram,))
        self.ram_hint.setText(f"Estimated fixed memory: {m['systems'][ram]['fixed_MB']:.1f} MiB / {ram} MiB. Game heaps and extra render targets are unknown. Use Adaptive graphics for detailed budgeting.")

    def select_saved_test(self,path):
        """Attach a newly saved or previously verified test to the play stage."""
        import json,hashlib
        p=Path(path);m=json.loads(p.read_text(encoding="utf-8"));name=m["output_filename"]
        if m.get("schema")!="xbetune-lab-v1" or not name or Path(name).name!=name:raise ValueError("Invalid test manifest")
        patched=p.with_name(name)
        if hashlib.sha256(patched.read_bytes()).hexdigest()!=m["patched_sha256"]:raise ValueError("Test XBE hash mismatch")
        host_xbe=self.xbe or getattr(self.window(),"xbe",None)
        if host_xbe and host_xbe.sha256() not in (m["source_sha256"],m.get("input_sha256")):raise ValueError("Test belongs to a different original XBE")
        self.last_manifest=str(p);self._last_iso=None;self.clear_saved_result();self.test_file.setText("Selected test: "+str(patched));self.stack.setCurrentIndex(2)

    def open_test(self):
        path,_=W.QFileDialog.getOpenFileName(self,"Open test manifest","","XBETune tests (*.xbetune-lab.json)")
        if not path:return
        try:self.select_saved_test(path)
        except Exception as e:W.QMessageBox.warning(self,"Test not opened",str(e))

    def refresh_dependency_hint(self):
        report=getattr(self.analysis,"stats",{}).get("media_dependencies",{}) if self.analysis else {}
        if not report:self.dependency_hint.setText("Scan a game to identify external file dependencies.");return
        required=[r["text"] for r in report["references"] if r["required"]]
        calls=report.get("file_imports",[])
        self.dependency_hint.setText(f"{len(required)} candidate media dependencies; {len(calls)} file API imports. "+("Examples: "+", ".join(required[:3])+". " if required else "")+"Missing detected files block packaging and unattended xemu tests. Dynamic paths may remain unresolved.")

    def open_hd_catalog(self):
        host=self.window()
        if hasattr(host,"hd_patcher"):host.tabs.setCurrentWidget(host.hd_patcher)

    def recovery_variants(self):
        try:
            import json
            from . import reports as R,hd_catalog as hd
            from .test_lab import experiments,preflight,save_experiment,memory_recovery_variants
            if not self.last_manifest:raise ValueError("Open or create a test first")
            m=json.loads(Path(self.last_manifest).read_text(encoding="utf-8"))
            if not self.xbe:raise ValueError("Open the original game")
            if self.xbe.sha256()!=m["source_sha256"]:raise ValueError("Load the exact original XBE before generating alternatives")
            options=[];known=m.get("author")=="Mulzoffh"
            if known:
                match=hd.identify(bytes(self.xbe.data),hd.load_catalog())
                if not match:raise ValueError("Exact upstream revision required")
                external=QtCore.QSettings("xbetune","xbetune").value("external_telemetry",False,type=bool)
                options=[(label,key) for key,label in R.known_alternatives(match.game,m["option_key"],external)]
            else:
                if self.analysis is None:raise ValueError("Scan the original game first")
                variants=experiments(self.analysis,target=tuple(m["target_resolution"]),ram_mb=m["ram_mb"],cable=m["av_cable"],active_mode=m["active_mode"])
                current=next((c for c in variants if c.key==m["stage"]),None)
                if current:variants+=R.reduced_variants(current,self.xbe,self.analysis)
                variants+=memory_recovery_variants(self.xbe,self.analysis,target=tuple(m["target_resolution"]),ram_mb=m["ram_mb"],cable=m["av_cable"],active_mode=m["active_mode"])
                options=[(c.title,c) for c in variants if c.key!=m["stage"] and c.ready and not preflight(self.xbe,self.analysis,c)[0]]
            if not options:raise ValueError("No additional dependency-safe variants; developer investigation required")
            # Order local evidence for the same exact source and explicitly reported hardware.
            from .report_ui import report_root,evidence_records
            local=R.read_reports(report_root())
            all_reports=evidence_records()
            recent=next((v for v in reversed(sorted(local,key=lambda r:r.get("utc",""))) if v["patched_sha256"]==m["patched_sha256"]),None)
            if not known and recent:
                ranked=R.rank_candidates([(c,[]) for _,c in options],all_reports,m["source_sha256"],recent["hardware"])
                options=[(c.title,c) for c,_ in ranked]
            if known and recent:
                def score(item):
                    ok,bad=R.evidence_score(all_reports,m["source_sha256"],recent["hardware"],option=item[1],revision=hd.REVISION)
                    return ok-bad
                options.sort(key=score,reverse=True)
            labels=[label for label,_ in options]
            label,ok=W.QInputDialog.getItem(self,"Diagnostic alternatives","Choose one change to investigate (unverified)",labels,0,False)
            if not ok:return
            choice=options[labels.index(label)][1]
            p,_=W.QFileDialog.getSaveFileName(self,"Save diagnostic XBE","","Xbox executable (*.xbe)")
            if not p:return
            if known:hd.export(match,choice,p);manifest=p+".xbetune-lab.json"
            else:manifest=save_experiment(self.xbe,self.analysis,choice,p,ram_mb=m["ram_mb"],active_mode=m["active_mode"],cable=m["av_cable"])["manifest"]
            self.select_saved_test(manifest)
        except Exception as exc:W.QMessageBox.warning(self,"Alternative not generated",str(exc))
