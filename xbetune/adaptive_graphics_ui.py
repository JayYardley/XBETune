"""Opt-in adaptive graphics research workspace."""
from PySide6 import QtWidgets as W
from . import adaptive_graphics as ag
from .patch import PatchSession, save_recipes
from .xbe import Xbe

class AdaptiveGraphicsTab(W.QWidget):
    def __init__(self, host):
        super().__init__()
        self.host = host
        root = W.QVBoxLayout(self)
        title = W.QLabel("Adaptive graphics lab · experimental")
        title.setObjectName("heading"); root.addWidget(title)
        intro = W.QLabel("Plan memory-aware modes, inspect engine evidence and create reversible diagnostic experiments. Static estimates are not hardware results.")
        intro.setWordWrap(True); root.addWidget(intro)
        tabs = W.QTabWidget(); root.addWidget(tabs, 1)
        # Hardware budget and mode policy
        page = W.QWidget(); layout = W.QVBoxLayout(page); form = W.QFormLayout()
        self.ram = W.QComboBox(); self.ram.addItems(["64", "128", "256"])
        self.heap = W.QDoubleSpinBox(); self.heap.setRange(0, 256); self.heap.setValue(32); self.heap.setSuffix(" MiB")
        self.color = W.QComboBox(); self.color.addItems(["32-bit", "16-bit"])
        self.depth = W.QComboBox(); self.depth.addItems(["32-bit", "16-bit", "None"])
        self.msaa = W.QComboBox(); self.msaa.addItems(["1", "2", "4", "9"])
        self.hd = W.QCheckBox("720p enabled"); self.hd.setChecked(True)
        self.full = W.QCheckBox("1080i enabled")
        for label, widget in (("Installed RAM (MiB)", self.ram), ("Reserved game heaps (estimate)", self.heap),
                              ("Colour format", self.color), ("Depth format", self.depth), ("MSAA samples", self.msaa),
                              ("Dashboard modes", self.hd), ("", self.full)):
            form.addRow(label, widget)
        layout.addLayout(form)
        self.budget = W.QTableWidget(0, 6); self.budget.setHorizontalHeaderLabels(["Mode", "Colour buffers", "MSAA", "Video MiB", "Headroom MiB", "Estimate"])
        self.budget.horizontalHeader().setSectionResizeMode(W.QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.budget, 1)
        note = W.QLabel("The matrix is a proposed fallback order, not an injected runtime policy. Format, heap size, AV support and allocation behaviour must be validated per title.")
        note.setWordWrap(True); layout.addWidget(note)
        tabs.addTab(page, "Hardware & fallback")
        for control in (self.ram, self.color, self.depth, self.msaa):
            control.currentIndexChanged.connect(self.refresh_budget)
        self.heap.valueChanged.connect(self.refresh_budget)
        self.hd.toggled.connect(self.refresh_budget); self.full.toggled.connect(self.refresh_budget)
        # Evidence
        p = W.QWidget(); v = W.QVBoxLayout(p)
        b = W.QPushButton("Refresh from current scan"); b.clicked.connect(self.refresh_evidence); v.addWidget(b)
        self.tree = W.QTreeWidget(); self.tree.setHeaderLabels(["Function / finding", "VA", "Evidence type", "Detail"])
        self.tree.setColumnWidth(0, 290); v.addWidget(self.tree)
        tabs.addTab(p, "Engine evidence")
        # Diagnostics
        p = W.QWidget(); v = W.QVBoxLayout(p); form = W.QFormLayout()
        self.call = W.QLineEdit(); self.cave = W.QLineEdit(); self.counter = W.QLineEdit()
        for label, control in (("Direct CALL VA (hex)", self.call), ("Unused executable padding VA (hex)", self.cave),
                               ("Unused writable counter VA (hex)", self.counter)):
            control.setPlaceholderText("0x…"); form.addRow(label, control)
        v.addLayout(form)
        self.confirm = W.QCheckBox("I verified both storage locations are unused at runtime and the call is an appropriate measurement point.")
        v.addWidget(self.confirm)
        b = W.QPushButton("Export diagnostic patch recipes…"); b.clicked.connect(self.export_counter); v.addWidget(b)
        self.diag = W.QPlainTextEdit(readOnly=True); self.diag.setPlainText("Counts executions of a selected direct CALL, using a 32-bit counter readable with an external debugger. No in-game overlay or automatic FPS hook identification yet."); v.addWidget(self.diag, 1)
        tabs.addTab(p, "Runtime diagnostics")
        # Timing samples
        p = W.QWidget(); v = W.QVBoxLayout(p); form = W.QFormLayout()
        self.previous = W.QLineEdit("0"); self.current = W.QLineEdit("60"); self.elapsed = W.QLineEdit("1")
        self.clock = W.QLineEdit(); self.clock.setPlaceholderText("Optional measured MHz")
        for label, widget in (("Previous counter", self.previous), ("Current counter", self.current), ("Elapsed seconds", self.elapsed), ("Measured CPU MHz", self.clock)):
            form.addRow(label, widget)
        v.addLayout(form); b = W.QPushButton("Calculate measurement"); b.clicked.connect(self.measure); v.addWidget(b)
        self.measurement = W.QLabel("Read counter samples from your debugger. A call rate is FPS only if the selected call occurs once per displayed frame.")
        self.measurement.setWordWrap(True); v.addWidget(self.measurement); v.addStretch()
        tabs.addTab(p, "Timing & calibration")
        self.refresh_budget()
    def refresh_budget(self, *_):
        xbe = self.host.xbe
        modes = [(640,480)]
        if self.hd.isChecked(): modes.append((1280,720))
        if self.full.isChecked(): modes.append((1920,1080))
        rows = ag.fallback_matrix(int(self.ram.currentText()), xbe.size_of_image if xbe else 0,
                                  self.heap.value(), modes, [4,2][self.color.currentIndex()],
                                  [4,2,0][self.depth.currentIndex()], int(self.msaa.currentText()))
        self.budget.setRowCount(len(rows))
        for i,r in enumerate(rows):
            values = (f"{r['width']}×{r['height']}", r["total_buffers"], r["msaa"], f"{r['video_mib']:.2f}",
                      f"{r['remaining_mib']:.2f}", "Within estimate" if r["fits"] else "Over budget")
            for j,value in enumerate(values): self.budget.setItem(i,j,W.QTableWidgetItem(str(value)))
    def refresh_evidence(self):
        self.tree.clear()
        for category, rows in ag.evidence(self.host.res).items():
            top = W.QTreeWidgetItem([f"{category} ({len(rows)})"]); self.tree.addTopLevelItem(top)
            for va, name, confidence, detail in rows[:500]:
                top.addChild(W.QTreeWidgetItem([name, f"0x{va:X}", confidence, detail]))
            if len(rows)>500: top.addChild(W.QTreeWidgetItem(["Additional entries available in Research findings"]))
    def reset_context(self):
        self.confirm.setChecked(False)
        for field in (self.call, self.cave, self.counter): field.clear()
        self.refresh_budget(); self.tree.clear()
    def export_counter(self):
        try:
            if not self.host.xbe or not self.host.res or not self.confirm.isChecked():
                raise ValueError("Complete an XBE scan and explicitly verify the two storage spans first.")
            xbe = self.host.xbe
            recipes = ag.counter_recipes(xbe, self.host.res, *(int(f.text(), 16) for f in (self.call,self.cave,self.counter)))
            # Dry run on a separate XBE, preserving the loaded original.
            copy = Xbe(bytes(xbe.data))
            PatchSession(copy).apply(recipes)
            path,_ = W.QFileDialog.getSaveFileName(self, "Export reversible recipes", "", "XBETune recipes (*.json)")
            if path:
                save_recipes(path, recipes)
                self.diag.setPlainText("Dry-run applied successfully to a copy. Recipes saved; import in the existing manual patch workspace. Hardware execution remains unverified.")
        except Exception as exc:
            W.QMessageBox.warning(self, "Diagnostic recipe refused", str(exc))
    def measure(self):
        try:
            hz = float(self.clock.text())*1e6 if self.clock.text().strip() else None
            data = ag.timing_sample(int(self.previous.text(),0), int(self.current.text(),0), float(self.elapsed.text()), hz)
            ratio = data["clock_ratio"]
            self.measurement.setText(f"Call rate: {data['calls_per_second']:.2f}/s. " + (f"Clock ratio: {ratio:.4f}× nominal." if ratio is not None else "CPU ratio not measured."))
        except (ValueError, OverflowError) as exc:
            self.measurement.setText(str(exc))
