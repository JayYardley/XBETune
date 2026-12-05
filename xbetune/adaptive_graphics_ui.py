"""Opt-in adaptive graphics research workspace."""
import csv
import json
from PySide6 import QtWidgets as W, QtCore
from . import adaptive_graphics as ag
from . import runtime_graphics as rg
from . import overlay_graphics as og
from . import compact_overlay as co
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
        self.budget.setEditTriggers(W.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.budget.setSelectionBehavior(W.QAbstractItemView.SelectionBehavior.SelectRows)
        self.budget.setSelectionMode(W.QAbstractItemView.SelectionMode.SingleSelection)
        layout.addWidget(self.budget, 1)
        b = W.QPushButton('Export selected static mode candidate…'); b.clicked.connect(self.export_mode); layout.addWidget(b)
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
        p=W.QWidget();v=W.QVBoxLayout(p)
        note=W.QLabel("Internal render-resolution feasibility. Output and surface arguments may be separate, but resource ownership and scaling must be established before changing them. No automatic writes.");note.setWordWrap(True);v.addWidget(note)
        b=W.QPushButton("Inspect internal resolution leads");b.clicked.connect(self.inspect_internal_resolution);v.addWidget(b)
        b=W.QPushButton("Prepare isolated existing-scale experiment…");b.clicked.connect(self.export_scale_experiment);v.addWidget(b)
        b=W.QPushButton("Prepare reviewed in-game A/B/A scale trial…");b.clicked.connect(self.export_runtime_scale_trial);v.addWidget(b)
        self.internal_details=W.QPlainTextEdit(readOnly=True);v.addWidget(self.internal_details,1)
        tabs.addTab(p,"Internal resolution")
        # Diagnostics
        p = W.QWidget(); v = W.QVBoxLayout(p); form = W.QFormLayout()
        self.call = W.QLineEdit(); self.cave = W.QLineEdit(); self.counter = W.QLineEdit()
        for label, control in (("Hook instruction VA (hex)", self.call), ("Unused executable padding VA (hex)", self.cave),
                               ("Unused writable counter VA (hex)", self.counter)):
            control.setPlaceholderText("0x…"); form.addRow(label, control)
        v.addLayout(form)
        b=W.QPushButton("Suggest graphics-stage diagnostic hook…");b.clicked.connect(self.suggest_stage_probe);v.addWidget(b)
        self.allocation_probe=W.QCheckBox("Observe pool or contiguous memory allocations instead");v.addWidget(self.allocation_probe)
        self.paired_probe=W.QCheckBox("Also observe the recognized matching release call");self.paired_probe.setEnabled(False);v.addWidget(self.paired_probe)
        self.allocation_probe.toggled.connect(self.paired_probe.setEnabled)
        self.trace_probe=W.QCheckBox("Record first 32 allocation/release returns (local pointer matching)");self.trace_probe.setEnabled(False);v.addWidget(self.trace_probe)
        self.allocation_probe.toggled.connect(lambda checked:self.trace_probe.setEnabled(checked and self.paired_probe.isChecked()))
        self.paired_probe.toggled.connect(lambda checked:self.trace_probe.setEnabled(checked and self.allocation_probe.isChecked()))
        self.ledger_probe=W.QCheckBox("Track current/peak requested bytes and lifetime continuously (16 live slots)");self.ledger_probe.setEnabled(False);v.addWidget(self.ledger_probe)
        self.allocation_probe.toggled.connect(lambda checked:self.ledger_probe.setEnabled(checked and self.paired_probe.isChecked()))
        self.paired_probe.toggled.connect(lambda checked:self.ledger_probe.setEnabled(checked and self.allocation_probe.isChecked()))
        self.trace_probe.toggled.connect(lambda checked:self.ledger_probe.setChecked(False) if checked else None)
        self.ledger_probe.toggled.connect(lambda checked:self.trace_probe.setChecked(False) if checked else None)
        self.ledger_probe.toggled.connect(lambda:self.confirm.setChecked(False) if hasattr(self,"confirm") else None)
        self.trace_probe.toggled.connect(lambda:self.confirm.setChecked(False) if hasattr(self,"confirm") else None)
        self.pressure_probe=W.QCheckBox("Capture physical page counts after first contiguous allocation failure");self.pressure_probe.setEnabled(False);v.addWidget(self.pressure_probe)
        self.allocation_probe.toggled.connect(self.pressure_probe.setEnabled)
        self.pressure_probe.toggled.connect(lambda checked:self.paired_probe.setChecked(False) if checked else None)
        self.paired_probe.toggled.connect(lambda checked:self.pressure_probe.setChecked(False) if checked else None)
        self.pressure_probe.toggled.connect(lambda:self.confirm.setChecked(False) if hasattr(self,"confirm") else None)
        self.pressure_probe.setToolTip("Requires existing MmQueryStatistics import; explicitly verify safe kernel-call context. Aggregate pages are not a physical free-range map.")
        self.paired_probe.toggled.connect(lambda:self.confirm.setChecked(False) if hasattr(self,"confirm") else None)
        self.allocation_probe.toggled.connect(lambda checked:self.return_probe.setEnabled(not checked))
        self.allocation_probe.toggled.connect(lambda:self.confirm.setChecked(False) if hasattr(self,"confirm") else None)
        self.return_probe=W.QCheckBox("Also capture returned HRESULT (verified one-argument stdcall only)");v.addWidget(self.return_probe)
        self.return_probe.toggled.connect(lambda:self.confirm.setChecked(False) if hasattr(self,"confirm") else None)
        self.highwater_probe=W.QCheckBox("Observe high-water usage at a recognized arena cursor writer");v.addWidget(self.highwater_probe)
        self.highwater_probe.setToolTip("Selected writer only. Verify single-owner arena and unused preloaded storage; this is not a safe resize limit.")
        self.multi_probe=W.QCheckBox("Combine all supported checked writers of one arena");self.multi_probe.setEnabled(False);v.addWidget(self.multi_probe)
        self.highwater_probe.toggled.connect(self.multi_probe.setEnabled)
        self.highwater_probe.toggled.connect(lambda checked:self.allocation_probe.setChecked(False) if checked else None)
        self.highwater_probe.toggled.connect(lambda checked:self.return_probe.setChecked(False) if checked else None)
        self.allocation_probe.toggled.connect(lambda checked:self.highwater_probe.setChecked(False) if checked else None)
        self.return_probe.toggled.connect(lambda checked:self.highwater_probe.setChecked(False) if checked else None)
        self.pages_probe=W.QCheckBox("Observe existing physical-memory statistics calls");v.addWidget(self.pages_probe)
        self.pages_probe.setToolTip("Exact existing MmQueryStatistics calls only. Verify the static statistics buffer has a single owner.")
        for other in (self.highwater_probe,self.return_probe,self.allocation_probe):
            other.toggled.connect(lambda checked:self.pages_probe.setChecked(False) if checked else None)
            self.pages_probe.toggled.connect(lambda checked,other=other:other.setChecked(False) if checked else None)
        self.confirm = W.QCheckBox("I verified both storage locations are unused at runtime, the call is appropriate, any selected return probe has the exact stdcall HRESULT ABI, any pressure probe is safe to call MmQueryStatistics in this context, and any arena writer or statistics buffer has a verified single-owner runtime context.")
        v.addWidget(self.confirm)
        for field in (self.call,self.cave,self.counter):field.textChanged.connect(lambda:self.confirm.setChecked(False))
        self.highwater_probe.toggled.connect(lambda:self.confirm.setChecked(False))
        self.multi_probe.toggled.connect(lambda:self.confirm.setChecked(False))
        self.pages_probe.toggled.connect(lambda:self.confirm.setChecked(False))
        b = W.QPushButton("Export instrumented XBE copy…"); b.clicked.connect(self.export_counter); v.addWidget(b)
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
        self.measurement.setWordWrap(True); v.addWidget(self.measurement)
        b=W.QPushButton("Inspect automatic frame-rate and timing analysis");b.clicked.connect(self.inspect_timing);v.addWidget(b)
        self.timing_details=W.QPlainTextEdit(readOnly=True);v.addWidget(self.timing_details,1)
        b=W.QPushButton("Prepare and measure frame pacing experiment…");b.clicked.connect(self.frame_pacing);v.addWidget(b)
        b=W.QPushButton("Experimental presentation timestamp trace…");b.clicked.connect(self.presentation_trace);v.addWidget(b)
        tabs.addTab(p, "Timing & calibration")
        p = W.QWidget(); v = W.QVBoxLayout(p)
        desc = W.QLabel("Compare normalized function fingerprints from two scanned executable revisions. Matching functions are leads, not permission to relocate patches automatically.")
        desc.setWordWrap(True); v.addWidget(desc)
        b = W.QPushButton("Export current revision fingerprints…"); b.clicked.connect(self.export_fingerprints); v.addWidget(b)
        b = W.QPushButton("Compare against saved revision…"); b.clicked.connect(self.compare_revision); v.addWidget(b)
        self.revisions = W.QPlainTextEdit(readOnly=True); v.addWidget(self.revisions,1)
        tabs.addTab(p,"Revision matching")
        p = W.QWidget(); v = W.QVBoxLayout(p)
        desc = W.QLabel("Import measured free-memory samples from a debugger or other instrumentation. CSV columns: system_free_mib, graphics_free_mib, general_free_mib. Blank values are ignored.")
        desc.setWordWrap(True); v.addWidget(desc)
        b = W.QPushButton("Import memory sample CSV…"); b.clicked.connect(self.import_samples); v.addWidget(b)
        b = W.QPushButton("Identify heap and arena leads from scanned game"); b.clicked.connect(self.inspect_heap_leads); v.addWidget(b)
        b = W.QPushButton("Plan evidence-based heap reduction…"); b.clicked.connect(self.plan_heap_reduction); v.addWidget(b)
        b = W.QPushButton("Compare original and reduced heap tests…"); b.clicked.connect(self.compare_heap_tests); v.addWidget(b)
        b = W.QPushButton("Prepare matching memory diagnostic builds…"); b.clicked.connect(self.prepare_paired_pages); v.addWidget(b)
        b = W.QPushButton("Run guided live heap comparison…"); b.clicked.connect(self.run_guided_heap); v.addWidget(b)
        b = W.QPushButton("Prepare combined 720p experiment from completed tests…"); b.clicked.connect(self.export_combined_hd); v.addWidget(b)
        b = W.QPushButton("Import paired checkpoint measurements…"); b.clicked.connect(self.compare_paired_pages); v.addWidget(b)
        b = W.QPushButton("Analyze physical free-page snapshot (JSON)…"); b.clicked.connect(self.import_fragmentation); v.addWidget(b)
        b = W.QPushButton("Save physical snapshot example…"); b.clicked.connect(self.save_fragmentation_example); v.addWidget(b)
        self.samples = W.QPlainTextEdit(readOnly=True); v.addWidget(self.samples,1)
        tabs.addTab(p,"Memory measurements")
        tabs.currentChanged.connect(lambda i: self.refresh_evidence() if i == 1 else None)
        self.add_runtime_tools(tabs)
        self.refresh_budget()
    def refresh_budget(self, *_):
        xbe = self.host.xbe
        modes = [(640,480)]
        if self.hd.isChecked(): modes.append((1280,720))
        if self.full.isChecked(): modes.append((1920,1080))
        rows = ag.fallback_matrix(int(self.ram.currentText()), xbe.size_of_image if xbe else 0,
                                  self.heap.value(), modes, [4,2][self.color.currentIndex()],
                                  [4,2,0][self.depth.currentIndex()], int(self.msaa.currentText()))
        self.mode_rows = rows
        self.budget.setRowCount(len(rows))
        for i,r in enumerate(rows):
            values = (f"{r['width']}×{r['height']}", r["total_buffers"], r["msaa"], f"{r['video_mib']:.2f}",
                      f"{r['remaining_mib']:.2f}", "Within estimate" if r["fits"] else "Over budget")
            for j,value in enumerate(values): self.budget.setItem(i,j,W.QTableWidgetItem(str(value)))
    def export_scale_experiment(self):
        try:
            x,res=self.host.xbe,self.host.res
            if not x or not res:raise ValueError("Scan a working 720p game first")
            from . import scale_experiment as S
            value,ok=W.QInputDialog.getItem(self,"Experimental API factor","Choose a factor (not a verified rendering resolution)",["0.875","0.75"],0,False)
            if not ok:return
            factor=float(value);ram=int(self.ram.currentText())
            exp=S.experiment(x,res,factor)
            if W.QMessageBox.question(self,"Review isolated scaling test","Confirm the selected game already works at 720p on this Xbox. The experiment changes only two existing scale arguments. Image geometry, allocation sizes and performance are unverified. Use a separate complete game copy and compare the same scene against the working original. Proceed?")!=W.QMessageBox.Yes:return
            path,_=W.QFileDialog.getSaveFileName(self,"Save experimental executable","scale-test.xbe","Xbox executable (*.xbe)")
            if not path:return
            result=S.export(x,res,factor,path,ram_mb=ram,approved=True)
            self.internal_details.setPlainText(json.dumps(result,indent=2)+"\nTest both builds on the same console, video mode and scene. Compare image, HUD, game speed, audio, measured presentation activity and available physical pages using existing diagnostics. Record a separate result; do not assume a smaller render surface.")
        except Exception as exc:W.QMessageBox.warning(self,"Scale experiment refused",str(exc))
    def export_runtime_scale_trial(self):
        try:
            from . import runtime_scale_trial as T
            x,res=self.host.xbe,self.host.res
            if not x or not res:raise ValueError("Scan the working 720p executable first")
            value,ok=W.QInputDialog.getItem(self,"In-game scale trial","Previously tested fixed API factor",["0.875","0.75"],0,False)
            if not ok:return
            factor=float(value);T.identity(x,res,factor)
            response=W.QMessageBox.question(self,"Optional measured-response hold","After the native–reduced–native comparison, briefly request the reduced factor again only if both native windows are consistent and both measured interval and wait time improve? Maximum 120 additional original calls, then restore original arguments. Choose No for the ordinary A/B/A trial.")==W.QMessageBox.Yes
            repeat=response and W.QMessageBox.question(self,"Repeat adaptive qualification","Repeat the native/reduced/native comparison up to three times, separated by 120 native calls? During each reduced hold, restore original arguments early if matched timing deteriorates. This is an experimental measured-response mode, not verified GPU timing or effective raster.")==W.QMessageBox.Yes
            if W.QMessageBox.question(self,"Review runtime scale trial","Confirm the same game and console already passed separate unit-scale and chosen fixed-factor tests, including menu, gameplay and transitions. Review exclusive rendering-thread ownership and storage. This separate experimental copy requests native, reduced and native scale on original calls; it may fail. Use backed-up saves. No new GPU calls or debugger writes. Proceed?")!=W.QMessageBox.Yes:return
            path,_=W.QFileDialog.getSaveFileName(self,"Save separate runtime scale trial","runtime-scale-test.xbe","Xbox executable (*.xbe)")
            if not path:return
            result=T.export(x,res,factor,path,reviewed=True,response=response,repeat=repeat)
            self.internal_details.setPlainText(json.dumps(result,indent=2)+"\nRepeat the same scene without changing camera or pausing. Read the companion probe descriptor in the debugger after the trial. Factors are requests, not measured raster; timing is CPU elapsed, not GPU busy time.")
        except Exception as exc:W.QMessageBox.warning(self,"Runtime scale trial refused",str(exc))
    def inspect_internal_resolution(self):
        try:
            if not self.host.xbe or not self.host.res:raise ValueError("Scan the game first")
            from .internal_resolution import scan
            self.internal_details.setPlainText(json.dumps(scan(self.host.xbe,self.host.res,int(self.ram.currentText())),indent=2))
        except (ValueError,TypeError,AttributeError) as exc:self.internal_details.setPlainText(str(exc))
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
        self.refresh_budget(); self.tree.clear(); self.internal_details.clear()
        self.revisions.clear(); self.samples.clear()
        for flag in (self.mem_verified,self.grow_confirm,self.scalar_confirm,self.ov_confirm): flag.setChecked(False)
        for field in self.ov_fields.values(): field.clear()
        self.engine_experiments.reset()
        for field in (self.mem_call,self.mem_cave,self.mem_data,self.scalar_va,self.scalar_old,self.scalar_new): field.clear()
        self.diag.setPlainText('Select and verify a direct CALL and two unused storage locations.')
    def suggest_stage_probe(self):
        try:
            if not self.host.res:raise ValueError("Scan the original game first")
            if self.pages_probe.isChecked():
                from .physical_pages_probe import suggestions
                candidates=suggestions(self.host.res)
            elif self.highwater_probe.isChecked():
                if self.multi_probe.isChecked():
                    from .arena_multi import suggestions
                else:
                    from .arena_highwater import suggestions
                candidates=suggestions(self.host.res)
            elif self.allocation_probe.isChecked():
                if self.pressure_probe.isChecked():
                    from .allocation_pressure import suggestions
                    candidates=suggestions(self.host.res)
                elif self.paired_probe.isChecked():
                    from .paired_memory_probe import suggestions
                    candidates=suggestions(self.host.res,trace="ledger" if self.ledger_probe.isChecked() else self.trace_probe.isChecked())
                else:
                    from .allocation_probe import suggestions
                    candidates=suggestions(self.host.res)
            else:candidates=ag.suggest_stage_probes(self.host.res,return_status=self.return_probe.isChecked())
            if not candidates:raise ValueError("No supported named graphics call with suitable padding found")
            labels=[f"{stage} · {name} · 0x{call:X}" for stage,name,call,cave,data in candidates]
            label,ok=W.QInputDialog.getItem(self,"Stage diagnostic","Count calls even without video output",labels,0,False)
            if not ok:return
            stage,name,call,cave,data=candidates[labels.index(label)]
            self.call.setText(hex(call));self.cave.setText(hex(cave));self.counter.setText(hex(data));self.confirm.setChecked(False)
            self.diag.setPlainText("Candidate: "+stage+". Verify storage before exporting. A nonzero count proves the selected hook ran, not that the graphics call succeeded. Read the counter using a compatible external debugger.")
        except Exception as exc:W.QMessageBox.warning(self,"Probe unavailable",str(exc))

    def export_counter(self):
        try:
            if not self.host.xbe or not self.host.res or not self.confirm.isChecked():
                raise ValueError("Complete an XBE scan and explicitly verify the two storage spans first.")
            xbe = self.host.xbe
            from . import stage_probe
            addresses=tuple(int(f.text(),16) for f in (self.call,self.cave,self.counter))
            mode=(("memory_ledger" if self.ledger_probe.isChecked() else "memory_trace" if self.trace_probe.isChecked() else "memory_pair") if self.paired_probe.isChecked() else "allocation") if self.allocation_probe.isChecked() else "return" if self.return_probe.isChecked() else "counter"
            if self.allocation_probe.isChecked() and self.pressure_probe.isChecked():mode="allocation_pressure"
            if self.highwater_probe.isChecked():mode="arena_multi" if self.multi_probe.isChecked() else "arena_highwater"
            if self.pages_probe.isChecked():mode="physical_pages"
            pair_info=None
            if mode=="physical_pages":
                from .physical_pages_probe import recipes as make_probe,layout
                pair_info=layout(xbe,self.host.res,*addresses)[3]
            elif mode=="arena_multi":
                from .arena_multi import recipes as make_probe,layout
                pair_info=layout(xbe,self.host.res,*addresses)[3]
            elif mode=="arena_highwater":
                from .arena_highwater import recipes as make_probe,layout
                pair_info=layout(xbe,self.host.res,*addresses)[3]
            elif mode=="allocation_pressure":
                from .allocation_pressure import recipes as make_probe
            elif mode in ("memory_pair","memory_trace","memory_ledger"):
                from .paired_memory_probe import recipes as paired_recipes,layout
                trace="ledger" if mode=="memory_ledger" else mode=="memory_trace"
                pair_info=layout(xbe,self.host.res,*addresses,trace=trace)[4]
                make_probe=lambda x,r,*a:paired_recipes(x,r,*a,trace=trace)
            elif mode=="allocation":
                from .allocation_probe import recipes as make_probe
            else:make_probe=stage_probe.return_recipes if mode=="return" else ag.counter_recipes
            recipes=make_probe(xbe,self.host.res,*addresses)
            # Dry run on a separate XBE, preserving the loaded original.
            copy = Xbe(bytes(xbe.data))
            PatchSession(copy).apply(recipes)
            path,_ = W.QFileDialog.getSaveFileName(self, "Export experimental instrumented XBE", "", "Xbox executable (*.xbe)")
            if path:
                from pathlib import Path
                if xbe.path and Path(path).resolve() == Path(xbe.path).resolve():
                    raise ValueError("Choose a different file; original XBE will not be overwritten.")
                if any(Path(path+s).exists() for s in ("",".xbetune-patch.json",".xbetune-probe.json",".xbetune-lab.json")):
                    raise ValueError("Choose a new unused output path.")
                session = rg.checked_session(xbe, recipes)
                session.save(path)
                desc=stage_probe.descriptor(xbe,session.xbe,path,*addresses,mode,pair_info=pair_info)
                with open(path+".xbetune-probe.json","x",encoding="utf-8") as stream:json.dump(desc,stream,indent=2)
                with open(path+".xbetune-lab.json","x",encoding="utf-8") as stream:json.dump({"schema":"xbetune-lab-v1","stage":"runtime-probe","source_sha256":desc["source_sha256"],"patched_sha256":desc["patched_sha256"],"output_filename":desc["output_filename"],"target_resolution":[],"title_id":str(xbe.identity().get("title_id","")),"patch_ids":[r.id for r in recipes],"tests":[]},stream,indent=2)
                self.diag.setPlainText("Instrumented XBE, journal and probe descriptor saved. Run this exact XBE, then use Runtime debugger > Read stage probe. Loader compatibility and hardware execution remain unverified.")
        except Exception as exc:
            W.QMessageBox.warning(self, "Diagnostic recipe refused", str(exc))
    def presentation_trace(self):
        if not self.host.xbe or not self.host.res:
            W.QMessageBox.warning(self,"Trace unavailable","Scan a source executable first.");return
        from .presentation_trace_ui import TraceDialog
        TraceDialog(self.host.xbe,self.host.res,self).exec()

    def frame_pacing(self):
        if not self.host.xbe or not self.host.res:
            W.QMessageBox.warning(self,"Frame pacing unavailable","Scan a source executable first.");return
        from .frame_experiment_ui import PacingDialog
        PacingDialog(self.host.xbe,self.host.res,self).exec()

    def inspect_timing(self):
        from .frame_analysis import describe
        self.timing_details.setPlainText(describe(self.host.res))

    def measure(self):
        try:
            hz = float(self.clock.text())*1e6 if self.clock.text().strip() else None
            data = ag.timing_sample(int(self.previous.text(),0), int(self.current.text(),0), float(self.elapsed.text()), hz)
            ratio = data["clock_ratio"]
            self.measurement.setText(f"Call rate: {data['calls_per_second']:.2f}/s. " + (f"Clock ratio: {ratio:.4f}× nominal." if ratio is not None else "CPU ratio not measured."))
        except (ValueError, OverflowError) as exc:
            self.measurement.setText(str(exc))

    def export_mode(self):
        try:
            idx=self.budget.currentRow()
            if idx < 0 or not self.host.res:
                raise ValueError("Complete a scan and select a candidate row first.")
            row=self.mode_rows[idx]
            recs=ag.static_mode_recipes(self.host.res,row)
            # The estimate assumes the selected formats; this recipe does not change them.
            summary="\n".join(r.description for r in recs[:15])
            if W.QMessageBox.question(self,"Review static experiment",
                f"{len(recs)} recipes. This changes dimensions, buffer count and MSAA only where the existing analyzer provides candidates. Colour/depth assumptions are not applied. Hardware compatibility is unverified.\n\n{summary}\n\nExport recipes?") != W.QMessageBox.StandardButton.Yes:
                return
            copy=Xbe(bytes(self.host.xbe.data))
            PatchSession(copy).apply(recs)
            path,_=W.QFileDialog.getSaveFileName(self,"Save candidate recipes","","JSON (*.json)")
            if path: save_recipes(path,recs)
        except Exception as exc:
            W.QMessageBox.warning(self,"Static mode candidate refused",str(exc))
    def export_fingerprints(self):
        if not self.host.res:
            return W.QMessageBox.warning(self,"No scan","Scan an XBE first.")
        path,_=W.QFileDialog.getSaveFileName(self,"Save fingerprints","","JSON (*.json)")
        if path:
            try:
                with open(path,"w",encoding="utf-8") as f:
                    json.dump(ag.fingerprint_manifest(self.host.res),f)
            except Exception as exc:
                W.QMessageBox.warning(self,"Export failed",str(exc))
    def compare_revision(self):
        if not self.host.res:
            return W.QMessageBox.warning(self,"No scan","Scan the other revision first.")
        path,_=W.QFileDialog.getOpenFileName(self,"Load fingerprint manifest","","JSON (*.json)")
        if not path: return
        try:
            with open(path,encoding="utf-8") as f: rows=ag.compare_manifest(json.load(f),self.host.res)
            unique=sum(len(m)==1 for _,_,m in rows)
            ambiguous=sum(len(m)>1 for _,_,m in rows)
            lines=[f"{unique} unique normalized matches; {ambiguous} ambiguous; {len(rows)-unique-ambiguous} unmatched."]
            for va,name,m in rows:
                if m and len(lines)<2001:
                    lines.append(f"0x{va:X} {name} -> "+", ".join(f"0x{v:X}" for v in m[:10]))
            self.revisions.setPlainText("\n".join(lines))
        except Exception as exc:
            W.QMessageBox.warning(self,"Comparison failed",str(exc))
    def import_samples(self):
        path,_=W.QFileDialog.getOpenFileName(self,"Load memory measurements","","CSV (*.csv)")
        if not path: return
        try:
            with open(path,encoding="utf-8-sig",newline="") as f: marks=ag.memory_watermarks(csv.DictReader(f))
            self.samples.setPlainText("\n".join(f"{k}: {v:.3f} MiB minimum free" for k,v in marks.items()) or "No recognized memory measurements.")
        except Exception as exc:
            W.QMessageBox.warning(self,"Import failed",str(exc))

    def inspect_heap_leads(self):
        from . import heap_inventory,arena_capacity
        if not self.host.xbe or not self.host.res:
            W.QMessageBox.warning(self,"Heap evidence unavailable","Scan a game executable first.")
            return
        try:self.samples.setPlainText(heap_inventory.describe(self.host.xbe,self.host.res)+"\n\n"+arena_capacity.describe(self.host.xbe,self.host.res))
        except Exception as exc:W.QMessageBox.warning(self,"Heap evidence unavailable",str(exc))

    def plan_heap_reduction(self):
        from . import heap_reduction
        if not self.host.xbe or not self.host.res:
            W.QMessageBox.warning(self,"Heap planning unavailable","Scan the original uninstrumented XBE first.")
            return
        desc,_=W.QFileDialog.getOpenFileName(self,"Select multi-writer diagnostic descriptor","","XBETune probe (*.xbetune-probe.json)")
        if not desc:return
        labels=("Startup / menu","Gameplay stress","Level transition","Cinematic or equivalent stress")
        samples={}
        try:
            identity=heap_reduction.source_identity(self.host.xbe,self.host.res,desc)
            for stage,label in zip(heap_reduction.STAGES,labels):
                path,_=W.QFileDialog.getOpenFileName(self,"Select checkpoint capture: "+label,"","JSON (*.json)")
                if not path:return
                samples[stage]=heap_reduction.load_json(path)
            if W.QMessageBox.question(self,"Confirm test evidence",
                "Confirm these four captures were made in order during one uninterrupted diagnostic run, on the same console, with each named checkpoint actually exercised. The selected RAM and graphics formats in Hardware & fallback must match the intended test. One back buffer is assumed. This creates a review-only estimate, not a patch.")!=W.QMessageBox.Yes:return
            settings={"ram_mib":int(self.ram.currentText()),"color_bpp":[4,2][self.color.currentIndex()],
                      "depth_bpp":[4,2,0][self.depth.currentIndex()],"msaa":int(self.msaa.currentText())}
            p=heap_reduction.plan(identity,samples,attested=True,**settings)
            self.samples.setPlainText(heap_reduction.describe(p))
            path,_=W.QFileDialog.getSaveFileName(self,"Optional: save review-only plan","heap-reduction-plan.json","JSON (*.json)")
            if path:
                with open(path,"x",encoding="utf-8") as f:json.dump(p,f,indent=2)
            if p["status"]!="review_only":return
            if W.QMessageBox.question(self,"Optional expert-only original-mode experiment",
                "Export a separate heap-only test XBE? Only proceed after independently reviewing all known capacity consumers, including other size constants, arena resets and failure handling. Untested paths may still crash or corrupt memory. Use an isolated game copy, backed-up saves and identical hardware at original resolution. No 720p changes will be included.")!=W.QMessageBox.Yes:return
            output,_=W.QFileDialog.getSaveFileName(self,"Export isolated heap-only test XBE","","Xbox executable (*.xbe)")
            if not output:return
            from . import arena_resize
            result=arena_resize.export(self.host.xbe,self.host.res,desc,samples,output,reviewed=True,attested=True,**settings)
            self.samples.setPlainText(heap_reduction.describe(p)+"\n\nExported isolated UNVERIFIED original-mode test:\n"+result["output"]+"\nRollback journal and lab manifest saved.")
        except Exception as exc:W.QMessageBox.warning(self,"Heap planning or export refused",str(exc))

    def compare_heap_tests(self):
        from . import heap_comparison
        from .heap_comparison_ui import ComparisonDialog
        if not self.host.xbe or not self.host.res:
            W.QMessageBox.warning(self,"Comparison unavailable","Scan the original XBE first.")
            return
        path,_=W.QFileDialog.getOpenFileName(self,"Select isolated heap-only test manifest","","XBETune manifest (*.xbetune-lab.json)")
        if not path:return
        try:
            identity=heap_comparison.identity(self.host.xbe,self.host.res,path)
            dialog=ComparisonDialog(identity,self)
            if not dialog.exec():return
            comparison=dialog.result_data
            self.samples.setPlainText(heap_comparison.describe(comparison))
            output,_=W.QFileDialog.getSaveFileName(self,"Save comparison evidence","heap-comparison.json","JSON (*.json)")
            if output:
                with open(output,"x",encoding="utf-8") as f:json.dump(comparison,f,indent=2)
        except Exception as exc:W.QMessageBox.warning(self,"Heap comparison refused",str(exc))

    def prepare_paired_pages(self):
        from . import paired_pages
        from pathlib import Path
        if not self.host.xbe or not self.host.res:
            W.QMessageBox.warning(self,"Diagnostics unavailable","Scan the original XBE first.");return
        manifest,_=W.QFileDialog.getOpenFileName(self,"Select isolated heap-only experiment","","XBETune manifest (*.xbetune-lab.json)")
        if not manifest:return
        parent=W.QFileDialog.getExistingDirectory(self,"Choose parent folder for a new diagnostic pair")
        if not parent:return
        if W.QMessageBox.question(self,"Expert diagnostic approval","Confirm the matching executable and writable padding are unused at runtime and the existing statistics buffer has a single owner in both builds. No new kernel queries will be made. Use isolated game copies and backed-up saves.")!=W.QMessageBox.Yes:return
        try:
            p=paired_pages.prepare(self.host.xbe,self.host.res,manifest,Path(parent)/"xbetune-heap-comparison",reviewed=True)
            self.samples.setPlainText("Matching original.xbe and reduced.xbe prepared. Run each separately at original resolution. Export checkpoint samples from Runtime debugger, then import them using Import paired checkpoint measurements.\nPair: "+str(p))
        except Exception as e:W.QMessageBox.warning(self,"Pair preparation refused",str(e))

    def run_guided_heap(self):
        from . import paired_pages,heap_comparison
        from .guided_heap_ui import GuidedDialog
        if not self.host.xbe or not self.host.res:
            W.QMessageBox.warning(self,"Comparison unavailable","Scan the original XBE first.");return
        manifest,_=W.QFileDialog.getOpenFileName(self,"Select isolated heap-only experiment","","XBETune manifest (*.xbetune-lab.json)")
        if not manifest:return
        p,_=W.QFileDialog.getOpenFileName(self,"Select matching diagnostic pair.json","","JSON (*.json)")
        if not p:return
        try:
            pair=paired_pages.load_pair(self.host.xbe,self.host.res,manifest,p)
            dialog=GuidedDialog(pair,p,self)
            if dialog.exec() and dialog.result_data:
                self.samples.setPlainText(heap_comparison.describe(dialog.result_data)+"\n\nSaved session: "+str(dialog.path))
        except Exception as e:W.QMessageBox.warning(self,"Guided comparison refused",str(e))

    def export_combined_hd(self):
        from . import combined_hd
        if not self.host.xbe or not self.host.res:
            W.QMessageBox.warning(self,"Combined experiment unavailable","Scan the original XBE first.");return
        manifest,_=W.QFileDialog.getOpenFileName(self,"Select isolated heap-only experiment","","XBETune manifest (*.xbetune-lab.json)")
        if not manifest:return
        pair,_=W.QFileDialog.getOpenFileName(self,"Select matching diagnostic pair.json","","JSON (*.json)")
        if not pair:return
        session,_=W.QFileDialog.getOpenFileName(self,"Select completed guided session","","Guided session (guided-session-*.json);;JSON (*.json)")
        if not session:return
        try:
            exp,ram=combined_hd.prepare(self.host.xbe,self.host.res,manifest,pair,session)
            self.samples.setPlainText("\n".join(exp.evidence+exp.warnings))
            if W.QMessageBox.question(self,"Approve isolated combined test",
                "The evidence gates passed. Confirm the original Xbox test conditions used 480p, with 720p enabled and a compatible component connection. Use an isolated game copy and backed-up saves. This combined output is UNVERIFIED and may still crash; test it separately.")!=W.QMessageBox.Yes:return
            out,_=W.QFileDialog.getSaveFileName(self,"Save new combined 720p test XBE","","Xbox executable (*.xbe)")
            if not out:return
            result=combined_hd.export(self.host.xbe,self.host.res,manifest,pair,session,out,approved=True)
            self.samples.appendPlainText("\nExported: "+result["output"]+"\nRollback journal and test manifest saved.")
        except Exception as e:W.QMessageBox.warning(self,"Combined experiment refused",str(e))

    def compare_paired_pages(self):
        from . import paired_pages,heap_comparison
        from .paired_pages_ui import PairedDialog
        if not self.host.xbe or not self.host.res:
            W.QMessageBox.warning(self,"Comparison unavailable","Scan the original XBE first.");return
        manifest,_=W.QFileDialog.getOpenFileName(self,"Select isolated heap-only experiment","","XBETune manifest (*.xbetune-lab.json)")
        if not manifest:return
        p,_=W.QFileDialog.getOpenFileName(self,"Select matching diagnostic pair.json","","JSON (*.json)")
        if not p:return
        try:
            pair=paired_pages.load_pair(self.host.xbe,self.host.res,manifest,p)
            dialog=PairedDialog(pair,self)
            if not dialog.exec():return
            self.samples.setPlainText(heap_comparison.describe(dialog.result_data))
            out,_=W.QFileDialog.getSaveFileName(self,"Save paired comparison","heap-comparison.json","JSON (*.json)")
            if out:
                with open(out,"x",encoding="utf-8") as f:json.dump(dialog.result_data,f,indent=2)
        except Exception as e:W.QMessageBox.warning(self,"Paired comparison refused",str(e))

    def import_fragmentation(self):
        from . import fragmentation
        path,_=W.QFileDialog.getOpenFileName(self,"Load complete measured physical free-page snapshot","","JSON (*.json)")
        if not path:return
        try:self.samples.setPlainText(fragmentation.describe(fragmentation.load(path)))
        except Exception as exc:W.QMessageBox.warning(self,"Physical snapshot refused",str(exc))

    def save_fragmentation_example(self):
        import json
        path,_=W.QFileDialog.getSaveFileName(self,"Save example schema (not measured data)","physical-snapshot-example.json","JSON (*.json)")
        if not path:return
        example={"schema":"xbetune-physical-free-v1","address_space":"physical","complete":False,
                 "installed_bytes":64*1024*1024,"free_ranges":[[0,4*1024*1024],[8*1024*1024,4*1024*1024]],
                 "request":{"bytes":6*1024*1024,"lowest":0,"highest":0x03ffffff,"alignment":4096}}
        try:
            with open(path,"x",encoding="utf-8") as f:json.dump(example,f,indent=2)
            self.samples.setPlainText("Example saved. Replace illustrative ranges with a complete measured physical snapshot and set complete=true. Virtual walkmem mappings are not suitable.")
        except Exception as exc:W.QMessageBox.warning(self,"Example export failed",str(exc))

    def add_runtime_tools(self,tabs):
        p=W.QWidget(); v=W.QVBoxLayout(p); form=W.QFormLayout()
        self.mem_call=W.QLineEdit(); self.mem_cave=W.QLineEdit(); self.mem_data=W.QLineEdit()
        self.mem_mode=W.QCheckBox("Enable 720p when memory thresholds pass (original 480p otherwise)")
        self.mem_total=W.QSpinBox(); self.mem_total.setRange(64,256); self.mem_total.setValue(128); self.mem_total.setSuffix(" MiB")
        self.mem_free=W.QSpinBox(); self.mem_free.setRange(1,256); self.mem_free.setValue(24); self.mem_free.setSuffix(" MiB")
        for title,widget in (("Direct CALL VA (hex)",self.mem_call),("Executable padding VA (hex)",self.mem_cave),("12-byte writable storage VA (hex)",self.mem_data),("Mode policy",self.mem_mode),("Minimum total",self.mem_total),("Minimum available",self.mem_free)):
            form.addRow(title,widget)
        v.addLayout(form)
        self.mem_verified=W.QCheckBox("Verified unused storage, safe single-threaded kernel-call context, and (if enabled) writable first-argument D3D parameters, compatible formats and 720p output support.")
        self.mem_verified.setToolTip("No automatic ABI validation or device-creation retry. This uses an existing MmQueryStatistics import.")
        v.addWidget(self.mem_verified)
        b=W.QPushButton("Export memory probe / mode policy test XBE…"); b.clicked.connect(self.export_memory_probe); v.addWidget(b)
        info=W.QLabel("Debugger reads three DWORDs: total pages, available pages, minimum available pages (0xffffffff until first successful sample). Multiply by 4096 for bytes. The policy does not retry device creation or change display flags.")
        info.setWordWrap(True); v.addWidget(info); v.addStretch()
        tabs.addTab(p,"Live memory & mode")
        p=W.QWidget(); v=W.QVBoxLayout(p); form=W.QFormLayout()
        self.grow_index=W.QSpinBox(); self.grow_index.setRange(0,1023)
        self.grow_bytes=W.QSpinBox(); self.grow_bytes.setRange(1,65536); self.grow_bytes.setValue(4096)
        form.addRow("Last section index",self.grow_index); form.addRow("Additional bytes",self.grow_bytes)
        v.addLayout(form)
        self.grow_confirm=W.QCheckBox("Verified final section is safe to expand; retain the untouched original.")
        v.addWidget(self.grow_confirm)
        b=W.QPushButton("Export expanded test XBE…"); b.clicked.connect(self.export_growth); v.addWidget(b)
        self.grow_info=W.QLabel("Only a final, preloaded, page-aligned section with no trailing file overlay is supported. Header RSA signature is not repaired.")
        self.grow_info.setWordWrap(True); v.addWidget(self.grow_info); v.addStretch()
        tabs.addTab(p,"Section expansion")
        p=W.QWidget(); v=W.QVBoxLayout(p); form=W.QFormLayout()
        self.scalar_kind=W.QComboBox(); self.scalar_kind.addItems(["allocator","FMV","timing","GPU","render scaling"])
        self.scalar_fmt=W.QComboBox(); self.scalar_fmt.addItems(["uint32","float32"])
        self.scalar_va=W.QLineEdit(); self.scalar_old=W.QLineEdit(); self.scalar_new=W.QLineEdit()
        for title,widget in (("Category",self.scalar_kind),("Value type",self.scalar_fmt),("Value VA (hex)",self.scalar_va),("Expected value",self.scalar_old),("New value",self.scalar_new)):
            form.addRow(title,widget)
        v.addLayout(form)
        self.scalar_confirm=W.QCheckBox("Verified semantic role and all references to this value.")
        v.addWidget(self.scalar_confirm)
        b=W.QPushButton("Export reviewed scalar experiment…"); b.clicked.connect(self.export_scalar); v.addWidget(b)
        info=W.QLabel("For known heap budgets, FMV buffers, timing constants, GPU parameters and render scaling. Code locations must be a decoded 32-bit non-branch immediate. Values are not automatically inferred.")
        info.setWordWrap(True); v.addWidget(info); v.addStretch()
        tabs.addTab(p,"Expert tuning")
        p=W.QWidget(); v=W.QVBoxLayout(p); form=W.QFormLayout()
        self.external_telemetry=W.QCheckBox("I can measure FPS / RAM myself (Cerbios debug, XBDM or other tools)")
        self.external_telemetry.setChecked(QtCore.QSettings("xbetune","xbetune").value("external_telemetry",False,type=bool))
        v.addWidget(self.external_telemetry)
        from .overlay_choices import OPTIONS
        self.ov_modes=W.QButtonGroup(self)
        for i,(mode,label,detail) in enumerate(OPTIONS):
            radio=W.QRadioButton(label);radio.setToolTip(detail);self.ov_modes.addButton(radio,i);v.addWidget(radio)
            if mode=="none":radio.setChecked(True)
        self.ov_fields={}
        for key,label in (("call","Before-present direct CALL VA"),("cave","Large executable padding VA"),
                          ("state","Writable overlay storage VA"),("clear","Verified Clear function VA"),
                          ("flags","Verified colour-only Clear flags")):
            widget=W.QLineEdit(); widget.setPlaceholderText("0x…"); self.ov_fields[key]=widget; form.addRow(label,widget)
        self.ov_w=W.QSpinBox(); self.ov_w.setRange(320,1920); self.ov_w.setValue(640)
        self.ov_h=W.QSpinBox(); self.ov_h.setRange(240,1080); self.ov_h.setValue(480)
        self.ov_x=W.QSpinBox(); self.ov_x.setRange(0,1920); self.ov_x.setValue(16)
        self.ov_y=W.QSpinBox(); self.ov_y.setRange(0,1080); self.ov_y.setValue(16)
        self.ov_scale=W.QSpinBox(); self.ov_scale.setRange(1,2); self.ov_scale.setValue(2)
        for label,widget in (("Render target width",self.ov_w),("Render target height",self.ov_h),("X",self.ov_x),("Y",self.ov_y),("Digit scale",self.ov_scale)):
            form.addRow(label,widget)
        v.addLayout(form)
        self.overlay_suggest=W.QPushButton("Find compact overlay placement automatically")
        self.overlay_suggest.clicked.connect(self.suggest_overlay);v.addWidget(self.overlay_suggest)
        self.ov_confirm=W.QCheckBox("Verified single-threaded final-backbuffer hook, colour-only Clear ABI, no live floating-point/SIMD state, render target and unused storage. Timing and memory queries are safe here.")
        v.addWidget(self.ov_confirm)
        self.overlay_export=W.QPushButton("Export XBETune diagnostics overlay XBE…"); self.overlay_export.clicked.connect(self.export_overlay); v.addWidget(self.overlay_export)
        self.external_telemetry.toggled.connect(self.set_external_telemetry)
        self.ov_modes.idToggled.connect(lambda *_:self.set_external_telemetry(self.external_telemetry.isChecked()))
        self.set_external_telemetry(self.external_telemetry.isChecked())
        self.ov_info=W.QLabel("Compact XBETUNE: one foreground-only Clear per selected presentation call; cached FPS (presentation-call rate) and current free MiB updated approximately once per second. No textures, additional framebuffer or runtime allocation. Optional experimental adapter; actual FPS, rendering safety and overhead require hardware testing. Leave off when using Cerbios debug or another profiler.")
        info=self.ov_info
        for field in (*self.ov_fields.values(),self.ov_w,self.ov_h,self.ov_x,self.ov_y,self.ov_scale):
            signal=field.textChanged if isinstance(field,W.QLineEdit) else field.valueChanged
            signal.connect(lambda *_:self.ov_confirm.setChecked(False))
        info.setWordWrap(True); v.addWidget(info); v.addStretch()
        preview=W.QLabel();preview.setToolTip("Geometry preview on a sample background, not an Xbox screenshot")
        from PySide6 import QtGui
        pix=QtGui.QPixmap(og.STRIP_WIDTH*3,og.STRIP_HEIGHT*3)
        pix.fill(QtGui.QColor("#526f80"))
        painter=QtGui.QPainter(pix)
        for rect in co.labels(0,0,3):
            a,b,c,d=rect;painter.fillRect(a,b,c-a,d-b,QtGui.QColor("#e2e9f1"))
        for row,values,color in ((0,(0,6,0),"#e2e9f1"),(1,(0,0,8),"#e2e9f1")):
            for col,digit in enumerate(values):
                for a,b,c,d in og.glyph_rects(digit,*og.digit_origin(0,0,3,row,col),3):
                    painter.fillRect(a,b,c-a,d-b,QtGui.QColor(color))
        painter.end();preview.setPixmap(pix)
        v.insertWidget(v.count()-1,preview)
        tabs.addTab(p,"In-game overlay")
        from .engine_experiments_ui import EngineExperimentsTab
        self.engine_experiments=EngineExperimentsTab(self)
        tabs.addTab(self.engine_experiments,"Engine experiments")
    def _new_output(self,caption):
        from pathlib import Path
        path,_=W.QFileDialog.getSaveFileName(self,caption,"","Xbox executable (*.xbe)")
        if not path:return None
        xbe=self.host.xbe
        if xbe.path and Path(path).resolve()==Path(xbe.path).resolve():
            raise ValueError("Cannot overwrite original XBE")
        if any(Path(path+s).exists() for s in ("",".xbetune-patch.json",".orig")):
            raise ValueError("Choose an unused output path")
        return path
    def export_memory_probe(self):
        try:
            if not self.host.xbe or not self.host.res or not self.mem_verified.isChecked():
                raise ValueError("Scan a game and verify the runtime prerequisites first")
            mode=(1280,720,1,self.mem_total.value()*256,self.mem_free.value()*256) if self.mem_mode.isChecked() else None
            recs=rg.memory_recipes(self.host.xbe,self.host.res,*(int(f.text(),16) for f in (self.mem_call,self.mem_cave,self.mem_data)),mode=mode)
            session=rg.checked_session(self.host.xbe,recs)
            path=self._new_output("Save experimental memory probe")
            if path:
                session.save(path)
                W.QMessageBox.information(self,"Test copy saved","Memory telemetry and rollback journal saved. Modified-XBE loader and Xbox hardware execution are unverified.")
        except Exception as exc:
            W.QMessageBox.warning(self,"Probe refused",str(exc))
    def export_growth(self):
        try:
            if not self.host.xbe or not self.grow_confirm.isChecked():
                raise ValueError("Open a game and verify the section first")
            expanded,va=rg.expand_tail(self.host.xbe,self.grow_index.value(),self.grow_bytes.value())
            path=self._new_output("Save expanded XBE")
            if path:
                from pathlib import Path
                Path(path+".orig").write_bytes(self.host.xbe.data)
                Path(path).write_bytes(expanded.data)
                self.grow_info.setText(f"Expanded copy saved. New storage begins at 0x{va:X}. Exact original saved alongside as .orig. Rescan the expanded copy.")
        except Exception as exc:
            W.QMessageBox.warning(self,"Expansion refused",str(exc))
    def export_scalar(self):
        try:
            if not self.host.xbe or not self.host.res or not self.scalar_confirm.isChecked():
                raise ValueError("Scan a game and verify the value first")
            fmt=self.scalar_fmt.currentText()
            convert=(lambda s:int(s,0)) if fmt=="uint32" else float
            r=rg.scalar_recipe(self.host.xbe,self.host.res,int(self.scalar_va.text(),16),convert(self.scalar_old.text()),convert(self.scalar_new.text()),self.scalar_kind.currentText(),fmt)
            session=rg.checked_session(self.host.xbe,[r])
            path=self._new_output("Save reviewed scalar experiment")
            if path:session.save(path)
        except Exception as exc:
            W.QMessageBox.warning(self,"Scalar patch refused",str(exc))

    def suggest_overlay(self):
        try:
            if self.external_telemetry.isChecked() or not self.host.xbe or not self.host.res:raise ValueError("Scan the game and enable the optional overlay first")
            fields,_,budget=co.suggest(self.host.xbe,self.host.res,self.ov_x.value(),self.ov_y.value(),self.ov_scale.value(),self.ov_w.value(),self.ov_h.value(),mode=self.overlay_mode())
            for key,value in zip(("call","cave","state","clear"),fields):self.ov_fields[key].setText(hex(value))
            self.ov_fields["flags"].setText(hex(co.COLOR_FLAGS))
            self.ov_confirm.setChecked(False)
            self.ov_info.setText(f"Candidate: {budget['code_bytes']} bytes code/table + {budget['state_bytes']} bytes cached state; 1 colour-only Clear per selected presentation. No extra framebuffer. Advanced: MS is presentation interval, FBEST is estimated framebuffer MiB, FAIL counts null returns at one selected allocator (dashes until observed), CPU is unavailable. Verify target and ABI before export.")
        except Exception as exc:W.QMessageBox.warning(self,"No compatible compact overlay",str(exc))

    def export_overlay(self):
        try:
            if self.external_telemetry.isChecked():raise ValueError("External telemetry selected; no overlay injection required")
            if not self.host.xbe or not self.host.res or not self.ov_confirm.isChecked():
                raise ValueError("Scan a game and verify overlay prerequisites first")
            recs=co.recipes(self.host.xbe,self.host.res,
                *(int(self.ov_fields[key].text(),16) for key in ("call","cave","state","clear")),
                self.ov_x.value(),self.ov_y.value(),self.ov_scale.value(),int(self.ov_fields["flags"].text(),16),
                self.ov_w.value(),self.ov_h.value(),mode=self.overlay_mode())
            session=rg.checked_session(self.host.xbe,recs)
            path=self._new_output("Save experimental overlay")
            if path:
                session.save(path)
                W.QMessageBox.information(self,"Compact overlay test saved","Run this separate copy on the same Xbox and display mode. Check that XBETUNE, FPS and FREE appear without corrupting the picture, menus, depth or HUD. Compare the same scene against the uninstrumented game for stutter or slowdown, and compare free RAM with an external measurement if available. Test a level transition and FMV; retain the original and stop on any regression. Values are presentation-call rate and free MiB, not independently verified display FPS.")
        except Exception as exc:
            W.QMessageBox.warning(self,"Overlay refused",str(exc))

    def overlay_mode(self):
        from .overlay_choices import OPTIONS
        return OPTIONS[self.ov_modes.checkedId()][0]

    def set_external_telemetry(self,on):
        QtCore.QSettings("xbetune","xbetune").setValue("external_telemetry",bool(on))
        enabled=not on and self.overlay_mode()!="none"
        self.overlay_export.setEnabled(enabled)
        self.overlay_suggest.setEnabled(enabled)
        self.ov_confirm.setEnabled(enabled);self.ov_confirm.setChecked(False)
