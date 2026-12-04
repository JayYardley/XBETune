"""Native Qt workbench pages. Existing pages remain intact."""
from .localization import tr
from PySide6 import QtWidgets as W,QtCore
from pathlib import Path
import json
from . import workbench as wb
from .bridge_xemu import build_test_xiso
from .xemu_telemetry import run_unattended_xemu

class CampaignWorker(QtCore.QThread):
    progress=QtCore.Signal(str)
    result=QtCore.Signal(object)
    failed=QtCore.Signal(str)
    def __init__(self,records,game,packer,emulator,seconds,parent=None,adaptive=None,firmware=None,ram_mb=64):
        super().__init__(parent);self.records=records;self.game=game;self.packer=packer;self.emulator=emulator;self.seconds=seconds;self.adaptive=adaptive;self.firmware=firmware;self.ram_mb=ram_mb
    def run(self):
        if self.adaptive:
            from .refinement import refine,refine_known
            def evaluate(rec):
                folder=Path(rec["output"]).parent;iso=folder/"test.iso"
                build_test_xiso(self.game,rec["output"],iso,self.packer,manifest_path=rec["manifest"])
                if self.isInterruptionRequested():return {"state":"cancelled","exited_before_timeout":True}
                obs=run_unattended_xemu(self.emulator,iso,seconds=self.seconds,target=tuple(rec["target"]),output_dir=folder,xdvdfs=self.packer,headless=False,firmware=self.firmware,ram_mb=self.ram_mb)
                self.result.emit((rec,obs));return obs
            try:
                kind,args,external=self.adaptive
                if kind=="known":refine_known(*args,evaluate,external=external,budget=12,stopped=self.isInterruptionRequested,progress=self.progress.emit)
                else:refine(*args,evaluate,budget=12,stopped=self.isInterruptionRequested,progress=self.progress.emit)
            except Exception as e:self.failed.emit(str(e))
            return
        for rec in self.records:
            if self.isInterruptionRequested():break
            try:
                self.progress.emit("Packing "+rec["stage"])
                folder=Path(rec["output"]).parent
                iso=folder/"test.iso"
                if iso.exists():raise ValueError("Existing test ISO; create a fresh campaign")
                build_test_xiso(self.game,rec["output"],iso,self.packer,manifest_path=rec["manifest"])
                if self.isInterruptionRequested():break
                self.progress.emit("Sampling "+rec["stage"])
                observation=run_unattended_xemu(self.emulator,iso,seconds=self.seconds,target=tuple(rec["target"]),output_dir=folder,xdvdfs=self.packer,headless=False,firmware=self.firmware,ram_mb=self.ram_mb)
                self.result.emit((rec,observation))
            except Exception as e:self.failed.emit(f"{rec['stage']}: {e}")

class WorkbenchTab(W.QWidget):
    def __init__(self,host):
        super().__init__();self.host=host;self.records=[];self.worker=None;self.source_sha=None
        root=W.QVBoxLayout(self)
        title=W.QLabel(tr("Graphics & performance workbench"));title.setStyleSheet("font-size: 19px; font-weight: 600;")
        root.addWidget(title)
        self.pages=W.QTabWidget();root.addWidget(self.pages,1)
        self.make_pipeline();self.make_profiles();self.make_campaign();self.make_history();self.make_export()
        from .debugger_ui import DebuggerTab
        self.debugger=DebuggerTab(self);self.pages.addTab(self.debugger,tr("Runtime debugger"))
    def make_pipeline(self):
        p=W.QWidget();v=W.QVBoxLayout(p)
        self.engine=W.QPlainTextEdit();self.engine.setReadOnly(True);self.engine.setMaximumHeight(110);v.addWidget(self.engine)
        self.pipeline=W.QTreeWidget();self.pipeline.setHeaderLabels(["Pipeline stage / finding","Address","Confidence"]);self.pipeline.setColumnWidth(0,400);v.addWidget(self.pipeline,1)
        b=W.QPushButton(tr("Open selected finding in research workspace"));b.clicked.connect(self.open_finding);v.addWidget(b)
        self.pages.addTab(p,tr("Engine & pipeline"))
    def make_profiles(self):
        p=W.QWidget();v=W.QVBoxLayout(p);form=W.QFormLayout()
        self.name=W.QLineEdit("Stock Xbox");self.ram=W.QComboBox();self.ram.addItems(["64","128","256"])
        self.cpu=W.QSpinBox();self.cpu.setRange(100,2000);self.cpu.setValue(733)
        self.encoder=W.QComboBox();self.encoder.addItems(["Unknown","Conexant","Focus","Xcalibur"])
        self.bios=W.QLineEdit();self.region=W.QComboBox();self.region.addItems(["Unknown","NTSC","PAL"])
        self.cable=W.QComboBox();self.cable.addItems(["component","composite","svideo"])
        self.env=W.QComboBox();self.env.addItems(["original_xbox","xemu"])
        self.target=W.QComboBox();self.target.addItem("720p",(1280,720));self.target.addItem("Anamorphic SD",(720,480))
        for n,f in ((tr("Profile name"),self.name),("RAM (MiB)",self.ram),("CPU (MHz)",self.cpu),(tr("Video encoder"),self.encoder),("BIOS",self.bios),(tr("Region"),self.region),(tr("Cable"),self.cable),(tr("Environment"),self.env),(tr("Experiment target"),self.target)):form.addRow(n,f)
        v.addLayout(form);self.estimate=W.QLabel();self.estimate.setWordWrap(True);v.addWidget(self.estimate)
        for f in (self.ram,self.target):f.currentIndexChanged.connect(self.update_estimate)
        b=W.QPushButton(tr("Save hardware profile…"));b.clicked.connect(self.save_profile);v.addWidget(b)
        b=W.QPushButton(tr("Load hardware profile…"));b.clicked.connect(self.load_profile);v.addWidget(b);v.addStretch()
        self.pages.addTab(p,tr("Hardware profiles"));self.update_estimate()
    def profile(self):
        return wb.HardwareProfile(self.name.text(),int(self.ram.currentText()),self.cpu.value(),self.encoder.currentText(),self.bios.text(),self.cable.currentText(),self.region.currentText(),self.env.currentText())
    def update_estimate(self,*_):
        try:
            w,h=self.target.currentData();p=self.profile();m=p.estimate(w,h,self.host.xbe.size_of_image if self.host.xbe else 0)
            self.estimate.setText(f"Estimated fixed use: {m['systems'][p.ram_mb]['fixed_MB']:.2f} MiB; remaining for assets: {m['systems'][p.ram_mb]['free_for_assets_MB']:.2f} MiB. Unknown game heaps are excluded.")
        except Exception as e:self.estimate.setText(str(e))
    def save_profile(self):
        try:
            p=self.profile();path,_=W.QFileDialog.getSaveFileName(self,"Save hardware profile","","JSON (*.json)")
            if path:
                with open(path,"x",encoding="utf-8") as f:json.dump(p.to_json(),f,indent=2)
        except Exception as e:W.QMessageBox.warning(self,"Profile not saved",str(e))
    def load_profile(self):
        try:
            path,_=W.QFileDialog.getOpenFileName(self,"Load hardware profile","","JSON (*.json)")
            if not path:return
            p=wb.HardwareProfile(**json.loads(Path(path).read_text(encoding="utf-8")))
            self.name.setText(p.name);self.ram.setCurrentText(str(p.ram_mb));self.cpu.setValue(p.cpu_mhz)
            self.encoder.setCurrentText(p.encoder);self.bios.setText(p.bios);self.cable.setCurrentText(p.cable);self.region.setCurrentText(p.region);self.env.setCurrentText(p.environment);self.update_estimate()
        except Exception as e:W.QMessageBox.warning(self,"Profile not loaded",str(e))
    def make_campaign(self):
        p=W.QWidget();v=W.QVBoxLayout(p)
        info=W.QLabel("Generate distinct cumulative variants from the existing Test Lab. Optionally pack and sample each in xemu. A running emulator is not proof of successful gameplay.")
        info.setWordWrap(True);v.addWidget(info)
        self.queue=W.QTreeWidget();self.queue.setHeaderLabels(["Stage","Status","Evidence / output"]);v.addWidget(self.queue,1)
        self.baseline=W.QCheckBox("Include original game baseline first");self.baseline.setChecked(True);v.addWidget(self.baseline)
        self.recovery=W.QCheckBox("Include dependency-safe diagnostic alternatives");v.addWidget(self.recovery)
        self.create=W.QPushButton(tr("Generate experiment campaign…"));self.create.clicked.connect(self.create_campaign);v.addWidget(self.create)
        form=W.QFormLayout();self.game=W.QLineEdit();self.packer=W.QLineEdit();self.emulator=W.QLineEdit()
        for label,field,folder in (("Extracted game folder",self.game,True),("XISO packer",self.packer,False),("xemu executable",self.emulator,False)):
            row=W.QWidget();r=W.QHBoxLayout(row);r.setContentsMargins(0,0,0,0);r.addWidget(field);b=W.QPushButton(tr("Browse…"))
            b.clicked.connect(lambda _,f=field,d=folder:self.browse(f,d));r.addWidget(b);form.addRow(label,row)
        self.seconds=W.QSpinBox();self.seconds.setRange(1,300);self.seconds.setValue(25);form.addRow(tr("Seconds per variant"),self.seconds);v.addLayout(form)
        from .xemu_firmware_ui import configure_firmware
        setup=W.QPushButton(tr("xemu testing setup…"));setup.clicked.connect(lambda:configure_firmware(self));v.addWidget(setup)
        self.run=W.QPushButton(tr("Run campaign in xemu"));self.run.clicked.connect(self.run_campaign);v.addWidget(self.run)
        self.iterate=W.QPushButton("Automatically refine and retest (up to 12 runs)…");self.iterate.clicked.connect(self.run_adaptive);v.addWidget(self.iterate)
        self.stop=W.QPushButton(tr("Stop after current operation"));self.stop.clicked.connect(self.stop_campaign);self.stop.setEnabled(False);v.addWidget(self.stop)
        b=W.QPushButton(tr("Manage / download testing tools…"));b.clicked.connect(self.manage_tools);v.addWidget(b)
        self.pages.addTab(p,tr("Experiment campaigns"))
    def browse(self,field,folder):
        path=W.QFileDialog.getExistingDirectory(self,"Choose folder") if folder else W.QFileDialog.getOpenFileName(self,"Choose executable")[0]
        if path:field.setText(path)
    def busy(self):return (self.worker is not None and self.worker.isRunning()) or self.debugger.busy()
    def create_campaign(self):
        try:
            if self.busy() or not self.host.res or not self.host.xbe:raise ValueError("Finish any active campaign and scan a game first")
            folder=W.QFileDialog.getExistingDirectory(self,"Choose campaign output outside game directory")
            if not folder:return
            result=wb.create_campaign(self.host.xbe,self.host.res,self.profile(),self.target.currentData(),folder,baseline=self.baseline.isChecked(),recovery=self.recovery.isChecked())
            self.baseline_trace=None
            self.source_sha=result["source_sha256"];self.records=result["variants"];self.queue.clear()
            for rec in self.records:self.queue.addTopLevelItem(W.QTreeWidgetItem([rec["stage"],"Ready",rec["output"]]))
            for rec in result["blocked"]:self.queue.addTopLevelItem(W.QTreeWidgetItem([rec["stage"],"Blocked",rec["reason"]]))
        except Exception as e:W.QMessageBox.warning(self,"Campaign refused",str(e))
    def run_campaign(self):
        if self.busy() or not self.records:return
        from .tool_manager_ui import configured
        if not self.packer.text().strip():self.packer.setText(configured("xdvdfs"))
        if not self.emulator.text().strip():self.emulator.setText(configured("xemu"))
        if not all(f.text().strip() for f in (self.game,self.packer,self.emulator)):
            return W.QMessageBox.warning(self,"Missing paths","Choose the extracted game, packer and xemu first")
        if W.QMessageBox.question(self,"Start campaign","Pack and run each new test image sequentially? This uses disk space and launches your selected xemu executable.")!=W.QMessageBox.StandardButton.Yes:return
        if self.ram.currentText() not in ("64","128"):
            W.QMessageBox.warning(self,"Unsupported emulator profile","xemu supports 64 or 128 MB here. Use the real Xbox debugger for other hardware configurations.");return
        from .xemu_firmware_ui import require_firmware
        firmware=require_firmware(self)
        if firmware is None:return
        self.worker=CampaignWorker(list(self.records),self.game.text(),self.packer.text(),self.emulator.text(),self.seconds.value(),self,firmware=firmware,ram_mb=int(self.ram.currentText()))
        self.worker.progress.connect(lambda msg:self.host.statusBar().showMessage(msg))
        self.worker.result.connect(self.record_result);self.worker.failed.connect(lambda msg:self.queue.addTopLevelItem(W.QTreeWidgetItem(["Run","Error",msg])))
        self.worker.finished.connect(self.finished);self.create.setEnabled(False);self.run.setEnabled(False);self.stop.setEnabled(True);self.worker.start()
    def run_adaptive(self):
        if self.busy() or not self.host.xbe:return
        from . import hd_catalog as hd
        try:match=hd.identify(bytes(self.host.xbe.data),hd.load_catalog())
        except Exception as exc:W.QMessageBox.warning(self,"Catalog unavailable",str(exc));return
        if match and bytes(self.host.xbe.data)!=match.original:
            W.QMessageBox.warning(self,"Original required","Open the original retail XBE before baseline-first retesting.");return
        if not match and not self.host.res:
            W.QMessageBox.information(self,"Analysis required","Scan the original game first.");return
        from .tool_manager_ui import configured
        if not self.packer.text().strip():self.packer.setText(configured("xdvdfs"))
        if not self.emulator.text().strip():self.emulator.setText(configured("xemu"))
        if not all(f.text().strip() for f in (self.game,self.packer,self.emulator)):
            W.QMessageBox.warning(self,"Missing paths","Choose complete extracted media, packer and xemu first");return
        folder=W.QFileDialog.getExistingDirectory(self,"Choose output outside game folder")
        if not folder:return
        if W.QMessageBox.question(self,"Adaptive retest","Run the baseline first, then up to 11 preflighted variants. Each creates a separate disc and runs xemu. Target-size trace evidence is not gameplay proof. Continue?")!=W.QMessageBox.Yes:return
        self.source_sha=self.host.xbe.sha256();self.baseline_trace=None;self.queue.clear()
        args=(self.host.xbe,match if match else self.host.res,self.profile(),tuple(self.target.currentData()),folder)
        external=QtCore.QSettings("xbetune","xbetune").value("external_telemetry",False,type=bool)
        if self.ram.currentText() not in ("64","128"):
            W.QMessageBox.warning(self,"Unsupported emulator profile","xemu supports 64 or 128 MB here. Use the real Xbox debugger for other hardware configurations.");return
        from .xemu_firmware_ui import require_firmware
        firmware=require_firmware(self)
        if firmware is None:return
        self.worker=CampaignWorker([],self.game.text(),self.packer.text(),self.emulator.text(),self.seconds.value(),self,adaptive=("known" if match else "generated",args,external),firmware=firmware,ram_mb=int(self.ram.currentText()))
        self.worker.progress.connect(lambda msg:self.host.statusBar().showMessage(msg))
        self.worker.result.connect(self.record_result);self.worker.failed.connect(lambda msg:self.queue.addTopLevelItem(W.QTreeWidgetItem(["Run","Error",msg])))
        self.worker.finished.connect(self.finished);self.create.setEnabled(False);self.run.setEnabled(False);self.iterate.setEnabled(False);self.stop.setEnabled(True);self.worker.start()

    def stop_campaign(self):
        if self.worker is not None and self.worker.isRunning():self.worker.requestInterruption()
    def finished(self):
        self.create.setEnabled(True);self.run.setEnabled(True);self.iterate.setEnabled(True);self.stop.setEnabled(False);self.host.statusBar().clearMessage()
    def record_result(self,pair):
        rec,obs=pair
        try:
            wb.record_observation(self.host.kb,self.source_sha,rec["sha256"],wb.HardwareProfile(**{**rec["profile"],"environment":"xemu"}),obs,rec["stage"])
            self.queue.addTopLevelItem(W.QTreeWidgetItem([rec["stage"],wb.outcome_summary(obs),str(obs.get("state",""))]))
            if rec["stage"]=="baseline":self.baseline_trace=obs.get("state")
            from . import reports as R
            from .report_ui import report_root
            m=json.loads(Path(rec["manifest"]).read_text(encoding="utf-8"))
            # A configured campaign profile does not prove the emulator's hardware.
            report=R.manifest_report(m,{"outcome":"unknown","environment":"xemu"},{},{"title_id":m.get("title_id","")})
            report["trace_state"]=R.token(obs.get("state",""))
            report["baseline_trace_state"]=R.token(getattr(self,"baseline_trace",None))
            report["emulator_exited_early"]=bool(obs.get("exited_before_timeout"))
            R.store(report_root(),report)
            self.refresh_history()
        except Exception as e:self.queue.addTopLevelItem(W.QTreeWidgetItem([rec["stage"],"Record error",str(e)]))
    def make_history(self):
        p=W.QWidget();v=W.QVBoxLayout(p)
        self.history=W.QTreeWidget();self.history.setHeaderLabels(["Stage","Hardware","Assessment","Time"]);v.addWidget(self.history,1)
        b=W.QPushButton(tr("Import a recorded Test Lab result…"));b.clicked.connect(self.import_outcome);v.addWidget(b)
        b=W.QPushButton(tr("Refresh outcome history"));b.clicked.connect(self.refresh_history);v.addWidget(b)
        self.pages.addTab(p,tr("Outcome history"))
    def refresh_history(self):
        self.history.clear()
        if not self.host.xbe:return
        for ev in self.host.kb.history(self.host.xbe.sha256()):
            if ev.get("type")!="workbench_experiment":continue
            p=ev.get("hardware",{})
            self.history.addTopLevelItem(W.QTreeWidgetItem([ev.get("stage",""),f"{p.get('ram_mb','?')} MiB / {p.get('environment','?')}",ev.get("assessment",""),ev.get("ts","")]))
    def make_export(self):
        p=W.QWidget();v=W.QVBoxLayout(p)
        info=W.QLabel("Export equal-length XBE differences to standard IPS or BPS for external patch managers. The JSON sidecar identifies source, target and patch hashes. No compatibility claim is implied.")
        info.setWordWrap(True);v.addWidget(info)
        self.modified=W.QLineEdit();row=W.QHBoxLayout();row.addWidget(self.modified);b=W.QPushButton(tr("Browse patched XBE…"));b.clicked.connect(lambda:self.browse(self.modified,False));row.addWidget(b);v.addLayout(row)
        self.format=W.QComboBox();self.format.addItems(["BPS","IPS"]);v.addWidget(self.format)
        b=W.QPushButton(tr("Export portable patch…"));b.clicked.connect(self.export_patch);v.addWidget(b);v.addStretch()
        self.pages.addTab(p,tr("Portable patch export"))
    def export_patch(self):
        try:
            if not self.host.xbe or not self.host.xbe.path:raise ValueError("Load original XBE first")
            fmt=self.format.currentText();path,_=W.QFileDialog.getSaveFileName(self,"Export portable patch","",f"{fmt} (*.{fmt.lower()})")
            if path:wb.export_patch(self.host.xbe.path,self.modified.text(),path,fmt)
        except Exception as e:W.QMessageBox.warning(self,"Patch export refused",str(e))
    def refresh(self):
        self.pipeline.clear();self.engine.clear();self.update_estimate();self.refresh_history()
        res=self.host.res
        if not res:self.engine.setPlainText("Scan a game to identify engine and pipeline evidence.");return
        leads=wb.engine_leads(res)
        self.engine.setPlainText("\n".join(f"{r['engine']} — {r['confidence']}: {', '.join(r['markers'])}" for r in leads) or "No known string markers; engine remains unidentified.")
        for stage,items in wb.pipeline(res).items():
            parent=W.QTreeWidgetItem([f"{stage} ({len(items)})","",""]);self.pipeline.addTopLevelItem(parent)
            for r in items[:1000]:
                child=W.QTreeWidgetItem([r["title"],f"{r['va']:X}",r["confidence"]]);child.setData(0,256,r["va"]);parent.addChild(child)
        self.pipeline.expandToDepth(0)
    def reset(self):
        self.records=[];self.source_sha=None;self.queue.clear();self.modified.clear();self.refresh()
    def open_finding(self):
        items=self.pipeline.selectedItems()
        if not items or items[0].data(0,256) is None:return
        self.host.open_advanced(0)
        # Existing research view is retained; show selected address in hex.
        va=items[0].data(0,256);off=self.host.xbe.va_to_off(va)
        if off is not None:self.host.hex.show_range(self.host.xbe,off)

    def import_outcome(self):
        try:
            if self.busy() or not self.host.xbe:raise ValueError("Open original XBE and finish any active operation")
            path,_=W.QFileDialog.getOpenFileName(self,"Open tested variant manifest","","Lab manifest (*.xbetune-lab.json)")
            if not path:return
            p=Path(path);m=json.loads(p.read_text(encoding="utf-8"))
            if m.get("schema")!="xbetune-lab-v1" or m.get("source_sha256")!=self.host.xbe.sha256():
                raise ValueError("Manifest does not identify current original XBE")
            filename=m.get("output_filename","")
            if not filename or Path(filename).name!=filename:raise ValueError("Invalid output filename")
            import hashlib
            if hashlib.sha256(p.with_name(filename).read_bytes()).hexdigest()!=m.get("patched_sha256"):
                raise ValueError("Tested XBE differs from manifest")
            tests=m.get("tests",[])
            if not tests:raise ValueError("Record an outcome in Test Lab first")
            existing=self.host.kb.history(m["source_sha256"])
            added=0
            for obs in tests:
                if any(e.get("type")=="workbench_experiment" and e.get("patched_sha")==m["patched_sha256"] and e.get("observation")==obs for e in existing):continue
                profile=wb.HardwareProfile(**{**self.profile().to_json(),"environment":obs["environment"],"ram_mb":m["ram_mb"],"cable":m.get("av_cable","component")})
                if W.QMessageBox.question(self,"Confirm test hardware",f"Import observation using {profile.name}, {profile.ram_mb} MiB, {profile.cpu_mhz} MHz, {profile.environment}? CPU/encoder/BIOS come from the selected profile.")!=W.QMessageBox.StandardButton.Yes:continue
                wb.record_observation(self.host.kb,m["source_sha256"],m["patched_sha256"],profile,obs,m["stage"]);added+=1
            self.refresh_history()
            W.QMessageBox.information(self,"Imported",f"{added} new observations recorded; duplicate observations skipped.")
        except Exception as e:W.QMessageBox.warning(self,"Import refused",str(e))

    def manage_tools(self):
        from .tool_manager_ui import ToolDialog,configured
        ToolDialog(self).exec()
        for key,field in (("xemu",self.emulator),("xdvdfs",self.packer)):
            p=configured(key)
            if p:field.setText(p)
