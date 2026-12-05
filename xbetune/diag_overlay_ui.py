from pathlib import Path
import json
from PySide6 import QtCore as Q,QtWidgets as W
from . import diag_overlay_patcher as D
from .overlay_choices import OPTIONS
from .localization import tr

class Worker(Q.QThread):
    progress=Q.Signal(str);done=Q.Signal(object);failed=Q.Signal(str)
    def __init__(self,action,path,mode,out,parent,helper="",heartbeat=False):
        super().__init__(parent);self.action=action;self.path=path;self.mode=mode;self.out=out;self.helper=helper;self.heartbeat=heartbeat
    def run(self):
        try:
            if self.action in ("inspect","automatic"):
                from . import overlay_workflow as F
                args=dict(helper=self.helper,heartbeat=self.heartbeat,progress=self.progress.emit,stopped=self.isInterruptionRequested)
                result=F.inspect(self.path,self.mode,**args) if self.action=="inspect" else F.create(self.path,self.out,self.mode,**args)
                if not self.isInterruptionRequested():self.done.emit(result)
                return
            if self.action=="native":
                from .native_overlay import prepare
                self.done.emit(prepare(self.path,self.out,helper=self.helper,progress=self.progress.emit,stopped=self.isInterruptionRequested));return
            if self.action=="guided":
                from .standalone_qualification import prepare
                self.done.emit(prepare(self.path,self.out,self.mode,heartbeat=self.heartbeat,helper=self.helper,progress=self.progress.emit,stopped=self.isInterruptionRequested));return
            if self.action=="restore":self.done.emit(D.restore(self.path,self.out));return
            if self.action=="storage":self.done.emit(D.storage_control(self.path,self.out,self.mode,helper=self.helper,stopped=self.isInterruptionRequested));return
            if self.action=="batch":self.done.emit(D.batch_storage(self.path,self.out,helper=self.helper,progress=self.progress.emit,stopped=self.isInterruptionRequested));return
            x,s,info=D.prepare(self.path,self.mode,self.progress.emit,self.isInterruptionRequested,heartbeat=self.heartbeat)
            if self.isInterruptionRequested():return
            if self.out and info["status"]!="blocked":info=D.export(self.path,self.out,x,s,info,reviewed=True)
            self.done.emit(info)
        except Exception as e:self.failed.emit(str(e))

class OverlayWindow(W.QWidget):
    def __init__(self,*,embedded=False):
        super().__init__();self.worker=None;self.setWindowTitle("XBETune — Diagnostic Overlay Patcher");self.resize(640,520);self.setAcceptDrops(True)
        layout=W.QVBoxLayout(self)
        title=W.QLabel(tr("Diagnostic overlay patcher"));font=title.font();font.setPointSize(18);font.setBold(True);title.setFont(font);layout.addWidget(title)
        if not embedded:
            from .app_updates_ui import show_updates
            updates=W.QPushButton(tr("Check for updates…"));updates.clicked.connect(lambda:show_updates(self,"diag-overlay-patcher"));layout.addWidget(updates)
        desc=W.QLabel(tr("Open any stock or previously patched XBE. Check compatibility or create an isolated overlay copy. No HD testing session required."));desc.setWordWrap(True);layout.addWidget(desc)
        row=W.QHBoxLayout();self.path=W.QLineEdit();self.path.setPlaceholderText(tr("Drop an XBE here or browse…"));row.addWidget(self.path)
        browse=W.QPushButton(tr("Browse…"));browse.clicked.connect(self.browse);row.addWidget(browse);layout.addLayout(row)
        group=W.QGroupBox(tr("Testing overlay"));g=W.QVBoxLayout(group);self.modes=W.QButtonGroup(group)
        for i,(mode,label,detail) in enumerate(OPTIONS):
            radio=W.QRadioButton(tr(label));radio.setToolTip(tr(detail));g.addWidget(radio);self.modes.addButton(radio,i)
            if mode=="basic":radio.setChecked(True)
        self.heartbeat=W.QCheckBox(tr("Show red/green PC debugger connection"))
        self.heartbeat.setToolTip(tr("Optional reviewed overlay. Requires a compatible local XBDM monitor; remains red until the guest receives a fresh XBETune heartbeat."))
        self.heartbeat.setEnabled(self.mode()!="none");g.addWidget(self.heartbeat)
        self.modes.idToggled.connect(lambda i,checked:self.heartbeat.setEnabled(self.mode()!="none") if checked else None)
        layout.addWidget(group)
        self.result=W.QPlainTextEdit();self.result.setReadOnly(True);layout.addWidget(self.result,1)
        self.status=W.QLabel(tr("Ready — original never overwritten."));self.status.setWordWrap(True);layout.addWidget(self.status)
        actions=W.QHBoxLayout();self.inspect=W.QPushButton(tr("Check compatibility"));self.patch=W.QPushButton(tr("Create overlay test…"));self.remove=W.QPushButton(tr("Remove own overlay…"))
        self.inspect.clicked.connect(lambda:self.start("inspect"))
        self.patch.clicked.connect(lambda:self.save_copy(False));self.remove.clicked.connect(lambda:self.save_copy(True))
        for v in (self.inspect,self.patch,self.remove):actions.addWidget(v)
        layout.addLayout(actions)
        self.settings=Q.QSettings("xbetune","xbetune")
        self.helper=W.QLineEdit(self.settings.value("xploder_path","",type=str));self.helper.setPlaceholderText(tr("Bundled XboxImageXploder (optional path override)"))
        helper_row=W.QHBoxLayout();helper_row.addWidget(self.helper)
        self.helper_browse=W.QPushButton(tr("Browse allocator…"));self.helper_browse.clicked.connect(self.browse_helper);helper_row.addWidget(self.helper_browse);layout.addLayout(helper_row)
        self.helper.editingFinished.connect(lambda:self.settings.setValue("xploder_path",self.helper.text().strip()))
        self.storage=W.QPushButton(tr("Prepare 64 KiB storage-only test…"));self.storage.clicked.connect(self.save_storage)
        self.guided=W.QPushButton(tr("Prepare guided overlay-only tests…"));self.guided.clicked.connect(self.prepare_guided)
        self.guided_continue=W.QPushButton(tr("Continue guided overlay test…"));self.guided_continue.clicked.connect(self.continue_guided);layout.addWidget(self.guided_continue)
        self.guided_folder=self.settings.value("last_guided_overlay_folder","",type=str)
        self.native=W.QPushButton(tr("Prepare native renderer qualification…"));self.native.clicked.connect(self.prepare_native)
        self.batch=W.QPushButton(tr("Batch test XBE expansion…"));self.batch.clicked.connect(self.save_batch)
        self.expert=W.QCheckBox(tr("Show expert diagnostic options"));layout.addWidget(self.expert)
        for w in (self.storage,self.guided,self.native,self.batch):
            layout.addWidget(w);w.hide();self.expert.toggled.connect(w.setVisible)
        from .credits import credits_panel, about_button
        layout.addWidget(credits_panel(self))
        layout.addWidget(about_button(self,"XBETune Diagnostic Overlay Patcher"))
        self.stop=W.QPushButton(tr("Stop"));self.stop.clicked.connect(self.cancel);self.stop.hide();layout.addWidget(self.stop)
        self.controls=(self.path,browse,group,self.inspect,self.patch,self.remove,self.storage,self.helper,self.helper_browse,self.batch,self.guided,self.guided_continue,self.native)
    def mode(self):return OPTIONS[self.modes.checkedId()][0]
    def browse(self):
        p,_=W.QFileDialog.getOpenFileName(self,tr("Open Xbox executable"),"","Xbox executable (*.xbe)")
        if p:self.path.setText(p)
    def dragEnterEvent(self,e):
        if not self.worker and e.mimeData().hasUrls() and len(e.mimeData().urls())==1 and e.mimeData().urls()[0].isLocalFile() and Path(e.mimeData().urls()[0].toLocalFile()).suffix.lower()==".xbe":e.acceptProposedAction()
    def dropEvent(self,e):
        if not self.worker and e.mimeData().hasUrls():self.path.setText(e.mimeData().urls()[0].toLocalFile());e.acceptProposedAction()
    def save_copy(self,restore):
        p=Path(self.path.text().strip())
        if not p.is_file():self.status.setText(tr("Choose an XBE first."));return
        mode=self.mode()
        if not restore and mode!="none":
            root=W.QFileDialog.getExistingDirectory(self,tr("Choose overlay test output folder"),str(p.parent))
            if root:self.start("automatic",root)
            return
        out,_=W.QFileDialog.getSaveFileName(self,tr("Save separate XBE"),str(p.with_name(p.stem+"-"+("restored" if restore else mode)+".xbe")),"Xbox executable (*.xbe)")
        if not out:return
        if not restore and mode!="none" and W.QMessageBox.question(self,tr("Experimental overlay"),tr("Create a separate experimental overlay? Rendering safety and overhead require hardware testing. Unsupported files will not be patched."))!=W.QMessageBox.Yes:return
        self.start("restore" if restore else "prepare",out)
    def browse_helper(self):
        p,_=W.QFileDialog.getOpenFileName(self,tr("Choose trusted XboxImageXploder"),self.helper.text(),"Windows executable (*.exe)")
        if p:self.helper.setText(p);self.settings.setValue("xploder_path",p)
    def save_storage(self):
        p=Path(self.path.text().strip())
        if not p.is_file():self.status.setText(tr("Choose an XBE first."));return
        from .xploder_adapter import configured_helper
        try:configured_helper(self.helper.text().strip())
        except Exception as e:self.status.setText(str(e));return
        if W.QMessageBox.question(self,tr("Storage-only test"),tr("Create a 64 KiB workspace (32 KiB code, 32 KiB data) using XboxImageXploder without injecting an overlay? Game behaviour should remain unchanged. This is a loader test, not a performance patch."))!=W.QMessageBox.Yes:return
        out,_=W.QFileDialog.getSaveFileName(self,tr("Save storage-only XBE"),str(p.with_name(p.stem+"-storage.xbe")),"Xbox executable (*.xbe)")
        if out:self.start("storage",out)
    def prepare_native(self):
        if self.worker:return
        if not Path(self.path.text().strip()).is_file():
            self.status.setText(tr("Choose an uninstrumented XBE."));return
        folder=W.QFileDialog.getExistingDirectory(self,tr("Choose native overlay test output folder"))
        if folder:self.start("native",folder)

    def prepare_guided(self):
        if self.worker:return
        if self.mode()=="none" or not Path(self.path.text().strip()).is_file():
            self.status.setText(tr("Choose an original XBE and Basic or Advanced."));return
        folder=W.QFileDialog.getExistingDirectory(self,tr("Choose overlay test output folder"))
        if folder:self.start("guided",folder)

    def continue_guided(self):
        if self.worker:return
        from .standalone_qualification import current,record
        folder=self.guided_folder
        if not folder or not (Path(folder)/"overlay-test-session.json").is_file():
            folder=W.QFileDialog.getExistingDirectory(self,tr("Choose guided overlay test folder"),folder)
        if not folder:return
        try:
            data=current(folder)
            if data["status"]=="overlay_ready":
                from .standalone_qualification import record_final
                dialog=W.QMessageBox(self);dialog.setWindowTitle(tr("Final overlay result"))
                dialog.setText(tr("What happened when you tested overlay-only.xbe?"))
                choices={dialog.addButton(tr("Overlay visible; game works"),W.QMessageBox.AcceptRole):"visible",
                         dialog.addButton(tr("Game works, overlay missing"),W.QMessageBox.ActionRole):"missing",
                         dialog.addButton(tr("Game failed"),W.QMessageBox.DestructiveRole):"failed"}
                dialog.addButton(W.QMessageBox.Cancel);dialog.exec()
                if dialog.clickedButton() in choices:self.finished_result(record_final(folder,choices[dialog.clickedButton()]))
                return
            if data["status"]!="awaiting_control":
                self.guided_folder=""
                folder=W.QFileDialog.getExistingDirectory(self,tr("Resume another overlay test folder"),folder)
                if folder:self.finished_result(current(folder))
                return
            dialog=W.QMessageBox(self);dialog.setWindowTitle(tr("Guided overlay test result"))
            dialog.setText(tr("Did this exact test start and play normally, with no overlay?")+"\n\n"+data["next_file"])
            passed=dialog.addButton(tr("Something worked"),W.QMessageBox.AcceptRole)
            failed=dialog.addButton(tr("Something didn’t work"),W.QMessageBox.DestructiveRole)
            dialog.addButton(W.QMessageBox.Cancel);dialog.exec()
            if dialog.clickedButton() not in (passed,failed):return
            self.finished_result(record(folder,"works" if dialog.clickedButton()==passed else "failed"))
        except Exception as exc:self.error(str(exc))

    def save_batch(self):
        if self.worker:return
        from .xploder_adapter import configured_helper
        try:configured_helper(self.helper.text().strip())
        except Exception as e:self.status.setText(str(e));return
        paths,_=W.QFileDialog.getOpenFileNames(self,tr("Select XBEs for storage testing"),"","Xbox executables (*.xbe)")
        if not paths:return
        folder=W.QFileDialog.getExistingDirectory(self,tr("Choose batch output directory"))
        if folder:self.start("batch",folder,paths)
    def start(self,action,out="",paths=None):
        if self.worker:return
        p=paths if action=="batch" else self.path.text().strip()
        if not p:self.status.setText(tr("Choose an XBE first."));return
        for w in self.controls:w.setEnabled(False)
        self.stop.show();self.result.clear();self.status.setText(tr("Checking executable…"))
        self.worker=Worker(action,p,self.mode(),out,self,self.helper.text().strip(),heartbeat=action in ("prepare","guided","inspect","automatic") and self.mode()!="none" and self.heartbeat.isChecked())
        self.worker.progress.connect(self.status.setText);self.worker.done.connect(self.finished_result);self.worker.failed.connect(self.error);self.worker.finished.connect(self.finished);self.worker.start()
    def cancel(self):
        if self.worker:self.worker.requestInterruption()
    def error(self,msg):self.status.setText(msg);self.result.setPlainText(msg)
    def finished_result(self,info):
        if isinstance(info,str):self.result.setPlainText("Restored exact input revision: "+info);self.status.setText(tr("Restored"));return
        if info.get("schema")=="xbetune-native-overlay-selftest-v1":
            self.status.setText(tr("Native renderer qualification prepared — not yet a visible retail overlay.") if info.get("controls") else tr("Native surface or presentation contract unresolved."))
            self.result.setPlainText(info["folder"]+"\n\n"+json.dumps(info,indent=2));return
        if info.get("schema")=="xbetune-overlay-qualification-v1":
            self.guided_folder=info["folder"]
            self.settings.setValue("last_guided_overlay_folder",self.guided_folder)
            status=info["status"]
            if status=="awaiting_control":message=tr("Test this executable next, then click Continue guided overlay test:")+" "+info["next_file"]
            elif status=="overlay_ready":message=tr("Overlay-only XBE ready for testing:")+" "+info["next_file"]
            elif status=="overlay_tested":message=tr("Final overlay test recorded:")+" "+info["final_outcome"]
            else:message=tr("Control failed. No drawing overlay exported.")
            self.status.setText(message)
            self.result.setPlainText(message+"\n\n"+info["folder"]+"\n\n"+"\n".join(info["notes"])+"\n\n"+json.dumps(info,indent=2));return
        if info.get("status")=="storage_batch":
            self.result.setPlainText(json.dumps(info,indent=2));self.status.setText(tr("Batch complete. See report.json in the output folder; hardware testing remains required."));return
        lines=[info["title"],"Mode: "+info["mode"],"Status: "+info["status"]]
        if "code_bytes" in info:lines.append(f"Code: {info['code_bytes']} bytes; state: {info.get('state_bytes',0)} bytes")
        if info.get("workspace_bytes"):lines.append(f"Planned workspace: {info['workspace_bytes']} bytes (allocation and hardware tests not yet verified)")
        if info.get("heartbeat_review"):lines.append("Connection indicator: PC (red offline / green connected). Keep the clean parent and sidecar for the Xbox debugger.")
        lines.extend("Blocker: "+s for s in info["blockers"]);lines.extend("Note: "+s for s in info["notes"])
        if info.get("patched_sha256") and info["mode"]!="none" and info["status"]!="storage_control":lines.append("Separate copy saved. Cold boot, check overlay, menus, HUD, FMV, gameplay and transitions. Compare against the same uninstrumented revision. Stop on regression. CPU unavailable; FBEST is estimated framebuffer MiB; FAIL covers selected allocator only.")
        self.result.setPlainText("\n".join(lines)+"\n\n"+json.dumps(info,indent=2))
        if info["status"] in ("qualification_required","qualification_available"):
            self.status.setText(tr("Ready to prepare automatic overlay tests."));return
        self.status.setText(tr("Workspace required — create overlay test.") if info.get("workspace_required") else tr("Unsupported — no overlay installed") if info["status"]=="blocked" else tr("Complete; game behaviour is not verified by this tool."))
    def finished(self):
        w=self.worker;self.worker=None
        if w:w.deleteLater()
        self.stop.hide()
        for v in self.controls:v.setEnabled(True)
    def closeEvent(self,e):
        if self.worker:self.cancel();e.ignore()
        else:super().closeEvent(e)
