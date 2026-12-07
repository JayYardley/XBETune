from pathlib import Path
import json
from PySide6 import QtCore as Q,QtGui as G,QtWidgets as W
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
    """One create action; only the next hardware test is actionable.

    The advanced tools remain accessible in a menu, not a second workflow.
    Never publish or suggest the drawing candidate before its controls pass.
    """
    def __init__(self,*,embedded=False,resume=True):
        super().__init__()
        self.worker=None;self.info=None;self.guided_folder="";self.embedded=embedded
        self.settings=Q.QSettings("xbetune","xbetune")
        self.setWindowTitle("XBETune Suite — Diagnostic Overlay Patcher");self.resize(560,340);self.setAcceptDrops(True)
        layout=W.QVBoxLayout(self);layout.setContentsMargins(16,14,16,12);layout.setSpacing(10)
        header=W.QHBoxLayout()
        title=W.QLabel(tr("Overlay patcher"));font=title.font();font.setPointSize(18);font.setBold(True);title.setFont(font);header.addWidget(title,1)
        self.more=W.QToolButton();self.more.setText(tr("More"));self.more.setPopupMode(W.QToolButton.InstantPopup)
        self.menu=W.QMenu(self.more);self.more.setMenu(self.menu);header.addWidget(self.more);layout.addLayout(header)

        self.setup=W.QWidget();form=W.QVBoxLayout(self.setup);form.setContentsMargins(0,0,0,0);form.setSpacing(9)
        desc=W.QLabel(tr("Choose an XBE and create an overlay. Your original file is never changed."));desc.setWordWrap(True);form.addWidget(desc)
        row=W.QHBoxLayout();self.path=W.QLineEdit();self.path.setPlaceholderText(tr("Drop an XBE here or browse…"));row.addWidget(self.path,1)
        browse=W.QPushButton(tr("Browse…"));browse.clicked.connect(self.browse);row.addWidget(browse);form.addLayout(row)
        group=W.QWidget();g=W.QHBoxLayout(group);g.setContentsMargins(0,0,0,0);self.modes=W.QButtonGroup(group)
        g.addWidget(W.QLabel(tr("Overlay:")))
        for i,(mode,label,detail) in enumerate(OPTIONS):
            # None is a legacy clean-copy mode, available only through
            # the explicit restore operation, not a normal overlay choice.
            if mode=="none":continue
            radio=W.QRadioButton(tr(label));radio.setToolTip(tr(detail));g.addWidget(radio);self.modes.addButton(radio,i)
            if mode=="basic":radio.setChecked(True)
        g.addStretch();form.addWidget(group)
        self.heartbeat=W.QCheckBox(tr("Show PC debugger connection"));self.heartbeat.setToolTip(tr("Red offline / green connected with a fresh verified XBETune heartbeat."));form.addWidget(self.heartbeat)
        self.patch=W.QPushButton(tr("Create overlay…"));self.patch.setMinimumHeight(40);self.patch.setObjectName("primaryButton");self.patch.clicked.connect(lambda:self.save_copy(False));form.addWidget(self.patch)
        layout.addWidget(self.setup)

        self.test_panel=W.QGroupBox(tr("Current test"));test=W.QVBoxLayout(self.test_panel)
        self.test_title=W.QLabel();font=self.test_title.font();font.setBold(True);font.setPointSize(12);self.test_title.setFont(font);self.test_title.setWordWrap(True);test.addWidget(self.test_title)
        self.test_file=W.QLabel();self.test_file.setTextFormat(Q.Qt.PlainText);self.test_file.setTextInteractionFlags(Q.Qt.TextSelectableByMouse);self.test_file.setWordWrap(True);test.addWidget(self.test_file)
        self.test_note=W.QLabel();self.test_note.setTextFormat(Q.Qt.PlainText);self.test_note.setWordWrap(True);test.addWidget(self.test_note)
        self.test_progress=W.QProgressBar();self.test_progress.setTextVisible(True);test.addWidget(self.test_progress)
        self.open_output=W.QPushButton(tr("Open test files"));self.open_output.clicked.connect(self.open_test_files);test.addWidget(self.open_output)
        self.pass_btn=W.QPushButton(tr("Game works"));self.pass_btn.setMinimumHeight(35);self.pass_btn.clicked.connect(lambda:self.record_result("works"))
        self.fail_btn=W.QPushButton(tr("Game failed"));self.fail_btn.setMinimumHeight(35);self.fail_btn.clicked.connect(lambda:self.record_result("failed"))
        from .style import result_button_style
        self.pass_btn.setStyleSheet(result_button_style(True));self.fail_btn.setStyleSheet(result_button_style(False))
        self.missing_btn=W.QPushButton(tr("Game works, overlay missing"));self.missing_btn.clicked.connect(lambda:self.record_result("missing"))
        buttons=W.QHBoxLayout();buttons.addWidget(self.pass_btn);buttons.addWidget(self.fail_btn);test.addLayout(buttons);test.addWidget(self.missing_btn)
        self.test_panel.hide();layout.addWidget(self.test_panel)
        self.status=W.QLabel(tr("Ready"));self.status.setTextFormat(Q.Qt.PlainText);self.status.setWordWrap(True);layout.addWidget(self.status)
        self.busy_bar=W.QProgressBar();self.busy_bar.setRange(0,0);self.busy_bar.hide();layout.addWidget(self.busy_bar)
        self.stop=W.QPushButton(tr("Cancel"));self.stop.clicked.connect(self.cancel);self.stop.hide();layout.addWidget(self.stop)
        layout.addStretch()
        # Preserve the maintainer's mandatory front-page attribution and
        # complete About credits without a long stack of unrelated buttons.
        from .credits import credits_panel,about_button
        footer=W.QHBoxLayout();footer.addWidget(credits_panel(self,compact=True),1);footer.addWidget(about_button(self,"XBETune Suite — Diagnostic Overlay Patcher"));layout.addLayout(footer)

        self.helper=self.settings.value("xploder_path","",type=str)
        self.details_text=""
        self.resume_action=self.menu.addAction(tr("Resume saved test…"),self.continue_guided)
        self.new_action=self.menu.addAction(tr("Start another overlay…"),self.new_session)
        self.details_action=self.menu.addAction(tr("Technical details…"),self.show_details);self.details_action.setEnabled(False)
        self.menu.addSeparator()
        self.menu.addAction(tr("Remove own overlay…"),lambda:self.save_copy(True))
        self.menu.addAction(tr("Check compatibility"),lambda:self.start("inspect"))
        advanced=self.menu.addMenu(tr("Developer tools"))
        advanced.addAction(tr("Override bundled allocator…"),self.browse_helper)
        advanced.addAction(tr("Prepare 64 KiB storage test…"),self.save_storage)
        advanced.addAction(tr("Prepare native renderer test…"),self.prepare_native)
        advanced.addAction(tr("Batch test XBE expansion…"),self.save_batch)
        if not embedded:
            from .app_updates_ui import show_updates
            self.menu.addSeparator();self.menu.addAction(tr("Check for updates…"),lambda:show_updates(self,"diag-overlay-patcher"))
        self.controls=(self.setup,self.test_panel,self.more)
        self.new_action.setEnabled(False)
        if resume and not embedded:
            folder=self.settings.value("last_guided_overlay_folder","",type=str)
            if folder:
                from .standalone_qualification import resume as resume_saved
                try:
                    info=resume_saved(folder)
                    if info["status"] in ("awaiting_control","overlay_ready"):self.finished_result(info)
                except (OSError,ValueError,KeyError,TypeError):pass
                except Exception:pass # stale saved session; explicit Resume shows the error

    def mode(self):return OPTIONS[self.modes.checkedId()][0]
    def browse(self):
        p,_=W.QFileDialog.getOpenFileName(self,tr("Open Xbox executable"),"","Xbox executable (*.xbe)")
        if p:self.path.setText(p)
    def dragEnterEvent(self,e):
        if not self.worker and self.setup.isVisible() and e.mimeData().hasUrls() and len(e.mimeData().urls())==1 and e.mimeData().urls()[0].isLocalFile() and Path(e.mimeData().urls()[0].toLocalFile()).suffix.lower()==".xbe":e.acceptProposedAction()
    def dropEvent(self,e):
        if not self.worker and self.setup.isVisible() and e.mimeData().hasUrls():self.path.setText(e.mimeData().urls()[0].toLocalFile());e.acceptProposedAction()
    def new_session(self):
        if self.worker:return
        self.info=None;self.guided_folder="";self.settings.remove("last_guided_overlay_folder")
        self.details_text="";self.details_action.setEnabled(False)
        self.test_panel.hide();self.setup.show();self.new_action.setEnabled(False)
        self.status.setText(tr("Ready"))
    def output_folder(self):
        default=self.settings.value("overlay_output_root","",type=str)
        p=Path(self.path.text().strip())
        root=W.QFileDialog.getExistingDirectory(self,tr("Choose where to save the overlay tests"),default or str(p.parent))
        if root:self.settings.setValue("overlay_output_root",root)
        return root
    def save_copy(self,restore):
        if self.worker:return
        if restore:
            # An existing result is not silently selected as a restore input.
            selected,_=W.QFileDialog.getOpenFileName(self,tr("Choose XBE with XBETune overlay"),"","Xbox executable (*.xbe)")
            if not selected:return
            p=Path(selected);self.path.setText(str(p))
            out,_=W.QFileDialog.getSaveFileName(self,tr("Save restored XBE"),str(p.with_name(p.stem+"-restored.xbe")),"Xbox executable (*.xbe)")
            if out:self.start("restore",out)
            return
        p=Path(self.path.text().strip())
        if not p.is_file() or p.suffix.lower()!=".xbe":self.status.setText(tr("Choose an XBE first."));return
        root=self.output_folder()
        if root:self.start("automatic",root)
    def browse_helper(self):
        p,_=W.QFileDialog.getOpenFileName(self,tr("Choose trusted XboxImageXploder"),self.helper,"Windows executable (*.exe)")
        if p:self.helper=p;self.settings.setValue("xploder_path",p)
    def save_storage(self):
        p=Path(self.path.text().strip())
        if not p.is_file():self.status.setText(tr("Choose an XBE first."));return
        out,_=W.QFileDialog.getSaveFileName(self,tr("Save storage-only XBE"),str(p.with_name(p.stem+"-storage.xbe")),"Xbox executable (*.xbe)")
        if out:self.start("storage",out)
    def prepare_native(self):
        if self.worker or not Path(self.path.text().strip()).is_file():self.status.setText(tr("Choose an XBE first."));return
        root=self.output_folder()
        if root:self.start("native",root)
    def save_batch(self):
        if self.worker:return
        paths,_=W.QFileDialog.getOpenFileNames(self,tr("Select XBEs for storage testing"),"","Xbox executables (*.xbe)")
        if not paths:return
        folder=self.output_folder()
        if folder:self.start("batch",folder,paths)
    def continue_guided(self):
        if self.worker:return
        from .standalone_qualification import resume
        folder=W.QFileDialog.getExistingDirectory(self,tr("Choose saved overlay test folder"),self.guided_folder or self.settings.value("last_guided_overlay_folder","",type=str))
        if not folder:return
        try:self.finished_result(resume(folder))
        except Exception as exc:self.error(str(exc))
    def open_test_files(self):
        if not self.info:return
        folder=Path(self.info["folder"])
        if self.info.get("schema")=="xbetune-overlay-qualification-v1" and self.info.get("next_file"):
            from .standalone_qualification import current,verify_file
            try:
                m=current(folder)
                if m["status"] not in ("awaiting_control","overlay_ready") or m["next_file"]!=self.info["next_file"]:raise ValueError("Test has changed; resume the session.")
                expected=m["final_sha256"] if m["status"]=="overlay_ready" else next(r["sha256"] for r in m["controls"] if r["file"]==m["next_file"])
                verify_file(folder/m["next_file"],expected)
            except Exception as exc:self.error(str(exc));return
        G.QDesktopServices.openUrl(Q.QUrl.fromLocalFile(str(folder)))
    def record_result(self,outcome):
        if self.worker or not self.guided_folder or not self.info:return
        from .standalone_qualification import current,record,record_final
        try:
            latest=current(self.guided_folder)
            if (latest["status"],latest["next_file"])!=(self.info["status"],self.info["next_file"]):raise ValueError("The saved session changed; resume it before reporting.")
            if latest["status"]=="awaiting_control" and outcome in ("works","failed"):
                self.finished_result(record(self.guided_folder,outcome))
            elif latest["status"]=="overlay_ready" and outcome in ("works","missing","failed"):
                self.finished_result(record_final(self.guided_folder,"visible" if outcome=="works" else outcome))
        except Exception as exc:self.error(str(exc))
    def show_details(self):
        d=W.QDialog(self);d.setWindowTitle(tr("Technical details"));d.resize(680,440)
        layout=W.QVBoxLayout(d);body=W.QPlainTextEdit();body.setReadOnly(True);body.setPlainText(self.details_text);layout.addWidget(body)
        close=W.QPushButton(tr("Close"));close.clicked.connect(d.accept);layout.addWidget(close);d.exec()
    def start(self,action,out="",paths=None):
        if self.worker:return
        p=paths if action=="batch" else self.path.text().strip()
        if not p:self.status.setText(tr("Choose an XBE first."));return
        for w in self.controls:w.setEnabled(False)
        self.stop.show();self.stop.setEnabled(True);self.busy_bar.show();self.status.setText(tr("Preparing executable…"))
        self.worker=Worker(action,p,self.mode(),out,self,self.helper,heartbeat=action in ("prepare","guided","inspect","automatic") and self.heartbeat.isChecked())
        self.worker.progress.connect(self.status.setText);self.worker.done.connect(self.finished_result);self.worker.failed.connect(self.error);self.worker.finished.connect(self.finished);self.worker.start()
    def cancel(self):
        if self.worker:
            self.worker.requestInterruption();self.stop.setEnabled(False);self.status.setText(tr("Cancelling…"))
    def error(self,msg):
        self.status.setText(tr("Could not complete: ")+str(msg));self.details_text=str(msg);self.details_action.setEnabled(True)
    def finished_result(self,info):
        self.details_text=info if isinstance(info,str) else json.dumps(info,indent=2)
        self.details_action.setEnabled(True)
        if isinstance(info,str):self.status.setText(tr("Restored exact input revision."));return
        if info.get("schema")=="xbetune-overlay-qualification-v1":
            self.info=info;self.guided_folder=info["folder"]
            self.settings.setValue("last_guided_overlay_folder",self.guided_folder)
            self.setup.hide();self.test_panel.show();self.new_action.setEnabled(True)
            status=info["status"];rows=info["controls"];passed=sum(r["outcome"]=="works" for r in rows)
            self.test_progress.setRange(0,len(rows)+1);self.test_progress.setValue(passed+(status=="overlay_tested"));self.test_progress.setFormat(str(passed+(status=="overlay_tested"))+" / "+str(len(rows)+1)+" tests")
            self.test_progress.setVisible(status=="awaiting_control")
            self.test_file.setText(info.get("next_file") or "")
            self.test_file.setVisible(bool(info.get("next_file")));self.open_output.show()
            active=status in ("awaiting_control","overlay_ready")
            self.pass_btn.setVisible(active);self.fail_btn.setVisible(active);self.missing_btn.setVisible(status=="overlay_ready")
            self.pass_btn.setText(tr("Game works; overlay visible") if status=="overlay_ready" else tr("Game booted normally - Next step"))
            if status=="awaiting_control":
                self.test_title.setText(tr("Test ")+str(passed+1)+"/"+str(len(rows)+1)+" — "+tr("Storage compatibility" if passed==0 else "Presentation compatibility"))
                self.test_note.setText(tr("Run the file shown above on your Xbox using a separate game copy. No overlay should appear yet. Report whether the game works normally."))
            elif status=="overlay_ready":
                self.test_title.setText(tr("Overlay ready to test"))
                self.test_note.setText(tr("Run this complete patched XBE on your Xbox. Check gameplay and whether the overlay appears. If it fails, XBETune will select diagnostic tests automatically."))
            elif status=="overlay_tested":
                result=info["final_outcome"]
                self.test_title.setText(tr({"visible":"Overlay visible — test passed","missing":"Game works, overlay missing","failed":"Overlay test failed"}[result]))
                self.test_note.setText(tr("Your result is saved. Original files are unchanged.")+("\n"+tr("Storage and individual hooks worked; the combined drawing candidate still failed.") if info.get("isolation_result") else ""))
            else:
                self.test_title.setText(tr("Compatibility test failed"))
                self.test_note.setText(tr("Overlay not hardware qualified. Your original game is unchanged. Failed test: ")+str(info.get("failed_control","")))
            self.status.setText(tr("Result saved") if not active else tr("Ready for Xbox testing"))
            return
        if info.get("schema")=="xbetune-native-overlay-selftest-v1":
            self.info=info;self.guided_folder="";self.setup.hide();self.test_panel.show();self.new_action.setEnabled(True)
            self.test_title.setText(tr("Visible overlay unavailable"))
            self.test_file.hide();self.test_progress.hide()
            self.test_note.setText(tr("Non-drawing diagnostic files were prepared instead. No visible overlay is installed. See Technical details in More."))
            self.pass_btn.hide();self.fail_btn.hide();self.missing_btn.hide();self.open_output.show()
            self.status.setText(str(info.get("drawing_path_blocker") or info.get("hook_blocker") or tr("Native diagnostics only")));return
        if info.get("status")=="storage_batch":self.status.setText(tr("Batch complete. See report.json in the output folder."));return
        if info.get("status") in ("qualification_required","qualification_available"):self.status.setText(tr("Ready to create overlay tests."));return
        if info.get("status")=="blocked":self.status.setText(tr("Unsupported — no overlay installed."));return
        self.status.setText(tr("File prepared; hardware result not verified."))
    def finished(self):
        w=self.worker;self.worker=None
        if w:
            if w.isInterruptionRequested():self.status.setText(tr("Cancelled. Original file unchanged."))
            w.deleteLater()
        self.stop.hide();self.busy_bar.hide()
        for v in self.controls:v.setEnabled(True)
    def closeEvent(self,e):
        if self.worker:self.cancel();e.ignore()
        else:super().closeEvent(e)
