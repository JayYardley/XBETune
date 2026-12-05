"""Default XBETune experience: original -> one test -> result -> next test."""
from pathlib import Path
import json,shutil,subprocess,copy
from PySide6 import QtCore as C,QtGui as G,QtWidgets as W
from . import auto_pipeline as P
from .localization import tr,initialize
from .kb import default_kb_path
from .report_ui import report_root,preview
from .tool_manager_ui import configured,ToolDialog
from . import tool_manager as TM

class PipelineWorker(C.QThread):
    progress=C.Signal(str)
    done=C.Signal(object)
    failed=C.Signal(str)
    def __init__(self,action,args,parent=None,analysis=None,sync_reports=False):
        super().__init__(parent);self.action=action;self.args=args;self.analysis=analysis;self.sync_reports=sync_reports
    def tool(self,key):
        path=configured(key)
        if path:return path
        self.progress.emit("Downloading required tool: "+key+"…")
        path=TM.ensure(key,lambda n,total:self.progress.emit(f"Installing {key}… {n*100//max(1,total)}%"),stopped=self.isInterruptionRequested)
        settings().setValue(TM.TOOLS[key].setting,path)
        return path
    def run(self):
        try:
            args=list(self.args)
            if self.action=="shared_diagnostics":
                from .shared_diagnostics import export_reviewed
                from .overlay_checkout import eligible
                from .hardware_config import scoped_values
                folder,session,out,mode,heartbeat,*options=args
                ledger=bool(options and options[0])
                if str(session["current"].get("key","")).startswith("multi:"):
                    from .multi_diagnostics import prepare
                    packer=configured("xdvdfs")
                    if session["hardware"].get("environment")=="xemu":packer=packer or self.tool("xdvdfs")
                    result=prepare(folder,session,out,mode=mode,heartbeat=heartbeat,ledger=ledger,
                        helper=str(settings().value("xploder_path","")),packer=packer,reviewed=True,
                        progress=self.progress.emit,stopped=self.isInterruptionRequested)
                    self.done.emit(result);return
                if not eligible(session):raise ValueError("A clean prepared test is required")
                parent,meta=P.current_manifest(folder,session);P.validate_test_media(folder,session)
                current=session["current"]
                # Independent diagnostic bundle: do not alter the active
                # clean patch or reuse its configuration identity.
                source=Path(session["source"]);ext=source.suffix.lower()
                packer=configured("xdvdfs");converter=configured("xverter")
                if ext in (".iso",".xiso",".cci") or session["hardware"].get("environment")=="xemu" and source.is_dir():
                    packer=packer or self.tool("xdvdfs")
                if ext==".cci":converter=converter or self.tool("xverter")
                ini_name=(current.get("configuration") or {}).get("name")
                if not ini_name:
                    from .patch_config import choose_name
                    with P.source_game(session["source"],packer,converter) as (original,media):
                        P.checked_source(session,original);ini_name=choose_name(media)
                result=export_reviewed(parent,out,mode=mode,heartbeat=heartbeat,ledger=ledger,
                    helper=str(settings().value("xploder_path","")),
                    relative_xbe=current.get("configuration_path") or "default.xbe",
                    ini_name=ini_name,hardware=scoped_values(current.get("configuration"),current.get("configuration_path") or "default.xbe",meta["source_sha256"],session["hardware"]),reviewed=True,
                    progress=self.progress.emit,stopped=self.isInterruptionRequested)
                from .shared_diagnostic_media import assemble
                try:
                    result["media"]=assemble(folder,session,out,packer,converter,
                        progress=self.progress.emit,stopped=self.isInterruptionRequested)
                except Exception as exc:
                    result["media"]={"status":"blocked","ready":0,"reason":str(exc)}
                self.done.emit(result);return
            if self.action=="deploy":
                from .xbox_deploy import deploy_current
                self.done.emit(deploy_current(*args,approved=True,progress=self.progress.emit,stopped=self.isInterruptionRequested));return
            if self.action=="launch":
                self.done.emit(self.tool("xemu"));return
            if self.action=="create":
                source=Path(args[1]);ext=source.suffix.lower()
                if source.is_file() and ext in (".iso",".xiso",".cci"):
                    args[3]=args[3] or self.tool("xdvdfs")
                    if ext==".cci":args[4]=args[4] or self.tool("xverter")
                self.done.emit(P.create(*args))
            else:
                session=args[1];source=Path(session["source"]);ext=source.suffix.lower()
                pi,ci=(4,5) if self.action=="advance" else (2,3)
                if source.is_file() and ext in (".iso",".xiso",".cci"):
                    args[pi]=args[pi] or self.tool("xdvdfs")
                    if ext==".cci":args[ci]=args[ci] or self.tool("xverter")
                elif session["hardware"].get("environment")=="xemu" and source.is_dir():
                    args[pi]=args[pi] or self.tool("xdvdfs")
                if self.isInterruptionRequested():raise ValueError("Preparation cancelled.")
                if self.action in ("recovery","refine_recovery"):
                    from .recovery_workspace import promote
                    self.done.emit(promote(args[0],args[1],args[4],args[2],args[3],refine=self.action=="refine_recovery",progress=self.progress.emit,stopped=self.isInterruptionRequested))
                elif self.action=="overlay_checkout":
                    from .overlay_checkout import prepare
                    self.done.emit(prepare(*args,reviewed=True,helper=str(settings().value("xploder_path","")),progress=self.progress.emit,stopped=self.isInterruptionRequested))
                elif self.action=="storage_control":
                    from .storage_control import prepare
                    self.done.emit(prepare(*args,reviewed=True,progress=self.progress.emit,stopped=self.isInterruptionRequested))
                elif self.action in ("allocation_order","reservation_recovery"):
                    from .allocation_reorder import promote
                    from .reservation_retest import promote_recovery
                    fn=promote_recovery if self.action=="reservation_recovery" else promote
                    self.done.emit(fn(*args,reviewed=True,progress=self.progress.emit,stopped=self.isInterruptionRequested))
                elif self.action in ("open_pacing_parent","promote_pacing"):
                    from . import combined_pacing
                    fn=combined_pacing.open_parent if self.action=="open_pacing_parent" else combined_pacing.promote
                    self.done.emit(fn(*args,progress=self.progress.emit,stopped=self.isInterruptionRequested))
                elif self.action=="media":self.done.emit((P.retry_media(*args,progress=self.progress.emit,stopped=self.isInterruptionRequested),self.analysis))
                else:self.done.emit(P.advance(*args,progress=self.progress.emit,stopped=self.isInterruptionRequested,analysis=self.analysis,sync_reports=self.sync_reports))
        except Exception as e:self.failed.emit(str(e) or type(e).__name__)

def settings():return C.QSettings("xbetune","xbetune")
def storage():
    custom=str(settings().value("auto_output",""))
    return Path(custom) if custom else Path(C.QStandardPaths.writableLocation(C.QStandardPaths.AppLocalDataLocation))/"automatic-tests"
def default_profile():
    # Assumptions used for generation do not become claimed actual hardware.
    return {"environment":"unknown","ram_mb":None,"cpu_mhz":None,"encoder":"unknown","cable":"unknown","bios":"unknown","region":"unknown"}

class AutomaticWindow(W.QMainWindow):
    def __init__(self,kb_path=None,*,resume=True,root=None,report_dir=None):
        super().__init__();initialize()
        self.kb_path=kb_path or default_kb_path();self.root=Path(root) if root else storage();self.report_dir=Path(report_dir) if report_dir else report_root()
        self.folder=None;self.session=None;self.analysis=None;self.worker=None;self.advanced=None;self.lock=None;self.profile=default_profile()
        raw=settings().value("auto_hardware","")
        if raw:
            try:self.profile.update(json.loads(raw))
            except (ValueError,TypeError):pass
        self.setWindowTitle("XBETune — "+tr("Automatic game testing"))
        self.resize(820,670);self.setMinimumSize(630,500);self.setAcceptDrops(True)
        shell=W.QWidget();self.setCentralWidget(shell);outer=W.QVBoxLayout(shell);outer.setContentsMargins(32,24,32,24);outer.setSpacing(18)
        top=W.QHBoxLayout();brand=W.QLabel("XBETune");brand.setStyleSheet("font-size:25px;font-weight:700");top.addWidget(brand);top.addStretch()
        self.settings_btn=W.QToolButton();self.settings_btn.setText(tr("Settings"));self.settings_btn.setPopupMode(W.QToolButton.InstantPopup)
        menu=W.QMenu(self.settings_btn);menu.addAction(tr("Test hardware…"),self.configure_hardware)
        from .xemu_firmware_ui import configure_firmware
        menu.addAction(tr("xemu testing setup…"),lambda:configure_firmware(self))
        menu.addAction(tr("Real Xbox runtime debugger…"),self.open_hardware_debugger)
        menu.addAction(tr("Testing tools…"),lambda:ToolDialog(self).exec());menu.addAction(tr("Test output folder…"),self.choose_storage)
        menu.addAction(tr("Resume saved test…"),self.pick_session);menu.addAction(tr("Advanced research tools…"),self.open_advanced)
        menu.addAction(tr("Developer report inbox"),lambda:G.QDesktopServices.openUrl(C.QUrl("https://github.com/JayYardley/XBETune/issues?q=is%3Aissue+%22%5BTest+report%5D%22")))
        sync_option=menu.addAction(tr("Use public community test results"));sync_option.setCheckable(True);sync_option.setChecked(settings().value("auto_sync_reports",True,type=bool));sync_option.toggled.connect(lambda on:settings().setValue("auto_sync_reports",bool(on)))
        share_option=menu.addAction(tr("Automatically open public report drafts"));share_option.setCheckable(True);share_option.setChecked(settings().value("auto_report_drafts",False,type=bool))
        def change_sharing(on):
            if on and W.QMessageBox.question(self,tr("Public reporting"),tr("Review one combined public report at the end of each test session? You still review and submit it yourself. Your GitHub account is public; no game binaries or private paths are included."))!=W.QMessageBox.Yes:
                share_option.blockSignals(True);share_option.setChecked(False);share_option.blockSignals(False);on=False
            settings().setValue("auto_report_drafts",bool(on))
        share_option.toggled.connect(change_sharing)
        from .localization import LANGUAGES,preference,set_preference
        languages=menu.addMenu(tr("Language"));group=G.QActionGroup(languages);group.setExclusive(True)
        for code,label in LANGUAGES.items():
            a=languages.addAction(tr(label));a.setCheckable(True);a.setChecked(preference()==code);group.addAction(a)
            a.triggered.connect(lambda checked,code=code:(set_preference(code),W.QMessageBox.information(self,tr("Language"),tr("Restart XBETune to apply the new language. Your current session is unchanged."))) if checked else None)
        from .credits import credits_panel, about_button
        self.settings_btn.setMenu(menu);top.addWidget(self.settings_btn);top.addWidget(about_button(self));outer.addLayout(top)
        self.step=W.QLabel();self.step.setStyleSheet("font-size:13px;font-weight:600;color:#8795a8");outer.addWidget(self.step)
        self.game=W.QLabel();self.game.setTextFormat(C.Qt.PlainText);self.game.setWordWrap(True);self.game.setStyleSheet("font-size:14px;font-weight:500");outer.addWidget(self.game)
        scroll=W.QScrollArea();scroll.setWidgetResizable(True);scroll.setFrameShape(W.QFrame.NoFrame);outer.addWidget(scroll,1)
        body=W.QWidget();scroll.setWidget(body);self.body=W.QVBoxLayout(body);self.body.setContentsMargins(0,0,0,0);self.body.setSpacing(14)
        self.title=W.QLabel();self.title.setWordWrap(True);self.title.setStyleSheet("font-size:26px;font-weight:650");self.body.addWidget(self.title)
        self.description=W.QLabel();self.description.setWordWrap(True);self.description.setTextFormat(C.Qt.PlainText);self.description.setStyleSheet("font-size:15px");self.body.addWidget(self.description)
        from .online_safety import WARNING
        self.online_warning=W.QLabel(tr(WARNING));self.online_warning.setObjectName("onlineSafetyWarning");self.online_warning.setTextFormat(C.Qt.PlainText);self.online_warning.setWordWrap(True);self.online_warning.setStyleSheet("font-weight:600;");self.body.addWidget(self.online_warning)
        self.cpu_note=W.QLabel();self.cpu_note.setObjectName("cpuCompatibilityNote");self.cpu_note.setWordWrap(True);self.cpu_note.setTextFormat(C.Qt.PlainText);self.body.addWidget(self.cpu_note)
        self.busy_bar=W.QProgressBar();self.busy_bar.setRange(0,0);self.body.addWidget(self.busy_bar)
        self.output=W.QLabel();self.output.setTextFormat(C.Qt.PlainText);self.output.setWordWrap(True);self.output.setTextInteractionFlags(C.Qt.TextSelectableByMouse);self.body.addWidget(self.output)
        self.actions=W.QVBoxLayout();self.actions.setSpacing(9);self.body.addLayout(self.actions)
        self.body.addStretch()
        self.body.addWidget(credits_panel(body))
        self.retry_btn=W.QPushButton(tr("Retry preparing complete game"));self.retry_btn.setObjectName("primaryButton");self.retry_btn.setMinimumHeight(43);self.retry_btn.clicked.connect(self.retry_media);outer.addWidget(self.retry_btn)
        footer=W.QHBoxLayout();self.status=W.QLabel();self.status.setWordWrap(True);footer.addWidget(self.status,1)
        self.new_btn=W.QPushButton(tr("Start another game"));self.new_btn.clicked.connect(self.new_game);footer.addWidget(self.new_btn)
        self.share_btn=W.QPushButton(tr("Share test session…"));self.share_btn.clicked.connect(self.share);footer.addWidget(self.share_btn);outer.addLayout(footer)
        self.render()
        if resume:
            last=str(settings().value("auto_last_session",""))
            if last:
                try:self.resume_session(Path(last))
                except Exception as e:self.status.setText(tr("Could not resume saved test: ")+str(e))
    def busy(self):return self.worker is not None
    def clear_actions(self):
        while self.actions.count():
            i=self.actions.takeAt(0)
            if i.widget():i.widget().deleteLater()
    def button(self,text,callback,primary=False):
        b=W.QPushButton(tr(text));b.setMinimumHeight(43 if primary else 34)
        if primary:b.setObjectName("primaryButton")
        b.clicked.connect(callback);self.actions.addWidget(b);return b
    def lock_folder(self,folder):
        lock=C.QLockFile(str(Path(folder)/"session.lock"))
        if not lock.tryLock(0):raise P.PipelineError("This test session is open in another XBETune window.")
        if self.lock:self.lock.unlock()
        self.lock=lock
    def resume_session(self,folder):
        if self.busy():return
        s=P.load(folder)
        if s["phase"]=="test":P.current_manifest(folder,s)
        self.lock_folder(folder);self.folder=Path(folder);self.session=s;self.analysis=None
        if P.can_resume_development(s):P.resume_development(folder,s)
        settings().setValue("auto_last_session",str(self.folder));self.render()
        if s["phase"]=="prepare" and s.get("hardware_confirmed") and P.profile_ready(s.get("hardware")):C.QTimer.singleShot(0,self.advance)
    def confirm_session(self):
        from .report_ui import choose_hardware
        h=choose_hardware(self,initial=self.session["hardware"],required=True)
        if h is None:return
        if self.session["history"] and h!=self.session["hardware"]:
            self.error("Hardware differs from the previous test. Start a new session.");return
        self.session["hardware"]=h;self.session["hardware_confirmed"]=True;P.save(self.folder,self.session)
        if P.can_resume_development(self.session):P.resume_development(self.folder,self.session)
        self.render()
        if self.session["phase"]=="prepare":C.QTimer.singleShot(0,self.advance)
    def pick_session(self):
        p,_=W.QFileDialog.getOpenFileName(self,tr("Resume saved test"),str(self.root),"Session (session.json)")
        if p:
            try:self.resume_session(Path(p).parent)
            except Exception as e:self.error(str(e))
    def edit_hardware_ini(self):
        if self.busy() or not self.session or self.session["phase"]!="test":return
        try:
            from . import patch_config as config
            from .hardware_config_ui import HardwareProfileDialog
            _,m=P.current_manifest(self.folder,self.session)
            c=self.session["current"];directory=Path(self.folder)/c["directory"]
            if c["key"].startswith("multi:"):descriptor=m.get("configuration");rows=m["members"]
            else:descriptor=c.get("configuration");rows=[config.single_row(c["configuration_path"],m)]
            if not descriptor or descriptor.get("runtime_contract")!=2:
                W.QMessageBox.information(self,tr("Hardware INI defaults"),tr("This older test has no hardware declaration contract. Create a new test."));return
            d=HardwareProfileDialog(directory,descriptor,rows,self)
            if d.exec() and d.result_path:
                self.status.setText(tr("Separate INI revision saved. Original test unchanged."))
                G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(d.result_path)))
        except Exception as exc:self.error(str(exc))
    def render(self):
        self.clear_actions();self.busy_bar.hide();self.output.hide();self.retry_btn.hide()
        self.online_warning.setVisible(bool(self.session and self.session.get("phase") in ("prepare","test","complete","blocked","exhausted")))
        from .cpu_compat import plan,status_text
        hw=self.session["hardware"] if self.session else self.profile
        self.cpu_note.setText(tr(status_text(hw)));self.cpu_note.setVisible(bool(self.session and plan(hw)["timing_correction_recommended"]))
        self.settings_btn.setEnabled(not self.busy());self.new_btn.setVisible(self.session is not None);self.new_btn.setEnabled(not self.busy())
        self.share_btn.setVisible(bool(self.session and self.session["reports"]));self.share_btn.setEnabled(not self.busy())
        self.game.setText(self.session["title"] if self.session else "")
        if not self.session:
            self.step.setText(tr("1 · Open game"));self.title.setText(tr("Choose your original Xbox game"))
            self.description.setText(tr("XBETune will choose, create and refine your patches automatically. Your original game is never changed."))
            self.button("Open game folder…",self.pick_folder,True);self.button("Open XBE or disc image…",self.pick_file)
            self.status.setText(tr("Target Xbox details are required before testing. Choose I don’t know for anything uncertain."));return
        s=self.session
        if not s.get("hardware_confirmed") or not P.profile_ready(s.get("hardware")):
            self.step.setText(tr("Target Xbox"));self.title.setText(tr("Confirm your testing hardware"));self.description.setText(tr("Older sessions must be confirmed before continuing. Start a new session if your testing hardware has changed."));self.button("Confirm target Xbox…",self.confirm_session,True);self.button("Start another game",self.new_game);return
        phase=s["phase"];attempt=1+sum(h["key"]!="baseline" for h in s["history"])
        if phase=="test" and (s["current"].get("configuration") or {}).get("runtime_contract")==2:
            self.button("Hardware INI defaults…",self.edit_hardware_ini)
        elif phase=="test" and str(s["current"].get("key","")).startswith("multi:"):
            self.button("Hardware INI defaults…",self.edit_hardware_ini)
        scope=s.get("executable_scope") or {}
        coverage=s.get("multi_summary")
        if coverage:
            self.button(str(coverage["found"])+" XBEs found · "+str(coverage["patched"])+" patched · "+str(coverage["missing"])+" references not found — details",self.show_executable_scope)
        elif scope.get("warning"):
            self.button(tr("Some executable references not found — details"),self.show_executable_scope)
        if phase=="test" and str(s["current"].get("key","")).startswith("multi:"):
            c=s["current"];p=Path(self.folder)/c["directory"];output=p/(c.get("disc") or "game")
            self.title.setText(tr("Your game test is ready"));self.description.setText(tr(c["media_note"])+"\n"+tr("Missing references were skipped. Only eligible patches were applied."))
            self.output.setText(str(output));self.output.show()
            self.button("Open test output",lambda:G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(p))),True)
            if c.get("disc"):self.button("Launch test in xemu",self.launch_xemu)
            self.button("Works — picture and gameplay look right",lambda:self.record("works"))
            self.button("Something went wrong",lambda:self.record_failure("crash"))
            self.button("No visible improvement",lambda:self.record("no_improvement"))
            if P.confirmed_baseline(s):self.overlay_choices(multi=True)
            return
        if phase in ("complete","exhausted","blocked") and coverage:
            self.title.setText(tr("Game test results"));self.description.setText(s.get("message",""))
            result=s.get("multi_result")
            if result:self.button("Open test and report",lambda:G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(Path(self.folder)/result["directory"]))),True)
            if s.get("multi_isolation_history"):self.button("Open individual test results",lambda:G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(self.folder))))
            self.button("Open another game",self.new_game);return
        if phase=="baseline":
            self.step.setText(tr("2 · Confirm original game"));self.title.setText(tr("Does the original game work?"))
            self.description.setText(tr("Test the unmodified game on the Xbox or emulator you intend to use. If you already know it works on that setup, confirm below."))
            if s["hardware"].get("environment") in ("original_xbox","xemu"):
                self.button("Yes, original game works",lambda:self.record("works"),True)
            else:
                self.button("Original works on my Xbox",lambda:self.record("works",environment="original_xbox"),True)
                self.button("Original works in xemu",lambda:self.record("works",environment="xemu"))
            self.button("No, original game fails",lambda:self.record("crash"))
            self.button("Scaled fallback: "+(tr("Allowed") if s.get("allow_scaled_output") is True else tr("Off")),self.toggle_scaled_fallback)
        elif phase=="prepare":
            self.step.setText(tr("3 · Automatic preparation"));self.title.setText(tr("Preparing your next test"))
            self.description.setText(tr("XBETune develops the next experimental patch automatically. No patch settings are required."))
            self.button("Continue automatic preparation",self.advance,True)
        elif phase=="test":
            self.step.setText(tr("4 · Test and report")+"  ·  "+str(attempt));self.title.setText(tr("Your test is ready"))
            c=s["current"];p=Path(self.folder)/c["directory"];self.output.show()
            output=p/(c.get("disc") or c.get("game_folder") or "default.xbe")
            self.output.setText(str(output))
            self.description.setText(tr("Test this new output on the same setup as the original. Then select what happened below. XBETune will prepare the next test automatically.")+"\n\n"+c["media_note"]+"\n"+tr("Patch source: ")+c["author"]+(("\n"+tr("Experimental hypothesis: this test investigates a possible graphics control. It is not a verified HD patch.")) if c["key"].startswith("plan:") and c["title"].startswith("Experimental ") else ""))
            if c.get("media_pending"):
                self.title.setText(tr("Finishing test preparation"));self.description.setText(tr("The game copy is not ready. Your original game and current patch are preserved. Retry preparation after correcting the problem."))
                self.output.hide();self.retry_btn.setEnabled(not self.busy());self.retry_btn.show()
                self.button("View preparation details…",lambda:self.preparation_details(c["media_note"]))
                self.status.setText(tr("No result can be recorded until the complete test is ready."))
                if s.get("overlay_parent"):self.button("Return to no-overlay test",self.restore_no_overlay)
                return
            from .test_guidance import automatic_test
            self.description.setText(self.description.text()+"\n\n"+automatic_test())
            self.button("Open test output",lambda:G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(output if output.is_dir() else p))),True)
            if c.get("disc"):self.button("Launch test in xemu",self.launch_xemu)
            if c.get("game_folder")=="game" and s["hardware"].get("environment")=="original_xbox":
                self.button("Transfer test game to Xbox…",self.deploy_xbox)
                if c.get("deployment") and c["deployment"].get("patched_sha256")==c["sha256"]:
                    self.output.setText(str(output)+"\nXbox: "+c["deployment"]["remote_path"]+"\\default.xbe")
            if c["key"].startswith("storage:"):
                self.title.setText(tr("Storage-only compatibility test"))
                self.description.setText(tr("This copy only extends existing executable storage. There should be NO improvement in resolution or speed. On the same console or emulator, cold boot, watch intro video and audio, navigate menus, load the same save, check HUD and gameplay, then a level transition or cinematic. Compare to the unmodified original. Stop at the first new problem. Never overwrite the original. Report only whether behaviour matches."))
                self.button("Matches the original game",lambda:self.record("works"),True)
                self.button("Black screen",lambda:self.record_failure("black_screen"))
                self.button("Freezes or crashes",lambda:self.record_failure("freeze"))
                self.button("Picture, audio or gameplay changed",lambda:self.record_failure("distorted"))
                self.status.setText(tr("Storage-only control; not an HD patch."));return
            if c["key"].startswith("overlay:"):
                self.title.setText(tr("Testing overlay — separate diagnostic copy"))
                self.description.setText(tr("Compare with the same clean patch on the same console. Check that the strip appears, values update, and menus, HUD, FMV and gameplay remain correct. Watch for stuttering. Report the overlay copy's behaviour; XBETune will then return to the clean test. FPS means selected presentation calls, not verified displayed frames. Advanced: MS and the 24-sample graph measure presentation intervals (graph clipped at 100 ms); FBEST is estimated framebuffer MiB, FAIL is null returns at a selected allocator, capped at 999, not all game failures. Dashes indicate unavailable data. CPU usage is not yet measured."))
                self.button("Overlay works and game behaves normally",lambda:self.record("works"))
                self.button("Black screen",lambda:self.record_failure("black_screen"))
                self.button("Freezes or crashes",lambda:self.record_failure("freeze"))
                self.button("Overlay missing or picture incorrect",lambda:self.record_failure("distorted"))
                self.button("Runs poorly",lambda:self.record_failure("slow"))
                self.button("Return to no-overlay test",self.restore_no_overlay)
                return
            from .overlay_checkout import eligible as can_overlay
            if can_overlay(s):self.overlay_choices()
            self.button("Works — picture and gameplay look right",lambda:self.record("works"))
            self.button("Black screen",lambda:self.record_failure("black_screen"))
            self.button("Black screen, but audio plays",lambda:self.record_failure("black_screen",audio="yes"))
            self.button("Freezes or crashes",lambda:self.record_failure("freeze"))
            self.button("Picture is wrong",lambda:self.record_failure("distorted"))
            self.button("Game runs, but no visible improvement",lambda:self.record_failure("no_improvement"))
            self.button("Runs poorly",lambda:self.record_failure("slow"))
            self.button("Menus or cinematics broken",lambda:self.record_failure("fmv"))
            self.button("Specific gameplay or graphics problem…",self.record_integrity_failure)
        else:
            self.step.setText(tr("5 · Result"));self.title.setText(tr("Test complete") if phase=="complete" else tr("Investigation needed"))
            self.description.setText(s.get("message",""))
            good=next((h for h in reversed(s["history"]) if h["key"]!="baseline" and h["outcome"]=="works"),None)
            if good and good.get("directory"):
                self.button("Open last working test",lambda:G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(Path(self.folder)/good["directory"]))),True)
            if P.can_resume_development(s):self.button("Continue developing patches",self.retry_development,True)
            if phase in ("blocked","exhausted") and not good and not s.get("allow_scaled_output") and P.confirmed_baseline(s) and len(s["history"])-1<P.MAX_TESTS:
                self.button("Try scaled fallback as last resort…",self.toggle_scaled_fallback)
            from .recovery_workspace import eligible
            from .combined_refinement import eligible as can_refine
            if can_refine(s):self.button("Try a leaner combined patch…",self.refine_recovery,True)
            elif eligible(s):self.button("Investigate memory recovery…",self.recover_memory,True)
            from .diagnostic_retest import eligible as can_diagnose
            if can_diagnose(s):self.button("Investigate failed patch…",self.diagnostic_retest,True)
            from .storage_control import eligible as can_test_storage
            if can_test_storage(s):self.button("Test expanded executable storage…",self.storage_control)
            from .allocation_reorder import eligible as can_order
            if can_order(s):self.button("Investigate earlier graphics allocation…",self.allocation_order,True)
            from .reservation_retest import eligible as can_measure_order,can_recover
            if can_recover(s,self.report_dir):self.button("Try recovery from allocation starvation…",self.reservation_recovery,True)
            elif can_measure_order(s):self.button("Measure allocation-order result…",self.measure_order,True)
            from .combined_pacing import eligible as can_pace
            if can_pace(s):self.button("Investigate higher frame rate on working HD test…",self.combined_pacing)
            if s["reports"]:self.button("Share report with developer…",self.share,not bool(good))
            self.button("Open another game",self.new_game)
        diagnosis=s.get("last_diagnosis")
        if isinstance(diagnosis,dict) and diagnosis.get("code") not in ("no_failure_evidence","baseline_unknown",None) and phase in ("test","blocked","exhausted"):
            self.description.setText(self.description.text()+"\n\n"+tr("Previous test observation: ")+str(diagnosis.get("observation",""))+"\n"+str(diagnosis.get("next_action","")))
        self.status.setText(str(len(s["history"]))+" "+tr("test results saved locally. Your original game is unchanged."))
    def toggle_scaled_fallback(self):
        if self.busy() or not self.session:return
        s=self.session;enabled=s.get("allow_scaled_output") is not True
        if enabled and W.QMessageBox.question(self,tr("Optional scaled output"),tr("Native, hybrid and enhanced internal paths are still preferred. Permit lower-detail scale-factor experiments and unchanged-SD upscaling only as a last resort? This does not guarantee new scene detail."))!=W.QMessageBox.Yes:return
        try:
            P.set_scaled_fallback(self.folder,s,enabled);self.render()
            if s["phase"]=="prepare":C.QTimer.singleShot(0,self.advance)
        except Exception as exc:self.error(str(exc))
    def diagnostic_retest(self):
        if self.busy() or not self.session:return
        from .diagnostic_retest_ui import RetestDialog
        from .failure_diagnosis import classify
        d=RetestDialog(self.folder,copy.deepcopy(self.session),self.report_dir,configured("xdvdfs"),configured("xverter"),self)
        if d.exec() and d.result_data:
            r=d.result_data
            if r["report_id"] not in self.session["reports"]:self.session["reports"].append(r["report_id"])
            parent=self.session["history"][-1]
            if r.get("diagnostic_parent_sha256")==parent["sha256"] and r.get("diagnostic_parent_report_id")==parent["report_id"]:
                self.session.setdefault("diagnostic_links",{})[parent["sha256"]]={"report_id":r["report_id"],"diagnostic_sha256":r["patched_sha256"],"parent_report_id":parent["report_id"]}
            P.save(self.folder,self.session);self.render()
            diagnosis=classify(r)
            self.status.setText("Separate diagnostic result: "+diagnosis["observation"]+" "+diagnosis["next_action"])
            from .failure_diagnosis import matched_retest,ISOLATION_HINTS
            records=P.session_reports(self.session,self.report_dir)
            parent_report=next((v for v in records if v["report_id"]==parent["report_id"]),None)
            hint=matched_retest(r,parent,parent_report,self.session)
            # Re-evaluate at most once per diagnostic, within the existing
            # budget. Combined heap follow-ups use their own restricted path.
            if hint and (hint["memory_priority"] or hint["code"] in ISOLATION_HINTS) and len(self.session["history"])-1<P.MAX_TESTS and not parent["stage"].startswith(("arena-reduction-display-720p","combined-pacing-720p")) and r["report_id"] not in self.session.get("diagnostic_rechecks",[]):
                if W.QMessageBox.question(self,tr("Recheck patch options"),tr("The separate diagnostic reproduced the failure and collected relevant observations. Re-evaluate eligible patch options within the existing test limit?"))==W.QMessageBox.Yes:
                    self.session.setdefault("diagnostic_rechecks",[]).append(r["report_id"])
                    self.session["phase"]="prepare";self.session["current"]=None;P.save(self.folder,self.session);self.render();C.QTimer.singleShot(0,self.advance)

    def deploy_xbox(self):
        if self.busy() or not self.session or self.session["phase"]!="test":return
        from .xbox_deploy_ui import DeployDialog
        d=DeployDialog(self)
        if not d.exec() or not d.values:return
        args=(self.folder,copy.deepcopy(self.session),*d.values)
        d.values=None
        self.start_worker("deploy",args,self.deployed_xbox)

    def deployed_xbox(self,result):
        c=self.session["current"]
        if result["patched_sha256"]!=c["sha256"]:raise P.PipelineError("Deployment does not match current test")
        c["deployment"]=result;P.save(self.folder,self.session);self.render()
        self.status.setText("All "+str(result["files_verified"])+" files verified. Launch default.xbe using the Xbox dashboard file manager.")

    def measure_order(self):
        if self.busy() or not self.session:return
        from .diagnostic_retest_ui import RetestDialog
        from .failure_diagnosis import classify
        d=RetestDialog(self.folder,copy.deepcopy(self.session),self.report_dir,configured("xdvdfs"),configured("xverter"),self,reservation=True)
        if d.exec() and d.result_data:
            r=d.result_data
            if r["report_id"] not in self.session["reports"]:self.session["reports"].append(r["report_id"])
            P.save(self.folder,self.session);self.render()
            summary=classify(r);self.status.setText(summary["observation"]+" "+summary["next_action"])
            self.open_report_draft(r["report_id"])

    def storage_control(self):
        if self.busy() or not self.session:return
        if W.QMessageBox.question(self,tr("Storage-only test"),tr("Prepare one isolated copy with a small extension of the existing final executable or data section? No HD or performance changes are made. This checks whether the game still loads with expanded storage. Original and prior tests are preserved."))==W.QMessageBox.Yes:
            self.start_worker("storage_control",(self.folder,copy.deepcopy(self.session),configured("xdvdfs"),configured("xverter")),self.advanced_result)

    def reservation_recovery(self):
        if self.busy() or not self.session:return
        if W.QMessageBox.question(self,tr("Experimental reservation recovery"),tr("A measured early reservation succeeded but the smaller allocation failed. Try one separate patch that releases the unpublished reservation using the existing contiguous release function, then retries the original order once? The release context and allocator side effects are unverified. Keep the original and all earlier tests."))==W.QMessageBox.Yes:
            self.start_worker("reservation_recovery",(self.folder,copy.deepcopy(self.session),configured("xdvdfs"),configured("xverter"),self.report_dir),self.advanced_result)

    def allocation_order(self):
        if self.busy() or not self.session:return
        if W.QMessageBox.question(self,tr("Experimental allocation ordering"),tr("Try one separate HD test with the larger allocation executed earlier, only if exact local diagnostic and dependency checks pass? If early allocation returns null, the original sequence is retried. This is experimental: allocator side effects, extra stack usage and asynchronous consumers remain unverified. Back up saves and keep the original game unchanged."))==W.QMessageBox.Yes:
            self.start_worker("allocation_order",(self.folder,copy.deepcopy(self.session),configured("xdvdfs"),configured("xverter"),self.report_dir),self.advanced_result)

    def refine_recovery(self):
        if self.busy() or not self.session:return
        from .recovery_workspace import active_trial
        root=active_trial(Path(self.folder)/"memory-recovery",self.session["source_sha256"])/"pair"
        path,_=W.QFileDialog.getOpenFileName(self,tr("Select completed guided session"),str(root),"Guided session (guided-session-*.json)")
        if path and W.QMessageBox.question(self,tr("Prepare lean combined test"),tr("Retain the same heap capacity and 720p dimensions. Try a smaller recognized graphics allocation setting as a separate unverified test?"))==W.QMessageBox.Yes:
            self.start_worker("refine_recovery",(self.folder,copy.deepcopy(self.session),configured("xdvdfs"),configured("xverter"),path),self.advanced_result)

    def combined_pacing(self):
        if self.busy() or not self.session:return
        self.start_worker("open_pacing_parent",(self.folder,copy.deepcopy(self.session),configured("xdvdfs"),configured("xverter"),self.report_dir),self.pacing_parent_ready)

    def pacing_parent_ready(self,result):
        self.render()
        from .frame_experiment_ui import PacingDialog
        parent,res=result
        d=PacingDialog(parent,res,self,combined=True)
        if d.exec() and d.review_result:
            self.start_worker("promote_pacing",(self.folder,copy.deepcopy(self.session),configured("xdvdfs"),configured("xverter"),self.report_dir,d.pair,d.review_result),self.advanced_result)

    def recover_memory(self):
        if self.busy() or not self.session:return
        from .recovery_workspace_ui import RecoveryDialog
        d=RecoveryDialog(self.folder,copy.deepcopy(self.session),configured("xdvdfs"),configured("xverter"),self)
        d.exec()
        root=Path(self.folder)/"memory-recovery"
        if (root/"combined-720p.xbe").is_file() and W.QMessageBox.question(self,tr("Prepare combined test"),tr("Prepare the approved combined experiment as the next regular test? The original game is unchanged."))==W.QMessageBox.Yes:
            from .recovery_workspace import active_trial
            trial=active_trial(root,self.session["source_sha256"])
            path,_=W.QFileDialog.getOpenFileName(self,tr("Select completed guided session"),str(trial/"pair"),"Guided session (guided-session-*.json)")
            if path:self.start_worker("recovery",(self.folder,copy.deepcopy(self.session),configured("xdvdfs"),configured("xverter"),path),self.advanced_result)

    def retry_development(self):
        try:P.resume_development(self.folder,self.session);self.analysis=None;self.render();C.QTimer.singleShot(0,self.advance)
        except Exception as e:self.error(str(e))
    def overlay_choices(self,multi=False):
        panel=W.QGroupBox(tr("Testing overlay"));layout=W.QVBoxLayout(panel)
        self.overlay_group=W.QButtonGroup(panel)
        from .overlay_choices import OPTIONS
        for i,(mode,label,detail) in enumerate(OPTIONS):
            radio=W.QRadioButton(tr(label));self.overlay_group.addButton(radio,i);layout.addWidget(radio)
            radio.setToolTip(tr(detail))
            if mode=="none":radio.setChecked(True)
        hint=W.QLabel(tr("No overlay is the clean test. Basic and Advanced make separate experimental copies; unsupported games keep the clean test unchanged."))
        hint.setWordWrap(True);layout.addWidget(hint)
        heartbeat=W.QCheckBox(tr("Show red/green PC debugger connection"));heartbeat.setEnabled(False);layout.addWidget(heartbeat)
        button=W.QPushButton(tr("Prepare selected overlay copy…"));button.setEnabled(False)
        def change_overlay(i,on):
            if on:button.setEnabled(i!=0);heartbeat.setEnabled(i!=0)
        self.overlay_group.idToggled.connect(change_overlay)
        button.clicked.connect(lambda:self.prepare_overlay(OPTIONS[self.overlay_group.checkedId()][0],heartbeat.isChecked()))
        layout.addWidget(button);button.setVisible(not multi)
        ledger=W.QCheckBox(tr("Include continuous graphics-resource memory tracking"));ledger.setEnabled(False);layout.addWidget(ledger)
        shared=W.QPushButton(tr("Prepare shared INI + overlay diagnostic controls…"));shared.setEnabled(False)
        def change_shared(i,on):
            if on:shared.setEnabled(i!=0);ledger.setEnabled(i!=0)
        self.overlay_group.idToggled.connect(change_shared)
        shared.clicked.connect(lambda:self.prepare_shared_diagnostics(OPTIONS[self.overlay_group.checkedId()][0],heartbeat.isChecked(),ledger.isChecked()))
        layout.addWidget(shared);self.actions.addWidget(panel)

    def prepare_shared_diagnostics(self,mode,heartbeat=False,ledger=False):
        if self.busy() or not self.session or mode=="none":return
        from uuid import uuid4
        if W.QMessageBox.question(self,tr("Separate diagnostic controls"),
            tr("Create four separate executable controls (clean, storage only, INI diagnostics, combined overlay) using a shared 32 KiB reservation? XBETune requires a unique conventional initialization and presentation path. Complete game folders or verified discs will be prepared when the original game is available. This can require space for four copies. This is a reviewed experiment, not a verified HD patch. Your active clean test remains unchanged."))!=W.QMessageBox.Yes:return
        out=Path(self.folder)/("diagnostic-controls-"+uuid4().hex[:12])
        self.start_worker("shared_diagnostics",(self.folder,copy.deepcopy(self.session),out,mode,heartbeat,ledger),self.shared_diagnostics_result)

    def shared_diagnostics_result(self,result):
        self.render()
        out=Path(result["output_directory"])
        self.status.setText(tr("Separate diagnostic controls prepared; active clean test unchanged."))
        media=result.get("media",{})
        ready=media.get("ready",0)
        message=tr("Test in order: clean, storage-only, runtime-only, combined. The runtime-only executable is the immediate parent for the combined heartbeat.")
        if ready==4:message+="\n\n"+tr("All four complete game folders or verified test discs are ready.")
        else:message+="\n\n"+str(ready)+"/4 "+tr("complete test media ready. Executable-only controls remain available; do not boot a blocked or cancelled control as a complete game.")+"\n"+str(media.get("reason",""))
        if result.get("schema")=="xbetune-multi-diagnostics-export-v1":
            message+="\n\n"+str(result["instrumented"])+tr(" executables instrumented; ")+str(result["retained"])+tr(" retained unchanged.")
            for member in result["members"]:
                message+="\n"+member["path"]+": "+member["status"]+" "+member.get("reason","")
        if result.get("ledger_unavailable_reason"):
            message+="\n\n"+tr("Optional surface ledger not installed: ")+result["ledger_unavailable_reason"]
        for row in media.get("controls",[]):
            message+="\n"+row["control"]+": "+row["status"]+" "+row.get("reason","")
        W.QMessageBox.information(self,tr("Diagnostic controls prepared"),message)
        G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(out)))

    def prepare_overlay(self,mode,heartbeat=False):
        if self.busy() or not self.session or mode=="none":return
        if W.QMessageBox.question(self,tr("Optional testing overlay"),tr("Prepare a separate overlay copy? The rendering hook and overhead require hardware testing. The clean patch is preserved; you will return to it after reporting. If the game is unsupported no overlay is installed."))==W.QMessageBox.Yes:
            self.start_worker("overlay_checkout",(self.folder,copy.deepcopy(self.session),configured("xdvdfs"),configured("xverter"),mode,heartbeat),self.advanced_result)

    def restore_no_overlay(self):
        if self.busy() or not self.session:return
        try:
            from .overlay_checkout import restore_clean
            restore_clean(self.folder,self.session);self.render()
        except Exception as e:self.error(str(e))

    def show_executable_scope(self):
        try:
            info=json.loads((self.folder/"executable-scope.json").read_text(encoding="utf-8"))
            from .game_scope import summary
            lines=summary(info)+["Not found: "+v for v in info["missing_targets"]]
            from .executable_state import target_id
            for e in info["members"]:
                if not e.get("sha256"):continue
                p=self.folder/"executables"/(target_id(e["path"],e["sha256"])+".json")
                if p.is_file() and not p.is_symlink() and p.stat().st_size<=2*1024*1024:
                    r=json.loads(p.read_text(encoding="utf-8"))
                    prep=r.get("last_preparation",{})
                    lines.append(e["path"]+": "+str(prep.get("status","analysed"))+" · "+str(len(r.get("candidates",[])))+" candidate(s) · "+str(len(r.get("observations",[])))+" recorded game observation(s)")
            dialog=W.QMessageBox(self);dialog.setWindowTitle(tr("Executable inventory"));dialog.setText(tr(info.get("warning") or "All available executable files considered."));dialog.setDetailedText("\n".join(lines));dialog.exec()
        except Exception as e:self.error(str(e))

    def open_scope_coverage(self):
        from .game_coverage_ui import GameCoverageDialog
        path=Path(self.session["source"])
        GameCoverageDialog(self,default_folder=str(path) if path.is_dir() else None,last_iso=str(path) if path.is_file() else None).exec()

    def loading(self,title):
        self.clear_actions();self.retry_btn.hide();self.title.setText(tr(title));self.description.setText(tr("Working automatically. Your original game is unchanged."));self.output.hide();self.busy_bar.show()
        self.settings_btn.setEnabled(False);self.new_btn.setEnabled(False);self.share_btn.setEnabled(False)
        self.button("Stop after current operation",self.stop)
    def stop(self):
        if self.busy():self.worker.requestInterruption();self.status.setText(tr("Stop requested. Finishing current operation safely."))
    def start_worker(self,action,args,callback):
        if self.busy():return
        self.loading("Transferring isolated test game" if action=="deploy" else "Preparing your next test" if action in ("advance","media","recovery","refine_recovery","allocation_order","reservation_recovery","storage_control","overlay_checkout") else "Opening original game")
        self.worker=PipelineWorker(action,args,self,analysis=self.analysis if action in ("advance","media") else None,sync_reports=settings().value("auto_sync_reports",True,type=bool));self.worker.progress.connect(self.status.setText)
        self.worker.done.connect(lambda result:setattr(self,"pending_result",result))
        self.worker.failed.connect(lambda message:setattr(self,"pending_error",message))
        self.pending_result=None;self.pending_error=None
        self.worker.finished.connect(lambda:self.finished(callback));self.worker.start()
    def finished(self,callback):
        worker=self.worker;self.worker=None
        if worker:worker.deleteLater()
        if self.pending_error:
            if self.folder:
                try:self.session=P.load(self.folder)
                except Exception:pass
            self.render();self.error(self.pending_error);return
        try:
            if self.pending_result is not None:callback(self.pending_result)
            else:self.render()
        except Exception as e:self.render();self.error(str(e))
    def choose_source(self,path):
        if self.busy() or not path:return
        if self.session and self.session["phase"] in ("baseline","prepare","test"):
            if W.QMessageBox.question(self,tr("Start another game"),tr("The current session is saved. Start another game?"))!=W.QMessageBox.Yes:return
        from .report_ui import choose_hardware
        h=choose_hardware(self,initial=self.profile,required=True)
        if h is None:return
        self.profile=h;settings().setValue("auto_hardware",json.dumps(h))
        p=Path(path)
        self.start_worker("create",(self.root,str(p),dict(h),configured("xdvdfs"),configured("xverter")),self.created)
    def created(self,result):
        folder,s=result;self.lock_folder(folder);self.folder=folder;self.session=s;self.analysis=None
        settings().setValue("auto_last_session",str(folder));self.render()
    def pick_folder(self):
        p=W.QFileDialog.getExistingDirectory(self,tr("Open original game folder"))
        if p:self.choose_source(p)
    def pick_file(self):
        p,_=W.QFileDialog.getOpenFileName(self,tr("Open original Xbox game"),"","Xbox game (*.xbe *.iso *.xiso *.cci)")
        if p:self.choose_source(p)
    def new_game(self):
        if self.busy():return
        if self.session and self.session["phase"] in ("baseline","prepare","test") and W.QMessageBox.question(self,tr("Start another game"),tr("The current session is saved. Start another game?"))!=W.QMessageBox.Yes:return
        if self.lock:self.lock.unlock();self.lock=None
        self.session=None;self.folder=None;self.analysis=None;settings().remove("auto_last_session");self.render()
    def advance(self):
        if self.busy() or not self.session or self.session["phase"]!="prepare":return
        args=(self.folder,copy.deepcopy(self.session),self.report_dir,self.kb_path,configured("xdvdfs"),configured("xverter"))
        # Reuse analysis only inside this session; worker reopens and checks original hash.
        self.start_worker("advance",args,self.advanced_result)
    def advanced_result(self,result):
        self.session,self.analysis=result;self.render()
        if self.session["phase"] in ("blocked","complete","exhausted") and self.session["reports"]:self.open_report_draft(self.session["reports"][-1])
    def preparation_details(self,message):
        dialog=W.QMessageBox(self);dialog.setWindowTitle(tr("Preparation details"));dialog.setText(tr("Complete game preparation could not finish."));dialog.setDetailedText(str(message));dialog.exec()
    def retry_media(self):
        if self.busy() or not self.session:return
        packer=configured("xdvdfs")
        self.start_worker("media",(self.folder,copy.deepcopy(self.session),packer,configured("xverter")),self.advanced_result)
    def record_integrity_failure(self):
        from .gameplay_integrity import SYMPTOMS
        if self.busy() or not self.session:return
        keys=list(SYMPTOMS)
        labels=[tr(SYMPTOMS[k][1]) for k in keys]
        label,ok=W.QInputDialog.getItem(self,tr("What is broken?"),tr("Choose the first new problem compared with the original."),labels,0,False)
        if ok and label in labels:
            key=keys[labels.index(label)]
            self.record_failure(SYMPTOMS[key][0],symptom=key)
    def record_failure(self,outcome,*,audio="unknown",symptom=None):
        from . import reports as R
        if self.busy() or not self.session:return
        stage,ok=W.QInputDialog.getItem(self,tr("Where did the first problem happen?"),tr("Choose the actual stage, or unknown if unsure."),list(R.STAGES),len(R.STAGES)-1,False)
        if not ok:return
        signal="unknown"
        if outcome=="black_screen":
            signal,ok=W.QInputDialog.getItem(self,tr("TV video signal"),tr("Did the TV still receive a video signal? Choose unknown if you could not tell."),["unknown","yes","no"],0,False)
            if not ok:return
        self.record(outcome,audio=audio,when=stage,signal=signal,symptom=symptom)
    def record(self,outcome,*,audio="unknown",environment=None,when="unknown",signal="unknown",symptom=None):
        if self.busy() or not self.session:return
        try:
            was_patch=self.session["phase"]=="test"
            r=P.report(self.folder,self.session,self.report_dir,outcome,audio=audio,environment=environment,when=when,signal=signal,symptom=symptom)
            self.render()
            if was_patch and self.session["phase"]!="prepare":self.open_report_draft(r["report_id"])
            if self.session["phase"]=="prepare":C.QTimer.singleShot(0,self.advance)
        except Exception as e:
            try:self.session=P.load(self.folder)
            except Exception:pass
            self.render();self.error(str(e))
    def open_report_draft(self,rid):
        if not settings().value("auto_report_drafts",False,type=bool):return
        try:
            self.share()
        except Exception:self.status.setText(tr("Report saved locally. Use Share latest report to submit it."))
    def share(self):
        if not self.session or not self.session["reports"]:return
        try:
            records=P.session_reports(self.session,self.report_dir)
            from .report_ui import preview_session
            preview_session(self,records)
        except Exception as e:self.error(str(e))
    def launch_xemu(self):
        if not self.session or self.session["phase"]!="test":return
        try:
            P.current_manifest(self.folder,self.session);P.validate_test_media(self.folder,self.session)
            c=self.session["current"];disc=Path(self.folder)/c["directory"]/c["disc"]
            if not disc.is_file():raise ValueError("Test disc missing")
            exe=configured("xemu")
            if not exe:
                self.start_worker("launch",(),lambda path:self.launch_ready(path,disc));return
            self.launch_ready(exe,disc)
        except Exception as e:self.error(str(e))
    def launch_ready(self,exe,disc):
        try:
            from .xemu_firmware_ui import require_firmware
            from .xemu_firmware import launch_private
            firmware=require_firmware(self)
            if firmware is None:return
            ram=self.session["hardware"].get("ram_mb")
            if ram not in (64,128):
                W.QMessageBox.warning(self,tr("Unsupported emulator profile"),tr("Confirm a 64 or 128 MB test profile before launching xemu. Physical Xbox testing remains available."));return
            self.render();launch_private(exe,disc,firmware,ram)
        except (OSError,ValueError) as exc:self.error(str(exc))
    def configure_hardware(self):
        if self.session:
            W.QMessageBox.information(self,tr("Test hardware"),tr("Start a new session to change hardware. All tests in a session must use the same setup."));return
        from .report_ui import choose_hardware
        h=choose_hardware(self,initial=self.profile,required=True)
        if h is not None:self.profile=h;settings().setValue("auto_hardware",json.dumps(h));self.status.setText(tr("Hardware profile saved."))
    def choose_storage(self):
        p=W.QFileDialog.getExistingDirectory(self,tr("Choose test output folder"),str(self.root))
        if p:self.root=Path(p);settings().setValue("auto_output",p)
    def open_advanced(self):
        if self.busy():return
        from .gui import MainWindow
        self.advanced=MainWindow(self.kb_path);self.advanced.setAttribute(C.Qt.WA_DeleteOnClose)
        self.advanced.destroyed.connect(self.return_from_advanced);self.advanced.show();self.hide()
    def open_hardware_debugger(self):
        if self.busy():return
        self.open_advanced()
        if self.advanced is not None:
            self.advanced.workbench.pages.setCurrentWidget(self.advanced.workbench.debugger)
            self.advanced.tabs.setCurrentWidget(self.advanced.workbench)
    def return_from_advanced(self,*_):
        self.advanced=None;self.show()
    def error(self,message):
        self.status.setText(str(message));W.QMessageBox.warning(self,tr("Could not continue"),str(message))
    def dragEnterEvent(self,event):
        if not self.busy() and event.mimeData().hasUrls() and len(event.mimeData().urls())==1:event.acceptProposedAction()
    def dropEvent(self,event):
        urls=event.mimeData().urls()
        if len(urls)==1 and urls[0].isLocalFile():self.choose_source(urls[0].toLocalFile());event.acceptProposedAction()
    def closeEvent(self,event):
        if self.busy():self.stop();event.ignore();return
        if self.lock:self.lock.unlock()
        super().closeEvent(event)
