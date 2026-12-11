"""Default XBETune Suite experience: original -> one test -> result -> next test."""
from pathlib import Path
import json,shutil,copy
from PySide6 import QtCore as C,QtGui as G,QtWidgets as W
from . import auto_pipeline as P
from .localization import tr,initialize
from .kb import default_kb_path
from .report_ui import report_root,preview
from .tool_manager_ui import configured,ToolDialog
from . import tool_manager as TM
from .workflow_widgets import ActionButton,WorkflowStrip
from .compact_scroll import configure_vertical_scroller

class WrappingNote(W.QLabel):
    """Reserve wrapped height without resizing from inside a resize event."""
    def __init__(self,text="",parent=None):
        super().__init__(text,parent)
        self.setWordWrap(True)
        self.setTextFormat(C.Qt.PlainText)
        self.setAlignment(C.Qt.AlignLeft|C.Qt.AlignTop)
        policy=W.QSizePolicy(W.QSizePolicy.Preferred,W.QSizePolicy.Minimum)
        policy.setHeightForWidth(True);self.setSizePolicy(policy)
        self._height_timer=C.QTimer(self)
        self._height_timer.setSingleShot(True)
        self._height_timer.timeout.connect(self.sync_wrapped_height)

    def schedule_height(self):
        timer=getattr(self,"_height_timer",None)
        if timer is not None:timer.start(0)

    def sync_wrapped_height(self):
        if self.width()<80:return
        needed=max(0,self.heightForWidth(self.width()))
        # Called outside the geometry event stack. Height-only changes never
        # schedule another resize calculation.
        if needed and self.minimumHeight()!=needed+2:
            self.setMinimumHeight(needed+2)

    def resizeEvent(self,event):
        super().resizeEvent(event)
        if event.oldSize().width()!=event.size().width():self.schedule_height()

    def changeEvent(self,event):
        super().changeEvent(event)
        if event.type() in (C.QEvent.FontChange,C.QEvent.StyleChange):
            self.schedule_height()


class PipelineWorker(C.QThread):
    progress=C.Signal(str)
    done=C.Signal(object)
    failed=C.Signal(str)
    def __init__(self,action,args,parent=None,analysis=None,sync_reports=False):
        super().__init__(parent);self.action=action;self.args=args;self.analysis=analysis;self.sync_reports=sync_reports
        from threading import Event
        self.finish_sampling=Event()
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
                        helper=str(settings().value("xploder_path","")),packer=packer,reviewed=True,mode_controls=True,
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
                result=export_reviewed(parent,out,mode=mode,heartbeat=heartbeat,ledger=ledger,ini_overlay=True,mode_controls=True,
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
            if self.action=="passive_overlay_probe":
                from .passive_overlay_probe import prepare
                self.done.emit(prepare(*args,progress=self.progress.emit,stopped=self.isInterruptionRequested));return
            if self.action in ("native_deploy","native_capture","native_xemu"):
                from . import native_continuation as N
                try:
                    if self.action=="native_xemu":
                        from .native_xemu import run
                        from .managed_xemu import Request,run_preferred
                        if isinstance(args[3],Request):
                            args[2]=args[2] or self.tool("xemu")
                            args[4]=args[4] or self.tool("xdvdfs")
                            if Path(args[1]["source"]).suffix.casefold()==".cci":args[5]=args[5] or self.tool("xverter")
                            result=run_preferred(*args,progress=self.progress.emit,stopped=self.isInterruptionRequested,finish=self.finish_sampling.is_set)
                        else:result=run(*args,progress=self.progress.emit,stopped=self.isInterruptionRequested,finish=self.finish_sampling.is_set)
                    else:result=(N.deploy if self.action=="native_deploy" else N.capture)(*args,progress=self.progress.emit,stopped=self.isInterruptionRequested)
                except Exception as exc:result={"status":"cancelled" if self.isInterruptionRequested() else "unavailable","reason":str(exc)[:500]}
                self.done.emit(result);return
            if self.action=="deploy":
                from .xbox_deploy import deploy_current
                result=deploy_current(*args,approved=True,progress=self.progress.emit,stopped=self.isInterruptionRequested)
                result["verification_host"]=args[2]
                self.done.emit(result);return
            if self.action=="verify_launch":
                from .launch_identity import check
                self.done.emit(check(*args,progress=self.progress.emit,stopped=self.isInterruptionRequested));return
            if self.action=="qualify_companion_entry":
                from .companion_entry_qualification import prepare
                session=args[1] if isinstance(args[1],dict) else {}
                current=session.get("current") or {}
                hardware=session.get("hardware") or {}
                packer=configured("xdvdfs")
                if (hardware.get("environment")=="xemu" and
                    current.get("game_folder")=="game" and
                    not current.get("incremental") and not packer):
                    try:
                        packer=self.tool("xdvdfs")
                    except (OSError,ValueError):
                        # Full copied assets and exact entry proof remain
                        # useful if the optional ISO tool is offline.
                        self.progress.emit(
                            "Full game remains available; optional XISO tool unavailable.")
                result=prepare(
                    args[0],session,
                    helper=str(settings().value("xploder_path","")),
                    packer=packer,
                    progress=self.progress.emit,
                    stopped=self.isInterruptionRequested)
                self.done.emit(result);return
            if self.action=="prepare_bound_scope":
                if self.isInterruptionRequested():raise ValueError("Identity research cancelled")
                if len(args)==3 and args[2]:
                    from .companion_entry_scope import qualified_entry_targets
                    self.done.emit(qualified_entry_targets(*args));return
                from .companion_boot_scope import current_prepared_targets
                self.done.emit(current_prepared_targets(*args[:2]));return
            if self.action=="inspect_multi_xbe":
                from .running_xbe import inspect
                self.done.emit(inspect(*args,progress=self.progress.emit,
                                       stopped=self.isInterruptionRequested));return
            if self.action=="launch":
                self.done.emit(self.tool("xemu"));return
            if self.action=="create":
                source=Path(args[1]);ext=source.suffix.lower()
                if source.is_file() and ext in (".iso",".xiso",".cci"):
                    args[3]=args[3] or self.tool("xdvdfs")
                    if ext==".cci":args[4]=args[4] or self.tool("xverter")
                self.done.emit(P.create(*args))
            elif self.action=="independent_overlay":
                folder,session,choice,mode,packer,converter,out=args
                from .shared_diagnostics import export_reviewed
                from .patch_config import choose_name
                from .hardware_config import scoped_values
                def export(path,relative,ini_name):
                    kw=dict(mode=mode,heartbeat=True,helper=str(settings().value("xploder_path","")),reviewed=True,relative_xbe=relative,ini_name=ini_name,hardware=scoped_values(None,relative,P.digest(path),session["hardware"]),ini_overlay=True,mode_controls=True,progress=self.progress.emit,stopped=self.isInterruptionRequested)
                    if choice=="original" and session.get("diagnostic_route")=="hardware":
                        from .patch import PatchError
                        try:return export_reviewed(path,out,unified=True,**kw)
                        except (PatchError,ValueError) as exc:
                            if self.isInterruptionRequested() or out.exists():raise
                            self.progress.emit("Combined instrumentation unavailable; preserving overlay + INI fallback: "+str(exc))
                    return export_reviewed(path,out,**kw)
                if choice=="current":
                    path,meta=P.current_manifest(folder,session)
                    c=session["current"];relative=c.get("configuration_path") or "default.xbe"
                    # A separate diagnostic bundle targets the verified primary executable only.
                    if str(c.get("key","")).startswith("multi:"):
                        relative=next(r["path"] for r in meta["members"] if r["path"].casefold()=="default.xbe")
                    result=export(path,relative,(c.get("configuration") or meta.get("configuration") or {}).get("name") or "xbetune.ini")
                else:
                    source=Path(session["source"]);ext=source.suffix.lower()
                    if source.is_file() and ext in (".iso",".xiso",".cci"):
                        packer=packer or self.tool("xdvdfs")
                        if ext==".cci":converter=converter or self.tool("xverter")
                    with P.source_game(source,packer,converter) as (xbe,media):
                        P.checked_source(session,xbe)
                        result=export(Path(xbe.path),Path(xbe.path).name,choose_name(media))
                self.done.emit(result)
            elif self.action=="begin_analysis":
                source=Path(args[1]["source"]);ext=source.suffix.lower()
                if source.is_file() and ext in (".iso",".xiso",".cci"):
                    args[2]=args[2] or self.tool("xdvdfs")
                    if ext==".cci":args[3]=args[3] or self.tool("xverter")
                self.done.emit(P.begin_analysis(*args,progress=self.progress.emit,stopped=self.isInterruptionRequested))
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
                elif self.action=="baseline_overlay":
                    from .qualification import start_baseline
                    self.done.emit(start_baseline(*args,progress=self.progress.emit,stopped=self.isInterruptionRequested))
                elif self.action=="qualified_overlay":
                    from .qualification import prepare
                    self.done.emit(prepare(*args,helper=str(settings().value("xploder_path","")),progress=self.progress.emit,stopped=self.isInterruptionRequested,analysis_cache={"analysis":self.analysis}))
                elif self.action=="overlay_checkout":
                    from .overlay_status import attempt
                    self.done.emit(attempt(*args,reviewed=True,helper=str(settings().value("xploder_path","")),progress=self.progress.emit,stopped=self.isInterruptionRequested))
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
                else:
                    s,res=P.advance(*args,progress=self.progress.emit,stopped=self.isInterruptionRequested,analysis=self.analysis,sync_reports=self.sync_reports,diagnostic_helper=str(settings().value("xploder_path","")))
                    # Original-resolution diagnostics precede HD planning when requested.
                    # Later HD overlay copies remain separately qualified.
                    self.done.emit((s,res))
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
        self.folder=None;self.session=None;self.analysis=None;self.worker=None;self.advanced=None;self.hardware_debugger=None;self.companion_receiver=None;self.investigation=None;self.lock=None;self.profile=default_profile()
        raw=settings().value("auto_hardware","")
        if raw:
            try:self.profile.update(json.loads(raw))
            except (ValueError,TypeError):pass
        self.setWindowTitle("XBETune Suite — "+tr("Automatic game testing"))
        self.resize(960,820);self.setMinimumSize(630,500);self.setAcceptDrops(True)
        from .style import apply_style
        if W.QApplication.instance().property("xbetuneDark") is None:
            apply_style(W.QApplication.instance(),settings().value("dark",True,type=bool))
        shell=W.QWidget();shell.setObjectName("mainContent");self.setCentralWidget(shell)
        outer=W.QVBoxLayout(shell);outer.setContentsMargins(24,18,24,16);outer.setSpacing(12)
        from .revision import DEVELOPMENT_REVISION
        top=W.QHBoxLayout();brand=W.QLabel("XBETune Suite");brand.setObjectName("brandTitle");top.addWidget(brand)
        self.revision_badge=W.QLabel("Rev. "+str(DEVELOPMENT_REVISION));self.revision_badge.setObjectName("revisionBadge");top.addWidget(self.revision_badge);top.addStretch()
        self.settings_btn=W.QToolButton();self.settings_btn.setText(tr("Settings"));self.settings_btn.setPopupMode(W.QToolButton.InstantPopup)
        menu=W.QMenu(self.settings_btn)
        std=W.QStyle.StandardPixmap
        def icon(kind):return self.style().standardIcon(kind)
        self.settings_btn.setIcon(icon(std.SP_FileDialogDetailedView))
        self.settings_btn.setToolButtonStyle(C.Qt.ToolButtonTextBesideIcon)
        self.settings_btn.setToolTip(tr("Settings"))
        self.settings_btn.setAccessibleName(tr("Settings"))
        menu.addAction(icon(std.SP_ComputerIcon),tr("Your Xbox or emulator…"),self.configure_hardware)
        menu.addAction(tr("How to test…"),self.choose_diagnostic_route)
        menu.addAction(tr("XBETune Companion status…"),self.companion_status)
        menu.addAction(icon(std.SP_DirIcon),tr("Where test files are saved…"),self.choose_storage)
        menu.addAction(icon(std.SP_DialogOpenButton),tr("Resume saved test…"),self.pick_session)
        advanced_menu=menu.addMenu(tr("Advanced tools"))
        self.overlay_btn=advanced_menu.addAction(tr("Prepare separate overlay + INI…"),self.independent_overlay)
        self.hardware_ini_action=advanced_menu.addAction(tr("Export experimental hardware INI declarations…"),self.edit_hardware_ini)
        self.export_log_action=menu.addAction(icon(std.SP_DialogSaveButton),tr("Export session log…"),self.export_session_log)
        menu.addSeparator()
        from .xemu_firmware_ui import configure_firmware
        advanced_menu.addAction(icon(std.SP_DriveHDIcon),tr("Emulator environment…"),lambda:configure_firmware(self))
        advanced_menu.addAction(tr("Open emulator screenshots and logs…"),self.open_emulator_evidence)
        advanced_menu.addAction(icon(std.SP_FileDialogContentsView),tr("Extra tools | Xemu and ISO support"),lambda:ToolDialog(self).exec())
        advanced_menu.addAction(tr("Companion live telemetry (research)…"),self.open_companion_receiver)
        advanced_menu.addAction(icon(std.SP_MessageBoxInformation),tr("Legacy Xbox debugger…"),self.open_hardware_debugger)
        advanced_menu.addAction(icon(std.SP_FileIcon),tr("Overlay-only patcher…"),self.open_overlay_only)
        menu.addSeparator()
        from .app_updates_ui import show_updates
        menu.addAction(icon(std.SP_BrowserReload),tr("Update now"),lambda:show_updates(self,"XBETune-Debug",central=True))
        menu.addSeparator()
        advanced_menu.addAction(icon(std.SP_FileDialogDetailedView),tr("Expert mode"),self.open_advanced)
        advanced_menu.addAction(icon(std.SP_DirHomeIcon),tr("Developer report inbox"),lambda:G.QDesktopServices.openUrl(C.QUrl("https://github.com/JayYardley/XBETune/issues?q=is%3Aissue+%22%5BTest+report%5D%22")))
        sync_option=menu.addAction(icon(std.SP_DialogApplyButton),tr("Use public community test results"));sync_option.setCheckable(True);sync_option.setChecked(settings().value("auto_sync_reports",True,type=bool));sync_option.toggled.connect(lambda on:settings().setValue("auto_sync_reports",bool(on)))
        # Legacy opt-in no longer interrupts gameplay testing. Sharing is manual only.
        settings().remove("auto_report_drafts")
        appearance=menu.addMenu(tr("Appearance"));themes=G.QActionGroup(appearance);themes.setExclusive(True)
        for dark,label in ((True,"Dark"),(False,"Light")):
            action=appearance.addAction(tr(label));action.setCheckable(True);action.setChecked(W.QApplication.instance().property("xbetuneDark")==dark);themes.addAction(action)
            action.triggered.connect(lambda checked,dark=dark:self.set_theme(dark) if checked else None)
        from .localization import LANGUAGES,preference,set_preference
        languages=menu.addMenu(icon(std.SP_DialogHelpButton),tr("Language"));group=G.QActionGroup(languages);group.setExclusive(True)
        for code,label in LANGUAGES.items():
            a=languages.addAction(tr(label));a.setCheckable(True);a.setChecked(preference()==code);group.addAction(a)
            a.triggered.connect(lambda checked,code=code:(set_preference(code),W.QMessageBox.information(self,tr("Language"),tr("Restart XBETune to apply the new language. Your current session is unchanged."))) if checked else None)
        from .credits import credits_panel, about_button
        self.settings_btn.setMenu(menu);top.addWidget(self.settings_btn);top.addWidget(about_button(self));outer.addLayout(top)
        self.journey=WorkflowStrip();outer.addWidget(self.journey)
        self.game=WrappingNote();self.game.setObjectName("mutedText");outer.addWidget(self.game)
        self.scroll=W.QScrollArea();self.scroll.setObjectName("workflowScroll");self.scroll.setWidgetResizable(True);self.scroll.setFrameShape(W.QFrame.NoFrame);outer.addWidget(self.scroll,1)
        content=W.QWidget();content.setObjectName("workflowContent");self.scroll.setWidget(content)
        configure_vertical_scroller(self.scroll,content)
        content_layout=W.QVBoxLayout(content);content_layout.setContentsMargins(0,0,8,0);content_layout.setSpacing(16)
        body=W.QFrame();body.setObjectName("taskCard");body.setMaximumWidth(880)
        body.setSizePolicy(W.QSizePolicy.Expanding,W.QSizePolicy.Minimum)
        content_layout.addWidget(body)
        self.body=W.QVBoxLayout(body);self.body.setContentsMargins(24,20,24,20);self.body.setSpacing(10);self.body.setSizeConstraint(W.QLayout.SetNoConstraint)
        self.workflow_status=WrappingNote();self.workflow_status.setObjectName("workflowStatus");self.body.addWidget(self.workflow_status)
        self.step=WrappingNote();self.step.setObjectName("workflowStep");self.body.addWidget(self.step)
        self.title=WrappingNote();self.title.setObjectName("heroTitle");self.body.addWidget(self.title)
        self.description=WrappingNote();self.description.setObjectName("description");self.body.addWidget(self.description)
        self.next_step=WrappingNote();self.next_step.setObjectName("nextStep");self.body.addWidget(self.next_step)
        self.activity_box=W.QGroupBox(tr("Technical details and activity"));activity=W.QVBoxLayout(self.activity_box)
        self.activity=W.QPlainTextEdit();self.activity.setReadOnly(True);self.activity.setMinimumHeight(120);self.activity.setMaximumHeight(225);self.activity.setMaximumBlockCount(2500);activity.addWidget(self.activity)
        self.activity_box.setCheckable(True);self.activity_box.setChecked(False)
        self.activity.hide();self.activity_box.toggled.connect(self.activity.setVisible)
        from .online_safety import WARNING
        self.online_warning=WrappingNote(tr("Offline test only. Keep the original for online play."));self.online_warning.setToolTip(tr(WARNING));self.online_warning.setObjectName("onlineSafetyWarning");self.body.addWidget(self.online_warning)
        self.cpu_note=W.QLabel();self.cpu_note.setObjectName("cpuCompatibilityNote");self.cpu_note.setWordWrap(True);self.cpu_note.setTextFormat(C.Qt.PlainText);self.body.addWidget(self.cpu_note)
        self.busy_bar=W.QProgressBar();self.busy_bar.setRange(0,0);self.busy_bar.setTextVisible(False);self.busy_bar.setAccessibleName(tr("Working"));self.body.addWidget(self.busy_bar)
        self.output=WrappingNote();self.output.setTextInteractionFlags(C.Qt.TextSelectableByMouse);self.body.addWidget(self.output)
        self.action_host=W.QWidget(body);self.action_host.setObjectName("automaticActionHost");self.actions=W.QVBoxLayout(self.action_host);self.actions.setContentsMargins(0,0,0,0);self.actions.setSpacing(9);self.body.addWidget(self.action_host)
        self.body.addWidget(self.activity_box)
        self.companion_card=W.QFrame();self.companion_card.setObjectName("companionCard");self.companion_card.setMaximumWidth(880)
        companion_layout=W.QVBoxLayout(self.companion_card);companion_layout.setContentsMargins(18,14,18,14);companion_layout.setSpacing(6)
        companion_head=W.QHBoxLayout();companion_title=W.QLabel("XBETune Companion");companion_title.setObjectName("heading");companion_head.addWidget(companion_title);companion_head.addStretch()
        help_button=W.QToolButton();help_button.setText(tr("Help"))
        help_button.setAccessibleName(tr("About testing"))
        help_button.setToolTip(tr("About testing"))
        help_button.clicked.connect(self.companion_status)
        companion_head.addWidget(help_button);companion_layout.addLayout(companion_head)
        self.companion_note=WrappingNote(tr("Manual Xbox testing is available. Automatic Companion pairing and live game collection are not connected to this workflow yet. Research reception is under Settings → Advanced tools."));self.companion_note.setObjectName("mutedText");companion_layout.addWidget(self.companion_note)
        content_layout.addWidget(self.companion_card)
        self.credits=credits_panel(content,compact=True);self.credits.setMaximumWidth(880);content_layout.addWidget(self.credits);content_layout.addStretch()
        self.retry_btn=ActionButton(tr("Retry preparing complete game"));self.retry_btn.setObjectName("primaryButton");self.retry_btn.clicked.connect(self.retry_media);outer.addWidget(self.retry_btn)
        footer=W.QHBoxLayout();self.status=WrappingNote();self.status.setObjectName("sessionStatus");self.status.setSizePolicy(W.QSizePolicy.Ignored,W.QSizePolicy.Preferred);footer.addWidget(self.status,1)
        self.session_menu=W.QToolButton();self.session_menu.setText(tr("Options"))
        self.session_menu.setAccessibleName(tr("Session options"))
        self.session_menu.setToolTip(tr("Session options"))
        self.session_menu.setPopupMode(W.QToolButton.InstantPopup)
        session_actions=W.QMenu(self.session_menu)
        self.new_btn=session_actions.addAction(tr("Start another game…"),self.new_game)
        self.share_btn=session_actions.addAction(tr("Share results (optional)…"),self.share)
        self.log_btn=session_actions.addAction(tr("Export session log…"),self.export_session_log)
        self.session_menu.setMenu(session_actions);footer.addWidget(self.session_menu);outer.addLayout(footer)
        self.render()
        if resume:
            last=str(settings().value("auto_last_session",""))
            if last:
                try:self.resume_session(Path(last))
                except Exception as e:self.status.setText(tr("Could not resume saved test: ")+str(e))
    def busy(self):return self.worker is not None or self.investigation is not None
    def set_theme(self,dark):
        from .style import apply_style
        settings().setValue("dark",bool(dark));apply_style(W.QApplication.instance(),dark)
    def resizeEvent(self,event):
        super().resizeEvent(event)
        if hasattr(self,"revision_badge"):self.revision_badge.setVisible(self.width()>=760)
        if hasattr(self,"settings_btn"):
            # At narrow widths preserve Settings and its menu but replace the
            # wide translated label with an accessible icon.
            self.settings_btn.setToolButtonStyle(
                C.Qt.ToolButtonIconOnly if self.width()<760
                else C.Qt.ToolButtonTextBesideIcon)
    def companion_status(self):
        self.show_text_details("Testing with XBETune Companion",tr(
            "Suite prepares and compares patches on your PC. Companion provides supported diagnostics on your Xbox.\n\n"
            "Automatic pairing and live game collection are not yet supported here. Settings → Advanced tools → Companion live telemetry opens an explicitly approved XBC1 receiver for prepared authored experiments only. HMAC is not encryption or verified running-game identity. FTP, an overlay and legacy debugging remain independent.\n\n"
            "You can test now: copy the prepared files to your Xbox, launch the indicated game and record what you observed here. You can also choose optional xemu testing in Settings.\n\n"
            "Your reports stay with the exact test and settings that produced them. Untested checks remain unknown."
        ))
    def update_overview(self):
        from .workflow_view import workflow_overview
        presented=self.session
        if presented and not P.profile_ready(presented.get("hardware")):
            presented={**presented,"hardware_confirmed":False}
        view=workflow_overview(presented)
        self.journey.set_stage(view["stage"])
        from .console_services import snapshot as console_snapshot
        self.companion_note.setText(tr(console_snapshot(self.session)["detail"]))
        self.companion_note.schedule_height()
        self.workflow_status.setText(view["status"]);self.workflow_status.setProperty("tone",view["tone"])
        self.workflow_status.style().unpolish(self.workflow_status);self.workflow_status.style().polish(self.workflow_status)
        self.next_step.setText(tr("Next: ")+view["next_step"]);self.next_step.setToolTip(view["detail"])
        test_ready=view["stage"]==2
        self.workflow_status.setVisible(not test_ready)
        self.next_step.setVisible(self.session is not None and not test_ready)
        # The old stage numbers varied with optional overlays. The common strip
        # now owns navigation; retain the detailed phase as supplementary context.
        self.step.hide();self.title.setToolTip(self.step.text())
        self.game.setVisible(self.session is not None)
        self.session_menu.setVisible(self.session is not None)
        for note in (self.title,self.description,self.workflow_status,self.next_step,self.status,self.game):note.schedule_height()
    def finish_later(self):
        if self.busy() or not self.session or not self.folder:return
        try:
            P.save(self.folder,self.session)
            settings().setValue("auto_last_session",str(self.folder))
            self.status.setText(tr("Saved for later. Close this window when ready; the same test will resume next time."))
            self.next_step.setText(tr("Your test is saved. Return when you have time to try it; no result has been recorded."))
            self.next_step.show()
            self.status.schedule_height();self.next_step.schedule_height()
        except Exception as exc:self.error(str(exc))
    def clear_actions(self):
        self._center_actions=False
        self._primary_assigned=False
        # Remove the whole previous page synchronously. deleteLater alone
        # leaves visible orphan widgets until the outer event loop resumes.
        old=self.action_host
        index=self.body.indexOf(old)
        old.hide();old.setEnabled(False);self.body.removeWidget(old)
        old.setParent(None);old.deleteLater()
        self.action_host=W.QWidget(self.body.parentWidget());self.action_host.setObjectName("automaticActionHost")
        self.actions=W.QVBoxLayout(self.action_host);self.actions.setContentsMargins(0,0,0,0);self.actions.setSpacing(9)
        self.body.insertWidget(index,self.action_host)
    def button(self,text,callback,primary=False,*,result=None):
        b=ActionButton(tr(text));b.setMinimumHeight(43)
        if primary and not self._primary_assigned:
            b.setObjectName("primaryButton");self._primary_assigned=True
        if result is not None:
            b.setProperty("result","success" if result else "problem")
            b.setObjectName("reportedWorkingButton" if result else "reportedProblemButton")
            b.setIcon(self.style().standardIcon(W.QStyle.SP_DialogApplyButton if result else W.QStyle.SP_DialogCancelButton))
        b.clicked.connect(callback);b.setMaximumWidth(420)
        if self._center_actions:b.setMinimumWidth(240)
        self.actions.addWidget(b,0,C.Qt.AlignHCenter if self._center_actions else C.Qt.AlignLeft);return b
    def lock_folder(self,folder):
        lock=C.QLockFile(str(Path(folder)/"session.lock"))
        if not lock.tryLock(0):raise P.PipelineError("This test session is open in another XBETune Suite window.")
        if self.lock:self.lock.unlock()
        self.lock=lock
    def resume_session(self,folder):
        if self.busy():return
        s=P.load(folder)
        if s["phase"]=="test":P.current_manifest(folder,s)
        self.lock_folder(folder);self.folder=Path(folder);self.session=s;self.analysis=None
        from .qualification import promote_pending
        promote_pending(folder,s)
        if P.can_resume_development(s):P.resume_development(folder,s)
        from .native_continuation import resume_fixed_validation
        if resume_fixed_validation(s):P.save(folder,s)
        settings().setValue("auto_last_session",str(self.folder));self.render()
        if s["phase"]=="baseline" and s.get("prerequisites_started") and s.get("hardware_confirmed") and P.profile_ready(s.get("hardware")):C.QTimer.singleShot(0,self.begin_analysis)
        elif s["phase"]=="prepare" and s.get("hardware_confirmed") and P.profile_ready(s.get("hardware")):C.QTimer.singleShot(0,self.advance)
        else:
            from .qualification import waiting
            if waiting(s):C.QTimer.singleShot(0,self.continue_qualification)
            else:
                from .qualification import baseline_needed
                if baseline_needed(s) and not s.get("executable_scope",{}).get("multi_executable"):C.QTimer.singleShot(0,self.start_baseline_overlay)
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
        key=(self.session or {}).get("phase"),((self.session or {}).get("current") or {}).get("directory")
        changed=key!=getattr(self,"_page_key",None);self._page_key=key
        self._render_page()
        self.update_overview()
        self.refresh_activity(snapshot=True)
        if changed:
            self.scroll.verticalScrollBar().setValue(0)
            primary=self.action_host.findChild(W.QPushButton,"primaryButton")
            if primary:primary.setFocus(C.Qt.OtherFocusReason)

    def _render_page(self):
        self.clear_actions();self.busy_bar.hide();self.output.hide();self.retry_btn.hide();self.credits.setVisible(self.session is None)
        self.online_warning.setVisible(bool(self.session and self.session.get("phase") in ("prepare","test","complete","blocked","exhausted")))
        from .cpu_compat import plan,status_text
        hw=self.session["hardware"] if self.session else self.profile
        self.cpu_note.setText(tr(status_text(hw)));self.cpu_note.setVisible(bool(self.session and plan(hw)["timing_correction_recommended"]))
        self.overlay_btn.setEnabled(bool(self.session and not self.busy()));self.hardware_ini_action.setEnabled(bool(self.session and self.session.get("phase")=="test" and ((self.session.get("current") or {}).get("configuration") or {}).get("runtime_contract")==2 and not self.busy()));self.settings_btn.setEnabled(not self.busy());self.new_btn.setVisible(self.session is not None);self.new_btn.setEnabled(not self.busy())
        self.share_btn.setVisible(bool(self.session and self.session["reports"]));self.share_btn.setEnabled(not self.busy())
        self.log_btn.setVisible(self.session is not None);self.log_btn.setEnabled(not self.busy())
        self.export_log_action.setEnabled(self.session is not None and not self.busy())
        self.game.setText(self.session["title"] if self.session else "")
        self.status.setText(tr("Your original files stay unchanged.") if not self.session else tr("Results saved locally: ")+str(len(self.session.get("reports",[]))))
        if not self.session:
            self.step.setText(tr("1 · Open game"));self.title.setText(tr("Start with your original game"))
            self.description.setText(tr("Choose a game. XBETune checks its files, prepares supported changes and guides you through testing."))
            self.button("Choose game folder…",self.pick_folder,True);self.button("Choose a disc image or XBE…",self.pick_file)
            hint=WrappingNote(tr("A complete game folder or disc image gives the best starting point. You can also drop it into this window."));hint.setObjectName("mutedText");self.actions.addWidget(hint)
            return
        s=self.session
        if not s.get("hardware_confirmed") or not P.profile_ready(s.get("hardware")):
            self.step.setText(tr("Target Xbox"));self.title.setText(tr("Confirm your testing hardware"));self.description.setText(tr("Older sessions must be confirmed before continuing. Start a new session if your testing hardware has changed."));self.button("Confirm target Xbox…",self.confirm_session,True);self.button("Start another game",self.new_game);return
        phase=s["phase"];attempt=1+sum(h["key"]!="baseline" for h in s["history"])
        # Hardware declarations and executable inventory are secondary actions.
        scope=s.get("executable_scope") or {}
        coverage=s.get("multi_summary")
        if phase=="baseline":
            self.step.setText(tr("Stage 1 · Configuration"))
            self.title.setText(tr("Ready to check your game"))
            self.description.setText(tr("We'll check the game files and look for supported changes. Memory and performance come before higher-resolution tests."))
            self.button("Check my game",self.begin_analysis,True)
            self.preparation_options()
            self.status.setText(tr("Your original game will not be changed."))
            return
        if phase=="test" and str(s["current"].get("key","")).startswith("multi:"):
            c=s["current"];p=Path(self.folder)/c["directory"];output=p/(c.get("disc") or ("changes" if c.get("incremental") else "game"))
            self.title.setText(tr("Your game test is ready"));self.description.setText(tr(c["media_note"])+"\n"+tr("Missing references were skipped. Only eligible patches were applied."))
            self.step.setText(tr("Game test")+" · "+tr("Attempt")+" "+str(attempt))
            self.output.setText(tr("Local test prepared."))
            self.transfer_controls(bool(c.get("incremental") and s["hardware"].get("environment")=="original_xbox"),bool(c.get("disc")))
            self.result_controls();self.more_test_actions(multi=True,output=output);self.overlay_status_panel();self.patch_visual()
            return
        if phase in ("complete","exhausted","blocked") and coverage:
            self.title.setText(tr("Game test results"));self.description.setText(s.get("message",""))
            result=s.get("multi_result")
            if result:self.button("Open test and report",lambda:G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(Path(self.folder)/result["directory"]))),True)
            if s.get("multi_isolation_history"):self.button("Open individual test results",lambda:G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(self.folder))))
            self.button("Open another game",self.new_game);return
        if phase=="prepare":
            from .qualification import requested
            from . import memory_preparation as M
            overlay_next=requested(s) and not s.get("baseline_overlay_result") and not scope.get("multi_executable")
            from .native_continuation import pending
            if s.get("diagnostic_route")=="hardware" and not s.get("hardware_diagnostic_reviewed"):
                self.hardware_diagnostic_page(bool(pending(self.folder,s)));return
            if pending(self.folder,s):
                self.step.setText(tr("Original-resolution memory and graphics test"))
                state=s.get("native_continuation") or {}
                paused=state.get("emulator_paused")
                self.title.setText(tr("Diagnostics paused — results retained" if paused else "Collecting original-resolution diagnostics"))
                self.description.setText(tr("Collect available memory and graphics measurements at the original resolution. You can use xemu or test on your Xbox; missing measurements remain unknown."))
                self._center_actions=True
                self.diagnostic_results_panel()
                self.section_heading("Automatic xemu diagnostics")
                _,reason=self.native_emulator_inputs()
                previous=(s.get("native_continuation") or {}).get("emulator_result") or {}
                note=WrappingNote(tr(reason) if reason else tr("XBETune prepares any missing tools and the selected firmware automatically, then runs silently."))
                if previous.get("status") in ("unavailable","inconclusive","cancelled"):
                    note.setText(note.text()+"\n"+tr("Previous attempt: ")+str(previous.get("reason") or previous["status"]))
                trials=(s.get("native_continuation") or {}).get("emulator_trials",[])
                if trials:note.setText(note.text()+"\n"+str(len(trials))+" "+tr("diagnostic attempts recorded. Remaining available probes run automatically."))
                note.setMaximumWidth(560);self.actions.addWidget(note,0,C.Qt.AlignHCenter);note.schedule_height()
                self.button("Retry remaining diagnostic" if paused else "Run diagnostic in xemu",self.configure_and_run_native,not paused)
                if paused:self.button("Continue using collected results",self.skip_native_continuation,True)
                self.button("Play the game myself in xemu",self.manual_diagnostic)
                self.button("Use my Xbox instead (XBE + INI)",self.hardware_diagnostic)
                self.button("Use custom emulator firmware…",self.use_custom_emulator)
                line=W.QFrame();line.setFrameShape(W.QFrame.HLine);line.setFixedWidth(260);self.actions.addWidget(line,0,C.Qt.AlignHCenter)
                from .native_continuation import physical_supported
                if physical_supported(s):
                    self.section_heading("Physical Xbox fallback")
                    self.section_heading("Step 1: Send files for testing")
                    self.button("Auto-transfer patch",self.deploy_native_continuation)
                    label=W.QLabel(tr("or"));label.setAlignment(C.Qt.AlignCenter);self.actions.addWidget(label,0,C.Qt.AlignHCenter)
                    self.button("Manually transfer patch",self.open_native_continuation)
                    self.section_heading("Step 2: Report findings")
                    self.button("Something didn’t work",self.failed_native_continuation,result=False)
                    self.button("Game works — collect results",self.read_native_continuation,result=True)
                if not paused:self.button("Continue with available measurements",self.skip_native_continuation)
                return
            if M.awaiting(s):
                self.diagnostic_results_panel()
                self.step.setText(tr("Stage 3 · Memory recovery" if requested(s) else "Stage 2 · Memory recovery"))
                self.title.setText(tr("Recover memory and prepare performance before 720p"))
                self.description.setText(tr("XBETune found a supported heap observation candidate. Measure how much of that heap the game actually uses at original resolution, then test a bounded reduction before adding 720p. No HD changes yet."))
                self.button("Measure and recover memory…",self.recover_memory,True)
                self.button("Continue without heap changes",self.skip_memory_preparation)
                return
            self.diagnostic_results_panel()
            memory_next=M.due(s)
            self.step.setText(tr("Stage 2 · Overlay preparation" if overlay_next else ("Stage 3 · Memory analysis" if requested(s) else "Stage 2 · Memory analysis") if memory_next else "Stage 4 · 720p patch development" if requested(s) else "Stage 3 · 720p patch development"));self.title.setText(tr("Preparing the next test"))
            self.description.setText(tr("First, XBETune installs the diagnostic overlay at the original resolution. Memory preparation and 720p development follow." if overlay_next else "Checking heaps and graphics memory before making resolution changes." if memory_next else "XBETune now develops the 720p patch automatically. Each candidate is tested separately; actual output and gameplay must be confirmed."))
            m=s.get("memory_preparation") or {}
            if m:self.description.setText(self.description.text()+"\n"+str(m.get("note","")))
            self.preparation_options();self.button("Continue automatic preparation",self.advance,True)
        elif phase=="test":
            c=s["current"];q=s.get("qualification_return") or {}
            from .qualification import requested
            original_overlay=q.get("scope")=="original"
            self.step.setText(tr("Stage 2 · Overlay at original resolution" if original_overlay else "Stage 4 · 720p patch testing" if requested(s) else "Stage 3 · 720p patch testing")+"  ·  "+tr("Attempt")+" "+str(attempt));self.title.setText(tr("Your test is ready"))
            p=Path(self.folder)/c["directory"];self.output.show()
            output=p/(c.get("disc") or ("changes" if c.get("incremental") else c.get("game_folder")) or "default.xbe")
            self.output.setText(tr("Local test prepared. Xbox transfer not yet recorded.") if s["hardware"].get("environment")=="original_xbox" else tr("Local test prepared."))
            self.description.setText(tr("Try this copy on the same setup as the original. Play a familiar level, then record only what you tried."))
            from .qualification import waiting
            if waiting(s):
                original=s.get("qualification_return",{}).get("scope")=="original"
                self.output.hide();self.title.setText(tr("Preparing original-resolution overlay") if original else tr("Clean patch passed"))
                self.description.setText(tr("This stage installs the overlay only. It intentionally retains the original resolution; 720p comes after this test. Your original game and any prepared HD test are preserved.") if original else tr("Adding diagnostics to the separately tested HD patch. Your working patch is preserved."))
                self.button("Continue diagnostic preparation",self.continue_qualification,True)
                self.button("Skip overlay qualification",self.skip_qualification)
                return
            if c.get("media_pending"):
                self.title.setText(tr("Finishing test preparation"));self.description.setText(tr("The game copy is not ready. Your original game and current patch are preserved. Retry preparation after correcting the problem."))
                self.output.hide();self.retry_btn.setEnabled(not self.busy());self.retry_btn.show()
                self.button("View preparation details…",lambda:self.preparation_details(c["media_note"]))
                self.status.setText(tr("No result can be recorded until the complete test is ready."))
                if s.get("overlay_parent"):self.button("Return to no-overlay test",self.restore_no_overlay)
                return
            can_transfer=(c.get("incremental") or c.get("game_folder")=="game") and s["hardware"].get("environment")=="original_xbox"
            self.transfer_controls(can_transfer,bool(c.get("disc")))
            if can_transfer and c.get("deployment") and c["deployment"].get("patched_sha256")==c["sha256"]:
                self.output.setText(tr("Transferred and read back from Xbox: ")+c["deployment"].get("launch_filename","default.xbe"))
            if c["key"].startswith(("overlay-storage:","overlay-hook:")):
                storage=c["key"].startswith("overlay-storage:")
                self.title.setText(tr("Diagnostic storage compatibility test" if storage else "Diagnostic presentation hook test"))
                self.description.setText(tr("Isolating a failed overlay. No overlay is expected in this test. Report normal gameplay. 720p development continues after diagnosis." if original_overlay else "Isolating a failed overlay. No overlay is expected in this test. Report whether the game starts and plays normally."))
                self.result_controls(boot_only=True);self.more_test_actions(output=output);self.patch_visual();return
            if c["key"].startswith("storage:"):
                self.title.setText(tr("Storage-only compatibility test"))
                self.description.setText(tr("This copy tests extra executable storage only. Expect the same resolution and speed; compare menus, videos, gameplay and transitions with the original."))
                self.result_controls(boot_only=True)
                self.more_test_actions(output=output);self.overlay_status_panel();self.patch_visual()
                self.status.setText(tr("Storage-only control; not an HD patch."));return
            if c["key"].startswith("overlay:"):
                self.title.setText(tr("Test the overlay — original resolution" if original_overlay else "Test the overlay on the HD patch"))
                self.description.setText(tr("This copy tests the overlay at the original resolution. Play the game and check whether the overlay appears. Memory and 720p tests follow." if original_overlay else "This copy adds an overlay to the HD test. Check gameplay, picture and overlay visibility, then record what happened."))
                self.result_controls(boot_only=original_overlay,success=self.choose_overlay_success)
                self.more_test_actions(output=output);self.overlay_status_panel();self.patch_visual()
                return
            if c["key"].startswith("memory-opt:"):
                self.diagnostic_results_panel()
                self.step.setText(tr("Memory and performance preparation — original resolution"))
                self.title.setText(tr("Test the memory-saving changes"))
                self.description.setText(tr("This copy tests memory-related changes at the original resolution, without an overlay. Check menus, videos, gameplay and transitions. RAM savings and speed still need measurement."))
                self.result_controls(boot_only=True);self.more_test_actions(output=output);self.patch_visual();return
            if c["key"].startswith(("hd:","plan:")):
                self.description.setText(tr("This copy tests resolution changes without an overlay. Compare the picture and gameplay with the original, then record only what you tried."))
                from .qualification import baseline_needed
                if baseline_needed(s):self.button("Prepare overlay on original game first",self.start_baseline_overlay,True)
                # Full overlay and memory history remains in the session activity
                # and recorded patch details, rather than repeating above actions.
            self.result_controls();self.more_test_actions(output=output);self.overlay_status_panel();self.patch_visual()
        else:
            self.step.setText(tr("5 · Result"));self.title.setText(tr("Your results are saved") if phase=="complete" else tr("Let's review the next step"))
            self.description.setText(s.get("message",""))
            self.diagnostic_results_panel()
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
            self.button("Open another game",self.new_game)
        diagnosis=s.get("last_diagnosis")
        if isinstance(diagnosis,dict) and diagnosis.get("code") not in ("no_failure_evidence","baseline_unknown",None) and phase in ("test","blocked","exhausted"):
            self.description.setText(self.description.text()+"\n\n"+tr("Previous test observation: ")+str(diagnosis.get("observation",""))+"\n"+str(diagnosis.get("next_action","")))
        self.status.setText(tr("Results saved locally: ")+str(len(s.get("reports",[])))+" · "+tr("Original game unchanged."))
    def toggle_scaled_fallback(self):
        if self.busy() or not self.session:return
        s=self.session;enabled=s.get("allow_scaled_output") is not True
        if enabled and W.QMessageBox.question(self,tr("Optional scaled output"),tr("Native, hybrid and enhanced internal paths are still preferred. Permit lower-detail scale-factor experiments and unchanged-SD upscaling only as a last resort? This does not guarantee new scene detail."))!=W.QMessageBox.Yes:return
        try:
            P.set_scaled_fallback(self.folder,s,enabled);self.render()
            if s["phase"]=="prepare":C.QTimer.singleShot(0,self.advance)
        except Exception as exc:self.error(str(exc))
    def begin_investigation(self,dialog,callback):
        # Modeless window: keep painting, scrolling and the independent debugger
        # available, but do not allow another operation to mutate this session.
        self.investigation=dialog
        self.settings_btn.setEnabled(False);self.new_btn.setEnabled(False);self.share_btn.setEnabled(False);self.log_btn.setEnabled(False);self.retry_btn.setEnabled(False)
        for i in range(self.actions.count()):
            w=self.actions.itemAt(i).widget()
            if w:w.setEnabled(False)
        self.button("Open runtime debugger",self.open_hardware_debugger)
        self.button("Return to investigation",lambda:(dialog.showNormal(),dialog.raise_(),dialog.activateWindow()))
        self.status.setText(tr("Investigation open — session changes paused; debugger available."))
        def finished(result):
            self.investigation=None
            self.render()
            try:callback(dialog,result)
            except Exception as exc:self.error(str(exc))
            finally:dialog.deleteLater()
        dialog.finished.connect(finished)
        dialog.setWindowModality(C.Qt.NonModal);dialog.show();dialog.raise_()
    def diagnostic_retest(self):
        if self.busy() or not self.session:return
        from .diagnostic_retest_ui import RetestDialog
        d=RetestDialog(self.folder,copy.deepcopy(self.session),self.report_dir,configured("xdvdfs"),configured("xverter"),self)
        self.begin_investigation(d,self.diagnostic_retest_finished)
    def diagnostic_retest_finished(self,d,result):
        from .failure_diagnosis import classify
        if result and d.result_data:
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
        c=self.session["current"]
        linked=str(c.get("key","")).startswith("multi:")
        d=DeployDialog(self,incremental=bool(c.get("incremental")),linked=linked)
        if not d.exec() or not d.values:return
        args=(self.folder,copy.deepcopy(self.session),*d.values)
        d.values=None
        self.start_worker("deploy",args,self.deployed_xbox)

    def deployed_xbox(self,result):
        c=self.session["current"]
        if result["patched_sha256"]!=c["sha256"]:raise P.PipelineError("Deployment does not match current test")
        c["deployment"]=result;P.save(self.folder,self.session);self.render()
        self.status.setText("All "+str(result["files_verified"])+" test files verified. Launch "+result.get("launch_filename","default.xbe")+" using the Xbox dashboard file manager."+(("\nBackup: "+result["backup_remote"]+" · PC: "+result["backup_local"]) if result.get("replacement") else ""))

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

    def open_native_continuation(self):
        from .native_continuation import manual_payload
        try:
            path,name=manual_payload(self.folder,self.session)
            W.QMessageBox.information(self,tr("Manually transfer patch"),tr("Close the game, back up the original, copy the supplied files into the matching game folder, and launch ")+name+("." if self.session.get("hardware_overlay_bundle") else tr(". No overlay will appear.")))
            G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(path)))
        except Exception as exc:self.error(str(exc))

    def deploy_native_continuation(self):
        if self.busy():return
        from .xbox_deploy_ui import DeployDialog
        d=DeployDialog(self,incremental=True)
        if not d.exec() or not d.values:return
        host,user,password,path,*_=d.values;d.values=None
        self._native_connection=(self.session["id"],host)
        self.start_worker("native_deploy",(self.folder,copy.deepcopy(self.session),host,user,password,path),self.native_deployed)

    def native_deployed(self,result):
        self.render()
        self.status.setText(tr("Transfer verified. Launch the game and play a familiar level.") if result.get("files_verified") else str(result.get("reason","Transfer not verified")))

    def read_native_continuation(self):
        if self.busy():return
        connection=getattr(self,"_native_connection",None)
        host=connection[1] if connection and connection[0]==self.session["id"] else str(settings().value("deploy_host",""))
        if not host:
            host,ok=W.QInputDialog.getText(self,tr("Connect to your Xbox"),tr("Enter your Xbox IP address:"))
            if not ok:return
        self._native_connection=(self.session["id"],host)
        self.start_worker("native_capture",(self.folder,copy.deepcopy(self.session),host),self.native_continuation_result)

    def native_continuation_result(self,result):
        if self.busy() or not self.session:return
        from .native_continuation import record
        if record(self.folder,self.session,result):
            self.render();C.QTimer.singleShot(0,self.advance)
        else:
            from .session_log import append
            append(self.folder,"native_capture_unavailable",reason=result.get("reason","No useful verified measurements yet"))
            self.render();self.status.setText(tr("Could not collect measurements. Keep the game running, check the connection and retry."))

    def failed_native_continuation(self):
        from .session_log import append
        append(self.folder,"native_diagnostic_game_failed")
        self.skip_native_continuation()

    def skip_native_continuation(self):
        if self.busy():return
        from .native_continuation import skip
        skip(self.folder,self.session);self.render();C.QTimer.singleShot(0,self.advance)

    def choose_diagnostic_route(self):
        if self.busy():return
        options=[("Automatic xemu exploration","xemu"),("Play in xemu myself","xemu_manual"),("Physical Xbox only — XBE + INI","hardware")]
        current=(self.session or {}).get("diagnostic_route",str(settings().value("diagnostic_route","xemu")))
        label,ok=W.QInputDialog.getItem(self,tr("Diagnostic testing method"),tr("Choose how to collect original-resolution measurements. All final patches target the physical Xbox."),[tr(a) for a,_ in options],next((i for i,(_,v) in enumerate(options) if v==current),0),False)
        if not ok:return
        route=next(v for a,v in options if tr(a)==label)
        settings().setValue("diagnostic_route",route)
        if self.session:
            self.session["diagnostic_route"]=route;P.save(self.folder,self.session);self.render()
            if route!="hardware" and self.session["phase"]=="prepare":C.QTimer.singleShot(0,self.advance)
    def manual_diagnostic(self):
        if self.busy():return
        self.session["diagnostic_route"]="xemu_manual";P.save(self.folder,self.session);self.configure_and_run_native()
    def hardware_diagnostic(self):
        if self.busy():return
        self.session["diagnostic_route"]="hardware";P.save(self.folder,self.session);self.render()
    def hardware_diagnostic_page(self,has_probe):
        self.step.setText(tr("Original-resolution hardware diagnostics"))
        self.title.setText(tr("Play on your Xbox — no emulator needed"))
        self.description.setText(tr("Prepare a diagnostic XBE and INI, back up the original, and copy the files to the game's folder by FTP or drag and drop. Explore menus, load a save, play a busy area, pause, use effects, and change levels. Keep the game running for debugger capture if available."))
        self._center_actions=True
        self.diagnostic_results_panel()
        self.button("Prepare diagnostic overlay + INI…",self.independent_overlay,True)
        from .native_continuation import physical_supported
        bundle=self.session.get("hardware_overlay_bundle") or {}
        if bundle:
            self.button("FTP diagnostic XBE + INI",self.deploy_native_continuation)
            self.button("Open files to copy to Xbox",self.open_native_continuation)
            if bundle.get("unified") and physical_supported(self.session):self.button("Read combined Xbox measurements",self.read_native_continuation)
        elif physical_supported(self.session):
            if has_probe:
                self.button("FTP combined diagnostic XBE",self.deploy_native_continuation)
                self.button("Open diagnostic XBE for manual copy",self.open_native_continuation)
                self.button("Read Xbox measurements",self.read_native_continuation)
            elif not self.session.get("headless_diagnostic_attempted"):self.button("Prepare combined debugger diagnostic",self.prepare_hardware_probe)
        self.button("Report gameplay and continue",self.report_hardware_diagnostic)
        self.button("Change diagnostic method…",self.choose_diagnostic_route)
    def prepare_hardware_probe(self):
        self.session["hardware_probe_requested"]=True;P.save(self.folder,self.session);self.advance()
    def report_hardware_diagnostic(self):
        if self.busy() or not self.session:return
        choices=["Played successfully with overlay","Game ran but overlay missing","Game failed during testing","I haven't finished testing yet"]
        value,ok=W.QInputDialog.getItem(self,tr("Physical Xbox observation"),tr("What happened during the diagnostic game test?"),[tr(v) for v in choices],0,False)
        if not ok:return
        selected=choices[[tr(v) for v in choices].index(value)]
        if selected=="I haven't finished testing yet":
            self.finish_later();return
        from .session_log import append
        self.session["hardware_diagnostic_reviewed"]=True
        self.session["hardware_manual_observation"]={"outcome":selected,"user_reported":True,"measured_reclaimed_bytes":None,"runtime_verified":False}
        append(self.folder,"hardware_manual_diagnostic",result=self.session["hardware_manual_observation"])
        from .native_continuation import skip
        skip(self.folder,self.session);self.render();C.QTimer.singleShot(0,self.advance)

    def native_emulator_inputs(self):
        from .native_xemu import readiness
        from .xemu_firmware_ui import custom_firmware,firmware_mode
        connection=getattr(self,"_native_media",None)
        source=connection[1] if connection and connection[0]==self.session["id"] else self.session["source"]
        exe,packer,converter=(configured(k) for k in ("xemu","xdvdfs","xverter"))
        if firmware_mode()=="automatic":
            from .native_xemu import needs_full_game
            from .managed_xemu import Request
            if needs_full_game(source):return None,"Select the complete game folder or disc image; a standalone XBE is insufficient."
            if not Path(source).exists():return None,"Original game folder or image unavailable."
            if not TM.supported() and (not exe or not packer or (Path(source).suffix.casefold()==".cci" and not converter)):
                return None,"Install xemu and image tools for this platform in Settings → Extra tools."
            return (source,exe,Request(custom_firmware()),packer,converter),""
        return readiness(source,exe,custom_firmware(),packer,converter)

    def launch_native_emulator(self):
        if self.busy() or not self.session:return False
        from .native_continuation import pending
        if self.session.get("diagnostic_route")=="hardware":return False
        if not pending(self.folder,self.session,automatic=not (self.session.get("native_continuation") or {}).get("manual_retry")):return False
        inputs,reason=self.native_emulator_inputs()
        if reason:
            from .session_log import append
            state=self.session.setdefault("native_continuation",{})
            if state.get("emulator_readiness_reason")!=reason:
                state["emulator_readiness_reason"]=reason;append(self.folder,"native_emulator_blocked",reason=reason);P.save(self.folder,self.session)
            self.status.setText(tr(reason));return False
        source,exe,firmware,packer,converter=inputs
        session=copy.deepcopy(self.session);session["source"]=source
        self.start_worker("native_xemu",(self.folder,session,exe,firmware,packer,converter),self.native_emulated)
        return True

    def use_custom_emulator(self):
        if self.busy():return
        from .xemu_firmware_ui import configure_custom_firmware
        if configure_custom_firmware(self):self.configure_and_run_native()

    def configure_and_run_native(self):
        if self.busy() or not self.session:return
        inputs,reason=self.native_emulator_inputs()
        if reason:
            from .native_xemu import needs_full_game
            connection=getattr(self,"_native_media",None)
            source=connection[1] if connection and connection[0]==self.session["id"] else self.session["source"]
            if needs_full_game(source):
                W.QMessageBox.information(self,tr("Select complete game"),tr("Xemu needs the complete game. Select the extracted folder containing the original default.xbe. XBETune will verify the original executable checksum before packing; the current session is kept."))
                path=W.QFileDialog.getExistingDirectory(self,tr("Select matching extracted game folder"))
                if not path:return
                self._native_media=(self.session["id"],path)
            source=getattr(self,"_native_media",(None,self.session["source"]))[1] if getattr(self,"_native_media",(None,None))[0]==self.session["id"] else self.session["source"]
            from .xemu_firmware_ui import firmware_mode
            if firmware_mode()=="automatic" and TM.supported():
                state=self.session.setdefault("native_continuation",{});state.pop("emulator_paused",None);state["manual_retry"]=True;P.save(self.folder,self.session)
                if not self.launch_native_emulator():self.render()
                return
            if not configured("xemu") or not configured("xdvdfs") or (Path(source).suffix.casefold()==".cci" and not configured("xverter")):
                ToolDialog(self).exec()
                if not configured("xemu") or not configured("xdvdfs"):self.render();return
            from .xemu_firmware_ui import require_firmware
            if require_firmware(self) is None:self.render();return
        if self.session.get("diagnostic_route")=="hardware":self.session["diagnostic_route"]="xemu"
        state=self.session.setdefault("native_continuation",{})
        state.pop("emulator_paused",None);state["manual_retry"]=True
        P.save(self.folder,self.session)
        if not self.launch_native_emulator():self.render()

    def native_emulated(self,result):
        from .native_continuation import record_emulation
        record_emulation(self.folder,self.session,result)
        self.render()
        if result.get("status")!="cancelled":C.QTimer.singleShot(0,self.advance)

    def skip_memory_preparation(self):
        if self.busy() or not self.session:return
        from .memory_preparation import skip
        skip(self.folder,self.session);self.render();C.QTimer.singleShot(0,self.advance)

    def recover_memory(self):
        if self.busy() or not self.session:return
        from .recovery_workspace_ui import RecoveryDialog
        d=RecoveryDialog(self.folder,copy.deepcopy(self.session),configured("xdvdfs"),configured("xverter"),self,analysis=self.analysis)
        self.begin_investigation(d,self.recover_memory_finished)
    def recover_memory_finished(self,d,result):
        if d.ws is None:return
        root=Path(self.folder)/"memory-recovery"
        if (root/"combined-720p.xbe").is_file() and W.QMessageBox.question(self,tr("Prepare combined test"),tr("Prepare the approved combined experiment as the next regular test? The original game is unchanged."))==W.QMessageBox.Yes:
            from .recovery_workspace import active_trial
            trial=active_trial(root,self.session["source_sha256"])
            path,_=W.QFileDialog.getOpenFileName(self,tr("Select completed guided session"),str(trial/"pair"),"Guided session (guided-session-*.json)")
            if path:self.start_worker("recovery",(self.folder,copy.deepcopy(self.session),configured("xdvdfs"),configured("xverter"),path),self.advanced_result)

    def retry_development(self):
        try:P.resume_development(self.folder,self.session);self.analysis=None;self.render();C.QTimer.singleShot(0,self.advance)
        except Exception as e:self.error(str(e))
    def preparation_options(self):
        s=self.session
        panel=W.QGroupBox(tr("Test setup"));layout=W.QVBoxLayout(panel)
        route_form=W.QFormLayout();route_form.setRowWrapPolicy(W.QFormLayout.WrapLongRows)
        route=W.QComboBox();route.setAccessibleName(tr("How to test"))
        for label,key in (("On my Xbox","hardware"),("In xemu automatically","xemu"),("Play in xemu myself","xemu_manual")):route.addItem(tr(label),key)
        selected=s.get("diagnostic_route",str(settings().value("diagnostic_route","xemu")))
        route.setCurrentIndex(max(0,route.findData(selected)))
        def route_changed():
            s["diagnostic_route"]=route.currentData();settings().setValue("diagnostic_route",route.currentData());P.save(self.folder,s)
        route.currentIndexChanged.connect(route_changed)
        route_form.addRow(tr("How to test"),route);layout.addLayout(route_form)
        toggle=W.QToolButton();toggle.setText(tr("Optional on-screen diagnostics"));toggle.setCheckable(True);toggle.setArrowType(C.Qt.RightArrow);toggle.setToolButtonStyle(C.Qt.ToolButtonTextBesideIcon);layout.addWidget(toggle)
        options=W.QWidget();form=W.QFormLayout(options);form.setContentsMargins(0,4,0,0);form.setRowWrapPolicy(W.QFormLayout.WrapLongRows);layout.addWidget(options);options.hide()
        def expand(on):options.setVisible(on);toggle.setArrowType(C.Qt.DownArrow if on else C.Qt.RightArrow)
        toggle.toggled.connect(expand)
        from .overlay_choices import OPTIONS
        mode=W.QComboBox()
        for key,label,detail in OPTIONS:
            mode.addItem(tr(label),key);mode.setItemData(mode.count()-1,tr(detail),C.Qt.ItemDataRole.ToolTipRole)
        mode.setCurrentIndex(max(0,mode.findData(s.get("overlay_preference","none"))))
        heartbeat=W.QCheckBox(tr("Show legacy debugger connection status"))
        heartbeat.setChecked(s.get("overlay_heartbeat") is True)
        hidden=W.QCheckBox(tr("Allow legacy remote overlay control"));hidden.setChecked(s.get("overlay_remote_when_hidden") is True)
        hidden.setVisible(mode.currentData()=="none");heartbeat.setEnabled(mode.currentData()!="none" or hidden.isChecked())
        def changed(*_):
            key=mode.currentData();hidden.setVisible(key=="none");active=key!="none" or hidden.isChecked();heartbeat.setEnabled(active)
            s["overlay_preference"]=key;s["overlay_remote_when_hidden"]=hidden.isChecked();s["overlay_heartbeat"]=active and heartbeat.isChecked();P.save(self.folder,s)
        mode.currentIndexChanged.connect(changed);heartbeat.toggled.connect(changed);hidden.toggled.connect(changed)
        form.addRow(tr("Overlay"),mode);form.addRow("",hidden);form.addRow("",heartbeat)
        if s["phase"]=="baseline":
            fallback=W.QCheckBox(tr("Allow lower-detail scaling only as last resort"))
            fallback.setChecked(s.get("allow_scaled_output") is True)
            fallback.toggled.connect(lambda on:P.set_scaled_fallback(self.folder,s,bool(on)))
            form.addRow("",fallback)
        note=WrappingNote(tr("An overlay is optional and tested separately at the original resolution. Connection indicators here use the legacy debugger; they do not establish a Companion session."))
        note.setWordWrap(True);form.addRow(note)
        self.actions.addWidget(panel)

    def overlay_status_panel(self):
        # Status and diagnostic context are already in Session activity.
        # Only show controls that can actually act on a missing overlay.
        current=self.session["current"];st=current.get("overlay_status") or {}
        if st.get("status")!="not_installed":return
        self.button("Retry selected overlay",lambda:self.prepare_overlay(st["requested"],self.session.get("overlay_heartbeat") is True))
        prepared=st.get("passive_diagnostic")
        if prepared:
            directory=Path(self.folder)/prepared["directory"]
            if directory.is_dir() and directory.parent==Path(self.folder):
                self.button("Open prepared no-drawing diagnostic…",lambda:G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(directory))))
                return
        self.button("Prepare no-drawing diagnostic instead…",self.prepare_passive_overlay_probe)
    def prepare_passive_overlay_probe(self):
        if self.busy() or not self.session or self.session["phase"]!="test":return
        if W.QMessageBox.question(self,tr("Separate startup diagnostic"),tr("Prepare a separate diagnostic XBE to count a selected startup or presentation call without invoking the GPU, changing resolution, or calling new kernel functions? Test only in an isolated copy. The clean test stays active."))!=W.QMessageBox.Yes:return
        self.start_worker("passive_overlay_probe",(self.folder,copy.deepcopy(self.session)),self.passive_overlay_ready)
    def passive_overlay_ready(self,result):
        self.render();out=result["directory"]
        self.status.setText(tr("Separate no-drawing diagnostic prepared; active patch unchanged."))
        W.QMessageBox.information(self,tr("Startup diagnostic prepared"),tr("Use the diagnostic default.xbe in an isolated game copy. Start the game, then use the runtime debugger’s Read stage probe option with the matching .xbetune-probe.json. The counter does not establish visual output.")+"\n\n"+result["label"]+"\n"+out)
        G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(out))
    def patch_visual(self):
        from .patch_summary_ui import panel
        try:
            widget=panel(self.folder,self.session,self,compact=True)
            if widget:
                widget.setMaximumWidth(420);widget.setMinimumWidth(260);self.actions.addWidget(widget,0,C.Qt.AlignHCenter)
        except (OSError,ValueError,KeyError,TypeError):
            note=W.QLabel("Patch details unavailable for this saved test.");note.setAlignment(C.Qt.AlignCenter);note.setWordWrap(True);self.actions.addWidget(note)
    def diagnostic_results_panel(self):
        from .diagnostic_summary import summary
        v=summary(self.session)
        if not v["rows"] and not v.get("research_actions"):return
        panel=W.QGroupBox(tr("Diagnostic results — original resolution"))
        layout=W.QFormLayout(panel)
        layout.setRowWrapPolicy(W.QFormLayout.WrapLongRows)
        layout.setFieldGrowthPolicy(W.QFormLayout.AllNonFixedFieldsGrow)
        def reading(name,value):
            layout.addRow(WrappingNote(tr(name)),WrappingNote(str(value)))
        reading("Diagnostic captures verified",v["verified"])
        reading("Runtime samples",v["samples"])
        reading("Game asset reuses",v["reused"])
        if "minimum_mib" in v:
            reading("Lowest available RAM",f'{v["minimum_mib"]:.2f} / {v["total_mib"]:.0f} MiB')
            reading("Last sampled free RAM",f'{v["free_mib"]:.2f} MiB')
        for name,status in v["rows"]:
            reading(name,tr(status))
        reading("Optimization trials tested",v["optimization_trials"])
        reading("Screen capture",tr("Image collected" if v["screen_captured"] else "No non-black image recorded"))
        if v["reason"] and v["status"] in ("interrupted","partial","no_observations"):
            reason=WrappingNote(tr("Diagnostic limitation: ")+str(v["reason"]));layout.addRow(reason)
        for action in v.get("research_actions",[])[:3]:
            lead=WrappingNote(tr(action["title"])+": "+tr(action["next_step"]));layout.addRow(lead);lead.schedule_height()
        note=WrappingNote(tr("Diagnostic observations do not establish RAM savings or HD improvement. Missing screen capture does not mean the game failed."))
        layout.addRow(note);panel.setMaximumWidth(760)
        self.actions.addWidget(panel,0,C.Qt.AlignHCenter);note.schedule_height()

    def section_heading(self,text):
        label=WrappingNote(tr(text));label.setObjectName("heading");label.setAlignment(C.Qt.AlignCenter);self.actions.addWidget(label)

    def transfer_controls(self,automatic,disc):
        self._center_actions=True
        c=(self.session or {}).get("current") or {};d=c.get("deployment") or {}
        transferred=bool(c.get("sha256") and d.get("patched_sha256")==c["sha256"])
        self.section_heading("1. Open the test in xemu" if disc else "1. Copy the test to your Xbox")
        if automatic:self.button("Send to Xbox again…" if transferred else "Send to Xbox…",self.deploy_xbox,not transferred)
        elif disc:self.button("Launch test in xemu",self.launch_xemu,True)
        self.button("Open files to copy…" if not disc else "Open test image location",self.open_current_files,not (automatic or disc))

    def result_controls(self,boot_only=False,success=None):
        self._center_actions=True
        line=W.QFrame();line.setFrameShape(W.QFrame.HLine);line.setMinimumWidth(260);line.setMaximumWidth(560);line.setSizePolicy(W.QSizePolicy.Preferred,W.QSizePolicy.Fixed);self.actions.addWidget(line,0,C.Qt.AlignHCenter)
        self.section_heading("2. Play, then record what happened")
        self.test_checklist()
        self.button("The checks I tried worked",success or (lambda:self.record("works")),result=True)
        self.button("I found a problem",self.choose_failure,result=False)
        self.button("Finish testing later",self.finish_later).setObjectName("finishLaterButton")

    def test_checklist(self):
        from .test_guidance import GUIDANCE
        from .workflow_view import CHECKS
        s=self.session;c=s["current"];key=c["directory"]
        movie_required=c.get("fmv_playback_required") is True
        panel=W.QGroupBox(tr("Gameplay and cinematic checks required" if movie_required else "What did you test?"));layout=W.QVBoxLayout(panel)
        panel.setObjectName("testingChecklist")
        # A minimum-size vertical constraint is essential for keeping the
        # wrapped instructions above the first checkbox on Qt/Windows.
        # Its horizontal minimum is now bounded by the short labels below.
        layout.setSpacing(7);layout.setSizeConstraint(W.QLayout.SetMinimumSize)
        selected=set((s.get("ui_checklists") or {}).get(key,[]))
        toggle=W.QToolButton();toggle.setObjectName("checklistToggle");toggle.setCheckable(True);toggle.setToolButtonStyle(C.Qt.ToolButtonTextBesideIcon)
        toggle.setMinimumWidth(0)
        toggle.setSizePolicy(W.QSizePolicy.Preferred,W.QSizePolicy.Preferred)
        toggle.setAccessibleName(tr("Show or hide the testing checklist"))
        layout.addWidget(toggle)
        contents=W.QWidget();checks=W.QVBoxLayout(contents);checks.setContentsMargins(0,0,0,0);checks.setSpacing(3);layout.addWidget(contents)
        note=WrappingNote(tr("Tick only what you tried. Untested checks stay unknown; stop at the first problem."))
        if movie_required:note.setText(tr("Play the same in-game cinematic to the end. Check picture, colour, audio and return to gameplay. Tick Gameplay and Cinematic playback only if tested. Without both, a working result remains unqualified."))
        note.setObjectName("testingChecklistInstructions");checks.addWidget(note)
        def refresh_checklist():
            count=len(set((s.get("ui_checklists") or {}).get(key,[]))&{row[0] for row in CHECKS})
            # Compact text is essential for 480p-sized Windows and font
            # enlargement. The accessible name and the expanded guidance
            # retain the full meaning; never force a 700px toolbar button.
            toggle.setText(f"{count}/{len(CHECKS)} · "+tr("Hide checks" if toggle.isChecked() else "Show checks"))
            toggle.setArrowType(C.Qt.DownArrow if toggle.isChecked() else C.Qt.RightArrow)
            contents.setVisible(toggle.isChecked());note.schedule_height()
        toggle.toggled.connect(lambda on:refresh_checklist());toggle.setChecked(movie_required);refresh_checklist()
        def change(check,on):
            values=s.setdefault("ui_checklists",{}).setdefault(key,[])
            if on and check not in values:values.append(check)
            elif not on and check in values:values.remove(check)
            from .session_log import append
            append(self.folder,"checklist_updated",attempt=key,check=check,checked=bool(on))
            P.save(self.folder,s)
            refresh_checklist()
            self.refresh_activity()
        short_labels={
            "startup":"Boot and logos",
            "intro":"Intro video and audio",
            "menu":"Menus, text and HUD",
            "gameplay":"Gameplay and controls",
            "stress":"Busy scenes and effects",
            "fmv":"Cinematics and return",
            "transition":"Level transitions",
        }
        for check,label,detail in CHECKS:
            box=W.QCheckBox(tr(short_labels.get(check,label)))
            box.setAccessibleName(tr(label))
            box.setChecked(check in selected)
            box.setToolTip(tr(label)+"\n"+tr(GUIDANCE[detail]))
            box.toggled.connect(lambda on,check=check:change(check,on))
            checks.addWidget(box)
        # Preserve the original 560px design maximum, but allow the panel
        # to choose a smaller preferred width from its concise controls.
        panel.setMinimumWidth(0);panel.setMaximumWidth(560)
        panel.setSizePolicy(W.QSizePolicy.Preferred,W.QSizePolicy.Minimum)
        self.actions.addWidget(panel,0,C.Qt.AlignHCenter)
        # Recalculate after polish/layout has assigned the actual available width.
        note.schedule_height()


    def choose_overlay_success(self):
        hidden=self.session["current"].get("overlay_status",{}).get("requested")=="none"
        choices=[("Game works; overlay visible","visible"),("Game works; overlay intentionally hidden","unknown") if hidden else ("Game works; overlay missing","missing")]
        label,ok=W.QInputDialog.getItem(self,tr("Record your test"),tr("Did the diagnostic overlay appear while the game was running?"),[tr(v[0]) for v in choices],0,False)
        if ok:
            value=next(v[1] for v in choices if tr(v[0])==label)
            self.record("distorted" if value=="missing" else "works",overlay_visibility=value)

    def choose_failure(self):
        choices=[("Black screen","black_screen","unknown"),("Black screen, but audio plays","black_screen","yes"),
                 ("Freezes or crashes","freeze","unknown"),("Picture is wrong / overlay missing","distorted","unknown"),
                 ("Game runs, but no visible improvement","no_improvement","unknown"),("Runs poorly","slow","unknown"),
                 ("Menus or cinematics broken","fmv","unknown"),("Specific gameplay or graphics problem…","specific","unknown")]
        label,ok=W.QInputDialog.getItem(self,tr("Record a problem"),tr("What happened?"),[tr(v[0]) for v in choices],0,False)
        if not ok:return
        _,outcome,audio=next(v for v in choices if tr(v[0])==label)
        if outcome=="specific":self.record_integrity_failure()
        elif outcome=="no_improvement":self.record(outcome)
        else:self.record_failure(outcome,audio=audio)

    def show_text_details(self,title,text):
        d=W.QDialog(self);d.setWindowTitle(tr(title));d.resize(660,440)
        v=W.QVBoxLayout(d);body=W.QPlainTextEdit();body.setReadOnly(True);body.setPlainText(text);v.addWidget(body)
        close=W.QPushButton(tr("Close"));close.clicked.connect(d.accept);v.addWidget(close);d.exec()

    def open_current_files(self):
        if self.busy() or not self.session or self.session.get("phase")!="test":return
        try:
            c=self.session["current"]
            if c.get("incremental") and not c.get("disc"):
                from .incremental_output import replacement_payload
                location,launch,ini=replacement_payload(self.folder,self.session)
                dialog=W.QMessageBox(self)
                dialog.setWindowTitle(tr("Manually transfer patch"))
                dialog.setText(tr("Files are ready with their original replacement names."))
                dialog.setInformativeText(tr("Close the game. Copy these files into the matching Xbox game folder, preserving subfolders. Back up existing files first if you want to restore them. You decide which files to replace; XBETune will not modify your Xbox during manual transfer.")+"\n\n"+tr("Launch after copying: ")+launch+"\n"+tr("Patch settings file (INI): ")+ini+"\n"+tr("Keep the supplied INI filename. For this static patch it records patch metadata; it is not a live configuration reader."))
                dialog.setStandardButtons(W.QMessageBox.Open|W.QMessageBox.Cancel)
                dialog.setDefaultButton(W.QMessageBox.Open)
                if dialog.exec()!=W.QMessageBox.Open:return
                self.status.setText(tr("Manual transfer files prepared. Launch ")+launch+tr(" after copying. Transfer not verified."))
            else:
                P.current_manifest(self.folder,self.session);P.validate_test_media(self.folder,self.session)
                from .workflow_view import transfer_location
                location=transfer_location(self.folder,c)
            G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(location)))
        except Exception as exc:self.error(str(exc))

    def qualify_companion_entry(self):
        """One-click, separate entry-only safety copies for every prepared XBE."""
        if self.busy() or not self.session or not self.folder:
            return
        s=self.session
        c=s.get("current") or {}
        if s.get("phase")!="test" or not c:
            return
        identity=(s.get("id"),c.get("key"),c.get("sha256"))
        self.start_worker(
            "qualify_companion_entry",(self.folder,copy.deepcopy(s)),
            lambda result:self.entry_qualification_ready(identity,result))

    def entry_qualification_ready(self,identity,result):
        if (not self.session or self.session.get("phase")!="test"
            or (self.session.get("id"),
                (self.session.get("current") or {}).get("key"),
                (self.session.get("current") or {}).get("sha256"))!=identity):
            self.status.setText(tr(
                "The selected test changed. Old entry-test results "
                "were not applied to the new test."))
            return
        generated=int(result.get("generated",0))
        blocked=int(result.get("blocked",0))
        media=(result.get("game_copy") or {})
        iso=(result.get("xiso") or {})
        iso_ready=iso.get("status")=="complete_iso_full_readback_verified"
        media_ready=media.get("status")=="copied_complete_selected_game"
        media_note=(
            " A separate complete game copy preserves the assets "
            "but is not boot-tested." if media_ready else
            " Complete game media unavailable; candidate XBEs "
            "alone cannot launch the game.")
        iso_note=(
            " Full-asset XISO also built and independently read back; "
            "gameplay has NOT been tested." if iso_ready else
            " No verified research XISO was built.")
        self.status.setText(tr(
            f"Entry-only attachment safety check: {generated} prepared, "
            f"{blocked} unsupported. Your tested game was not changed. "
            "No networked Companion or automatic Xbox transfer was enabled."
            +media_note+iso_note))
        folder=Path(result["folder"])
        self._companion_entry_bundle=(
            (identity,str(folder)) if folder.is_dir() and generated else None)
        if folder.is_dir() and generated:
            G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(folder)))

    def open_companion_boot_research(self):
        """Advanced authored-client experiment; never part of ordinary pairing."""
        if self.busy() or not self.session or not self.folder:
            return
        s=self.session
        c=s.get("current") or {}
        if s.get("phase")!="test" or not c:
            return
        identity=(s.get("id"),c.get("key"),c.get("sha256"))
        bundle=getattr(self,"_companion_entry_bundle",None)
        if bundle and bundle[0]!=identity:
            bundle=None
        self.start_worker(
            "prepare_bound_scope",(self.folder,copy.deepcopy(s),
                                   bundle[1] if bundle else None),
            lambda targets:self.bound_scope_ready(identity,targets))

    def bound_scope_ready(self,identity,targets):
        if (not self.session or self.session.get("phase")!="test"
            or (self.session.get("id"),
                (self.session.get("current") or {}).get("key"),
                (self.session.get("current") or {}).get("sha256"))!=identity):
            self.status.setText(tr(
                "The selected test changed. Research scope was discarded."))
            return
        from .companion_boot_ui import CompanionBoundResearchDialog
        dialog=CompanionBoundResearchDialog(targets,self)
        dialog.exec()

    def inspect_running_xbe(self):
        """Observe a multi-XBE transition point only on an approved debug setup."""
        if self.busy() or not self.session or not self.folder:
            return
        s=self.session
        c=s.get("current") or {}
        d=c.get("deployment") or {}
        if (s.get("phase")!="test"
            or s.get("hardware",{}).get("environment")!="original_xbox"
            or s.get("hardware",{}).get("bios")!="Cerbios debug"
            or not str(c.get("key","")).startswith("multi:")
            or not d.get("verification_host")):
            self.status.setText(tr(
                "This optional read-only check requires an existing "
                "debug-enabled Xbox deployment. Manual tests are still available."))
            return
        expected=(s.get("id"),c["sha256"])
        self.start_worker(
            "inspect_multi_xbe",
            (self.folder,copy.deepcopy(s),d["verification_host"]),
            lambda result:self.running_xbe_inspected(expected,result))

    def running_xbe_inspected(self,expected,result):
        from .running_xbe import append_timeline,describe
        if not self.session or not isinstance(self.session.get("current"),dict):
            return
        c=self.session["current"]
        if (not isinstance(expected,tuple) or len(expected)!=2
            or self.session.get("id")!=expected[0]
            or c.get("sha256")!=expected[1]
            or self.session.get("phase")!="test"):
            self.status.setText(tr(
                "The test copy changed while the running-XBE check completed. "
                "The old result was not attached to this test."))
            return
        try:
            observation=append_timeline(c,result)
            P.save(self.folder,self.session)
            self.render()
            self.status.setText(tr(describe(observation)) + (
                tr("\nDifferent XBE since the previous check; "
                   "the intervening launch was not continuously observed.")
                if observation["changed_since_previous_check"] else ""))
        except (OSError,ValueError,TypeError,KeyError) as exc:
            self.status.setText(tr(
                "The running-XBE observation could not be saved. "
                "No game result was altered.") + " (" + type(exc).__name__ + ")")

    def test_instructions(self):
        from .test_guidance import automatic_test
        c=self.session["current"]
        details=automatic_test()+"\n\n"+str(c.get("media_note",""))+"\n\n"+tr("Patch source: ")+str(c.get("author",""))
        if c["key"].startswith(("overlay:","overlay-storage:","overlay-hook:")):
            from .qualification_summary import from_session
            try:details+="\n\n"+"\n".join(from_session(self.folder,self.session))
            except (OSError,ValueError,KeyError,TypeError) as exc:details+="\n\nDiagnostic notes unavailable: "+str(exc)
        if c["key"].startswith("overlay:"):
            details+="\n\nFPS counts selected presentation calls, not verified displayed frames. MS and the 24-sample graph measure presentation intervals (clipped at 100 ms); FBEST is estimated framebuffer MiB, FAIL counts null returns at a selected allocator, capped at 999. Dashes mean unavailable data. CPU usage is not measured."
        self.show_text_details("Test instructions and details",details)

    def more_test_actions(self,*,output=None,multi=False):
        s=self.session;c=s["current"];p=Path(self.folder)/c["directory"]
        button=W.QPushButton(tr("More test options…"));menu=W.QMenu(button)
        menu.addAction(tr("Open test workspace (logs and patch metadata)"),lambda:G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(p))))
        if c.get("fmv_memory_pair",{}).get("directory")=="fmv-memory-pair" and (p/"fmv-memory-pair"/"fmv-pair.json").is_file():
            menu.addAction(tr("Open optional FMV memory comparison files"),lambda:G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(p/"fmv-memory-pair"))))
        if c.get("deployment",{}).get("backup_local"):
            menu.addAction(tr("Open PC backup folder"),lambda:G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(c["deployment"]["backup_local"])))
        # An explicit, read-only check for *which* sibling/nested XBE the
        # debug-enabled console currently reports. No retail/XBDM dependency.
        if (s.get("hardware",{}).get("environment")=="original_xbox"
            and s.get("hardware",{}).get("bios")=="Cerbios debug"
            and str(c.get("key","")).startswith("multi:")
            and (c.get("deployment") or {}).get("verification_host")):
            menu.addAction(tr("Check active game XBE (optional, read-only)…"),
                           self.inspect_running_xbe)
        if s.get("overlay_parent"):menu.addAction(tr("Return to no-overlay test"),self.restore_no_overlay)
        menu.addAction(tr("Prepare entry-only attachment safety copies…"),
                       self.qualify_companion_entry)
        menu.addAction(tr("Research: identify a prepared XBE with Companion…"),
                       self.open_companion_boot_research)
        menu.addAction(tr("Advanced diagnostic experiments…"),lambda:self.show_overlay_dialog(multi))
        button.setMenu(menu);button.setMinimumWidth(260);button.setMaximumWidth(420);self.actions.addWidget(button,0,C.Qt.AlignHCenter)

    def show_overlay_dialog(self,multi=False):
        dialog=W.QDialog(self);dialog.setWindowTitle(tr("Advanced diagnostic controls"))
        layout=W.QVBoxLayout(dialog)
        from .overlay_choices import OPTIONS
        mode=W.QComboBox();mode.addItem(tr("None (start hidden, remotely enable)"),"none");mode.addItem(tr(OPTIONS[1][1]),"basic");mode.addItem(tr(OPTIONS[2][1]),"advanced");mode.setCurrentIndex(1)
        heartbeat=W.QCheckBox(tr("Show red/green PC debugger connection"))
        ledger=W.QCheckBox(tr("Include continuous graphics-resource memory tracking"))
        layout.addWidget(mode);layout.addWidget(heartbeat);layout.addWidget(ledger)
        if not multi:
            simple=W.QPushButton(tr("Prepare separate overlay test"));layout.addWidget(simple)
            simple.clicked.connect(lambda:(dialog.accept(),self.prepare_overlay(mode.currentData(),heartbeat.isChecked())))
        shared=W.QPushButton(tr("Prepare shared diagnostic experiment (advanced)"));layout.addWidget(shared)
        shared.clicked.connect(lambda:(dialog.accept(),self.prepare_shared_diagnostics(mode.currentData(),heartbeat.isChecked(),ledger.isChecked())))
        dialog.exec()

    def overlay_choices(self,multi=False):
        panel=W.QGroupBox(tr("Testing overlay"));layout=W.QVBoxLayout(panel)
        self.overlay_group=W.QButtonGroup(panel)
        from .overlay_choices import OPTIONS
        for i,(mode,label,detail) in enumerate(OPTIONS):
            radio=W.QRadioButton(tr(label));self.overlay_group.addButton(radio,i);layout.addWidget(radio)
            radio.setToolTip(tr(detail))
            if mode=="none":radio.setChecked(True)
        hint=W.QLabel(tr("None can be a clean test or an explicitly prepared hidden live overlay. Unsupported games keep the clean test unchanged."))
        hint.setWordWrap(True);layout.addWidget(hint)
        heartbeat=W.QCheckBox(tr("Show red/green PC debugger connection"));heartbeat.setEnabled(False);layout.addWidget(heartbeat)
        button=W.QPushButton(tr("Prepare selected overlay copy…"));button.setEnabled(False)
        def change_overlay(i,on):
            if on:button.setEnabled(i!=0);heartbeat.setEnabled(i!=0)
        self.overlay_group.idToggled.connect(change_overlay)
        button.clicked.connect(lambda:self.prepare_overlay(OPTIONS[self.overlay_group.checkedId()][0],heartbeat.isChecked()))
        layout.addWidget(button);button.setVisible(not multi)
        ledger=W.QCheckBox(tr("Include continuous graphics-resource memory tracking"));ledger.setEnabled(False);layout.addWidget(ledger)
        shared=W.QPushButton(tr("Prepare shared INI + overlay diagnostic controls…"));shared.setEnabled(True)
        def change_shared(i,on):
            if on:shared.setEnabled(True);ledger.setEnabled(True)
        self.overlay_group.idToggled.connect(change_shared)
        shared.clicked.connect(lambda:self.prepare_shared_diagnostics(OPTIONS[self.overlay_group.checkedId()][0],heartbeat.isChecked(),ledger.isChecked()))
        layout.addWidget(shared);self.actions.addWidget(panel)

    def prepare_shared_diagnostics(self,mode,heartbeat=False,ledger=False):
        if self.busy() or not self.session:return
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
        if media.get("changed_files_ready"):
            message+="\n\n"+str(media["changed_files_ready"])+"/4 "+tr("changed-file controls ready. They contain executable snapshots and INIs, not standalone games. Preserve original names and use a backed-up working installation; do not launch these folders alone.")
        elif ready==4:message+="\n\n"+tr("All four complete game folders or verified test discs are ready.")
        else:message+="\n\n"+str(ready)+"/4 "+tr("complete test media ready. Executable-only controls remain available; do not boot a blocked or cancelled control as a complete game.")+"\n"+str(media.get("reason",""))
        if result.get("schema")=="xbetune-multi-diagnostics-export-v1":
            message+="\n\n"+str(result["instrumented"])+tr(" executables instrumented; ")+str(result["retained"])+tr(" retained unchanged.")
            for member in result["members"]:
                message+="\n"+member["path"]+": "+member["status"]+" "+member.get("reason","")
        if result.get("mode_controls"):
            message+="\n\n"+tr("Startup overlay_enabled = 0 (None), 1 (Basic), or 2 (Advanced). Switch live using Connect reviewed overlay in the debugger; changes last until title restart.")
        elif result.get("ini_overlay_control"):
            message+="\n\n"+tr("Combined XBE reads overlay_enabled=1 or 0 in its own runtime section at startup. Edit the deployed INI, then restart the title. Missing/invalid settings hide the overlay.")
        if result.get("metric_controls"):
            message+="\n\n"+tr("Individual show_fps, show_memory, show_frame_time, show_framebuffer, show_allocator_failures and show_debugger_status settings are available in the generated INI. Restart the title after editing.")
        if result.get("ledger_unavailable_reason"):
            message+="\n\n"+tr("Optional surface ledger not installed: ")+result["ledger_unavailable_reason"]
        for row in media.get("controls",[]):
            message+="\n"+row["control"]+": "+row["status"]+" "+row.get("reason","")
        W.QMessageBox.information(self,tr("Diagnostic controls prepared"),message)
        G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(out)))

    def prepare_overlay(self,mode,heartbeat=False):
        if self.busy() or not self.session:return
        from .qualification import waiting
        if not waiting(self.session):
            current=self.session.get("current") or {}
            if str(current.get("key","")).startswith(("hd:","plan:")):
                self.session["overlay_preference"]=mode;self.session["overlay_heartbeat"]=heartbeat
                self.session["overlay_remote_when_hidden"]=mode=="none"
                P.save(self.folder,self.session)
                from .qualification import baseline_needed
                if baseline_needed(self.session):self.start_baseline_overlay()
                else:self.status.setText(tr("Diagnostic choice saved. Test the clean patch first."))
            else:self.status.setText(tr("Test the clean patch first. Optional diagnostics follow a successful result."))
            return
        if W.QMessageBox.question(self,tr("Optional testing overlay"),tr("Prepare a separate overlay copy? The rendering hook and overhead require hardware testing. The clean patch is preserved; you will return to it after reporting. If the game is unsupported no overlay is installed."))==W.QMessageBox.Yes:
            session=copy.deepcopy(self.session)
            if mode=="none":session["overlay_remote_when_hidden"]=True
            session["overlay_preference"]=mode;session["overlay_heartbeat"]=heartbeat
            P.save(self.folder,session);self.session=session;self.continue_qualification()

    def start_baseline_overlay(self):
        from .qualification import baseline_needed
        if self.busy() or not self.session or not baseline_needed(self.session):return
        self.start_worker("baseline_overlay",(self.folder,copy.deepcopy(self.session),configured("xdvdfs"),configured("xverter")),self.advanced_result)

    def continue_qualification(self):
        from .qualification import waiting
        if self.busy() or not self.session or not waiting(self.session):return
        self.start_worker("qualified_overlay",(self.folder,copy.deepcopy(self.session),configured("xdvdfs"),configured("xverter"),self.report_dir),self.advanced_result)

    def skip_qualification(self):
        if self.busy() or not self.session:return
        from .qualification import finish
        finish(self.folder,self.session,"Optional diagnostics skipped. The clean result is preserved.")
        self.render()
        if self.session["phase"]=="prepare":C.QTimer.singleShot(0,self.advance)

    def restore_no_overlay(self):
        if self.busy() or not self.session:return
        try:
            if self.session.get("qualification_return"):
                self.skip_qualification();return
            from .overlay_checkout import restore_clean
            restore_clean(self.folder,self.session);self.render()
            if self.session["phase"]=="prepare":C.QTimer.singleShot(0,self.advance)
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

    def refresh_activity(self,*,snapshot=False):
        from . import session_log as log
        from .workflow_view import event_text, current_details, inventory_details
        self.activity_box.setVisible(bool(self.session or self.worker))
        if not self.session or not self.folder:
            self.activity.clear();return
        rows,issues=log.timeline(self.folder)
        if snapshot:
            details=current_details(self.folder,self.session,self.title.text(),self.description.text(),self.output.text() if not self.output.isHidden() else "")
            previous=next((r.get("details") for r in reversed(rows) if r.get("event")=="workflow_summary"),None)
            cleaned=log.safe(details)
            changed=bool(details and previous!=cleaned and log.append(self.folder,"workflow_summary",details=details))
            inventory=inventory_details(self.folder)
            last_inventory=next((r.get("details") for r in reversed(rows) if r.get("event")=="workflow_inventory"),None)
            if inventory and last_inventory!=log.local_inventory_lines(inventory):
                changed=log.append(self.folder,"workflow_inventory",details=inventory) or changed
            if changed:rows,issues=log.timeline(self.folder)
        blocks=[]
        has_local_inventory=any(r.get("event")=="workflow_inventory" for r in rows)
        for row in rows:
            block=event_text(row,has_local_inventory=has_local_inventory)
            if block and (not blocks or blocks[-1]!=block):blocks.append(block)
        if issues:blocks.append(tr("Log notice: ")+"; ".join(issues))
        text="\n\n".join(blocks)
        if text!=self.activity.toPlainText():
            scroll=self.activity.verticalScrollBar();at_end=scroll.value()>=scroll.maximum()-4;old=scroll.value()
            self.activity.setPlainText(text)
            if at_end or snapshot:self.activity.moveCursor(G.QTextCursor.End)
            else:scroll.setValue(min(old,scroll.maximum()))
        # Keep the stage-specific explanation and output status visible.
        # The activity log is supplementary rather than the main result.

    def loading(self,title):
        self.activity_box.show();self.overlay_btn.setEnabled(False);self.hardware_ini_action.setEnabled(False)
        self.clear_actions();self.retry_btn.hide();self.title.setText(tr(title));self.description.setText(tr("Working automatically. Your original game is unchanged."));self.output.hide();self.busy_bar.show()
        self.settings_btn.setEnabled(False);self.new_btn.setEnabled(False);self.share_btn.setEnabled(False);self.log_btn.setEnabled(False)
        self.journey.set_stage(1);self.workflow_status.setText(tr("Working on your game"));self.workflow_status.setProperty("tone","active")
        self.workflow_status.style().unpolish(self.workflow_status);self.workflow_status.style().polish(self.workflow_status)
        self.next_step.setText(tr("Please wait. You can stop after the current operation; your original files stay unchanged."));self.next_step.show()
        if self.session:self.diagnostic_results_panel()
        self.button("Stop after current operation",self.stop)
    def finish_diagnostic(self):
        if self.worker is not None and self.worker.action=="native_xemu":
            self.worker.finish_sampling.set();self.status.setText(tr("Finishing collection and retaining verified measurements. No further emulator runs requested."))
    def stop(self):
        if self.worker is not None:
            from .session_log import append
            append(getattr(self.worker,"log_folder",None),"cancel_requested",operation=self.worker.action)
            self.worker.requestInterruption();self.status.setText(tr("Stop requested. Finishing current operation safely."))
        elif self.investigation is not None:self.investigation.reject()
    def start_worker(self,action,args,callback):
        if self.busy():return
        self.loading("Running automatic xemu diagnostics" if action=="native_xemu" else "Collecting game measurements" if action=="native_capture" else "Transferring diagnostic patch" if action=="native_deploy" else "Preparing independent overlay and INI" if action=="independent_overlay" else "Analysing original game" if action=="begin_analysis" else "Checking running Xbox executable" if action=="verify_launch" else "Transferring isolated test game" if action=="deploy" else "Preparing your next test" if action in ("advance","media","recovery","refine_recovery","allocation_order","reservation_recovery","storage_control","overlay_checkout","qualified_overlay") else "Checking entry-only attachment safety for every XBE" if action=="qualify_companion_entry" else "Opening original game")
        if action=="native_xemu":self.description.setText(tr("While xemu runs, you can play normally. Navigate menus, load a level, pause, use effects and change areas. Collection ends when observations settle or the bounded window expires. No HD changes yet."))
        self.worker=PipelineWorker(action,args,self,analysis=self.analysis if action in ("advance","media","qualified_overlay") else None,sync_reports=settings().value("auto_sync_reports",True,type=bool))
        worker=self.worker;worker.log_folder=self.folder if action!="create" else None
        if action=="native_xemu":self.button("Finish gameplay and retain results",self.finish_diagnostic,True)
        from .session_log import append
        append(worker.log_folder,"operation_started",operation=action)
        if worker.log_folder:self.refresh_activity()
        progress_seen=set();self.opening_activity=[]
        def progress(message):
            import re
            self.status.setText(message)
            # One progress event per distinct stage, not per downloaded byte.
            stage=re.sub(r"\d+%","%",str(message))
            if stage not in progress_seen and len(progress_seen)<200:
                progress_seen.add(stage);append(worker.log_folder,"operation_progress",operation=action,message=message)
                if worker.log_folder:self.refresh_activity()
                else:self.opening_activity.append(str(message));self.activity.appendPlainText(str(message))
        worker.progress.connect(progress)
        self.worker.done.connect(lambda result:setattr(self,"pending_result",result))
        self.worker.failed.connect(lambda message:setattr(self,"pending_error",message))
        self.pending_result=None;self.pending_error=None
        self.worker.finished.connect(lambda:self.finished(callback));self.worker.start()
    def finished(self,callback):
        worker=self.worker;self.worker=None
        if worker:
            from .session_log import append
            append(getattr(worker,"log_folder",None),"operation_finished",operation=worker.action,error=self.pending_error,
                   result="failed" if self.pending_error else "stopped" if worker.isInterruptionRequested() else "returned")
            worker.deleteLater()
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
        from .session_log import append
        for message in getattr(self,"opening_activity",[]):append(folder,"operation_progress",operation="create",message=message)
        self.opening_activity=[]
        s["diagnostic_route"]=str(settings().value("diagnostic_route","xemu"))
        s["incremental_output"]=True;s["overlay_preference"]="none";s["overlay_heartbeat"]=False;P.save(folder,s)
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
    def begin_analysis(self):
        if self.busy() or not self.session or self.session["phase"]!="baseline":return
        self.start_worker("begin_analysis",(self.folder,copy.deepcopy(self.session),configured("xdvdfs"),configured("xverter")),self.analysis_started)
    def analysis_started(self,result):
        self.session=result
        self.render()
        if self.session["phase"]=="prepare":C.QTimer.singleShot(0,self.advance)
    def advance(self):
        if self.busy() or not self.session or self.session["phase"]!="prepare":return
        from .memory_preparation import awaiting
        from .native_continuation import pending
        if awaiting(self.session):return
        if self.session.get("diagnostic_route")=="hardware" and not self.session.get("hardware_diagnostic_reviewed") and not self.session.get("hardware_probe_requested"):
            return
        from .native_continuation import resume_fixed_validation
        if resume_fixed_validation(self.session):P.save(self.folder,self.session)
        if pending(self.folder,self.session):
            from .native_continuation import emulation_due
            if emulation_due(self.folder,self.session):self.launch_native_emulator()
            return
        self.session["incremental_output"]=True;P.save(self.folder,self.session)
        args=(self.folder,copy.deepcopy(self.session),self.report_dir,self.kb_path,configured("xdvdfs"),configured("xverter"))
        # Reuse analysis only inside this session; worker reopens and checks original hash.
        self.start_worker("advance",args,self.advanced_result)
    def advanced_result(self,result):
        self.session,self.analysis=result;self.render()
        if self.session["phase"]=="prepare":
            from .memory_preparation import awaiting
            from .native_continuation import pending
            if not awaiting(self.session):C.QTimer.singleShot(0,self.advance)
        else:
            from .qualification import waiting
            if waiting(self.session):C.QTimer.singleShot(0,self.continue_qualification)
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
    def record(self,outcome,*,audio="unknown",environment=None,when="unknown",signal="unknown",symptom=None,overlay_visibility="unknown"):
        if self.busy() or not self.session:return
        kwargs=dict(audio=audio,environment=environment,when=when,signal=signal,symptom=symptom,overlay_visibility=overlay_visibility)
        s=self.session;c=s.get("current") or {};d=c.get("deployment") or {}
        host=d.get("verification_host")
        if s.get("phase")=="test" and s["hardware"].get("bios")=="Cerbios debug" and host:
            # For a multi-XBE game this checks the actual sibling/child
            # reported at the time of user feedback, never assumes default.
            self.start_worker("verify_launch",(self.folder,copy.deepcopy(s),host),lambda state:self.record_observation(outcome,kwargs,state))
            return
        self.record_observation(outcome,kwargs,"not_checked")

    def record_observation(self,outcome,kwargs,launch_identity):
        try:
            r=P.report(self.folder,self.session,self.report_dir,outcome,launch_identity=launch_identity,**kwargs)
            self.render()
            if self.session["phase"]=="prepare":C.QTimer.singleShot(0,self.advance)
            else:
                from .qualification import waiting
                if waiting(self.session):C.QTimer.singleShot(0,self.continue_qualification)
        except Exception as e:
            try:self.session=P.load(self.folder)
            except Exception:pass
            self.render();self.error(str(e))
    def open_emulator_evidence(self):
        if not self.folder or not (Path(self.folder)/"emulator-evidence").is_dir():
            self.status.setText(tr("No emulator screenshots or logs have been collected in this session yet."));return
        G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(Path(self.folder)/"emulator-evidence")))

    def export_session_log(self):
        if self.busy() or not self.session or not self.folder:return
        path,_=W.QFileDialog.getSaveFileName(self,tr("Export session log"),"XBETune-session-"+self.session["id"][:12]+".json","JSON (*.json)")
        if not path:return
        try:
            from .session_log import export
            data=export(self.folder,self.session,self.report_dir,path)
            note=tr("Session log saved. Review before sharing; nothing was uploaded.")
            if data["log_warnings"]:note+=" "+tr("Some historical information may be incomplete.")
            self.status.setText(note)
        except Exception as exc:self.error(str(exc))

    def independent_overlay(self):
        if self.busy():return
        if not self.session:
            self.open_overlay_only();return
        choices=[(tr("Original game executable"),"original")]
        if self.session.get("current") and self.session["phase"]=="test":choices.insert(0,(tr("Current test executable"),"current"))
        label,ok=W.QInputDialog.getItem(self,tr("Prepare overlay + INI"),tr("Choose executable for a separate diagnostic copy"),[x[0] for x in choices],0,False)
        if not ok:return
        choice=next(x[1] for x in choices if x[0]==label)
        modes=[(tr("Basic"),"basic"),(tr("Advanced"),"advanced"),(tr("Start hidden"),"none")]
        label,ok=W.QInputDialog.getItem(self,tr("Prepare overlay + INI"),tr("Overlay mode"),[x[0] for x in modes],0,False)
        if not ok:return
        mode=next(x[1] for x in modes if x[0]==label)
        from uuid import uuid4
        out=Path(self.folder)/("diagnostic-overlay-"+uuid4().hex[:12])
        self.start_worker("independent_overlay",(self.folder,copy.deepcopy(self.session),choice,mode,configured("xdvdfs"),configured("xverter"),out),self.independent_overlay_ready)

    def independent_overlay_ready(self,result):
        from .session_log import append
        append(self.folder,"independent_overlay_ready",mode=result.get("mode"),guest_verified=False)
        if self.session and self.session.get("diagnostic_route")=="hardware" and result.get("source_sha256")==self.session.get("source_sha256"):
            self.session["hardware_overlay_bundle"]={"directory":Path(result["output_directory"]).name,"patched_sha256":result["patched_sha256"],"unified":bool(result.get("unified"))}
            P.save(self.folder,self.session)
        self.render()
        if self.session and self.session.get("diagnostic_route")=="hardware" and result.get("transfer_directory"):
            self.status.setText(tr("Xbox transfer files ready. Back up the original XBE, copy both files to the game folder, and play. Experimental; controls retained separately."))
            G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(result["transfer_directory"]))
        else:
            self.status.setText(tr("Separate overlay and INI prepared. Test clean, storage-only, runtime-only, then combined. Active test unchanged."))
            G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(result["output_directory"]))

    def open_overlay_only(self):
        if self.busy():return
        from .diag_overlay_ui import OverlayWindow
        window=getattr(self,"overlay_only_window",None)
        if window is None:
            window=OverlayWindow(embedded=True);self.overlay_only_window=window
            window.setAttribute(C.Qt.WA_DeleteOnClose)
            window.destroyed.connect(lambda *_:setattr(self,"overlay_only_window",None))
        window.show();window.raise_();window.activateWindow()

    def share(self):
        if self.busy() or not self.session or not self.session["reports"]:return
        try:
            records=P.session_reports(self.session,self.report_dir)
            from .report_ui import preview_session
            preview_session(self,records)
        except Exception as e:self.error(str(e))
    def launch_xemu(self):
        if not self.session or self.session["phase"]!="test":return
        from .qualification import waiting
        if waiting(self.session):return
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
            from .qualification import waiting
            if waiting(self.session):raise ValueError("Diagnostic controls are not yet qualified")
            c=self.session["current"]
            if disc!=Path(self.folder)/c["directory"]/c["disc"]:raise ValueError("Test changed before launch")
            P.current_manifest(self.folder,self.session);P.validate_test_media(self.folder,self.session)
            self.render();launch_private(exe,disc,firmware,ram)
            from .session_log import append
            append(self.folder,"xemu_launch_requested",candidate_sha256=c["sha256"],ram_mb=ram)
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
    def open_companion_receiver(self):
        """Advanced research receiver; never infer default-workflow connectivity."""
        if self.companion_receiver is None:
            from .companion_xbc1_ui import CompanionResearchDialog
            self.companion_receiver=CompanionResearchDialog(self)
        self.companion_receiver.show()
        self.companion_receiver.raise_()
        self.companion_receiver.activateWindow()
    def open_hardware_debugger(self):
        if self.hardware_debugger is None:
            from .debugger_ui import DebuggerTab
            self.hardware_debugger=DebuggerTab(self)
            self.hardware_debugger.native_observation.connect(self.native_continuation_result)
            self.hardware_debugger.setWindowFlag(C.Qt.Window,True)
            self.hardware_debugger.setWindowTitle("XBETune Suite — Xbox debugger")
            self.hardware_debugger.resize(760,650)
        self.hardware_debugger.show();self.hardware_debugger.raise_();self.hardware_debugger.activateWindow()
    def return_from_advanced(self,*_):
        self.advanced=None;self.show()
    def error(self,message):
        from .session_log import append
        append(self.folder,"application_error",message=str(message))
        self.status.setText(str(message));W.QMessageBox.warning(self,tr("Could not continue"),str(message))
    def dragEnterEvent(self,event):
        if not self.busy() and event.mimeData().hasUrls() and len(event.mimeData().urls())==1:event.acceptProposedAction()
    def dropEvent(self,event):
        urls=event.mimeData().urls()
        if len(urls)==1 and urls[0].isLocalFile():self.choose_source(urls[0].toLocalFile());event.acceptProposedAction()
    def closeEvent(self,event):
        if self.busy():self.stop();event.ignore();return
        if self.companion_receiver is not None and self.companion_receiver.worker is not None:
            self.companion_receiver.worker.requestInterruption()
            event.ignore()
            self.status.setText(tr("Stopping Companion research listener before closing…"))
            return
        if self.companion_receiver is not None:
            self.companion_receiver.close()
        if self.hardware_debugger is not None and self.hardware_debugger.busy():
            self.hardware_debugger.worker.requestInterruption();event.ignore();self.status.setText(tr("Stopping active debugger; close again after the current read."));return
        if self.hardware_debugger is not None:self.hardware_debugger.close()
        if self.lock:self.lock.unlock()
        super().closeEvent(event)
