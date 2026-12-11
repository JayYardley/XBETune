"""Explicitly user-initiated local debugger connection."""
from PySide6 import QtCore,QtWidgets as W
from .xbdm_reader import Monitor
import json
import queue

class QueryWorker(QtCore.QThread):
    success=QtCore.Signal(object)
    failure=QtCore.Signal(str)
    def __init__(self,host,parent=None,probe=None,arena=None,configuration=None,verify_remote=False,runtime=None,heartbeat=None,surface_prepare=None,multi_live=None,overlay_read=None,native_read=None,companion_analysis=None,native_memory=None,native_comparison=None):
        super().__init__(parent);self.host=host;self.probe=probe;self.arena=arena;self.configuration=configuration;self.verify_remote=verify_remote;self.runtime=runtime;self.heartbeat=heartbeat;self.surface_prepare=surface_prepare;self.multi_live=multi_live;self.overlay_read=overlay_read;self.native_read=native_read;self.companion_analysis=companion_analysis;self.native_memory=native_memory;self.native_comparison=native_comparison;self.mode_requests=queue.Queue(maxsize=1)
        import threading
        self.memory_finish=threading.Event();self.memory_lock=threading.Lock();self.memory_stage_index=0
    def request_overlay_mode(self,mode,identity=None):
        if mode not in (0,1,2) or not (self.heartbeat or self.multi_live and self.multi_live[2] and identity):return
        if self.multi_live:mode=(*identity,mode)
        try:self.mode_requests.get_nowait()
        except queue.Empty:pass
        try:self.mode_requests.put_nowait(mode)
        except queue.Full:pass
    memory_progress=QtCore.Signal(str)
    def memory_stage(self):
        from .native_memory_capture import STAGES
        with self.memory_lock:return STAGES[self.memory_stage_index]
    def advance_memory_stage(self):
        with self.memory_lock:self.memory_stage_index=min(2,self.memory_stage_index+1)
    def run(self):
        try:
            if self.native_comparison:
                from .fmv_native_pair import open_comparison
                self.success.emit(open_comparison(*self.native_comparison));return
            if self.native_memory:
                from .native_overlay import prepare_capture
                from .native_memory_capture import record
                stream=prepare_capture(self.native_memory,stopped=self.isInterruptionRequested,memory_stream=True)
                with Monitor(self.host) as monitor:
                    result=record(stream,monitor,stage=self.memory_stage,finish=self.memory_finish.is_set,
                                  stopped=self.isInterruptionRequested,progress=self.memory_progress.emit)
                self.success.emit(result);return
            if self.companion_analysis:
                from .companion_research import open_report
                self.success.emit(open_report(*self.companion_analysis));return
            if self.surface_prepare:
                from .surface_runtime_probe import prepare
                path,out,kind=self.surface_prepare
                if kind in ("persistent_scene_reuse","persistent_scene_recreation","persistent_scene_draw","persistent_game_draw","persistent_frame_copy","hd_region_composite"):
                    from .persistent_scene_probe import prepare as prepare_reuse
                    result=prepare_reuse(path,out,reviewed=True,helper=str(QtCore.QSettings("xbetune","xbetune").value("xploder_path","")),draw=kind in ("persistent_scene_draw","persistent_game_draw","persistent_frame_copy","hd_region_composite"),capture=kind=="persistent_game_draw",copy=kind in ("persistent_frame_copy","hd_region_composite"),hd=kind=="hd_region_composite",generation=kind=="persistent_scene_recreation",stopped=self.isInterruptionRequested)
                elif kind=="frame_lifecycle":
                    from .frame_lifecycle_probe import prepare as prepare_frame
                    result=prepare_frame(path,out,reviewed=True,helper=str(QtCore.QSettings("xbetune","xbetune").value("xploder_path","")),stopped=self.isInterruptionRequested)
                elif kind in ("direct_scene","direct_scene_binding","direct_scene_state","direct_scene_draw","direct_scene_pixels","direct_scene_render","direct_scene_sampler","direct_scene_normalized","direct_scene_normalized_pixels"):
                    from .direct_scene_probe import prepare as prepare_scene
                    result=prepare_scene(path,out,reviewed=True,helper=str(QtCore.QSettings("xbetune","xbetune").value("xploder_path","")),binding="normalized_pixels" if kind=="direct_scene_normalized_pixels" else "normalized" if kind=="direct_scene_normalized" else "sampler" if kind=="direct_scene_sampler" else "render" if kind=="direct_scene_render" else "pixels" if kind=="direct_scene_pixels" else "draw" if kind=="direct_scene_draw" else "state" if kind=="direct_scene_state" else kind=="direct_scene_binding",stopped=self.isInterruptionRequested)
                elif kind=="ledger":
                    from .guarded_surface_ledger import prepare as prepare_guarded
                    result=prepare_guarded(path,out,reviewed=True,helper=str(QtCore.QSettings("xbetune","xbetune").value("xploder_path","")),stopped=self.isInterruptionRequested)
                elif kind=="fmv_resource_trace":
                    from .fmv_resource_trace import prepare as prepare_trace
                    result=prepare_trace(path,out,reviewed=True,stopped=self.isInterruptionRequested)
                elif kind=="fmv_combined_observation":
                    from .fmv_combined_observation import prepare as prepare_fmv
                    result=prepare_fmv(path,out,reviewed=True,stopped=self.isInterruptionRequested)
                elif kind=="lifetime":
                    from .surface_lifetime import prepare as prepare_pair
                    result=prepare_pair(path,out,reviewed=True,stopped=self.isInterruptionRequested)
                else:result=prepare(path,out,kind,reviewed=True,stopped=self.isInterruptionRequested)
                self.success.emit({"schema":"xbetune-surface-probe-prepared-v1","output_directory":str(out),"descriptor":result});return
            if self.multi_live:
                self.run_multi_live();return
            if self.heartbeat:
                self.run_heartbeat();return
            if self.native_read:
                from .native_overlay import capture
                with Monitor(self.host) as m:result=capture(self.native_read,m,stopped=self.isInterruptionRequested)
                self.success.emit(result);return
            if self.overlay_read:
                from .reviewed_heartbeat import ReviewedHeartbeat
                parent,candidate,path=self.overlay_read
                overlay=ReviewedHeartbeat.from_files(parent,candidate,path,reviewed=True,cancel=self.isInterruptionRequested,read_only=True)
                if self.isInterruptionRequested():return
                with Monitor(self.host) as m:result=overlay.observe(m)
                self.success.emit({"schema":"xbetune-overlay-observation-v1",**result});return
            from . import debug_configuration as DC
            if self.configuration:DC.verify_local(*self.configuration)
            scope=self.configuration[1] if self.configuration else None
            before=None
            with Monitor(self.host) as m:
                if self.runtime:
                    from .runtime_readback import capture
                    self.success.emit(capture(self.runtime,m));return
                if scope and self.verify_remote:before=DC.observe_remote(m,scope)
                if self.arena:
                    from .arena_sampler import capture_file
                    path,rank,attempts=self.arena
                    result=capture_file(path,m,rank=rank,attempts=attempts,cancelled=self.isInterruptionRequested)
                elif self.probe:
                    from .stage_probe import capture
                    result=capture(self.probe,m)
                else:
                    result=m.inspect()
                    # Separate connection for optional launch identity, so a
                    # refused query cannot corrupt the inspection response.
                    try:
                        with Monitor(self.host) as identity_monitor:result["running_image"]=[identity_monitor.running_image()]
                    except (OSError,ValueError):result["running_image"]=["Unavailable on this monitor"]
                    self.success.emit(result);return
                if before is not None:scope=DC.verified_remote(scope,before,DC.observe_remote(m,scope))
            if self.configuration:DC.verify_local(*self.configuration)
            self.success.emit(DC.attach(result,scope))
        except Exception as exc:self.failure.emit(str(exc))

    def run_multi_live(self):
        import time
        from .multi_live import Session
        from .xbdm_reader import DebugError
        bundle,root,heartbeat=self.multi_live
        session=Session(bundle,root,heartbeat=heartbeat,reviewed=True)
        deadline=time.monotonic()+1800
        try:
            while not self.isInterruptionRequested() and time.monotonic()<deadline:
                start=time.monotonic()
                try:
                    try:requested=self.mode_requests.get_nowait()
                    except queue.Empty:requested=None
                    with Monitor(self.host) as m:result=session.tick(m,mode_request=requested)
                except (OSError,DebugError) as exc:
                    # A title switch may interrupt an in-flight read. Only
                    # resume automatically when a fresh monitor confirms
                    # a different running path; never retry a refused write.
                    with Monitor(self.host) as m:current=m.running_image().casefold()
                    if current==session.last_path or session.last_path is None:raise exc
                    result={"schema":"xbetune-multi-live-v1","status":"switch_detected",
                            "guest_connected_verified":False}
                self.success.emit(result)
                while not self.isInterruptionRequested() and time.monotonic()-start<2:self.msleep(50)
        finally:
            self.success.emit({"schema":"xbetune-multi-live-v1","status":"stopped",
                               "run_id":session.run,"guest_connected_verified":False})
    def run_heartbeat(self):
        import time
        from .reviewed_heartbeat import ReviewedHeartbeat
        parent,candidate,console_path=self.heartbeat
        hb=ReviewedHeartbeat.from_files(parent,candidate,console_path,reviewed=True,cancel=self.isInterruptionRequested,read_only=True)
        deadline=time.monotonic()+1800
        with Monitor(self.host) as m:
            while not self.isInterruptionRequested() and time.monotonic()<deadline:
                start=time.monotonic()
                try:requested=self.mode_requests.get_nowait()
                except queue.Empty:requested=None
                if requested is not None:hb.set_overlay_mode(m,requested)
                result=hb.refresh(m) if hb.mailbox is not None else hb.observe(m)
                self.success.emit({"schema":"xbetune-heartbeat-session-v1",**result})
                while not self.isInterruptionRequested() and time.monotonic()-start<1:
                    self.msleep(50)
        self.success.emit({"schema":"xbetune-heartbeat-session-v1","status":"stopped",
                           "guest_connected_verified":False,"candidate_sha256":hb.candidate_sha256})

class DebuggerTab(W.QWidget):
    native_observation=QtCore.Signal(object)
    def __init__(self,parent=None):
        super().__init__(parent);self.worker=None;self.snapshot=None;self.probe_path=None
        self.memory_profile=None;self.memory_path=None;self.memory_host=None;self.pending_checkpoint=None
        self.configuration_path=None
        v=W.QVBoxLayout(self)
        info=W.QLabel("Read-only XBDM connection to your own debug-enabled original Xbox (TCP 731). Retail consoles without a compatible monitor are unsupported. Normal diagnostics are read-only. Reviewed live overlay control writes only the dedicated heartbeat or mode command word. No general memory writes, execution control or arbitrary commands. Stage probes and arena sampling allow bounded reads of validated code and known static slots only.")
        info.setWordWrap(True);v.addWidget(info)
        row=W.QHBoxLayout();self.host=W.QLineEdit();self.host.setPlaceholderText("Local Xbox IPv4 address");row.addWidget(self.host)
        self.connect_btn=W.QPushButton("Inspect console");self.connect_btn.clicked.connect(self.inspect);row.addWidget(self.connect_btn);v.addLayout(row)
        configrow=W.QHBoxLayout();self.config_label=W.QLabel("INI: unknown (optional local revision)");self.config_label.setWordWrap(True);configrow.addWidget(self.config_label,1)
        self.config_btn=W.QPushButton("Select INI…");self.config_btn.clicked.connect(self.select_configuration);configrow.addWidget(self.config_btn)
        self.clear_config_btn=W.QPushButton("Clear");self.clear_config_btn.clicked.connect(self.clear_configuration);configrow.addWidget(self.clear_config_btn);v.addLayout(configrow)
        self.remote_check=W.QCheckBox("Verify deployed INI and running path over XBDM (read-only)");self.remote_check.setChecked(True)
        self.remote_check.setToolTip("Requires compatible xbeinfo running and getfile commands. If unsupported, uncheck to use explicitly attested local evidence.")
        v.addWidget(self.remote_check)
        self.out=W.QPlainTextEdit();self.out.setReadOnly(True);v.addWidget(self.out,1)
        self.probe_btn=W.QPushButton("Read stage probe from running Xbox…");self.probe_btn.clicked.connect(self.read_probe);v.addWidget(self.probe_btn)
        self.runtime_btn=W.QPushButton("Read active INI runtime state…");self.runtime_btn.clicked.connect(self.read_runtime);v.addWidget(self.runtime_btn)
        self.heartbeat_btn=W.QPushButton("Connect reviewed overlay…");self.heartbeat_btn.clicked.connect(self.start_heartbeat);v.addWidget(self.heartbeat_btn)
        row=W.QHBoxLayout();row.addWidget(W.QLabel("Live overlay"))
        self.live_mode=W.QComboBox();self.live_mode.addItems(["None","Basic","Advanced"]);self.live_mode.setEnabled(False);row.addWidget(self.live_mode)
        self.live_apply=W.QPushButton("Apply now");self.live_apply.setEnabled(False);self.live_apply.clicked.connect(self.apply_live_mode);row.addWidget(self.live_apply)
        self.live_status=W.QLabel("Not connected");self.live_identity=None;row.addWidget(self.live_status,1);v.addLayout(row)
        self.overlay_read_btn=W.QPushButton("Check whether overlay is executing (read-only)…");self.overlay_read_btn.clicked.connect(self.read_overlay);v.addWidget(self.overlay_read_btn)
        self.native_read_btn=W.QPushButton("Read native renderer qualification…");self.native_read_btn.clicked.connect(self.read_native);v.addWidget(self.native_read_btn)
        row=W.QHBoxLayout();self.native_memory_btn=W.QPushButton("Record native FMV memory…");self.native_memory_btn.clicked.connect(self.start_native_memory);row.addWidget(self.native_memory_btn)
        self.native_stage_btn=W.QPushButton("Movie begins");self.native_stage_btn.setEnabled(False);self.native_stage_btn.clicked.connect(self.advance_native_memory);row.addWidget(self.native_stage_btn)
        self.native_finish_btn=W.QPushButton("Finish capture");self.native_finish_btn.setEnabled(False);self.native_finish_btn.clicked.connect(self.finish_native_memory);row.addWidget(self.native_finish_btn);v.addLayout(row)
        self.native_compare_btn=W.QPushButton("Compare matched native FMV captures…");self.native_compare_btn.clicked.connect(self.compare_native_memory);v.addWidget(self.native_compare_btn)
        self.multi_live_btn=W.QPushButton("Follow game executables automatically…");self.multi_live_btn.clicked.connect(self.start_multi_live);v.addWidget(self.multi_live_btn)
        self.surface_btn=W.QPushButton("Prepare surface diagnostic copy…");self.surface_btn.clicked.connect(self.prepare_surface);v.addWidget(self.surface_btn)
        row=W.QHBoxLayout()
        self.arena_btn=W.QPushButton("Sample arena usage from running XBE…");self.arena_btn.clicked.connect(self.read_arena);row.addWidget(self.arena_btn)
        self.stop_btn=W.QPushButton("Stop sampling");self.stop_btn.setEnabled(False);self.stop_btn.clicked.connect(self.stop_arena);row.addWidget(self.stop_btn);v.addLayout(row)
        row=W.QHBoxLayout()
        self.checkpoint_btn=W.QPushButton("Record memory checkpoint…");self.checkpoint_btn.clicked.connect(self.record_checkpoint);row.addWidget(self.checkpoint_btn)
        self.reset_checkpoint_btn=W.QPushButton("New memory run");self.reset_checkpoint_btn.clicked.connect(self.reset_checkpoints);row.addWidget(self.reset_checkpoint_btn);v.addLayout(row)
        row=W.QHBoxLayout();self.companion_import=W.QPushButton("Open Companion capture…");self.companion_import.clicked.connect(lambda:self.open_companion(False));row.addWidget(self.companion_import)
        self.companion_compare=W.QPushButton("Compare Companion captures…");self.companion_compare.clicked.connect(lambda:self.open_companion(True));row.addWidget(self.companion_compare);v.addLayout(row)
        self.companion_alloc=W.QPushButton("Analyze Companion allocation trace…");self.companion_alloc.clicked.connect(lambda:self.open_companion(False,True));v.addWidget(self.companion_alloc)
        b=W.QPushButton("Export snapshot…");b.clicked.connect(self.save);v.addWidget(b)
    def compare_native_memory(self):
        if self.busy():return
        manifest,_=W.QFileDialog.getOpenFileName(self,"Select matched FMV pair manifest","","Pair manifest (fmv-pair.json)")
        if not manifest:return
        base,_=W.QFileDialog.getOpenFileNames(self,"Select 1–4 baseline native captures","","JSON (*.json)")
        if not base:return
        candidate,_=W.QFileDialog.getOpenFileNames(self,"Select 1–4 candidate native captures","","JSON (*.json)")
        if not candidate:return
        if len(base)>4 or len(candidate)>4:
            W.QMessageBox.warning(self,"Capture limit","Select at most four captures per variant.");return
        self.snapshot=None;self.native_compare_btn.setEnabled(False)
        self.worker=QueryWorker("",self,native_comparison=(manifest,base,candidate))
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText)
        self.worker.finished.connect(self.ready);self.worker.start()
    def start_native_memory(self):
        if self.busy():return
        p,_=W.QFileDialog.getOpenFileName(self,"Select running native memory diagnostic descriptor","","Native diagnostic (*.xbetune-native.json)")
        if not p:return
        self.snapshot=None;self.native_memory_btn.setEnabled(False)
        self.native_stage_btn.setText("Movie begins");self.native_stage_btn.setEnabled(False);self.native_finish_btn.setEnabled(False)
        self.out.setPlainText("Reconstructing native diagnostic. Start in gameplay before the movie. Use the stage buttons during playback; export the finished capture.")
        self.worker=QueryWorker(self.host.text(),self,native_memory=p)
        self.worker.memory_progress.connect(self.native_memory_progress)
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText)
        self.worker.finished.connect(self.ready);self.worker.start()
    def native_memory_progress(self,message):
        if not self.worker or not self.worker.native_memory or self.worker.memory_finish.is_set():return
        self.out.setPlainText(message)
        self.native_stage_btn.setEnabled(self.worker.memory_stage()!="gameplay_after")
        self.native_finish_btn.setEnabled(True)
    def advance_native_memory(self):
        if not self.worker or not self.worker.native_memory:return
        self.worker.advance_memory_stage()
        after=self.worker.memory_stage()=="gameplay_after"
        self.native_stage_btn.setText("Movie ended" if not after else "Returned to gameplay")
        self.native_stage_btn.setEnabled(not after)
    def finish_native_memory(self):
        if not self.worker or not self.worker.native_memory:return
        self.worker.memory_finish.set();self.native_stage_btn.setEnabled(False);self.native_finish_btn.setEnabled(False)
        self.out.setPlainText("Finishing native capture and verifying executable identity…")
    def open_companion(self,compare=False,allocations=False):
        if self.busy():return
        base,_=W.QFileDialog.getOpenFileName(self,"Open baseline capture" if compare else "Open Companion capture","","Companion capture (*.json)" if compare or allocations else "Companion capture (*.json *.xbt)")
        if not base:return
        candidate=None
        if compare:
            candidate,_=W.QFileDialog.getOpenFileName(self,"Open candidate capture","","Companion capture (*.json)")
            if not candidate:return
        allocation=None
        if allocations:
            allocation,_=W.QFileDialog.getOpenFileName(self,"Open associated allocation trace","","Allocation trace (*.json)")
            if not allocation:return
        self.snapshot=None;self.companion_import.setEnabled(False);self.companion_compare.setEnabled(False);self.companion_alloc.setEnabled(False)
        self.out.setPlainText("Analyzing offline Companion observations…")
        self.worker=QueryWorker("",self,companion_analysis=(base,candidate,allocation));self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText);self.worker.finished.connect(self.ready);self.worker.start()
    def apply_live_mode(self):
        if self.worker and self.live_apply.isEnabled():
            self.worker.request_overlay_mode(self.live_mode.currentIndex(),self.live_identity);self.live_status.setText("Awaiting game acknowledgement")
    def busy(self):return self.worker is not None
    def select_configuration(self):
        if self.busy():return
        path,_=W.QFileDialog.getOpenFileName(self,"Select local copy of the deployed INI","","XBETune Suite INI (xbetune*.ini)")
        if not path:return
        from .debug_configuration import read
        try:read(path)
        except (OSError,ValueError) as exc:W.QMessageBox.warning(self,"Configuration refused",str(exc));return
        self.configuration_path=path
        from pathlib import Path
        self.config_label.setText("INI: "+Path(path).name+" (local copy; runtime consumption unverified)")
    def clear_configuration(self):
        if self.busy():return
        self.configuration_path=None;self.config_label.setText("INI: unknown (optional local revision)")
    def configuration_for(self,patched_sha,source_sha=None):
        if self.configuration_path is None:return None
        from .debug_configuration import matching,clean
        matches=matching(self.configuration_path,patched_sha,source_sha)
        if not matches:raise ValueError("Selected INI contains no exact XBE identity for this probe. Choose the matching revision or clear the INI for an unscoped capture.")
        if len(matches)>1:
            choices=[m["relative_xbe"]+" — "+m["source_sha256"] for m in matches]
            choice,ok=W.QInputDialog.getItem(self,"Running executable identity","Select the exact game-relative XBE (identical bytes may occur at multiple paths).",choices,0,False)
            if not ok:raise ValueError("Configuration selection cancelled")
            scope=matches[choices.index(choice)]
        else:scope=matches[0]
        if clean(scope,patched_sha)!=scope:raise ValueError("Invalid configuration scope")
        if W.QMessageBox.question(self,"Confirm deployed INI revision","Confirm this exact INI revision and game-relative executable are deployed on the console. When enabled, XBETune Suite compares the deployed INI bytes and running path. Actual runtime consumption remains unverified.\n\n"+scope["relative_xbe"]+"\nINI SHA-256: "+scope["ini_sha256"])!=W.QMessageBox.Yes:raise ValueError("Configuration confirmation cancelled")
        return self.configuration_path,scope
    def inspect(self):
        if self.busy():return
        self.probe_path=None;self.snapshot=None;self.connect_btn.setEnabled(False);self.probe_btn.setEnabled(False);self.arena_btn.setEnabled(False);self.out.setPlainText("Connecting…")
        self.worker=QueryWorker(self.host.text(),self)
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText)
        self.worker.finished.connect(self.ready);self.worker.start()
    def ready(self):
        w=self.worker;self.worker=None
        if w:w.deleteLater()
        self.connect_btn.setEnabled(True);self.probe_btn.setEnabled(True);self.arena_btn.setEnabled(True);self.stop_btn.setEnabled(False)
        self.checkpoint_btn.setEnabled(True);self.reset_checkpoint_btn.setEnabled(True);self.runtime_btn.setEnabled(True);self.heartbeat_btn.setEnabled(True);self.surface_btn.setEnabled(True);self.multi_live_btn.setEnabled(True);self.pending_checkpoint=None;self.overlay_read_btn.setEnabled(True);self.native_read_btn.setEnabled(True)
        self.live_mode.setEnabled(False);self.live_apply.setEnabled(False);self.live_status.setText("Not connected");self.live_identity=None
        self.companion_import.setEnabled(True);self.companion_compare.setEnabled(True);self.companion_alloc.setEnabled(True)
        self.native_memory_btn.setEnabled(True);self.native_stage_btn.setEnabled(False);self.native_finish_btn.setEnabled(False);self.native_compare_btn.setEnabled(True)
    def read_arena(self):
        if self.busy():return
        p,_=W.QFileDialog.getOpenFileName(self,"Select exact running game XBE","","Xbox executable (*.xbe)")
        if not p:return
        rank,ok=W.QInputDialog.getInt(self,"Arena selection","Arena rank (largest recognized capacity first)",1,1,128)
        if not ok:return
        attempts,ok=W.QInputDialog.getInt(self,"Sampling window","Number of observations (one-second interval plus read time)",30,1,120)
        if not ok:return
        if W.QMessageBox.question(self,"Confirm running game","Run the exact selected XBE on your own debug-enabled Xbox. Only verified static arena slots are read; observed peaks can miss activity between samples.")!=W.QMessageBox.Yes:return
        try:
            from .xbe import Xbe
            configuration=self.configuration_for(Xbe.load(p).sha256())
        except (OSError,ValueError) as exc:W.QMessageBox.warning(self,"Configuration refused",str(exc));return
        self.probe_path=None;self.snapshot=None
        self.connect_btn.setEnabled(False);self.probe_btn.setEnabled(False);self.arena_btn.setEnabled(False);self.stop_btn.setEnabled(True)
        self.out.setPlainText("Scanning arena structure and sampling usage. Play through the desired test stage; Stop sampling ends the current session.")
        self.worker=QueryWorker(self.host.text(),self,arena=(p,rank,attempts),configuration=configuration,verify_remote=self.remote_check.isChecked())
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText);self.worker.finished.connect(self.ready);self.worker.start()
    def stop_arena(self):
        if self.busy() and (self.worker.arena or self.worker.heartbeat or self.worker.surface_prepare or self.worker.multi_live):self.worker.requestInterruption()
    def prepare_surface(self):
        if self.busy():return
        from pathlib import Path
        from uuid import uuid4
        source,_=W.QFileDialog.getOpenFileName(self,"Select XBE for separate surface diagnostic copy","","Xbox executable (*.xbe)")
        if not source:return
        choices=["FMV resource correlation (finite passive trace)","FMV combined creation and decoder observation (passive, separate test)","FMV texture creation results (passive, separate test)","FMV decoder pitch and conversion (passive, separate test)","Render-target binding requests","Surface creation dimensions and format","Completed surface creation results (HRESULT)","Completed resource release reference counts","Paired resource lifetime and nominal pixel footprint","Continuous selected surface memory ledger","SD scene allocation feasibility (separate test)","SD target binding and restoration (separate test)","SD graphics state-block restoration (separate test)","SD-to-720p offscreen textured draw (separate test)","SD-to-720p private pixel readback (restart after test)","SDK deferred render-state normalization (separate test)","SDK sampler-state normalization (separate test)","SD-to-720p normalized offscreen draw (separate test)","SD-to-720p normalized pixel readback (restart required)","Observe repeated frame boundaries and device lifecycle","Reuse private SD targets across three presentations (separate test)","Reuse SD and 720p targets for three offscreen draws (separate test)","Replay selected original game geometry into private 720p composite (separate test)","Copy original SD backbuffer into private 720p composite (separate test)","Request HD backbuffer and composite SD viewport (experimental 720p output)"]
        selected,ok=W.QInputDialog.getItem(self,"Surface diagnostic","Choose a measurement",choices,0,False)
        if not ok:return
        root=W.QFileDialog.getExistingDirectory(self,"Choose output directory for isolated test copy")
        if not root:return
        message=("Create a separate test that attempts one temporary scene texture and matching depth allocation, then releases owned references before the original presentation call? This adds temporary memory pressure. No HD output or target redirection is performed. Use only as an offline diagnostic on a separate copy."
                 if selected==choices[-15] else "Create a separate diagnostic copy only when the exact named SDK call and unused storage can be identified? No render-target allocation or argument modification is performed. Test this copy separately; results are requested API arguments, not confirmed active GPU targets.")
        if selected==choices[-14]:
            message=("Create a separate offline test that temporarily binds newly allocated scene color/depth resources, then restores and reads back the original target, depth and viewport? "
                     "Getter reference ownership and GPU state restoration require real hardware testing. If restoration is not observed, the diagnostic holds potentially bound references and recommends restarting the title. "
                     "No draw or HD mode change is performed. Do not use this test copy for normal gameplay.")
        if selected==choices[-13]:
            message=("Create a separate offline state-block test that temporarily changes stage-zero texture and a recognized fixed vertex format, then checks restoration? "
                     "The state-block type and getter ownership are reviewed assumptions, not verified retail behavior. A failed restoration can require restarting. No draw or HD mode change is performed.")
        if selected==choices[-12]:
            message=("Run a separate offline experimental textured draw into a newly allocated 1280x720 surface, not the display buffer? "
                     "This adds memory pressure and calls a GPU idle wait that may stall. Selected graphics-state restoration and resource ownership are reviewed assumptions. Restart if the test fails. No HD output or pixel correctness is established.")
        if selected==choices[-11]:
            message=("Prepare a separate offline pixel test? It retains a read-only locked private 720p destination until restart because the unlock contract is unresolved. "
                     "Connect the debugger to sample its test pattern, then restart the title. This does not change the display mode. Allocation, GPU wait and lock may stall or fail on real hardware.")
        if selected==choices[-10]:
            message=("Run a separate offline test of five deferred render-state cache fields? It requires an exact recognized SDK setter and supported build, restores through that same setter, and performs no draw. Cache readback is not GPU verification. Restart if restoration differs.")
        if selected==choices[-9]:
            message=("Run an isolated sampler-state normalization test? Only a complete supported setter body may be invoked. It changes eleven stage-zero cache fields and checks restoration. No draw or GPU correctness is claimed. Restart if restoration differs.")
        if selected==choices[-8]:
            message=("Run an isolated offscreen 720p draw with both exact SDK render and sampler cache contracts? Selected state is normalized and restored, then checked after target restoration. GPU and remaining blend/depth state are not verified. Restart on any restoration failure.")
        if selected==choices[-7]:
            message=("Run a separate normalized 720p offscreen pixel test? The private destination remains locked until restart. Selected cache settings are restored, but full GPU state and blend/depth controls remain unverified. Restart after reading the diagnostic.")
        if selected==choices[-6]:
            message=("Create a separate passive frame-lifecycle observation copy? It counts selected bind, presentation, initialization, reset and release call entries. No GPU allocation or redirection occurs; these are not completed frames or proof of full coverage.")
        if selected==choices[-5]:
            message=("Run a separate offline test retaining one private SD allocation for three presentation entries? It temporarily binds and restores targets but does not draw or change output mode. Known device boundaries invalidate reuse; unrecognized resets and concurrent rendering remain risks. Restart if stopped, invalidated or incomplete.")
        if selected==choices[-4]:
            message=("Run an isolated three-presentation offscreen draw test with retained private SD and 720p resources? It adds memory pressure, may stall on GPU waits and does not change scanout. Restart if incomplete or invalidated. Actual GPU completion and state correctness are unverified.")
        if selected==choices[-3]:
            message=("Run an isolated test that duplicates one selected original depthless game draw into private resources before executing the original draw? It is limited to three eligible draw entries. Extra draw side effects, memory and GPU stalls remain possible. No complete scene capture or display-mode change occurs. Restart after test.")
        if selected==choices[-2]:
            message=("Run a separate three-presentation color-copy test? It checks the actual SD backbuffer and private texture layouts, copies the full color surface and submits a private 720p composite without replaying game draws. Extra memory and GPU waits may stall; copied pixels and HD output are not verified. Restart after test.")
        if selected==choices[-1]:
            message=("Request a real 1280x720 backbuffer with a preserved SD viewport? Use a separate offline copy, a 720p-capable component output and enabled dashboard 720p. Only narrow progressive depthless setups are eligible. This may black-screen, increase memory usage or alter framing. Three bounded composites, then original behavior with the HD mode still requested. Restart the original title to revert. No physical scanout verified.")
        if selected==choices[2]:
            message=("Observe one uniquely linked original movie texture creation call in a separate diagnostic copy? "
                     "The probe preserves all seven original arguments and records completed HRESULTs, width, height and format only. "
                     "No output pointer dereference, texture format modification or new graphics allocation occurs. "
                     "Successful requests do not establish actual allocation size, movie playback or physical RAM savings.")
        if selected==choices[3]:
            message=("Observe pitch, destination height, conversion flags and destination non-nullness at one uniquely recognized Bink copy call? "
                     "The original call and stack cleanup are preserved. No destination memory is read or changed by the probe. "
                     "These are entry arguments, not proof of successful lock or completed copy.")
        if selected==choices[1]:
            message=("Create one isolated passive diagnostic with linked original movie texture creation and decoder copy observations? "
                     "No extra allocations, output reads or argument changes. Same-capture arguments do not prove runtime resource identity or successful playback.")
        if selected==choices[0]:
            message=("Create one finite four-site FMV resource observation? Only the fixed reviewed output slot is read; "
                     "no resource pointers are dereferenced. Records selected call order, not successful locks, decoded pixels or complete lifetimes.")
        generation=False
        if selected==choices[-5]:
            generation=W.QMessageBox.question(self,"Optional reset recreation test","After three successful binding/restoration rounds and returned releases, allow one more fresh allocation batch following a successful original game Reset? Never reuse an invalidated reference. This is a separate experimental copy. No GPU retirement or complete state restoration is proven.")==W.QMessageBox.Yes
        if W.QMessageBox.question(self,"Reviewed experiment",message)!=W.QMessageBox.Yes:return
        out=Path(root)/("xbetune-surface-"+uuid4().hex[:12])
        self.snapshot=None;self.probe_path=None;self.pending_checkpoint=None
        for b in (self.connect_btn,self.probe_btn,self.arena_btn,self.runtime_btn,self.heartbeat_btn,self.surface_btn,
                  self.checkpoint_btn,self.reset_checkpoint_btn):b.setEnabled(False)
        self.stop_btn.setEnabled(True);self.out.setPlainText("Scanning exact executable for a compatible surface observation hook…")
        self.worker=QueryWorker(self.host.text(),self,surface_prepare=(source,out,"persistent_scene_recreation" if generation else ("fmv_resource_trace","fmv_combined_observation","fmv_texture_result","fmv_copy_arguments","binding","creation","creation_result","release_result","lifetime","ledger","direct_scene","direct_scene_binding","direct_scene_state","direct_scene_draw","direct_scene_pixels","direct_scene_render","direct_scene_sampler","direct_scene_normalized","direct_scene_normalized_pixels","frame_lifecycle","persistent_scene_reuse","persistent_scene_draw","persistent_game_draw","persistent_frame_copy","hd_region_composite")[choices.index(selected)]))
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText)
        self.worker.finished.connect(self.ready);self.worker.start()
    def start_multi_live(self):
        if self.busy():return
        from pathlib import Path
        manifest,_=W.QFileDialog.getOpenFileName(self,"Select multi-executable diagnostic export","","Diagnostic bundle (multi-diagnostics.json)")
        if not manifest:return
        root,ok=W.QInputDialog.getText(self,"Deployed combined game","Enter exact console game root (for example D:\\\\ or E:\\\\Games\\\\Game):")
        if not ok:return
        choice=W.QMessageBox.question(self,"Follow game diagnostics",
            "Connect to your own debug-enabled Xbox running the selected combined game. Verify the reported running path, local probe code and remote INI for each observed executable. Save local per-executable snapshots for up to 30 minutes. Enable reviewed live overlay control and red/green heartbeat writes? Yes permits only verified dedicated mailbox writes; No keeps this session read-only.",
            W.QMessageBox.Yes|W.QMessageBox.No|W.QMessageBox.Cancel,W.QMessageBox.No)
        if choice==W.QMessageBox.Cancel:return
        self.snapshot=None;self.probe_path=None;self.pending_checkpoint=None
        for b in (self.connect_btn,self.probe_btn,self.arena_btn,self.runtime_btn,self.heartbeat_btn,self.surface_btn,
                  self.multi_live_btn,self.checkpoint_btn,self.reset_checkpoint_btn):b.setEnabled(False)
        self.stop_btn.setEnabled(True);self.out.setPlainText("Checking combined game and connecting to its running executable…")
        self.worker=QueryWorker(self.host.text(),self,multi_live=(Path(manifest).parent,root,choice==W.QMessageBox.Yes))
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText)
        self.worker.finished.connect(self.ready);self.worker.start()
    def start_heartbeat(self):
        if self.busy():return
        candidate,_=W.QFileDialog.getOpenFileName(self,"Select reviewed heartbeat overlay XBE","","Xbox executable (*.xbe)")
        if not candidate:return
        parent,_=W.QFileDialog.getOpenFileName(self,"Select matching clean parent XBE","","Xbox executable (*.xbe)")
        if not parent:return
        path,ok=W.QInputDialog.getText(self,"Exact deployed XBE path","Running XBE path reported by Inspect console (include drive or device path):")
        if not ok:return
        if W.QMessageBox.question(self,"Enable connection indicator",
            "Connect only to your own debug-enabled Xbox running this reviewed candidate. XBETune Suite will revalidate its generated code and write only the dedicated heartbeat sequence (when installed) and explicitly selected None/Basic/Advanced command word (when supported), for up to 30 minutes or until stopped. The guest turns red after the heartbeat expires. Unsupported monitors remain offline.")!=W.QMessageBox.Yes:return
        self.probe_path=None;self.snapshot=None;self.pending_checkpoint=None
        for b in (self.connect_btn,self.probe_btn,self.arena_btn,self.runtime_btn,self.heartbeat_btn,self.surface_btn,
                  self.checkpoint_btn,self.reset_checkpoint_btn):b.setEnabled(False)
        self.stop_btn.setEnabled(True);self.out.setPlainText("Validating local candidate and connecting to overlay…")
        self.worker=QueryWorker(self.host.text(),self,heartbeat=(parent,candidate,path))
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText)
        self.worker.finished.connect(self.ready);self.worker.start()
    def read_native(self):
        if self.busy():return
        p,_=W.QFileDialog.getOpenFileName(self,"Select native renderer self-test descriptor","","Native renderer (*.xbetune-native.json)")
        if not p:return
        self.read_native_path(p)

    def read_native_path(self,p):
        if self.busy() or not p:return
        self.snapshot=None;self.probe_path=None;self.pending_checkpoint=None
        self.native_read_btn.setEnabled(False);self.out.setPlainText("Verifying exact running native renderer candidate and reading private raster result…")
        self.worker=QueryWorker(self.host.text(),self,native_read=p)
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText)
        self.worker.finished.connect(self.ready);self.worker.start()

    def read_overlay(self):
        if self.busy():return
        candidate,_=W.QFileDialog.getOpenFileName(self,"Select instrumented overlay XBE","","Xbox executable (*.xbe)")
        if not candidate:return
        parent,_=W.QFileDialog.getOpenFileName(self,"Select its exact clean parent XBE","","Xbox executable (*.xbe)")
        if not parent:return
        path,ok=W.QInputDialog.getText(self,"Exact deployed XBE path","Enter the running XBE path reported by Inspect console:")
        if not ok:return
        self.snapshot=None;self.probe_path=None;self.pending_checkpoint=None
        self.overlay_read_btn.setEnabled(False);self.out.setPlainText("Reconstructing overlay bytes and checking live hook and counters…")
        self.worker=QueryWorker(self.host.text(),self,overlay_read=(parent,candidate,path))
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText);self.worker.finished.connect(self.ready);self.worker.start()
    def read_runtime(self):
        if self.busy():return
        p,_=W.QFileDialog.getOpenFileName(self,"Select reviewed runtime-probe.json bundle","","Runtime probe (runtime-probe.json)")
        if not p:return
        if W.QMessageBox.question(self,"Confirm running runtime probe","Run the exact exported experimental XBE on your own debug-enabled Xbox. The debugger verifies its signatures, retrieves the matching remote INI automatically and reads bounded runtime state without writes.")!=W.QMessageBox.Yes:return
        self.probe_path=None;self.snapshot=None
        self.runtime_btn.setEnabled(False);self.out.setPlainText("Reading verified probe state and deployed configuration…")
        self.worker=QueryWorker(self.host.text(),self,runtime=p)
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText);self.worker.finished.connect(self.ready);self.worker.start()
    def read_probe(self):
        if self.busy():return
        p,_=W.QFileDialog.getOpenFileName(self,"Select instrumented XBE probe descriptor","","XBETune Suite probe (*.xbetune-probe.json)")
        if not p:return
        if W.QMessageBox.question(self,"Confirm running game","Only continue if the exact instrumented XBE is running on your own debug-enabled Xbox. Compatible mapped-memory queries are required.")!=W.QMessageBox.Yes:return
        try:
            from .stage_probe import validate_descriptor
            d,_,_=validate_descriptor(p)
            configuration=self.configuration_for(d["patched_sha256"],d["source_sha256"])
        except (OSError,ValueError) as exc:W.QMessageBox.warning(self,"Configuration refused",str(exc));return
        self.probe_path=p;self.snapshot=None;self.connect_btn.setEnabled(False);self.probe_btn.setEnabled(False);self.arena_btn.setEnabled(False)
        self.worker=QueryWorker(self.host.text(),self,probe=p,configuration=configuration,verify_remote=self.remote_check.isChecked());self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText);self.worker.finished.connect(self.ready);self.worker.start()
    def reset_checkpoints(self):
        if self.busy():return
        self.memory_profile=None;self.memory_path=None;self.memory_host=None;self.snapshot=None
        self.out.setPlainText("New memory run. Select a memory ledger probe after starting the game.")
    def record_checkpoint(self):
        if self.busy():return
        from .memory_checkpoints import STAGES
        from .stage_probe import validate_descriptor
        p=self.memory_path
        if p is None:
            p,_=W.QFileDialog.getOpenFileName(self,"Select memory ledger probe","","XBETune Suite probe (*.xbetune-probe.json)")
            if not p:return
        try:
            d,_,_=validate_descriptor(p)
            if d.get("mode")!="memory_ledger":raise ValueError("Select a memory ledger probe, not an allocation counter")
            if self.memory_profile and d.get("patched_sha256")!=self.memory_profile["patched_sha256"]:raise ValueError("Game changed; start a new memory run")
            if self.memory_host is not None and self.memory_host!=self.host.text().strip():raise ValueError("Console changed; start a new memory run")
            configuration=self.configuration_for(d["patched_sha256"],d["source_sha256"])
            scope=configuration[1] if configuration else None
            if scope and self.remote_check.isChecked():
                from .debug_configuration import verified_remote
                scope=verified_remote(scope,"comparison","comparison")  # expected scope only; no capture or verification yet
            if self.memory_profile and self.memory_profile.get("debug_configuration")!=scope:raise ValueError("INI revision, executable path or verification mode changed; start a new memory run")
        except Exception as e:W.QMessageBox.warning(self,"Checkpoint refused",str(e));return
        stage,ok=W.QInputDialog.getItem(self,"Current game stage","Where are you in the game?",list(STAGES),0,False)
        if not ok:return
        from .test_guidance import guidance
        if W.QMessageBox.question(self,"Test this checkpoint",guidance(stage)+"\n\nWhen ready, confirm that the exact instrumented game is running on this console and has not restarted since the previous capture. If the game failed, choose No and record the failure in the test report.")!=W.QMessageBox.Yes:return
        self.memory_path=p;self.memory_host=self.host.text().strip();self.pending_checkpoint=stage
        self.probe_path=None;self.snapshot=None
        for b in (self.connect_btn,self.probe_btn,self.arena_btn,self.checkpoint_btn,self.reset_checkpoint_btn):b.setEnabled(False)
        self.worker=QueryWorker(self.host.text(),self,probe=p,configuration=configuration,verify_remote=self.remote_check.isChecked())
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText);self.worker.finished.connect(self.ready);self.worker.start()
    def show_result(self,result):
        if result.get("schema")=="xbetune-fmv-native-comparison-v1":
            self.snapshot=result
            self.out.setPlainText("Matched FMV memory research — "+result["status"].replace("_"," ")+"\n\n"+json.dumps(result,indent=2));return
        if result.get("schema")=="xbetune-native-memory-result-v1":
            self.snapshot=result["capture"]
            self.out.setPlainText("Native FMV memory capture — export snapshot to keep the raw observations.\n\n"+json.dumps(result["summary"],indent=2)+("\n"+result["error"] if result.get("error") else ""));return
        if result.get("schema") in ("xbetune-companion-research-plan-v1","xbetune-companion-xbt1-observation-v1"):
            from .companion_research import display
            self.snapshot=result;self.out.setPlainText(display(result));return
        if self.pending_checkpoint is not None:
            from .memory_checkpoints import append
            from pathlib import Path
            try:
                profile=append(self.memory_profile,result,self.pending_checkpoint,same_run_attested=True)
                self.memory_profile=profile;self.snapshot=profile
                p=Path(str(self.memory_path).removesuffix(".xbetune-probe.json")+".xbetune-memory-checkpoints.json")
                p.write_text(json.dumps(profile,indent=2),encoding="utf-8")
                self.out.setPlainText(json.dumps(profile,indent=2))
            except (OSError,ValueError) as e:W.QMessageBox.warning(self,"Memory checkpoint not saved",str(e))
            return
        self.snapshot=result
        if result.get("schema")=="xbetune-multi-live-v1":
            control=result.get("overlay_control");identity=(result.get("relative_xbe"),result.get("patched_sha256"))
            if control and control.get("status")!="changing" and result.get("status")=="observed":
                if identity!=self.live_identity and control.get("applied_mode") in (0,1,2):self.live_mode.setCurrentIndex(control["applied_mode"])
                self.live_identity=identity;self.live_mode.setEnabled(True);self.live_apply.setEnabled(True)
                self.live_status.setText(str(identity[0])+" · "+(["None","Basic","Advanced"][control["applied_mode"]] if control.get("applied_mode") in (0,1,2) else "awaiting hook")+(" · pending" if control.get("status")=="pending" else ""))
            else:self.live_identity=None;self.live_mode.setEnabled(False);self.live_apply.setEnabled(False);self.live_status.setText("No live mode available")
            self.out.setPlainText(json.dumps(result,indent=2));return
        if result.get("schema")=="xbetune-surface-probe-prepared-v1":
            self.out.setPlainText("Separate copy prepared. Run the matching executable on your test Xbox and use Read stage probe from running Xbox to select its local .xbetune-probe.json.\n\n"+json.dumps(result,indent=2));return
        if result.get("schema")=="xbetune-heartbeat-session-v1":
            state="CONNECTED" if result.get("guest_connected_verified") else "OFFLINE / awaiting guest acknowledgement"
            if result.get("status")=="stopped":state="STOPPED — guest heartbeat expires locally"
            control=result.get("overlay_control")
            if control and control.get("status")!="changing":
                if not self.live_mode.isEnabled() and control.get("applied_mode") in (0,1,2):self.live_mode.setCurrentIndex(control["applied_mode"])
                self.live_mode.setEnabled(True);self.live_apply.setEnabled(True)
                self.live_status.setText("Game: "+(["None","Basic","Advanced"][control["applied_mode"]] if control.get("applied_mode") in (0,1,2) else "awaiting hook")+(" · pending" if control.get("status")=="pending" else ""))
            self.out.setPlainText(state+"\n\n"+json.dumps(result,indent=2));return
        if result.get("schema")=="xbetune-native-overlay-observation-v1":
            if result.get("kind")=="loader_entry":message="SDK-independent loader bootstrap executed." if result.get("bootstrap_execution_observed") else "Loader bootstrap execution not observed."
            elif result.get("kind")=="display_mode_observation":message="Display-mode request/return observed." if result.get("last_completed_request") else "No completed display-mode observation."
            elif result.get("kind")=="scanout_observation":message="Recurring scanout observed; PVIDEO activity recorded separately." if result.get("scanout_observed") else "No stable scanout observations yet."
            elif result.get("kind")=="allocation_observation":message="Allocation activity observed. No RAM savings inferred." if result.get("observed_site_count") else "No stable allocation activity captured; try again after gameplay."
            elif result.get("kind")=="memory_timing_observation":message="Headless memory/timing observation captured." if result.get("metrics_sampled") else "Headless metrics have not updated yet."
            elif result.get("kind")=="private_live_panel":message="Live private native panel updates observed." if result.get("private_panel_rendered") else "Native panel has not updated."
            else:message="Private native raster self-test passed." if result.get("selftest_passed") else "Private native raster self-test not yet passed."
            self.out.setPlainText(message+"\nThis does not establish visible game pixels.\n\n"+json.dumps(result,indent=2));self.native_observation.emit(result);return
        if result.get("schema")=="xbetune-overlay-observation-v1":
            messages={"counters_unavailable":"Counters could not be read consistently.","no_hook_execution_observed":"No entry into the installed hook has been observed.","hook_observed_no_drawing":"The hook executed, but no drawing call has been observed. Check the accepted mode and startup guard.","draw_entered_no_return_observed":"Drawing was attempted, but no return has been observed.","clear_return_observed_visibility_unverified":"Clear returned; if no overlay is visible, investigate the active target, viewport, clipping and later rendering."}
            self.out.setPlainText(messages.get(result.get("execution_assessment"),"Counter evidence is inconclusive.")+"\nLive hook/code matched. Counter observations do not prove visible pixels.\n\n"+json.dumps(result,indent=2));return
        if result.get("schema")=="xbetune-runtime-readback-v1":
            self.out.setPlainText(json.dumps(result,indent=2));return
        if result.get("schema")=="xbetune-stage-sample-v1":
            message=""
            if result.get("mode")=="frame_timing":
                from .sync_research import guidance
                finding=guidance(result)
                if finding:message="\n".join(finding)+"\nCPU elapsed wait only; displayed FPS and GPU execution time are unknown.\n\n"
            if result.get("mode")=="runtime_scale_trial":
                from .runtime_scale_trial import assessment
                decision=assessment(result);status=decision["status"]
                message={"consistent_measured_benefit":"Consistent measured timing benefit in this trial. Verify image detail and gameplay separately.",
                         "benefit_not_established":"Reduced scale did not establish a consistent timing benefit. Prefer original scale.",
                         "incomplete_or_invalid":"Trial incomplete or invalidated; do not infer performance benefit."}[status]+"\n\n"
            self.out.setPlainText(message+json.dumps(result,indent=2))
            if self.probe_path:
                from pathlib import Path
                p=Path(str(self.probe_path).removesuffix(".xbetune-probe.json")+".xbetune-probe-sample.json")
                try:p.write_text(json.dumps(result,indent=2),encoding="utf-8")
                except OSError as e:W.QMessageBox.warning(self,"Sample not saved",str(e))
        else:self.out.setPlainText("\n\n".join(k+"\n"+"\n".join(v) for k,v in result.items()))
    def closeEvent(self,event):
        if self.busy():
            self.worker.requestInterruption();self.out.appendPlainText("Stopping debugger; close again after the current safe read finishes.");event.ignore();return
        super().closeEvent(event)
    def save(self):
        if self.snapshot is None:return
        path,_=W.QFileDialog.getSaveFileName(self,"Save console snapshot","","JSON (*.json)")
        if path:
            try:
                with open(path,"x",encoding="utf-8") as f:json.dump(self.snapshot,f,indent=2)
            except Exception as e:W.QMessageBox.warning(self,"Export refused",str(e))
