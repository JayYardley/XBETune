"""Single workspace and next-action interface for memory recovery."""
from PySide6 import QtWidgets as W,QtCore
from . import recovery_workspace as R,heap_reduction as H,stage_probe,heap_comparison
from .xbdm_reader import Monitor,address
from .guided_heap_ui import GuidedDialog

class Worker(QtCore.QThread):
    done=QtCore.Signal(object);failed=QtCore.Signal(str);progress=QtCore.Signal(str)
    def __init__(self,action,parent=None,cancellable=False):
        super().__init__(parent);self.action=action;self.cancellable=cancellable
    def run(self):
        try:self.done.emit(self.action(self.progress.emit,self.isInterruptionRequested) if self.cancellable else self.action())
        except Exception as e:self.failed.emit(str(e))

class RecoveryDialog(W.QDialog):
    def __init__(self,folder,session,packer="",converter="",parent=None,*,analysis=None):
        super().__init__(parent);self.ws=None;self.worker=None;self.handler=None;self.view=None;self.received=False;self.pending=None;self.refresh_after=True
        self.setWindowTitle("XBETune — Memory recovery investigation");self.resize(720,490)
        v=W.QVBoxLayout(self)
        self.heading=W.QLabel("Preparing isolated investigation…");v.addWidget(self.heading)
        self.info=W.QLabel("No game files are changed. These are experimental XBE-only builds; copy each into an isolated game folder for testing. A compatible debug monitor is required.");self.info.setWordWrap(True);v.addWidget(self.info)
        self.host=W.QLineEdit();self.host.setPlaceholderText("Xbox debug monitor IPv4 address");v.addWidget(self.host)
        self.progress=W.QProgressBar();self.progress.setRange(0,5);v.addWidget(self.progress)
        self.out=W.QPlainTextEdit(readOnly=True);v.addWidget(self.out,1)
        self.next=W.QPushButton("Continue");self.next.clicked.connect(self.next_step);v.addWidget(self.next)
        self.close_btn=W.QPushButton("Close — progress is saved");self.close_btn.clicked.connect(self.reject);v.addWidget(self.close_btn)
        def load(progress,stopped):
            ws=R.Workspace(folder,session,packer,converter,analysis=analysis,progress=progress,stopped=stopped)
            if stopped():raise ValueError("Memory investigation cancelled")
            ws.reset_partial();return ws
        self.start(load,self.loaded,cancellable=True)
    def busy(self):return self.worker is not None
    def start(self,fn,handler,cancellable=False,refresh_after=True):
        if self.busy():return
        self.handler=handler;self.received=False;self.pending=None;self.refresh_after=refresh_after
        self.next.setEnabled(False);self.close_btn.setEnabled(cancellable)
        self.close_btn.setText("Cancel preparation" if cancellable else "Working — progress is saved")
        self.worker=Worker(fn,self,cancellable=cancellable);self.worker.progress.connect(self.heading.setText);self.worker.done.connect(self.completed);self.worker.failed.connect(self.error)
        self.worker.finished.connect(self.ready);self.worker.start()
    @QtCore.Slot(object)
    def completed(self,result):
        self.pending=result;self.received=True
    @QtCore.Slot(str)
    def error(self,message):self.out.appendPlainText("Refused: "+message)
    @QtCore.Slot()
    def ready(self):
        w=self.worker;self.worker=None;w.deleteLater();self.close_btn.setEnabled(True);self.close_btn.setText("Close — progress is saved")
        received,pending,handler,refresh_after=self.received,self.pending,self.handler,self.refresh_after
        self.pending=None;self.received=False
        if received:
            try:handler(pending)
            except Exception as e:self.error(str(e))
        if refresh_after and not self.busy():self.refresh()
    def loaded(self,ws):
        self.ws=ws
    def refresh(self):
        if self.busy():return
        self.next.setEnabled(False);self.view=None
        if not self.ws:return
        ws=self.ws
        def snapshot():
            phase=ws.phase();view={"phase":phase}
            if phase=="capture":view["stage"]=H.STAGES[len(ws.samples())]
            if phase=="reduce":view["plan"]=ws.plan()
            return view
        self.heading.setText("Validating recovery state…")
        self.start(snapshot,self.apply_view,refresh_after=False)
    def apply_view(self,view):
        self.view=view;phase=view["phase"]
        order=("prepare","capture","reduce","pair","compare","review")
        self.progress.setValue(order.index(phase))
        labels={"prepare":"Prepare arena diagnostic","capture":"Capture next gameplay checkpoint",
                "reduce":"Review and export isolated heap reduction","pair":"Prepare matched memory comparison builds",
                "compare":"Run or resume guided memory comparison","review":"Combined 720p experiment exported"}
        self.heading.setText(labels[phase]);self.next.setText(labels[phase]);self.next.setEnabled(phase!="review")
        if phase=="capture":
            from .test_guidance import guidance
            stage=view["stage"]
            self.info.setText("Run "+str(self.ws.arena_root/"arena.xbe")+" at original resolution. Keep this run uninterrupted. Reach "+stage.replace("_"," ")+", then capture.\n\n"+guidance(stage)+"\n\nIf the game fails, stop this run; do not capture a later checkpoint as successful.")
        elif phase=="reduce":
            try:
                plan=view["plan"]
                self.info.setText(H.describe(plan)+"\n\nNo reduction is considered safe until the original-resolution comparison passes.")
                if plan["status"]=="no_reduction_candidate":
                    self.next.setText("Investigate another arena")
                    self.next.setEnabled(True)
                else:self.next.setEnabled(plan["status"]=="review_only")
            except Exception as e:self.info.setText("Reduction unavailable: "+str(e));self.next.setEnabled(False)
        elif phase=="compare":self.info.setText("Run both matched diagnostic builds in "+str(self.ws.pair.parent)+" at original resolution. The guided session saves progress and verifies the running build. If only the reduced build fails, XBETune can offer a smaller trial. A successful completed comparison is required before any combined experiment.")
        elif phase=="review":self.info.setText(str(self.ws.combined)+" — UNVERIFIED, test separately. Original game unchanged.")
    def confirm(self,title,text):
        return W.QMessageBox.question(self,title,text)==W.QMessageBox.Yes
    def offer_multi(self):
        if self.confirm("Prepare combined heap trial","XBETune will look for two independently successful arena reductions with positive measured recovery, rebuild both from the original, and prepare a new original-resolution trial. The previous measurements are not added together. Review both arenas' capacity consumers and resets before testing."):
            self.start(lambda:self.ws.prepare_multi(reviewed=True),lambda p:self.out.appendPlainText("Combined heap trial prepared: "+str(p)+"\nRepeat all matched checkpoints using the new pair."))
    def offer_alternate(self,path=None):
        self.start(lambda:self.ws.next_arena_option(path),lambda choice:self.alternate_ready(path,choice))
    def alternate_ready(self,path,choice):
        if choice is None:
            self.out.appendPlainText("No further untested arena is justified by this evidence.")
            return
        if self.confirm("Investigate another arena","XBETune found another supported candidate: "+choice[1]+". Previous evidence stays intact. This is a new diagnostic, not a combined reduction. Review unused diagnostic storage and single-owner context. Start a fresh original-resolution run?"):
            self.start(lambda:self.ws.next_arena(path,reviewed=True),lambda r:self.out.appendPlainText("New arena diagnostic prepared. Restart this build and follow the checkpoints."))
    def next_step(self):
        if not self.ws or self.busy() or self.view is None:return
        try:
            ws=self.ws;phase=self.view["phase"]
            if phase=="prepare":
                if self.confirm("Expert diagnostic approval","XBETune prepares verified diagnostic storage automatically, expanding the XBE when needed. Confirm the original-mode diagnostic test on an isolated game copy with backed-up saves. Unknown arena ownership remains a research risk."):
                    self.start(lambda:ws.prepare_arena(reviewed=True),lambda r:self.out.appendPlainText("Arena diagnostic prepared: "+str(ws.arena_root/"arena.xbe")))
            elif phase=="capture":
                host=address(self.host.text());stage=self.view["stage"]
                if not self.confirm("Capture checkpoint","Confirm this exact arena diagnostic is running at the indicated checkpoint in the same uninterrupted run."):return
                def capture():
                    with Monitor(host) as m:s=stage_probe.capture(ws.descriptor,m)
                    ws.record(stage,s);return s
                self.start(capture,lambda r:self.out.appendPlainText("Checkpoint saved: "+stage))
            elif phase=="reduce":
                if self.view["plan"]["status"]=="no_reduction_candidate":
                    self.offer_alternate()
                    return
                # The initial budget assumes one 32-bit color and depth buffer,
                # no MSAA; actual combined export independently recomputes cost.
                if not self.confirm("Review heap experiment","Use 32-bit colour/depth, one backbuffer and no MSAA for the initial conservative trial estimate. Independently review all capacity consumers, failure handling and arena resets. Confirm the four checkpoints were captured in one uninterrupted original-mode run. Export only a separate experimental heap-only XBE?"):return
                plan=self.view["plan"]
                maximum=plan["maximum_trial_reduction_bytes"]
                choices={}
                for d in H.TRIAL_DIVISORS:
                    n=maximum//d//H.PAGE*H.PAGE
                    if n and n not in choices.values():choices[d]=n
                if not choices:raise ValueError("No eligible reduction")
                labels={("Recommended bounded trial" if d==1 else "Gentler trial")+f" — {n/H.MIB:.3f} MiB nominal reduction":d for d,n in choices.items()}
                label,ok=W.QInputDialog.getItem(self,"Choose isolated trial","XBETune calculated these options from the recorded checkpoints. Every trial requires the same original-mode comparison.",list(labels),0,False)
                if not ok:return
                self.start(lambda:ws.reduce(reviewed=True,trial_divisor=labels[label]),lambda r:self.out.appendPlainText("Isolated reduction exported: "+r["output"]))
            elif phase=="pair":
                if self.confirm("Expert diagnostic approval","XBETune prepares identical verified diagnostic placements, expanding both copies when needed. Existing statistics-buffer ownership remains a research risk. Test both copies at the original resolution."):
                    self.start(lambda:ws.prepare_pair(reviewed=True),lambda r:self.out.appendPlainText("Matching diagnostic pair prepared."))
            elif phase=="compare":
                mode,ok=W.QInputDialog.getItem(self,"Next action","Choose",["Run / resume guided comparison","Retry smaller reduction from failed comparison","Investigate another arena","Combine independently tested arenas","Export combined 720p from completed session"],0,False)
                if not ok:return
                if mode.startswith("Run"):
                    self.start(ws.verified_pair,self.comparison_ready)
                elif mode.startswith("Combine"):
                    self.offer_multi()
                elif mode.startswith("Investigate"):
                    path,_=W.QFileDialog.getOpenFileName(self,"Select completed comparison",str(ws.pair.parent),"Guided session (guided-session-*.json)")
                    if path:self.offer_alternate(path)
                elif mode.startswith("Retry"):
                    path,_=W.QFileDialog.getOpenFileName(self,"Select failed completed guided session",str(ws.pair.parent),"Guided session (guided-session-*.json)")
                    if path:
                        self.start(lambda:ws.retry_option(path),lambda option:self.retry_ready(path,option))
                else:
                    path,_=W.QFileDialog.getOpenFileName(self,"Select completed guided session",str(ws.pair.parent),"Guided session (guided-session-*.json)")
                    if path and self.confirm("Approve isolated HD test","Confirm original-mode testing was on the same Xbox in 480p, component connection, 720p enabled. Export a separate UNVERIFIED combined XBE?"):
                        self.start(lambda:ws.export_hd(path,approved=True),lambda r:self.out.appendPlainText("Combined test exported: "+r["output"]))
        except Exception as e:self.error(str(e))
        self.refresh()
    def retry_ready(self,path,option):
        if option is None:raise ValueError("No untested smaller trial justified by this comparison")
        if self.confirm("Review smaller reduction",f"Prepare a separate original-resolution trial with {option[1]/H.MIB:.3f} MiB nominal reduction? Previous results are preserved. Review all capacity consumers first."):
            self.start(lambda:self.ws.retry_smaller(path,reviewed=True),lambda r:self.out.appendPlainText("Smaller trial prepared: "+r["output"]))
    def comparison_ready(self,pair):
        ws=self.ws;d=GuidedDialog(pair,ws.pair,self);d.host.setText(self.host.text())
        if d.exec() and d.result_data:
            self.out.setPlainText(heap_comparison.describe(d.result_data))
            path=d.path;status=d.result_data.get("status")
            def options():
                retry=ws.retry_option(path)
                multi=ws.multi_option() if retry is None and status=="partial_observed_recovery" else None
                return retry,multi
            def selected(result):
                retry,multi=result
                if retry:self.retry_ready(path,retry)
                elif multi:self.offer_multi()
                elif status in ("compatibility_failure","partial_observed_recovery","no_consistent_recovery"):self.offer_alternate(path)
            self.start(options,selected)
    def reject(self):
        if not self.busy():super().reject()
        elif self.worker.cancellable:
            self.worker.requestInterruption();self.close_btn.setEnabled(False);self.heading.setText("Cancellation requested…")
    def closeEvent(self,event):
        if self.busy():
            self.reject();event.ignore()
        else:super().closeEvent(event)
