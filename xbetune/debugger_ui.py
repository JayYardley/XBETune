"""Explicitly user-initiated local debugger connection."""
from PySide6 import QtCore,QtWidgets as W
from .xbdm_reader import Monitor
import json

class QueryWorker(QtCore.QThread):
    success=QtCore.Signal(object)
    failure=QtCore.Signal(str)
    def __init__(self,host,parent=None,probe=None,arena=None):
        super().__init__(parent);self.host=host;self.probe=probe;self.arena=arena
    def run(self):
        try:
            with Monitor(self.host) as m:
                if self.arena:
                    from .arena_sampler import capture_file
                    path,rank,attempts=self.arena
                    self.success.emit(capture_file(path,m,rank=rank,attempts=attempts,cancelled=self.isInterruptionRequested))
                elif self.probe:
                    from .stage_probe import capture
                    self.success.emit(capture(self.probe,m))
                else:self.success.emit(m.inspect())
        except Exception as exc:self.failure.emit(str(exc))

class DebuggerTab(W.QWidget):
    def __init__(self,parent=None):
        super().__init__(parent);self.worker=None;self.snapshot=None;self.probe_path=None
        self.memory_profile=None;self.memory_path=None;self.memory_host=None;self.pending_checkpoint=None
        v=W.QVBoxLayout(self)
        info=W.QLabel("Read-only XBDM connection to your own debug-enabled original Xbox (TCP 731). Retail consoles without a compatible monitor are unsupported. No memory writes, execution control or arbitrary commands. Stage probes and arena sampling allow bounded reads of validated code and known static slots only.")
        info.setWordWrap(True);v.addWidget(info)
        row=W.QHBoxLayout();self.host=W.QLineEdit();self.host.setPlaceholderText("Local Xbox IPv4 address");row.addWidget(self.host)
        self.connect_btn=W.QPushButton("Inspect console");self.connect_btn.clicked.connect(self.inspect);row.addWidget(self.connect_btn);v.addLayout(row)
        self.out=W.QPlainTextEdit();self.out.setReadOnly(True);v.addWidget(self.out,1)
        self.probe_btn=W.QPushButton("Read stage probe from running Xbox…");self.probe_btn.clicked.connect(self.read_probe);v.addWidget(self.probe_btn)
        row=W.QHBoxLayout()
        self.arena_btn=W.QPushButton("Sample arena usage from running XBE…");self.arena_btn.clicked.connect(self.read_arena);row.addWidget(self.arena_btn)
        self.stop_btn=W.QPushButton("Stop sampling");self.stop_btn.setEnabled(False);self.stop_btn.clicked.connect(self.stop_arena);row.addWidget(self.stop_btn);v.addLayout(row)
        row=W.QHBoxLayout()
        self.checkpoint_btn=W.QPushButton("Record memory checkpoint…");self.checkpoint_btn.clicked.connect(self.record_checkpoint);row.addWidget(self.checkpoint_btn)
        self.reset_checkpoint_btn=W.QPushButton("New memory run");self.reset_checkpoint_btn.clicked.connect(self.reset_checkpoints);row.addWidget(self.reset_checkpoint_btn);v.addLayout(row)
        b=W.QPushButton("Export snapshot…");b.clicked.connect(self.save);v.addWidget(b)
    def busy(self):return self.worker is not None and self.worker.isRunning()
    def inspect(self):
        if self.busy():return
        self.probe_path=None;self.snapshot=None;self.connect_btn.setEnabled(False);self.probe_btn.setEnabled(False);self.arena_btn.setEnabled(False);self.out.setPlainText("Connecting…")
        self.worker=QueryWorker(self.host.text(),self)
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText)
        self.worker.finished.connect(self.ready);self.worker.start()
    def ready(self):
        self.connect_btn.setEnabled(True);self.probe_btn.setEnabled(True);self.arena_btn.setEnabled(True);self.stop_btn.setEnabled(False)
        self.checkpoint_btn.setEnabled(True);self.reset_checkpoint_btn.setEnabled(True);self.pending_checkpoint=None
    def read_arena(self):
        if self.busy():return
        p,_=W.QFileDialog.getOpenFileName(self,"Select exact running game XBE","","Xbox executable (*.xbe)")
        if not p:return
        rank,ok=W.QInputDialog.getInt(self,"Arena selection","Arena rank (largest recognized capacity first)",1,1,128)
        if not ok:return
        attempts,ok=W.QInputDialog.getInt(self,"Sampling window","Number of observations (one-second interval plus read time)",30,1,120)
        if not ok:return
        if W.QMessageBox.question(self,"Confirm running game","Run the exact selected XBE on your own debug-enabled Xbox. Only verified static arena slots are read; observed peaks can miss activity between samples.")!=W.QMessageBox.Yes:return
        self.probe_path=None;self.snapshot=None
        self.connect_btn.setEnabled(False);self.probe_btn.setEnabled(False);self.arena_btn.setEnabled(False);self.stop_btn.setEnabled(True)
        self.out.setPlainText("Scanning arena structure and sampling usage. Play through the desired test stage; Stop sampling ends the current session.")
        self.worker=QueryWorker(self.host.text(),self,arena=(p,rank,attempts))
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText);self.worker.finished.connect(self.ready);self.worker.start()
    def stop_arena(self):
        if self.busy() and self.worker.arena:self.worker.requestInterruption()
    def read_probe(self):
        if self.busy():return
        p,_=W.QFileDialog.getOpenFileName(self,"Select instrumented XBE probe descriptor","","XBETune probe (*.xbetune-probe.json)")
        if not p:return
        if W.QMessageBox.question(self,"Confirm running game","Only continue if the exact instrumented XBE is running on your own debug-enabled Xbox. Compatible mapped-memory queries are required.")!=W.QMessageBox.Yes:return
        self.probe_path=p;self.snapshot=None;self.connect_btn.setEnabled(False);self.probe_btn.setEnabled(False);self.arena_btn.setEnabled(False)
        self.worker=QueryWorker(self.host.text(),self,probe=p);self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText);self.worker.finished.connect(self.ready);self.worker.start()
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
            p,_=W.QFileDialog.getOpenFileName(self,"Select memory ledger probe","","XBETune probe (*.xbetune-probe.json)")
            if not p:return
        try:
            d,_,_=validate_descriptor(p)
            if d.get("mode")!="memory_ledger":raise ValueError("Select a memory ledger probe, not an allocation counter")
            if self.memory_profile and d.get("patched_sha256")!=self.memory_profile["patched_sha256"]:raise ValueError("Game changed; start a new memory run")
            if self.memory_host is not None and self.memory_host!=self.host.text().strip():raise ValueError("Console changed; start a new memory run")
        except Exception as e:W.QMessageBox.warning(self,"Checkpoint refused",str(e));return
        stage,ok=W.QInputDialog.getItem(self,"Current game stage","Where are you in the game?",list(STAGES),0,False)
        if not ok:return
        from .test_guidance import guidance
        if W.QMessageBox.question(self,"Test this checkpoint",guidance(stage)+"\n\nWhen ready, confirm that the exact instrumented game is running on this console and has not restarted since the previous capture. If the game failed, choose No and record the failure in the test report.")!=W.QMessageBox.Yes:return
        self.memory_path=p;self.memory_host=self.host.text().strip();self.pending_checkpoint=stage
        self.probe_path=None;self.snapshot=None
        for b in (self.connect_btn,self.probe_btn,self.arena_btn,self.checkpoint_btn,self.reset_checkpoint_btn):b.setEnabled(False)
        self.worker=QueryWorker(self.host.text(),self,probe=p)
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText);self.worker.finished.connect(self.ready);self.worker.start()
    def show_result(self,result):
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
        if result.get("schema")=="xbetune-stage-sample-v1":
            self.out.setPlainText(json.dumps(result,indent=2))
            if self.probe_path:
                from pathlib import Path
                p=Path(str(self.probe_path).removesuffix(".xbetune-probe.json")+".xbetune-probe-sample.json")
                try:p.write_text(json.dumps(result,indent=2),encoding="utf-8")
                except OSError as e:W.QMessageBox.warning(self,"Sample not saved",str(e))
        else:self.out.setPlainText("\n\n".join(k+"\n"+"\n".join(v) for k,v in result.items()))
    def save(self):
        if self.snapshot is None:return
        path,_=W.QFileDialog.getSaveFileName(self,"Save console snapshot","","JSON (*.json)")
        if path:
            try:
                with open(path,"x",encoding="utf-8") as f:json.dump(self.snapshot,f,indent=2)
            except Exception as e:W.QMessageBox.warning(self,"Export refused",str(e))
