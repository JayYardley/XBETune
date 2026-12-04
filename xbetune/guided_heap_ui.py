"""One guided checkpoint session; no per-capture file management."""
from pathlib import Path
from uuid import uuid4
from PySide6 import QtWidgets as W,QtCore
from . import guided_heap as G,heap_comparison as C
from .xbdm_reader import Monitor,address

class CaptureWorker(QtCore.QThread):
    success=QtCore.Signal(object)
    failure=QtCore.Signal(str)
    def __init__(self,host,pair,role,path,parent=None):
        super().__init__(parent);self.host=host;self.pair=pair;self.role=role;self.path=path
    def run(self):
        try:
            with Monitor(self.host) as m:self.success.emit(G.capture_live(self.pair,self.role,self.path,m))
        except Exception as e:self.failure.emit(str(e))

class GuidedDialog(W.QDialog):
    def __init__(self,pair,pair_path,parent=None):
        super().__init__(parent);self.pair=pair;self.root=Path(pair_path).parent
        self.path=self.root/("guided-session-"+uuid4().hex+".json");self.session=None;self.worker=None;self.result_data=None
        self.setWindowTitle("Guided heap comparison");self.resize(740,570)
        v=W.QVBoxLayout(self)
        self.instructions=W.QLabel("Test the two diagnostic XBEs in separate isolated game copies. Use the same console, saves/game state and original resolution. Restart each build for each run. The debugger reads only verified code and diagnostic memory.");self.instructions.setWordWrap(True);v.addWidget(self.instructions)
        self.host=W.QLineEdit();self.host.setPlaceholderText("Xbox debug monitor IPv4 address");v.addWidget(self.host)
        self.env=W.QComboBox();self.env.addItems(["original_xbox","xemu"]);v.addWidget(self.env)
        self.attest=W.QCheckBox("I will use the exact indicated build, matching hardware and checkpoints, restarting for every run.");v.addWidget(self.attest)
        row=W.QHBoxLayout()
        self.start=W.QPushButton("Start new guided test");self.start.clicked.connect(self.begin);row.addWidget(self.start)
        self.resume=W.QPushButton("Resume saved test…");self.resume.clicked.connect(self.resume_test);row.addWidget(self.resume)
        v.addLayout(row)
        self.progress=W.QProgressBar();self.progress.setRange(0,len(G.ORDER));v.addWidget(self.progress)
        self.step=W.QLabel("");self.step.setWordWrap(True);v.addWidget(self.step)
        self.checks=W.QLabel("");self.checks.setWordWrap(True);v.addWidget(self.checks)
        self.status=W.QLabel("");self.status.setWordWrap(True);v.addWidget(self.status)
        row=W.QHBoxLayout()
        self.capture=W.QPushButton("Checkpoint works — capture memory");self.capture.clicked.connect(self.capture_now);row.addWidget(self.capture)
        self.failure=W.QPushButton("Game failed…");self.failure.clicked.connect(self.fail);row.addWidget(self.failure)
        self.skip=W.QPushButton("Skip / unknown");self.skip.clicked.connect(lambda:self.record("unknown"));row.addWidget(self.skip);v.addLayout(row)
        self.finish=W.QPushButton("Finish and show results");self.finish.clicked.connect(self.done_test);v.addWidget(self.finish)
        self.refresh()
    def busy(self):return self.worker is not None and self.worker.isRunning()
    def refresh(self):
        active=self.session is not None and self.session.current is not None and not self.busy()
        for b in (self.capture,self.failure,self.skip):b.setEnabled(active)
        self.finish.setEnabled(self.session is not None and not self.busy())
        if self.session:
            self.progress.setValue(self.session.position)
            if self.session.current:
                i,role=self.session.current;stage=self.session.rows[i]["stage"]
                start=i%len(C.STAGES)==0
                self.step.setText(f"Run {self.session.rows[i]['run']} — {role}.xbe\n"+("Restart and launch this build. " if start else "")+"Reach: "+stage.replace("_"," "))
                from .test_guidance import guidance,result_help
                self.checks.setText(guidance(stage)+"\n\n"+result_help())
            else:
                self.step.setText("All scheduled checkpoints complete. Show results.");self.checks.clear()
    def begin(self):
        if not self.attest.isChecked():W.QMessageBox.warning(self,"Confirm test conditions","Confirm matched conditions first.");return
        try:
            self.host.setText(address(self.host.text()))
            self.session=G.Session(self.pair,self.env.currentText())
            self.session.save_new(self.path)
        except Exception as e:self.session=None;W.QMessageBox.warning(self,"Session unavailable",str(e));return
        self.activate("Progress saved automatically in one local session file.")

    def activate(self,message):
        for w in (self.start,self.resume,self.host,self.env,self.attest):w.setEnabled(False)
        self.status.setText(message);self.refresh()

    def resume_test(self):
        if self.session is not None:return
        if not self.attest.isChecked():
            W.QMessageBox.warning(self,"Confirm test conditions","Confirm matching hardware and test conditions first.");return
        path,_=W.QFileDialog.getOpenFileName(self,"Select saved guided session",str(self.root),"Guided session (guided-session-*.json);;JSON (*.json)")
        if not path:return
        try:
            restored=G.Session.restore(self.pair,path)
            if restored.current is None:
                self.session=restored;self.path=Path(path);self.env.setCurrentText(restored.environment)
                self.activate("Completed session revalidated. Show results.");return
            self.host.setText(address(self.host.text()))
            resumed=restored.restart_interrupted_run()
            if W.QMessageBox.question(self,"Resume at safe checkpoint",
                f"Retain {resumed.position} of {len(G.ORDER)} scheduled checkpoints. Any interrupted run will restart from its first checkpoint. "
                "Use the same hardware and equivalent game state. The old session remains unchanged.")!=W.QMessageBox.Yes:return
            resumed.save_new(self.path)
            self.session=resumed;self.env.setCurrentText(resumed.environment)
            self.activate("Resumed in a new session file. Restart the indicated build before continuing.")
        except Exception as e:W.QMessageBox.warning(self,"Session refused",str(e))
    def capture_now(self):
        if not self.session or not self.session.current or self.busy():return
        _,role=self.session.current
        self.worker=CaptureWorker(self.host.text(),self.pair,role,self.root/(role+".xbe.xbetune-probe.json"),self)
        self.worker.success.connect(self.capture_succeeded)
        self.worker.failure.connect(self.status.setText)
        self.worker.finished.connect(self.refresh)
        self.worker.start();self.refresh()
        self.status.setText("Checking running build and waiting for a fresh existing memory query…")
    @QtCore.Slot(object)
    def capture_succeeded(self,sample):self.record("works",sample)
    def fail(self):
        if self.busy():return
        outcome,ok=W.QInputDialog.getItem(self,"Record failure","What happened?",list(C.RESULTS[1:-1]),0,False)
        if ok:self.record(outcome)
    def record(self,outcome,sample=None):
        try:
            self.session.record_saved(self.path,outcome,sample)
            self.status.setText("Checkpoint recorded and saved.")
        except Exception as e:self.status.setText("Checkpoint or save refused: "+str(e))
        self.refresh()
    def done_test(self):
        if self.busy() or not self.session:return
        try:self.result_data=self.session.result()
        except Exception as e:W.QMessageBox.warning(self,"Save failed",str(e));return
        self.accept()
    def reject(self):
        if self.busy():self.status.setText("Capture is active; close after it completes.");return
        super().reject()
    def closeEvent(self,event):
        if self.busy():event.ignore();self.status.setText("Capture is active; close after it completes.")
        else:super().closeEvent(event)
