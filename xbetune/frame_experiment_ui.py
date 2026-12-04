from PySide6 import QtWidgets as W,QtCore
from pathlib import Path
import json,uuid
from . import frame_experiment as F
from .xbdm_reader import Monitor
from .xbox_deploy import local_address

class Worker(QtCore.QThread):
    done=QtCore.Signal(object);failed=QtCore.Signal(str)
    def __init__(self,fn,parent):super().__init__(parent);self.fn=fn
    def run(self):
        try:self.done.emit(self.fn(self.isInterruptionRequested))
        except Exception as e:self.failed.emit(str(e))

class PacingDialog(W.QDialog):
    def __init__(self,x,res,parent=None,*,combined=False):
        super().__init__(parent);self.pair=None;self.worker=None;self.samples={};self.consistency_samples={};self.combined=combined;self.review_result=None
        self.setWindowTitle("Experimental frame pacing comparison");self.resize(690,450)
        v=W.QVBoxLayout(self)
        self.info=W.QLabel("A single recognized two-refresh interval may be changed to one. No resolution or game timing constants change. Expert review is required. Use isolated game copies and backed-up saves. Call rate is not displayed FPS.");self.info.setWordWrap(True);v.addWidget(self.info)
        from .online_safety import WARNING
        from .localization import tr
        warning=W.QLabel(tr(WARNING));warning.setWordWrap(True);warning.setStyleSheet("font-weight:600;");v.addWidget(warning)
        self.dual=W.QCheckBox("Also measure a uniquely recognized simulation-update call (requires supported symbols)")
        v.addWidget(self.dual)
        if combined:self.dual.setChecked(True);self.dual.setEnabled(False)
        self.host=W.QLineEdit();self.host.setPlaceholderText("Xbox debug monitor IPv4");v.addWidget(self.host)
        self.role=W.QComboBox();self.role.addItems(["baseline-counter","interval-one-counter"]);v.addWidget(self.role)
        self.log=W.QPlainTextEdit(readOnly=True);v.addWidget(self.log,1)
        self.prepare=W.QPushButton("Prepare matched test XBEs…");self.prepare.clicked.connect(lambda:self.prepare_pair(x,res));v.addWidget(self.prepare)
        self.capture=W.QPushButton("Measure running test (three windows)");self.capture.clicked.connect(lambda:self.measure(False));v.addWidget(self.capture)
        self.consistency=W.QPushButton("Measure consistency (twenty shorter windows)");self.consistency.clicked.connect(lambda:self.measure(True));v.addWidget(self.consistency)
        self.compare_consistency_btn=W.QPushButton("Compare window consistency");self.compare_consistency_btn.clicked.connect(self.compare_consistency);v.addWidget(self.compare_consistency_btn)
        self.compare_btn=W.QPushButton("Review comparison and gameplay timing");self.compare_btn.clicked.connect(self.compare);v.addWidget(self.compare_btn)
        self.cancel=W.QPushButton("Cancel measurement");self.cancel.clicked.connect(lambda:self.worker.requestInterruption() if self.worker else None);v.addWidget(self.cancel)
        self.promote_btn=W.QPushButton("Prepare uninstrumented combined test");self.promote_btn.clicked.connect(self.promote);self.promote_btn.setVisible(combined);v.addWidget(self.promote_btn)
        self.close_btn=W.QPushButton("Close");self.close_btn.clicked.connect(self.reject);v.addWidget(self.close_btn);self.refresh()
    def refresh(self):
        busy=self.worker is not None
        self.prepare.setEnabled(not busy and self.pair is None);self.dual.setEnabled(not busy and self.pair is None and not self.combined);self.capture.setEnabled(not busy and self.pair is not None)
        self.consistency.setEnabled(not busy and self.pair is not None);self.compare_consistency_btn.setEnabled(not busy and len(self.consistency_samples)==2)
        self.promote_btn.setEnabled(not busy and self.combined and self.review_result is not None)
        self.compare_btn.setEnabled(not busy and len(self.samples)==2);self.cancel.setEnabled(busy);self.close_btn.setEnabled(not busy);self.role.setEnabled(not busy)
    def start(self,fn,handler):
        self.handler=handler;self.worker=Worker(fn,self)
        self.worker.done.connect(self.completed);self.worker.failed.connect(self.failed);self.worker.finished.connect(self.ready)
        self.refresh();self.worker.start()
    @QtCore.Slot(object)
    def completed(self,result):
        try:self.handler(result)
        except Exception as e:self.failed(str(e))
    @QtCore.Slot(str)
    def failed(self,message):self.log.appendPlainText("Refused: "+message)
    @QtCore.Slot()
    def ready(self):
        w=self.worker;self.worker=None;w.deleteLater();self.refresh()
    def prepare_pair(self,x,res):
        folder=W.QFileDialog.getExistingDirectory(self,"Select parent of new isolated test folder")
        if not folder:return
        from .online_safety import WARNING
        from .localization import tr
        if W.QMessageBox.question(self,"Expert review","Confirm verified unused storage, the selected presentation call, and compatible hardware. Prepare three separate XBEs?\n\n"+tr(WARNING),W.QMessageBox.Yes|W.QMessageBox.No,W.QMessageBox.No)!=W.QMessageBox.Yes:return
        dual=self.dual.isChecked()
        def run(stopped):
            p=F.Pair(x,res,dual=dual)
            if stopped():raise ValueError("Cancelled")
            p.prepare(Path(folder)/("frame-test-"+uuid.uuid4().hex[:12]),approved=True)
            return p
        self.start(run,self.prepared)
    def prepared(self,p):
        self.pair=p;self.log.appendPlainText("Prepared "+str(p.root)+"\nRun baseline-counter.xbe and interval-one-counter.xbe separately in the same game scene and video mode. interval-one.xbe has no diagnostics; test only after comparison.")
    def measure(self,consistency=False):
        try:host=local_address(self.host.text())
        except ValueError as e:self.failed(str(e));return
        role=self.role.currentText()
        from .test_guidance import pacing_test
        if W.QMessageBox.question(self,"Confirm running build",pacing_test()+"\n\nIs "+role+".xbe running on the same Xbox in the selected repeatable gameplay scene? Do not restart or switch scenes during measurement.")!=W.QMessageBox.Yes:return
        self.review_result=None
        (self.consistency_samples if consistency else self.samples).pop(role,None)
        def run(stopped):
            with Monitor(host) as m:return self.pair.measure(role,m,stopped=stopped,consistency=consistency)
        self.start(run,self.measured)
    def measured(self,s):
        consistency=s.get("schema")=="xbetune-pacing-consistency-v1"
        (self.consistency_samples if consistency else self.samples)[s["role"]]=s
        self.log.appendPlainText(f"{s['role']}: {s['median_calls_per_second']:.2f} selected calls/s (not FPS)")
        if consistency:
            c=s["consistency"]
            self.log.appendPlainText(f"Twenty windows: {c['zero_call_windows']} zero-call, {c['low_activity_windows']} low-activity; variation (MAD) {c['median_absolute_deviation']:.2f} calls/s. Not individual frame times.")
        if s.get("simulation_windows"):
            from statistics import median
            rate=median(w["calls_per_second"] for w in s["simulation_windows"])
            self.log.appendPlainText(f"Selected simulation call: {rate:.2f}/s (not proof of simulation frequency)")
        p=self.pair.root/(s["role"]+"-"+uuid.uuid4().hex[:8]+".json")
        with p.open("x",encoding="utf-8") as f:json.dump(s,f,indent=2)
    def compare_consistency(self):
        if W.QMessageBox.question(self,"Matched conditions","Confirm same Xbox, video mode and repeatable scene for both consistency measurements.")!=W.QMessageBox.Yes:return
        try:
            r=F.compare_consistency(self.pair,self.consistency_samples["baseline-counter"],self.consistency_samples["interval-one-counter"],same_scene=True)
            with (self.pair.root/("consistency-"+uuid.uuid4().hex[:8]+".json")).open("x",encoding="utf-8") as f:json.dump(r,f,indent=2)
            self.log.appendPlainText("Consistency comparison: "+(", ".join(r["flags"]) or "No selected warning triggered")+". "+r["interpretation"])
        except Exception as e:self.failed(str(e))
    def compare(self):
        self.review_result=None;self.refresh()
        if W.QMessageBox.question(self,"Matched conditions","Confirm same Xbox, video mode and repeatable scene for both measurements.")!=W.QMessageBox.Yes:return
        answers={}
        for label,key in (("Movement and gameplay speed","game_speed"),("Audio timing","audio"),("Physics behaviour","physics")):
            value,ok=W.QInputDialog.getItem(self,"Compare with baseline",label,["unknown","same","changed"],0,False)
            if not ok:return
            answers[key]=value
        try:
            r=F.compare(self.pair,self.samples["baseline-counter"],self.samples["interval-one-counter"],same_scene=True,**answers)
            with (self.pair.root/("comparison-"+uuid.uuid4().hex[:8]+".json")).open("x",encoding="utf-8") as f:json.dump(r,f,indent=2)
            self.log.appendPlainText("Comparison: "+r["status"]+"; simulation call rate: "+r["simulation_rate"]+". "+r["interpretation"])
            if self.combined and r["status"]=="review_uninstrumented_test" and r["simulation_rate"]=="within_tolerance":self.review_result=r
            self.refresh()
        except Exception as e:self.failed(str(e))
    def promote(self):
        if self.combined and self.review_result and not self.worker and W.QMessageBox.question(self,"Prepare combined test","Prepare a separate uninstrumented graphics + pacing test? The working parent is preserved. This is not a verified 60 FPS patch.")==W.QMessageBox.Yes:self.accept()
    def reject(self):
        if not self.worker:super().reject()
    def closeEvent(self,event):
        if self.worker:event.ignore()
        else:super().closeEvent(event)
