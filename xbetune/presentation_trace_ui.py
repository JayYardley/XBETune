from PySide6 import QtWidgets as W,QtCore
from pathlib import Path
import json,uuid
from .frame_experiment_ui import Worker
from . import presentation_trace as T
from .xbdm_reader import Monitor
from .xbox_deploy import local_address

class TraceDialog(W.QDialog):
    def __init__(self,x,res,parent=None):
        super().__init__(parent);self.trace=None;self.worker=None
        self.setWindowTitle("Experimental presentation timestamp trace");self.resize(650,410)
        v=W.QVBoxLayout(self)
        note=W.QLabel("Capture 64 selected presentation call-entry timestamps after a fixed number of calls. This is a finite startup-relative trace, not a display FPS measurement. Expert storage review and isolated game copy required.");note.setWordWrap(True);v.addWidget(note)
        f=W.QFormLayout()
        self.skip=W.QComboBox();self.skip.addItems([str(n) for n in T.SKIPS]);f.addRow("Calls to skip",self.skip)
        self.correlated=W.QCheckBox("Also observe a unique graphics allocation call");f.addRow(self.correlated)
        self.host=W.QLineEdit();f.addRow("Xbox debugger IPv4",self.host)
        self.hz=W.QLineEdit();self.hz.setPlaceholderText("Optional independently measured TSC Hz");f.addRow("TSC frequency (Hz)",self.hz);v.addLayout(f)
        self.log=W.QPlainTextEdit(readOnly=True);v.addWidget(self.log,1)
        self.prepare=W.QPushButton("Prepare isolated trace XBE…");self.prepare.clicked.connect(lambda:self.prepare_trace(x,res));v.addWidget(self.prepare)
        self.capture=W.QPushButton("Read completed trace");self.capture.clicked.connect(self.read_trace);v.addWidget(self.capture)
        self.close_btn=W.QPushButton("Close");self.close_btn.clicked.connect(self.reject);v.addWidget(self.close_btn);self.refresh()
    def refresh(self):
        busy=self.worker is not None
        self.prepare.setEnabled(not busy and self.trace is None);self.skip.setEnabled(not busy and self.trace is None);self.correlated.setEnabled(not busy and self.trace is None)
        self.capture.setEnabled(not busy and self.trace is not None);self.close_btn.setEnabled(not busy)
    def start(self,fn,handler):
        self.handler=handler;self.worker=Worker(fn,self);self.worker.done.connect(self.completed);self.worker.failed.connect(self.failed);self.worker.finished.connect(self.ready);self.refresh();self.worker.start()
    @QtCore.Slot(object)
    def completed(self,result):
        try:self.handler(result)
        except Exception as e:self.failed(str(e))
    @QtCore.Slot(str)
    def failed(self,message):self.log.appendPlainText("Refused: "+message)
    @QtCore.Slot()
    def ready(self):
        w=self.worker;self.worker=None;w.deleteLater();self.refresh()
    def prepare_trace(self,x,res):
        folder=W.QFileDialog.getExistingDirectory(self,"Select parent of new isolated trace directory")
        if not folder:return
        if W.QMessageBox.question(self,"Expert review","Confirm unused preloaded storage, selected call semantics, RDTSC support and backed-up saves. Prepare diagnostic build?")!=W.QMessageBox.Yes:return
        skip=int(self.skip.currentText());correlated=self.correlated.isChecked()
        def run(stopped):
            t=T.Trace(x,res,skip,correlated=correlated);t.prepare(Path(folder)/("presentation-trace-"+uuid.uuid4().hex[:12]),approved=True);return t
        self.start(run,self.prepared)
    def prepared(self,t):
        self.trace=t;self.log.appendPlainText("Prepared "+str(t.root)+". Use the XBE with a separate complete game copy. Launch it and reach at least "+str(t.skip+T.CAPACITY)+" presentation calls, then read the trace.")
    def read_trace(self):
        try:host=local_address(self.host.text());hz=float(self.hz.text()) if self.hz.text().strip() else None
        except ValueError as e:self.failed(str(e));return
        def run(stopped):
            with Monitor(host) as m:return self.trace.capture(m,tsc_hz=hz)
        self.start(run,self.captured)
    def captured(self,result):
        from .performance_triage import for_trace
        result["investigation_queue"]=for_trace(result,source=self.trace.x.sha256(),patched=self.trace.session.xbe.sha256())
        with (self.trace.root/("timestamps-"+uuid.uuid4().hex[:8]+".json")).open("x",encoding="utf-8") as f:json.dump(result,f,indent=2)
        self.log.appendPlainText(json.dumps({k:v for k,v in result.items() if k not in ("interval_ticks","intervals")},indent=2))
    def reject(self):
        if not self.worker:super().reject()
    def closeEvent(self,event):
        if self.worker:event.ignore()
        else:super().closeEvent(event)
