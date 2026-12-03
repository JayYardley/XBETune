"""Explicitly user-initiated local debugger connection."""
from PySide6 import QtCore,QtWidgets as W
from .xbdm_reader import Monitor
import json

class QueryWorker(QtCore.QThread):
    success=QtCore.Signal(object)
    failure=QtCore.Signal(str)
    def __init__(self,host,parent=None,probe=None):super().__init__(parent);self.host=host;self.probe=probe
    def run(self):
        try:
            with Monitor(self.host) as m:
                if self.probe:
                    from .stage_probe import capture
                    self.success.emit(capture(self.probe,m))
                else:self.success.emit(m.inspect())
        except Exception as exc:self.failure.emit(str(exc))

class DebuggerTab(W.QWidget):
    def __init__(self,parent=None):
        super().__init__(parent);self.worker=None;self.snapshot=None;self.probe_path=None
        v=W.QVBoxLayout(self)
        info=W.QLabel("Read-only XBDM connection to your own debug-enabled original Xbox (TCP 731). Retail consoles without a compatible monitor are unsupported. No memory writes, execution control or arbitrary commands. Stage probes allow bounded reads of validated generated code and counters only.")
        info.setWordWrap(True);v.addWidget(info)
        row=W.QHBoxLayout();self.host=W.QLineEdit();self.host.setPlaceholderText("Local Xbox IPv4 address");row.addWidget(self.host)
        self.connect_btn=W.QPushButton("Inspect console");self.connect_btn.clicked.connect(self.inspect);row.addWidget(self.connect_btn);v.addLayout(row)
        self.out=W.QPlainTextEdit();self.out.setReadOnly(True);v.addWidget(self.out,1)
        self.probe_btn=W.QPushButton("Read stage probe from running Xbox…");self.probe_btn.clicked.connect(self.read_probe);v.addWidget(self.probe_btn)
        b=W.QPushButton("Export snapshot…");b.clicked.connect(self.save);v.addWidget(b)
    def busy(self):return self.worker is not None and self.worker.isRunning()
    def inspect(self):
        if self.busy():return
        self.probe_path=None;self.snapshot=None;self.connect_btn.setEnabled(False);self.probe_btn.setEnabled(False);self.out.setPlainText("Connecting…")
        self.worker=QueryWorker(self.host.text(),self)
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText)
        self.worker.finished.connect(self.ready);self.worker.start()
    def ready(self):self.connect_btn.setEnabled(True);self.probe_btn.setEnabled(True)
    def read_probe(self):
        if self.busy():return
        p,_=W.QFileDialog.getOpenFileName(self,"Select instrumented XBE probe descriptor","","XBETune probe (*.xbetune-probe.json)")
        if not p:return
        if W.QMessageBox.question(self,"Confirm running game","Only continue if the exact instrumented XBE is running on your own debug-enabled Xbox. Compatible mapped-memory queries are required.")!=W.QMessageBox.Yes:return
        self.probe_path=p;self.snapshot=None;self.connect_btn.setEnabled(False);self.probe_btn.setEnabled(False)
        self.worker=QueryWorker(self.host.text(),self,probe=p);self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText);self.worker.finished.connect(self.ready);self.worker.start()
    def show_result(self,result):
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
