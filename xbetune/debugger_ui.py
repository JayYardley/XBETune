"""Explicitly user-initiated local debugger connection."""
from PySide6 import QtCore,QtWidgets as W
from .xbdm_reader import Monitor
import json

class QueryWorker(QtCore.QThread):
    success=QtCore.Signal(object)
    failure=QtCore.Signal(str)
    def __init__(self,host,parent=None):super().__init__(parent);self.host=host
    def run(self):
        try:
            with Monitor(self.host) as m:self.success.emit(m.inspect())
        except Exception as exc:self.failure.emit(str(exc))

class DebuggerTab(W.QWidget):
    def __init__(self,parent=None):
        super().__init__(parent);self.worker=None;self.snapshot=None
        v=W.QVBoxLayout(self)
        info=W.QLabel("Read-only XBDM connection to your own debug-enabled original Xbox (TCP 731). Retail consoles without a compatible monitor are unsupported. No memory writes, execution control or arbitrary commands.")
        info.setWordWrap(True);v.addWidget(info)
        row=W.QHBoxLayout();self.host=W.QLineEdit();self.host.setPlaceholderText("Local Xbox IPv4 address");row.addWidget(self.host)
        self.connect_btn=W.QPushButton("Inspect console");self.connect_btn.clicked.connect(self.inspect);row.addWidget(self.connect_btn);v.addLayout(row)
        self.out=W.QPlainTextEdit();self.out.setReadOnly(True);v.addWidget(self.out,1)
        b=W.QPushButton("Export snapshot…");b.clicked.connect(self.save);v.addWidget(b)
    def busy(self):return self.worker is not None and self.worker.isRunning()
    def inspect(self):
        if self.busy():return
        self.snapshot=None;self.connect_btn.setEnabled(False);self.out.setPlainText("Connecting…")
        self.worker=QueryWorker(self.host.text(),self)
        self.worker.success.connect(self.show_result);self.worker.failure.connect(self.out.setPlainText)
        self.worker.finished.connect(lambda:self.connect_btn.setEnabled(True));self.worker.start()
    def show_result(self,result):
        self.snapshot=result
        self.out.setPlainText("\n\n".join(k+"\n"+"\n".join(v) for k,v in result.items()))
    def save(self):
        if self.snapshot is None:return
        path,_=W.QFileDialog.getSaveFileName(self,"Save console snapshot","","JSON (*.json)")
        if path:
            try:
                with open(path,"x",encoding="utf-8") as f:json.dump(self.snapshot,f,indent=2)
            except Exception as e:W.QMessageBox.warning(self,"Export refused",str(e))
