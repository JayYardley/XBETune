"""Guided failed-patch diagnostic retest, separate from normal history."""
from PySide6 import QtWidgets as W,QtCore,QtGui
from . import diagnostic_retest as D,reports as R
from .xbdm_reader import Monitor
from .xbox_deploy import local_address

class Worker(QtCore.QThread):
    done=QtCore.Signal(object);failed=QtCore.Signal(str)
    def __init__(self,fn,parent=None):super().__init__(parent);self.fn=fn
    def run(self):
        try:self.done.emit(self.fn())
        except Exception as e:self.failed.emit(str(e))

class RetestDialog(W.QDialog):
    def __init__(self,folder,s,report_dir,packer,converter,parent=None):
        super().__init__(parent);self.worker=None;self.retest=None;self.sample=None;self.output=None;self.result_data=None
        self.report_dir=report_dir
        self.setWindowTitle("Investigate failed patch");self.resize(650,350)
        v=W.QVBoxLayout(self)
        self.note=W.QLabel("Selecting a supported diagnostic automatically…");self.note.setWordWrap(True);v.addWidget(self.note)
        self.status=W.QLabel("");self.status.setWordWrap(True);v.addWidget(self.status)
        self.prepare=W.QPushButton("Prepare diagnostic test");self.prepare.clicked.connect(self.prepare_test);v.addWidget(self.prepare)
        self.open=W.QPushButton("Open diagnostic output");self.open.clicked.connect(self.open_output);v.addWidget(self.open)
        self.host=W.QLineEdit();self.host.setPlaceholderText("Xbox debug monitor IPv4 address");v.addWidget(self.host)
        self.capture=W.QPushButton("Read running diagnostic");self.capture.clicked.connect(self.capture_now);v.addWidget(self.capture)
        self.outcome=W.QComboBox();self.outcome.addItems(["black_screen","freeze","crash","distorted","slow","fmv","hud","no_improvement","works"]);v.addWidget(self.outcome)
        self.save=W.QPushButton("Save diagnostic result");self.save.clicked.connect(self.save_result);v.addWidget(self.save)
        self.close_btn=W.QPushButton("Close");self.close_btn.clicked.connect(self.reject);v.addWidget(self.close_btn)
        self.start(lambda:D.Retest(folder,s,packer,converter),self.loaded)
    def refresh(self):
        busy=self.worker is not None
        self.prepare.setEnabled(not busy and self.retest is not None)
        for w in (self.open,self.capture,self.save,self.outcome):w.setEnabled(not busy and self.output is not None)
        self.close_btn.setEnabled(not busy)
    def start(self,fn,handler):
        self.handler=handler;self.worker=Worker(fn,self)
        self.worker.done.connect(self.completed);self.worker.failed.connect(self.failed);self.worker.finished.connect(self.ready)
        self.refresh();self.worker.start()
    @QtCore.Slot(object)
    def completed(self,obj):
        try:self.handler(obj)
        except Exception as e:self.failed(str(e))
    @QtCore.Slot(str)
    def failed(self,message):self.status.setText("Diagnostic unavailable: "+message)
    @QtCore.Slot()
    def ready(self):
        w=self.worker;self.worker=None;w.deleteLater();self.refresh()
    def loaded(self,r):
        self.retest=r;self.note.setText("Selected "+r.mode+" observation: "+r.stage+" — "+r.name+". The failed patch is preserved. No new kernel calls are introduced.")
    def prepare_test(self):
        if W.QMessageBox.question(self,"Expert diagnostic review","Verify selected code/data padding is unused at runtime and the selected call ABI is appropriate. Use isolated game copies and backed-up saves. Prepare a separate diagnostic build?")!=W.QMessageBox.Yes:return
        self.start(lambda:self.retest.prepare(reviewed=True),self.prepared)
    def prepared(self,path):
        self.output=path;self.sample=None
        self.status.setText("Run this separate diagnostic build on the same Xbox, reproduce the failure, then read the diagnostic. "+str(path))
    def open_output(self):
        QtGui.QDesktopServices.openUrl(QtCore.QUrl.fromLocalFile(str(self.output if self.output.is_dir() else self.output.parent)))
    def capture_now(self):
        self.sample=None
        try:host=local_address(self.host.text())
        except ValueError as e:self.failed(str(e));return
        def run():
            with Monitor(host) as m:return self.retest.capture(m)
        self.start(run,self.captured)
    def captured(self,sample):
        self.sample=sample;self.status.setText("Verified running diagnostic observations captured. Select the observed result and save.")
    def save_result(self):
        if self.sample is None and W.QMessageBox.question(self,"No capture","Save only the observed diagnostic outcome, without memory evidence?")!=W.QMessageBox.Yes:return
        try:self.result_data=self.retest.report(self.report_dir,self.outcome.currentText(),self.sample);self.accept()
        except Exception as e:self.failed(str(e))
    def reject(self):
        if not self.worker:super().reject()
    def closeEvent(self,event):
        if self.worker:event.ignore()
        else:super().closeEvent(event)
