"""Guided failed-patch diagnostic retest, separate from normal history."""
from PySide6 import QtWidgets as W,QtCore,QtGui
from . import diagnostic_retest as D,reports as R
from .xbdm_reader import Monitor
from .xbox_deploy import local_address

class Worker(QtCore.QThread):
    done=QtCore.Signal(object);failed=QtCore.Signal(str);progress=QtCore.Signal(str)
    def __init__(self,fn,parent=None,transfer=False):super().__init__(parent);self.fn=fn;self.transfer=transfer
    def run(self):
        try:self.done.emit(self.fn(self.progress.emit,self.isInterruptionRequested) if self.transfer else self.fn())
        except Exception as e:self.failed.emit(str(e))

class RetestDialog(W.QDialog):
    def __init__(self,folder,s,report_dir,packer,converter,parent=None,*,reservation=False):
        super().__init__(parent);self.worker=None;self.retest=None;self.sample=None;self.output=None;self.result_data=None
        self.report_dir=report_dir;self.pending_accept=False
        self.setWindowTitle("Measure allocation-order result" if reservation else "Investigate failed patch");self.resize(650,350)
        v=W.QVBoxLayout(self)
        self.note=W.QLabel("Selecting a supported diagnostic automatically…");self.note.setWordWrap(True);v.addWidget(self.note)
        self.status=W.QLabel("");self.status.setWordWrap(True);v.addWidget(self.status)
        self.prepare=W.QPushButton("Prepare diagnostic test");self.prepare.clicked.connect(self.prepare_test);v.addWidget(self.prepare)
        self.open=W.QPushButton("Open diagnostic output");self.open.clicked.connect(self.open_output);v.addWidget(self.open)
        self.transfer=W.QPushButton("Transfer diagnostic game to Xbox…");self.transfer.clicked.connect(self.transfer_game);v.addWidget(self.transfer)
        self.cancel=W.QPushButton("Cancel current operation");self.cancel.clicked.connect(self.cancel_transfer);self.cancel.hide();v.addWidget(self.cancel)
        self.host=W.QLineEdit();self.host.setPlaceholderText("Xbox debug monitor IPv4 address");v.addWidget(self.host)
        self.capture=W.QPushButton("Read running diagnostic");self.capture.clicked.connect(self.capture_now);v.addWidget(self.capture)
        self.outcome=W.QComboBox();self.outcome.addItems(["black_screen","freeze","crash","distorted","slow","fmv","hud","no_improvement","works"]);v.addWidget(self.outcome)
        self.save=W.QPushButton("Save diagnostic result");self.save.clicked.connect(self.save_result);v.addWidget(self.save)
        self.close_btn=W.QPushButton("Close");self.close_btn.clicked.connect(self.reject);v.addWidget(self.close_btn)
        if reservation:
            from .reservation_retest import OrderingRetest
            self.start(lambda:OrderingRetest(folder,s,packer,converter,report_dir),self.loaded)
        else:self.start(lambda progress,stopped:D.Retest(folder,s,packer,converter,progress=progress,stopped=stopped),self.loaded,transfer=True)
    def refresh(self):
        busy=self.worker is not None
        self.prepare.setEnabled(not busy and self.retest is not None)
        for w in (self.open,self.capture,self.save,self.outcome):w.setEnabled(not busy and self.output is not None)
        self.close_btn.setEnabled(not busy)
        self.transfer.setEnabled(not busy and self.output is not None and self.output.is_dir())
        self.cancel.setVisible(busy and self.worker.transfer)
        self.cancel.setEnabled(busy and self.worker.transfer)
    def start(self,fn,handler,transfer=False):
        self.handler=handler;self.worker=Worker(fn,self,transfer=transfer)
        self.worker.progress.connect(self.status.setText)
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
        if self.pending_accept:self.pending_accept=False;self.accept()
    def loaded(self,r):
        self.retest=r
        detail=("Uses an existing memory-statistics import after the first failed contiguous allocation; expert review of kernel-call context is required."
                if r.mode=="allocation_pressure" or "stats_slot" in getattr(r,"d",{}) else "No new kernel calls are introduced.")
        self.note.setText("Selected "+r.mode+" observation: "+r.stage+" — "+r.name+". The failed patch is preserved. "+detail)
    def prepare_test(self):
        review="Verify selected code/data padding is unused at runtime and the selected call ABI is appropriate. Use isolated game copies and backed-up saves."
        if self.retest.mode=="allocation_pressure" or "stats_slot" in self.retest.d:
            review+=" Verify that the selected allocator's call context permits MmQueryStatistics after a null return (including IRQL and stack constraints). If uncertain, do not proceed."
        if W.QMessageBox.question(self,"Expert diagnostic review",review+" Prepare a separate diagnostic build?")!=W.QMessageBox.Yes:return
        self.start(lambda:self.retest.prepare(reviewed=True),self.prepared)
    def prepared(self,path):
        self.output=path;self.sample=None
        from .test_guidance import diagnostic_test
        if self.retest.mode=="reservation_outcome":
            from .test_guidance import automatic_test
            instructions="Repeat the same startup, save and scene as the previous uninstrumented ordering test. If the game freezes or loses picture, attempt the diagnostic read before restarting; if unreachable, report the visible outcome without a capture.\n\n"+automatic_test()
        else:instructions=diagnostic_test(self.retest.parent_history.get("when","unknown"))
        self.note.setText(self.note.text()+"\n\n"+instructions)
        self.status.setText(("Run this separate measured build on the same Xbox and repeat the previous test checkpoint, then read the diagnostic before restarting. " if self.retest.mode=="reservation_outcome" else "Run this separate diagnostic build on the same Xbox, reproduce the failure, then read the diagnostic. ")+str(path)+self.retest.media_note)
    def open_output(self):
        QtGui.QDesktopServices.openUrl(QtCore.QUrl.fromLocalFile(str(self.output if self.output.is_dir() else self.output.parent)))
    def transfer_game(self):
        if self.worker or self.output is None or not self.output.is_dir():return
        from .xbox_deploy_ui import DeployDialog
        dialog=DeployDialog(self)
        if self.host.text():dialog.host.setText(self.host.text())
        if not dialog.exec() or not dialog.values:return
        args=dialog.values;dialog.values=None
        self.host.setText(args[0]);self.sample=None
        self.start(lambda progress,stopped:self.retest.deploy(*args,approved=True,progress=progress,stopped=stopped),
                   self.transferred,transfer=True)

    def cancel_transfer(self):
        if self.worker and self.worker.transfer:
            self.worker.requestInterruption();self.cancel.setEnabled(False);self.status.setText("Cancellation requested; finishing the current safe step…")

    def transferred(self,result):
        self.status.setText(f"Verified {result['files_verified']} files. On the Xbox, launch "+result["remote_path"]+"\\default.xbe, reproduce the problem and read the diagnostic.")

    def capture_now(self):
        self.sample=None
        try:host=local_address(self.host.text())
        except ValueError as e:self.failed(str(e));return
        def run():
            with Monitor(host) as m:return self.retest.capture(m)
        self.start(run,self.captured)
    def captured(self,sample):
        self.sample=sample
        message="Verified running diagnostic observations captured."
        if sample.get("mode")=="allocation_pressure":
            if sample.get("failure_observed") and sample.get("statistics_status")==0:
                message+=" Requested bytes: "+str(sample["requested_bytes"])+"; available bytes after failure: "+str(sample["available_pages"]*4096)+"."
            elif sample.get("failure_observed"):message+=" Null return recorded; page statistics unavailable."
            else:message+=" No null return recorded at the selected call site; this does not rule out memory problems."
        if sample.get("mode")=="allocation_order_trace":
            message+=" Recorded "+str(len(sample["events"]))+" entry/return observations; null returns at the two sites: "+str(sample["null_counts"])+(". Trace capacity reached; later events may be missing." if sample["overflow"] else ".")
            if sample.get("release_tracking"):
                message+=" Matched earlier-site releases: "+str(sample["matched_releases"])+(". Lifetime evidence invalid or incomplete." if not sample["lifetime_valid"] else ". Earlier-site live requested bytes at later failures: "+str(sample["first_site_live_at_later_failures"])+".")
            pressure=sample.get("failure_pressure")
            if pressure:
                stats=pressure["statistics"]
                message+=" Linked failure-time available bytes: "+str(stats["available_pages"]*4096)+"." if stats["statistics_status"]==0 else " Linked statistics query failed."
        if sample.get("mode")=="reservation_outcome":
            from .reservation_probe import description
            message+=" "+description(sample)
        self.status.setText(message+" Select the observed result and save.")
    def save_result(self):
        if self.sample is None and W.QMessageBox.question(self,"No capture","Save only the observed diagnostic outcome, without memory evidence?")!=W.QMessageBox.Yes:return
        if self.worker:return
        outcome=self.outcome.currentText();sample=self.sample
        self.start(lambda:self.retest.report(self.report_dir,outcome,sample),self.report_saved)
    def report_saved(self,result):
        self.result_data=result;self.pending_accept=True
    def reject(self):
        if not self.worker:super().reject()
        elif self.worker.transfer:self.cancel_transfer()
    def closeEvent(self,event):
        if self.worker:
            if self.worker.transfer:self.cancel_transfer()
            event.ignore()
        else:super().closeEvent(event)
