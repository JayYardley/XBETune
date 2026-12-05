"""One asynchronous updater dialog, independent packages and revisions."""
from pathlib import Path
import os,sys
from PySide6 import QtCore as C,QtWidgets as W
from . import app_updates as U
from .localization import tr

class Worker(C.QThread):
    done=C.Signal(object);failed=C.Signal(str);progress=C.Signal(int,int);stage=C.Signal(str)
    def __init__(self,parent,action,app=None,release=None,record=None,minimum=0):
        super().__init__(parent);self.action=action;self.app=app;self.release=release;self.record=record;self.minimum=minimum
    def run(self):
        try:
            if self.action=="check":v=U.check(stopped=self.isInterruptionRequested,stage=self.stage.emit)
            else:v=U.install(self.app,self.release,self.record,minimum=self.minimum,progress=self.progress.emit,stopped=self.isInterruptionRequested)
            self.done.emit(v)
        except Exception as e:self.failed.emit(str(e))

class UpdateDialog(W.QDialog):
    def __init__(self,parent,app,central=False):
        super().__init__(parent);self.app=app;self.worker=None;self.release=None;self.rows={};self.restart=None;self.active=None
        self.setWindowTitle(tr("Application updates"));self.resize(620,300)
        v=W.QVBoxLayout(self)
        n=W.QLabel(tr("Each tool has its own download. Updates keep the previous installation and your saved work. Select a tool to install or update."));n.setWordWrap(True);v.addWidget(n)
        self.entries={}
        for key in U.APPS if central else (app,):
            group=W.QGroupBox(U.APPS[key]);row=W.QHBoxLayout(group);label=W.QLabel();label.setWordWrap(True);row.addWidget(label,1)
            update=W.QPushButton(tr("Update"));update.clicked.connect(lambda _,k=key:self.update(k));row.addWidget(update)
            launch=W.QPushButton(tr("Open"));launch.clicked.connect(lambda _,k=key:self.open_app(k));row.addWidget(launch)
            self.entries[key]=(label,update,launch);v.addWidget(group)
        self.status=W.QLabel(tr("Checking official releases…"));self.status.setTextFormat(C.Qt.PlainText);self.status.setWordWrap(True);v.addWidget(self.status)
        self.bar=W.QProgressBar();self.bar.hide();v.addWidget(self.bar)
        row=W.QHBoxLayout();self.check_btn=W.QPushButton(tr("Check again"));self.check_btn.clicked.connect(self.check);row.addWidget(self.check_btn)
        self.close_btn=W.QPushButton(tr("Done"));self.close_btn.clicked.connect(self.cancel_or_close);row.addWidget(self.close_btn);v.addLayout(row)
        self.refresh();C.QTimer.singleShot(0,self.check)
    def local(self,key):
        if key==self.app:return U.current_revision(key)
        sibling=Path(sys.executable).resolve().parent.parent/key
        try:return U.identity(sibling,key)["development_revision"]
        except (OSError,ValueError,KeyError):return 0
    def refresh(self):
        for k,(label,button,launch) in self.entries.items():
            found=U.selected(k);running=self.local(k);installed=max(running,found[1]["development_revision"] if found else 0)
            available=self.rows.get(k,{}).get("revision")
            label.setText((("Revision "+str(installed)) if installed else tr("Not installed"))+("  ·  Available "+str(available) if available else ""))
            button.setText(tr("Update") if installed else tr("Install"))
            button.setEnabled(self.worker is None and bool(available and available>installed) and os.name=="nt" and getattr(sys,"frozen",False))
            launch.setEnabled(self.worker is None and bool(found and (k!=self.app or found[1]["development_revision"]>running)))
            launch.setText(tr("Restart into update") if k==self.app else tr("Open"))
        self.check_btn.setEnabled(self.worker is None)
    def start(self,w):
        if self.worker:return
        self.worker=w;w.done.connect(self.done);w.failed.connect(self.fail);w.progress.connect(self.progress);w.stage.connect(self.check_stage);w.finished.connect(self.worker_finished)
        self.close_btn.setText(tr("Cancel"));self.refresh();w.start()
    def check(self):
        if self.worker:return
        self.active=None;self.release=None;self.rows={};self.status.setText(tr("Checking official releases…"));self.start(Worker(self,"check"))
    def update(self,key):
        if self.worker or key not in self.rows:return
        self.active=key;self.bar.show();self.bar.setRange(0,0);self.status.setText(tr("Downloading and verifying selected application…"))
        self.start(Worker(self,"install",key,self.release,self.rows[key],self.local(key)))
    def done(self,value):
        if self.active is None:self.release,self.rows=value;self.status.setText(tr("Release information verified."))
        else:self.status.setText(tr("Update installed. Open the new version when ready. Previous version retained."))
    def check_stage(self,message):
        if self.worker and not self.worker.isInterruptionRequested():self.status.setText(message)
    def fail(self,message):self.status.setText(message)
    def progress(self,n,total):self.bar.setRange(0,1000);self.bar.setValue(n*1000//max(1,total))
    def worker_finished(self):
        w=self.worker;self.worker=None
        if w:w.deleteLater()
        if w and w.action=="check" and self.status.text().startswith(("Checking ","Cancelling")):self.status.setText(tr("Release check ended without a result. Check again."))
        self.close_btn.setText(tr("Done"));self.bar.hide();self.refresh()
    def open_app(self,key):
        found=U.selected(key)
        if not found:return
        if key==self.app:self.restart=found[0];self.accept()
        else:
            try:U.launch(key,found[0])
            except (OSError,ValueError) as e:self.status.setText(str(e))
    def cancel_or_close(self):
        if self.worker:self.worker.requestInterruption();self.status.setText(tr("Cancelling…"))
        else:self.accept()
    def reject(self):
        if self.worker:self.cancel_or_close()
        else:super().reject()
    def closeEvent(self,e):
        if self.worker:self.cancel_or_close();e.ignore()
        else:super().closeEvent(e)

def show_updates(parent,app,central=False):
    busy=getattr(parent,"busy",None)
    if (callable(busy) and busy()) or getattr(parent,"worker",None):
        W.QMessageBox.information(parent,tr("Application updates"),tr("Finish the active operation before updating."));return
    d=UpdateDialog(parent,app,central);d.exec()
    if d.restart is not None:
        # QWidget.close() returns false when unsaved INI or active debugger
        # prevents closure. Never bypass the application's own close policy.
        if parent.close():
            try:
                if app=="XBETune-Debug":U.remember_portable_tools(Path(sys.executable).parent)
                U.launch(app,d.restart)
            except (ValueError,OSError) as e:
                parent.show();W.QMessageBox.warning(parent,tr("Could not restart"),str(e))
