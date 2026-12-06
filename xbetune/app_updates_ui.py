"""One asynchronous updater dialog, independent packages and revisions."""
from pathlib import Path
import os,sys,threading,time
from PySide6 import QtCore as C,QtWidgets as W,QtGui as G
from . import app_updates as U
from .localization import tr

class Worker:
    """Plain Python job; never owns, calls or captures a Qt object.

    A detached job cannot publish to a closed dialog. Cancellation is
    cooperative for I/O, but closing the window never joins a thread.
    Installation remains side-by-side and protected by the installation lock.
    """
    def __init__(self,action,app=None,release=None,record=None,minimum=0):
        self.action=action;self.app=app;self.release=release;self.record=record;self.minimum=minimum
        self.cancel=threading.Event();self.lock=threading.Lock()
        self.stage=None;self.progress=None;self.result=None
        self.thread=threading.Thread(target=self.run,name="xbetune-update-"+action,daemon=True)
    def publish(self,key,value):
        with self.lock:
            if not self.cancel.is_set():setattr(self,key,value)
    def snapshot(self):
        with self.lock:
            values=self.stage,self.progress,self.result
            self.stage=self.progress=None
            return values
    def run(self):
        try:
            if self.action=="check":v=U.check(stopped=self.cancel.is_set,stage=lambda s:self.publish("stage",s))
            else:v=U.install(self.app,self.release,self.record,minimum=self.minimum,
                progress=lambda n,total:self.publish("progress",(n,total)),stopped=self.cancel.is_set)
        except Exception as e:self.publish("result",(False,str(e)))
        else:self.publish("result",(True,v))

class UpdateDialog(W.QDialog):
    def __init__(self,parent,app,central=False):
        super().__init__(parent);self.app=app;self.worker=None;self.release=None;self.rows={};self.restart=None;self.active=None
        self.poll_timer=C.QTimer(self);self.poll_timer.setInterval(50);self.poll_timer.timeout.connect(self.poll_job)
        self.check_deadline=None;self.closed=False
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
        self.release_btn=W.QPushButton(tr("GitHub releases"));self.release_btn.clicked.connect(self.open_releases);row.addWidget(self.release_btn)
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
            label.setText((("Revision "+str(installed)) if installed else tr("Not installed"))+("  ·  Available "+str(available) if available else "")+("  ·  Running "+str(running)+" — "+tr("restart required") if k==self.app and installed>running else ""))
            button.setText(tr("Update") if installed else tr("Install"))
            button.setEnabled(self.worker is None and bool(available and available>installed) and os.name=="nt" and getattr(sys,"frozen",False))
            launch.setEnabled(self.worker is None and bool(found and (k!=self.app or found[1]["development_revision"]>running)))
            launch.setText(tr("Restart into update") if k==self.app else tr("Open"))
        self.check_btn.setEnabled(self.worker is None)
    def start(self,w):
        if self.worker or self.closed:return
        self.worker=w
        self.check_deadline=time.monotonic()+U.CHECK_TIMEOUT if w.action=="check" else None
        self.close_btn.setText(tr("Cancel and close"));self.refresh()
        w.thread.start();self.poll_timer.start()
    def check(self):
        if self.worker or self.closed:return
        self.active=None;self.release=None;self.rows={};self.status.setText(tr("Checking official releases…"));self.start(Worker("check"))
    def update(self,key):
        if self.worker or self.closed or key not in self.rows:return
        self.active=key;self.bar.show();self.bar.setRange(0,0);self.status.setText(tr("Downloading and verifying selected application…"))
        self.start(Worker("install",key,self.release,self.rows[key],self.local(key)))
    def detach_job(self):
        w=self.worker;self.worker=None;self.check_deadline=None;self.poll_timer.stop()
        if w:w.cancel.set()
    def poll_job(self):
        w=self.worker
        if w is None or self.closed:return
        stage,progress,result=w.snapshot()
        if stage is not None:self.status.setText(stage)
        if progress is not None:
            n,total=progress;self.bar.setRange(0,1000);self.bar.setValue(min(1000,max(0,n*1000//max(1,total))))
        if result is None:
            if self.check_deadline is None or time.monotonic()<self.check_deadline:return
            result=(False,tr("Update check timed out. Check again or open GitHub releases."))
        self.detach_job()
        ok,value=result
        if not ok:self.status.setText(value or tr("Update operation failed."))
        elif w.action=="check":
            self.release,self.rows=value;self.status.setText(tr("Release information verified."))
        else:self.status.setText(tr("Update installed. Open the new version when ready. Previous version retained."))
        self.close_btn.setText(tr("Done"));self.bar.hide();self.refresh()
    def open_releases(self):
        G.QDesktopServices.openUrl(C.QUrl("https://github.com/"+U.REPO+"/releases"))
    def open_app(self,key):
        found=U.selected(key)
        if not found:return
        if key==self.app:self.restart=found[0];self.accept()
        else:
            try:U.launch(key,found[0])
            except (OSError,ValueError) as e:self.status.setText(str(e))
    def cancel_or_close(self):
        self.reject()
    def accept(self):
        self.closed=True;self.detach_job();super().accept()
    def reject(self):
        self.closed=True;self.detach_job();super().reject()
    def closeEvent(self,e):
        self.closed=True;self.detach_job();super().closeEvent(e)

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
