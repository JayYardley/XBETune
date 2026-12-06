from .localization import tr
from PySide6 import QtWidgets as W,QtCore,QtGui
from pathlib import Path
import shutil,threading,time
from . import tool_manager as tm

class DownloadWorker:
    """Non-Qt job; cancelling never waits for network or touches closed UI."""
    def __init__(self,keys,local_archive=None):
        self.keys=tuple(keys);self.local_archive=local_archive
        self.cancel=threading.Event();self.lock=threading.Lock()
        self.progress=None;self.stage=None;self.results=[];self.finished=False
        self.thread=threading.Thread(target=self.run,name="xbetune-tool-install",daemon=True)
    def publish(self,field,value):
        with self.lock:
            if self.cancel.is_set():return
            if field=="results":self.results.append(value)
            else:setattr(self,field,value)
    def snapshot(self):
        with self.lock:
            values=self.progress,self.stage,self.results[:],self.finished
            self.progress=self.stage=None;self.results.clear()
            return values
    def run(self):
        try:
            for key in self.keys:
                if self.cancel.is_set():break
                try:
                    path=tm.install(key,lambda n,total:self.publish("progress",(key,n,total)),
                        stopped=self.cancel.is_set,local_archive=self.local_archive,
                        stage=lambda s:self.publish("stage",(key,key+": "+s)))
                    self.publish("results",(key,True,path))
                except Exception as e:self.publish("results",(key,False,str(e)))
        finally:self.publish("finished",True)

def configured(key):
    t=tm.TOOLS[key];settings=QtCore.QSettings("xbetune","xbetune")
    p=str(settings.value(t.setting,"") or "")
    if p and Path(p).is_file():return p
    p=tm.installed(key)
    if p:return p
    for name in (("xdvdfs","xdvdfs-cli") if key=="xdvdfs" else (key,)):
        p=shutil.which(name)
        if p:return p
    return ""

class ToolDialog(W.QDialog):
    def __init__(self,parent=None,key=None):
        super().__init__(parent);self.setWindowTitle(tr("Testing tools"));self.resize(680,400)
        self.worker=None;self.labels={};self.buttons=[];self.initial_key=key;self.errors={};self.closed=False
        self.poll_timer=QtCore.QTimer(self);self.poll_timer.setInterval(50);self.poll_timer.timeout.connect(self.poll_job)
        self.job_deadline=None;self.active_key=None
        root=W.QVBoxLayout(self)
        info=W.QLabel(tr("Install testing tools in one step. XBETune can automatically use the experimental OXOS firmware with no MCPX dump, or your own compatible BIOS. The test HDD and EEPROM are managed automatically."))
        info.setWordWrap(True);root.addWidget(info)
        self.all_btn=W.QPushButton(tr("Download and install all missing tools"));self.all_btn.clicked.connect(self.download_all);root.addWidget(self.all_btn)
        self.buttons.append((self.all_btn,True))
        for k,t in tm.TOOLS.items():
            group=W.QGroupBox(f"{t.name} · {t.version}");v=W.QVBoxLayout(group)
            lbl=W.QLabel();lbl.setTextFormat(QtCore.Qt.PlainText);lbl.setWordWrap(True);self.labels[k]=lbl;v.addWidget(lbl)
            row=W.QHBoxLayout()
            for label,callback,windows in (
                ("Download && install",lambda _,k=k:self.download(k),True),
                ("Import official download…",lambda _,k=k:self.import_archive(k),True),
                ("Use installed copy…",lambda _,k=k:self.browse(k),False),
                ("Official download",lambda _,k=k:QtGui.QDesktopServices.openUrl(QtCore.QUrl(tm.TOOLS[k].url)),False)):
                b=W.QPushButton(tr(label));b.clicked.connect(callback);row.addWidget(b);self.buttons.append((b,windows))
                b.setEnabled(not windows or tm.supported())
            v.addLayout(row);root.addWidget(group)
        self.all_btn.setEnabled(tm.supported())
        self.bar=W.QProgressBar();self.bar.hide();root.addWidget(self.bar)
        self.status=W.QLabel("");self.status.setTextFormat(QtCore.Qt.PlainText);self.status.setWordWrap(True);root.addWidget(self.status)
        self.details=W.QPlainTextEdit();self.details.setReadOnly(True);self.details.setMaximumHeight(130);self.details.hide();root.addWidget(self.details)
        self.close_btn=W.QPushButton(tr("Done"));self.close_btn.clicked.connect(self.finish_or_cancel);root.addWidget(self.close_btn);self.refresh()
        if key and not configured(key) and tm.supported():QtCore.QTimer.singleShot(0,lambda:self.download(key))
    def refresh(self):
        for k,l in self.labels.items():l.setText(configured(k) or (tr("Not configured")+(" — "+tr("installation failed") if k in self.errors else "")))
    def save_path(self,key,path):
        store=QtCore.QSettings("xbetune","xbetune");store.setValue(tm.TOOLS[key].setting,path);store.sync()
        if store.status()!=QtCore.QSettings.NoError:self.error(key,"Installed, but local settings could not be saved. Path: "+path)
        self.refresh()
    def browse(self,key):
        path,_=W.QFileDialog.getOpenFileName(self,"Choose installed "+key,"","Executables (*.exe *);;All files (*)")
        if path:self.save_path(key,path)
    def import_archive(self,key):
        path,_=W.QFileDialog.getOpenFileName(self,"Select official "+key+" download","","Official release (*.zip *.exe)")
        if path:self.start((key,),path)
    def download(self,key):self.start((key,))
    def download_all(self):
        keys=tuple(k for k in tm.TOOLS if not configured(k))
        if not keys:self.status.setText(tr("All tools are already configured."));return
        self.start(keys)
    def start(self,keys,local=None):
        if self.worker is not None or self.closed:return
        self.errors={};self.details.clear();self.details.hide()
        self.bar.show();self.bar.setRange(0,0)
        self.status.setText(tr("Preparing tool installation…"))
        for b,_ in self.buttons:b.setEnabled(False)
        self.close_btn.setText(tr("Cancel and close"))
        self.worker=DownloadWorker(keys,local);self.active_key=keys[0]
        self.job_deadline=time.monotonic()+150
        self.worker.thread.start();self.poll_timer.start()
    def detach_job(self):
        w=self.worker;self.worker=None;self.poll_timer.stop();self.job_deadline=None
        if w:w.cancel.set()
    def poll_job(self):
        w=self.worker
        if w is None or self.closed:return
        progress,stage,results,finished=w.snapshot()
        if stage:
            key,message=stage
            if key!=self.active_key:self.active_key=key;self.job_deadline=time.monotonic()+150
            self.status.setText(message)
        if progress:self.update_progress(*progress)
        for key,ok,value in results:
            if ok:self.completed(key,value)
            else:self.error(key,value)
        if finished:self.finish_job()
        elif time.monotonic()>=self.job_deadline:
            self.error(self.active_key,"Installation timed out. Retry or import the official download.")
            self.finish_job()
    def update_progress(self,key,n,total):
        self.bar.setRange(0,max(1,total));self.bar.setValue(min(max(0,n),max(1,total)));self.bar.setFormat(key+" %p% — "+str(n//1024)+" / "+str(total//1024)+" KiB")
    def completed(self,key,path):
        self.save_path(key,path);self.status.setText(key+": "+tr("Installed. Path saved."))
    def error(self,key,msg):
        self.errors[key]=msg;self.details.appendPlainText(key+": "+msg);self.details.show();self.refresh()
    def finish_job(self):
        self.detach_job()
        for b,windows in self.buttons:b.setEnabled(not windows or tm.supported())
        self.close_btn.setText(tr("Done"));self.close_btn.setEnabled(True);self.refresh()
        self.bar.hide()
        self.status.setText(tr("Some tools failed. See details, retry or import an official download.") if self.errors else tr("Installation complete."))
        if self.initial_key and configured(self.initial_key) and not self.errors:self.accept()
    def finish_or_cancel(self):
        if self.worker:self.reject()
        else:self.accept()
    def accept(self):
        self.closed=True;self.detach_job();super().accept()
    def reject(self):
        self.closed=True;self.detach_job();super().reject()
    def closeEvent(self,event):
        self.closed=True;self.detach_job();super().closeEvent(event)

def ensure_tool(parent,key):
    p=configured(key)
    if p:return p
    ToolDialog(parent,key).exec()
    return configured(key)
