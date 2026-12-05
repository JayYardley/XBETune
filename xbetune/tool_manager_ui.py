from .localization import tr
from PySide6 import QtWidgets as W,QtCore,QtGui
from pathlib import Path
import shutil
from . import tool_manager as tm

class DownloadWorker(QtCore.QThread):
    progress=QtCore.Signal(str,int,int)
    stage=QtCore.Signal(str)
    done=QtCore.Signal(str,str)
    failed=QtCore.Signal(str,str)
    def __init__(self,keys,parent,local_archive=None):
        super().__init__(parent);self.keys=tuple(keys);self.local_archive=local_archive
    def run(self):
        for key in self.keys:
            if self.isInterruptionRequested():break
            try:
                path=tm.install(key,lambda n,total:self.progress.emit(key,n,total),
                    stopped=self.isInterruptionRequested,local_archive=self.local_archive,
                    stage=lambda s:self.stage.emit(key+": "+s))
                self.done.emit(key,path)
            except Exception as e:self.failed.emit(key,str(e))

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
        self.worker=None;self.labels={};self.buttons=[];self.initial_key=key;self.errors={}
        root=W.QVBoxLayout(self)
        info=W.QLabel(tr("Install the testing tools in one step. xemu requires your own BIOS and MCPX boot ROM. XBETune supplies the public test HDD."))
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
        if self.worker is not None:return
        self.errors={};self.details.clear();self.details.hide()
        self.bar.show();self.bar.setRange(0,0)
        self.status.setText(tr("Preparing tool installation…"))
        for b,_ in self.buttons:b.setEnabled(False)
        self.close_btn.setText(tr("Cancel installation"))
        self.worker=DownloadWorker(keys,self,local);self.worker.progress.connect(self.update_progress)
        self.worker.stage.connect(self.status.setText);self.worker.done.connect(self.completed)
        self.worker.failed.connect(self.error);self.worker.finished.connect(self.finished);self.worker.start()
    def update_progress(self,key,n,total):
        self.bar.setRange(0,total);self.bar.setValue(n);self.bar.setFormat(key+" %p%")
    def completed(self,key,path):
        self.save_path(key,path);self.status.setText(key+": "+tr("Installed. Path saved."))
    def error(self,key,msg):
        self.errors[key]=msg;self.details.appendPlainText(key+": "+msg);self.details.show();self.refresh()
    def finished(self):
        w=self.worker;self.worker=None
        cancelled=w.isInterruptionRequested() if w else False
        if w:w.deleteLater()
        for b,windows in self.buttons:b.setEnabled(not windows or tm.supported())
        self.close_btn.setText(tr("Done"));self.close_btn.setEnabled(True);self.refresh()
        self.status.setText(tr("Installation cancelled.") if cancelled else tr("Some tools failed. See details, retry or import an official download.") if self.errors else tr("Installation complete."))
        if self.initial_key and configured(self.initial_key) and not cancelled and not self.errors:self.accept()
    def finish_or_cancel(self):
        if self.worker:
            self.worker.requestInterruption();self.status.setText(tr("Cancelling installation…"));self.close_btn.setEnabled(False)
        else:self.accept()
    def reject(self):
        if self.worker is not None:self.finish_or_cancel();return
        super().reject()
    def closeEvent(self,event):
        if self.worker is not None:self.finish_or_cancel();event.ignore()
        else:super().closeEvent(event)

def ensure_tool(parent,key):
    p=configured(key)
    if p:return p
    ToolDialog(parent,key).exec()
    return configured(key)
