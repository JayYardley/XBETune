from .localization import tr
from PySide6 import QtWidgets as W,QtCore
from pathlib import Path
import shutil
from . import tool_manager as tm

class DownloadWorker(QtCore.QThread):
    progress=QtCore.Signal(int,int)
    done=QtCore.Signal(str)
    failed=QtCore.Signal(str)
    def __init__(self,key,parent):super().__init__(parent);self.key=key
    def run(self):
        try:self.done.emit(tm.install(self.key,self.progress.emit))
        except Exception as e:self.failed.emit(str(e))

def configured(key):
    t=tm.TOOLS[key];settings=QtCore.QSettings("xbetune","xbetune")
    p=str(settings.value(t.setting,""))
    if Path(p).is_file():return p
    for name in (("xemu",) if key=="xemu" else ("xdvdfs","xdvdfs-cli")):
        p=shutil.which(name)
        if p:return p
    return ""

class ToolDialog(W.QDialog):
    def __init__(self,parent=None,key=None):
        super().__init__(parent);self.setWindowTitle(tr("Testing tools"));self.resize(570,300)
        self.worker=None;self.labels={};self.buttons=[]
        root=W.QVBoxLayout(self)
        info=W.QLabel(tr("Install tools needed for testing. xemu still requires your own compatible BIOS, MCPX boot ROM and hard disk image configured separately."))
        info.setWordWrap(True);root.addWidget(info)
        for k,t in tm.TOOLS.items():
            group=W.QGroupBox(f"{t.name} · {t.version}");v=W.QVBoxLayout(group)
            lbl=W.QLabel();lbl.setWordWrap(True);self.labels[k]=lbl;v.addWidget(lbl)
            row=W.QHBoxLayout()
            b=W.QPushButton(tr("Use installed copy…"));b.clicked.connect(lambda _,k=k:self.browse(k));row.addWidget(b);self.buttons.append(b)
            b=W.QPushButton(tr("Download && install"));b.setEnabled(tm.supported());b.clicked.connect(lambda _,k=k:self.download(k));row.addWidget(b);self.buttons.append(b)
            v.addLayout(row);root.addWidget(group)
        self.bar=W.QProgressBar();self.bar.hide();root.addWidget(self.bar)
        self.status=W.QLabel("");self.status.setWordWrap(True);root.addWidget(self.status)
        self.close_btn=W.QPushButton(tr("Done"));self.close_btn.clicked.connect(self.accept);root.addWidget(self.close_btn);self.refresh()
    def refresh(self):
        for k,l in self.labels.items():l.setText(configured(k) or tr("Not configured"))
    def save_path(self,key,path):
        QtCore.QSettings("xbetune","xbetune").setValue(tm.TOOLS[key].setting,path);self.refresh()
    def browse(self,key):
        path,_=W.QFileDialog.getOpenFileName(self,"Choose installed "+key,"","Executables (*.exe *);;All files (*)")
        if path:self.save_path(key,path)
    def download(self,key):
        t=tm.TOOLS[key]
        check="Published SHA-256 will be verified." if t.sha256 else "No upstream SHA-256 digest is published for this asset. Official HTTPS source and size are checked; downloaded SHA-256 recorded."
        if W.QMessageBox.question(self,"Download official release",f"Download {t.name} {t.version} ({t.size/1048576:.1f} MiB)?\n\n{t.url}\n\n{check}\n\nNo automatic launch.")!=W.QMessageBox.StandardButton.Yes:return
        self.active_key=key;self.bar.show();self.bar.setRange(0,t.size);self.bar.setValue(0)
        for b in self.buttons:b.setEnabled(False)
        self.close_btn.setEnabled(False)
        self.worker=DownloadWorker(key,self);self.worker.progress.connect(lambda n,total:self.bar.setValue(n));self.worker.done.connect(self.completed);self.worker.failed.connect(self.error);self.worker.finished.connect(self.finished);self.worker.start()
    def completed(self,path):
        self.save_path(self.active_key,path);self.status.setText(tr("Installed. Path saved for lab and campaigns."))
    def error(self,msg):self.status.setText("Download failed: "+msg)
    def finished(self):
        for i,b in enumerate(self.buttons):b.setEnabled(i%2==0 or tm.supported())
        self.close_btn.setEnabled(True)
    def reject(self):
        if self.worker is not None and self.worker.isRunning():return
        super().reject()
    def closeEvent(self,event):
        if self.worker is not None and self.worker.isRunning():event.ignore()
        else:super().closeEvent(event)

def ensure_tool(parent,key):
    p=configured(key)
    if p:return p
    ToolDialog(parent,key).exec()
    return configured(key)
