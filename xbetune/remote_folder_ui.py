"""Read-only, bounded FTP folder browser; no network calls on GUI thread."""
import ftplib
from PySide6 import QtCore as C,QtWidgets as W
from .xbox_deploy import destination,component,enter_destination
from .replacement_deploy import listing,credentials

def children(host,user,password,path,stopped=lambda:False,ftp_factory=ftplib.FTP):
    host=credentials(host,user,password);drive,parts=destination(path)
    ftp=ftp_factory()
    try:
        ftp.connect(host,21,timeout=5);ftp.login(user,password);ftp.set_pasv(True)
        if hasattr(ftp,"trust_server_pasv_ipv4_address"):ftp.trust_server_pasv_ipv4_address=False
        enter_destination(ftp,drive,parts);base=ftp.pwd()
        names=sorted(listing(ftp).values(),key=str.casefold)
        dirs=[]
        for name in names[:256]:
            if stopped():break
            try:
                component(name)
                if len(path)+len(name)+1>240:continue
                ftp.cwd(name);dirs.append(name)
            except (ValueError,ftplib.error_perm):pass
            finally:ftp.cwd(base)
        return dirs,len(names)>256
    finally:ftp.close()

class Worker(C.QThread):
    done=C.Signal(object);failed=C.Signal(str)
    def __init__(self,args,parent):super().__init__(parent);self.args=args
    def run(self):
        try:self.done.emit(children(*self.args,stopped=self.isInterruptionRequested))
        except Exception as e:self.failed.emit(type(e).__name__+" — check FTP address, login and folder.")

class FolderDialog(W.QDialog):
    def __init__(self,host,user,password,initial,parent=None):
        super().__init__(parent);self.setWindowTitle("Choose existing Xbox folder");self.resize(450,480)
        self.creds=(host,user,password);self.worker=None;self.selected=None
        v=W.QVBoxLayout(self);self.drive=W.QComboBox();self.drive.addItems(["E:","F:","G:"]);v.addWidget(self.drive)
        self.path=W.QLabel();self.path.setTextFormat(C.Qt.PlainText);v.addWidget(self.path)
        self.list=W.QListWidget();self.list.itemDoubleClicked.connect(lambda item:self.descend(item.text()));v.addWidget(self.list)
        self.note=W.QLabel();self.note.setWordWrap(True);v.addWidget(self.note)
        self.up=W.QPushButton("Parent folder");self.up.clicked.connect(self.parent_folder);v.addWidget(self.up)
        self.choose=W.QPushButton("Use this folder");self.choose.clicked.connect(self.select);v.addWidget(self.choose)
        self.close_btn=W.QPushButton("Close");self.close_btn.clicked.connect(self.reject);v.addWidget(self.close_btn)
        try:drive,self.parts=destination(initial)
        except ValueError:drive,self.parts="F",()
        self.drive.setCurrentText(drive+":");self.drive.currentTextChanged.connect(self.root);self.load()
    def current(self):return self.drive.currentText()+"\\"+"\\".join(self.parts)
    def root(self,*_):self.parts=();self.load()
    def descend(self,name):
        if not self.worker:self.parts=(*self.parts,name);self.load()
    def parent_folder(self):
        if not self.worker:self.parts=self.parts[:-1];self.load()
    def load(self):
        if self.worker:return
        self.path.setText(self.current());self.list.clear();self.note.setText("Reading folders…")
        self.drive.setEnabled(False);self.up.setEnabled(False);self.choose.setEnabled(False)
        self.worker=Worker((*self.creds,self.current()),self)
        self.worker.done.connect(self.loaded);self.worker.failed.connect(self.note.setText);self.worker.finished.connect(self.ready);self.worker.start()
    def loaded(self,result):
        names,truncated=result;self.list.addItems(names);self.note.setText("Double-click a folder to open it." + (" Listing capped at 256 entries; enter an omitted path manually." if truncated else ""));self.choose.setEnabled(bool(self.parts))
    def ready(self):
        w=self.worker;self.worker=None;w.deleteLater();self.drive.setEnabled(True);self.up.setEnabled(bool(self.parts))
    def select(self):
        if not self.worker and self.parts:self.selected=self.current();self.accept()
    def reject(self):
        if self.worker:self.worker.requestInterruption();self.note.setText("Stopping folder listing…");return
        super().reject()
    def closeEvent(self,event):
        if self.worker:self.reject();event.ignore()
        else:super().closeEvent(event)
