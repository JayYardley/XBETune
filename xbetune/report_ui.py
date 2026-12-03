from pathlib import Path
import json
from PySide6 import QtWidgets as W,QtCore,QtGui
from . import reports as R

def report_root():
    return Path(QtCore.QStandardPaths.writableLocation(QtCore.QStandardPaths.AppLocalDataLocation))/"reports"

def select(form,label,values):
    c=W.QComboBox()
    for key,text in values:c.addItem(text,key)
    form.addRow(label,c);return c

class FailureFields(W.QWidget):
    def __init__(self,parent=None):
        super().__init__(parent);f=W.QFormLayout(self)
        self.outcome=select(f,"What happened?",[(x,x.replace("_"," ").capitalize()) for x in ("unknown",)+R.OUTCOMES[:-1]])
        self.when=select(f,"When?",[(x,x.capitalize()) for x in ("unknown",)+R.STAGES[:-1]])
        tri=[("unknown","Unsure"),("yes","Yes"),("no","No")]
        self.baseline=select(f,"Original game works?",tri)
        self.audio=select(f,"Could you hear game audio?",tri)
        self.signal=select(f,"TV still receives a signal?",tri)
        self.ram=select(f,"Actual console RAM",[(None,"Unknown"),(64,"64 MiB"),(128,"128 MiB"),(256,"256 MiB")])
        self.cpu=select(f,"CPU",[(None,"Unknown"),(733,"733 MHz"),(1000,"1 GHz"),(1400,"1.4 GHz")])
        self.encoder=select(f,"Video encoder",[(x,x) for x in ("unknown","Conexant","Focus","Xcalibur")])
        self.cable=select(f,"Video connection",[(x,x) for x in ("unknown","component","composite","s_video","hdmi")])
        self.bios=select(f,"BIOS",[(x,x) for x in ("unknown","stock","Cerbios","Cerbios debug","other")])
        self.region=select(f,"Region",[(x,x) for x in ("unknown","PAL","NTSC")])
    def observation(self):return {k:getattr(self,k).currentData() for k in ("outcome","when","baseline","audio","signal")}
    def hardware(self):return {"ram_mb":self.ram.currentData(),"cpu_mhz":self.cpu.currentData(),**{k:getattr(self,k).currentData() for k in ("encoder","cable","bios","region")}}

def preview(parent,r):
    d=W.QDialog(parent);d.setWindowTitle("Review community report");d.resize(670,560);v=W.QVBoxLayout(d)
    msg=W.QLabel("Optional public report on GitHub. Your GitHub account name will be visible. No executable, private path, screenshots, logs or personal notes included. Review the exact JSON before sharing.");msg.setWordWrap(True);v.addWidget(msg)
    p=W.QPlainTextEdit(json.dumps(r,indent=2));p.setReadOnly(True);v.addWidget(p)
    b=W.QPushButton("Copy report JSON");b.clicked.connect(lambda:W.QApplication.clipboard().setText(p.toPlainText()));v.addWidget(b)
    def submit():
        try:url=R.issue_url(r)
        except ValueError:
            W.QApplication.clipboard().setText(p.toPlainText());url=R.REPO+"/issues/new"
            W.QMessageBox.information(d,"Copy report","Paste the copied JSON inside a fenced json code block and use a title beginning [Test report].")
        QtGui.QDesktopServices.openUrl(QtCore.QUrl(url))
    b=W.QPushButton("Open GitHub submission (public)…");b.clicked.connect(submit);v.addWidget(b)
    b=W.QPushButton("Keep local only / close");b.clicked.connect(d.accept);v.addWidget(b);d.exec()

class ReportDashboard(W.QWidget):
    def __init__(self,host):
        super().__init__();self.host=host;v=W.QVBoxLayout(self)
        self.summary=W.QLabel();v.addWidget(self.summary)
        self.table=W.QTreeWidget();self.table.setHeaderLabels(["Outcome","Stage","Revision","RAM","Environment"]);v.addWidget(self.table,1)
        b=W.QPushButton("Refresh local reports");b.clicked.connect(self.refresh);v.addWidget(b)
        b=W.QPushButton("Open shared developer report inbox");b.clicked.connect(lambda:QtGui.QDesktopServices.openUrl(QtCore.QUrl(R.REPO+"/issues?q=is%3Aissue+%22%5BTest+report%5D%22")));v.addWidget(b)
        b=W.QPushButton("Review / submit selected local report");b.clicked.connect(self.share);v.addWidget(b)
        self.refresh()
    def refresh(self):
        self.records=R.read_reports(report_root());self.table.clear()
        a=R.aggregate(self.records);self.summary.setText(str(a["total"])+" local reports · "+", ".join(f"{k}: {v}" for k,v in a["outcomes"].items()))
        for i,r in enumerate(self.records):
            item=W.QTreeWidgetItem([r["outcome"],r["stage"],r["source_sha256"][:12],str(r["hardware"].get("ram_mb") or "?"),r["hardware"].get("environment","unknown")]);item.setData(0,256,i);self.table.addTopLevelItem(item)
    def share(self):
        i=self.table.currentItem()
        if i is not None:preview(self,self.records[i.data(0,256)])
