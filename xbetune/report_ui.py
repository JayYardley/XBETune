from pathlib import Path
import json
from PySide6 import QtWidgets as W,QtCore,QtGui
from . import reports as R

def report_root():
    return Path(QtCore.QStandardPaths.writableLocation(QtCore.QStandardPaths.AppLocalDataLocation))/"reports"

def evidence_records():
    return R.combined_reports(R.read_reports(report_root()),R.load_shared_cache(report_root()))

def select(form,label,values):
    c=W.QComboBox()
    for key,text in values:c.addItem(text,key)
    form.addRow(label,c);return c

class CpuFrequency(W.QComboBox):
    """Preset and custom actual operating CPU speed, in integral MHz."""
    def __init__(self,parent=None):
        super().__init__(parent)
        for key,text in ((None,"Unknown"),(733,"733 MHz"),(1000,"1 GHz"),(1400,"1.4 GHz")):self.addItem(text,key)
        self.setEditable(True)
        self.setInsertPolicy(W.QComboBox.NoInsert)
        self.lineEdit().setPlaceholderText("e.g. 925 MHz or 1.4 GHz")
        self.setToolTip("Enter the CPU speed your Xbox is already running at, not a requested overclock.")
    def currentData(self,role=QtCore.Qt.UserRole):
        if role!=QtCore.Qt.UserRole:return super().currentData(role)
        from .cpu_compat import parse_mhz
        return parse_mhz(self.currentText())
    def restore(self,value):
        i=self.findData(value)
        if i>=0:self.setCurrentIndex(i)
        elif type(value)==int and 100<=value<=2000:self.setEditText(str(value)+" MHz")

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
        self.cpu=CpuFrequency(self);f.addRow("Actual CPU frequency",self.cpu)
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

class SharedWorker(QtCore.QThread):
    done=QtCore.Signal(object)
    failed=QtCore.Signal(str)
    def run(self):
        try:self.done.emit(R.fetch_shared())
        except Exception as e:self.failed.emit(str(e))

class ReportDashboard(W.QWidget):
    def __init__(self,host):
        super().__init__();self.host=host;self.worker=None;self.shared=R.load_shared_cache(report_root());v=W.QVBoxLayout(self)
        self.summary=W.QLabel();v.addWidget(self.summary)
        self.table=W.QTreeWidget();self.table.setHeaderLabels(["Outcome","Stage","Revision","RAM","Environment","Issue"]);v.addWidget(self.table,1)
        self.table.itemSelectionChanged.connect(self.detail)
        self.details=W.QPlainTextEdit();self.details.setReadOnly(True);self.details.setMaximumHeight(160);v.addWidget(self.details)
        self.sync_btn=W.QPushButton("Refresh shared GitHub reports");self.sync_btn.clicked.connect(self.sync);v.addWidget(self.sync_btn)
        b=W.QPushButton("Refresh local reports");b.clicked.connect(self.refresh);v.addWidget(b)
        b=W.QPushButton("Developer investigation queue…");b.clicked.connect(self.triage);v.addWidget(b)
        b=W.QPushButton("Open shared developer report inbox");b.clicked.connect(lambda:QtGui.QDesktopServices.openUrl(QtCore.QUrl(R.REPO+"/issues?q=is%3Aissue+%22%5BTest+report%5D%22")));v.addWidget(b)
        b=W.QPushButton("Review / submit selected local report");b.clicked.connect(self.share);v.addWidget(b)
        self.refresh()
    def refresh(self):
        local=R.read_reports(report_root());self.records=list({r["report_id"]:r for r in local+self.shared}.values());self.table.clear()
        a=R.aggregate(self.records);self.summary.setText(str(a["total"])+" local / shared reports · "+", ".join(f"{k}: {v}" for k,v in a["outcomes"].items()))
        for i,r in enumerate(self.records):
            item=W.QTreeWidgetItem([r["outcome"],r["stage"],r["source_sha256"][:12],str(r["hardware"].get("ram_mb") or "?"),r["hardware"].get("environment","unknown"),str(r.get("issue",""))]);item.setData(0,256,i);self.table.addTopLevelItem(item)
    def triage(self):
        from .report_triage import build
        # Retain duplicate copies until the triage builder checks conflicts.
        result=build(R.read_reports(report_root())+self.shared)
        d=W.QDialog(self);d.setWindowTitle("Developer investigation queue");d.resize(920,600);v=W.QVBoxLayout(d)
        label=W.QLabel(f"{result['unique_reports']} unique reports · {len(result['investigations'])} investigation groups · {len(result['diagnostic_links'])} separate diagnostics · {len(result['conflicting_report_ids'])} conflicting report IDs excluded")
        label.setWordWrap(True);v.addWidget(label)
        table=W.QTreeWidget();table.setHeaderLabels(["Investigation","Revision","Stage","Reports","Hardware"]);v.addWidget(table,1)
        details=W.QPlainTextEdit();details.setReadOnly(True);v.addWidget(details,1)
        for group in result["investigations"]:
            item=W.QTreeWidgetItem([group["status"],group["source_sha256"][:12],group["stage"],str(group["report_count"]),"Complete" if group["hardware_complete"] else "Incomplete"])
            item.setData(0,256,group);table.addTopLevelItem(item)
        for diag in result["diagnostic_links"]:
            item=W.QTreeWidgetItem(["Diagnostic: "+diag["status"],diag["parent_sha256"][:12],diag["lead"],"1","Separate retest"])
            item.setData(0,256,diag);table.addTopLevelItem(item)
        table.itemSelectionChanged.connect(lambda:details.setPlainText(json.dumps(table.currentItem().data(0,256),indent=2)) if table.currentItem() else details.clear())
        if table.topLevelItemCount():table.setCurrentItem(table.topLevelItem(0))
        b=W.QPushButton("Copy structured investigation index");b.clicked.connect(lambda:W.QApplication.clipboard().setText(json.dumps(result,indent=2)));v.addWidget(b)
        def export():
            path,_=W.QFileDialog.getSaveFileName(d,"Export investigation index","xbetune-triage.json","JSON (*.json)")
            if path:
                try:
                    with open(path,"x",encoding="utf-8") as f:json.dump(result,f,indent=2)
                except OSError as e:W.QMessageBox.warning(d,"Export refused",str(e))
        b=W.QPushButton("Export new JSON file…");b.clicked.connect(export);v.addWidget(b)
        b=W.QPushButton("Close");b.clicked.connect(d.accept);v.addWidget(b);d.exec()
    def share(self):
        i=self.table.currentItem()
        if i is not None:
            r=self.records[i.data(0,256)]
            if isinstance(r.get("issue"),int):QtGui.QDesktopServices.openUrl(QtCore.QUrl(R.REPO+"/issues/"+str(r["issue"])))
            else:preview(self,r)
    def busy(self):return self.worker is not None and self.worker.isRunning()
    def sync(self):
        if self.busy():return
        self.sync_btn.setEnabled(False);self.worker=SharedWorker(self);self.worker.done.connect(self.synced);self.worker.failed.connect(lambda e:W.QMessageBox.warning(self,"Reports unavailable",e));self.worker.finished.connect(lambda:self.sync_btn.setEnabled(True));self.worker.start()
    def synced(self,pair):
        self.shared,truncated=pair
        try:R.save_shared_cache(report_root(),self.shared)
        except OSError as e:W.QMessageBox.warning(self,"Cache not saved",str(e))
        self.refresh()
        if truncated:self.summary.setText(self.summary.text()+" · newest 1000 issues only")
    def detail(self):
        i=self.table.currentItem()
        if i is None:self.details.clear();return
        r=self.records[i.data(0,256)]
        self.details.setPlainText("\n".join(R.advice(r))+"\n\n"+json.dumps(r,indent=2))


def report_no_patch(parent,xbe):
    identity=xbe.identity();h=xbe.sha256()
    r=R.manifest_report({"source_sha256":h,"patched_sha256":h,"stage":"recognition","patch_ids":[]},
        {"outcome":"no_patch","environment":"unknown"},{},identity)
    R.store(report_root(),r)
    preview(parent,r)


def choose_hardware(parent,initial=None,required=False):
    """Confirm actual hardware; every field has an explicit unknown answer."""
    d=W.QDialog(parent);d.setWindowTitle("Target Xbox details" if required else "Match recommendations to your hardware")
    v=W.QVBoxLayout(d)
    note=W.QLabel("Choose the Xbox or emulator you will actually test on. Select I don't know for any detail you are unsure of. These details are kept with every result.");note.setWordWrap(True);v.addWidget(note)
    fields=FailureFields(d)
    for widget in (fields.outcome,fields.when,fields.baseline,fields.audio,fields.signal):
        label=fields.layout().labelForField(widget)
        if label:label.hide()
        widget.hide()
    f=W.QFormLayout();env=select(f,"Testing on",[("unknown","I don't know"),("original_xbox","Original Xbox"),("xemu","xemu")]);v.addLayout(f);v.addWidget(fields)
    controls={"environment":env,"ram_mb":fields.ram,"cpu_mhz":fields.cpu,**{k:getattr(fields,k) for k in ("encoder","cable","bios","region")}}
    for k,c in controls.items():
        for i in range(c.count()):
            if c.itemData(i) in (None,"unknown"):c.setItemText(i,"I don't know")
        if initial and k in initial:
            if k=="cpu_mhz":c.restore(initial[k])
            else:
                i=c.findData(initial[k])
                if i>=0:c.setCurrentIndex(i)
    bar=W.QDialogButtonBox(W.QDialogButtonBox.Ok|W.QDialogButtonBox.Cancel)
    bar.button(W.QDialogButtonBox.Ok).setText("Confirm target and continue" if required else "Confirm hardware")
    from .cpu_compat import status_text
    cpu_note=W.QLabel();cpu_note.setWordWrap(True);v.addWidget(cpu_note)
    def update_cpu_note():
        try:
            cpu_note.setText(status_text({"cpu_mhz":fields.cpu.currentData(),"environment":env.currentData()}));bar.button(W.QDialogButtonBox.Ok).setEnabled(True)
        except ValueError as exc:
            cpu_note.setText(str(exc));bar.button(W.QDialogButtonBox.Ok).setEnabled(False)
    fields.cpu.editTextChanged.connect(update_cpu_note);env.currentIndexChanged.connect(update_cpu_note);update_cpu_note()
    bar.accepted.connect(d.accept);bar.rejected.connect(d.reject);v.addWidget(bar)
    if d.exec()!=W.QDialog.Accepted:return None
    return {**fields.hardware(),"environment":env.currentData()}


def preview_session(parent,records):
    import urllib.parse
    title,body=R.session_issue(records)
    d=W.QDialog(parent);d.setWindowTitle("Share test session");d.resize(660,480);v=W.QVBoxLayout(d)
    label=W.QLabel(f"{len(records)} locally saved test results. Sharing is optional. A public GitHub draft includes no game files or local paths.");label.setWordWrap(True);v.addWidget(label)
    tree=W.QTreeWidget();tree.setHeaderLabels(["Test","Result","Target"]);tree.setRootIsDecorated(False)
    for r in records:
        target=r.get("target")
        target_text=" × ".join(str(x) for x in target) if isinstance(target,list) and target else "Original / unspecified"
        tree.addTopLevelItem(W.QTreeWidgetItem([str(r.get("stage","")).replace("-"," "),str(r.get("outcome","")).replace("_"," "),target_text]))
    tree.header().setSectionResizeMode(0,W.QHeaderView.Stretch);v.addWidget(tree)
    raw=W.QPushButton("View exact report JSON…");raw.setCheckable(True);v.addWidget(raw)
    p=W.QPlainTextEdit(body);p.setReadOnly(True);p.hide();v.addWidget(p)
    raw.toggled.connect(p.setVisible)
    def open_draft():
        url=R.REPO+"/issues/new?"+urllib.parse.urlencode({"title":title,"body":body})
        if len(url)>7800:
            W.QApplication.clipboard().setText(body)
            url=R.REPO+"/issues/new?"+urllib.parse.urlencode({"title":title})
            W.QMessageBox.information(d,"Report copied","The complete report is on your clipboard. Paste it into the GitHub issue body, then submit.")
        QtGui.QDesktopServices.openUrl(QtCore.QUrl(url));d.accept()
    b=W.QPushButton("Open report draft");b.clicked.connect(open_draft);v.addWidget(b)
    b=W.QPushButton("Keep local only");b.clicked.connect(d.reject);v.addWidget(b);d.exec()
