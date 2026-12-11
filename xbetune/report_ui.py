from pathlib import Path
import json
from PySide6 import QtWidgets as W,QtCore,QtGui
from . import reports as R
from .compact_scroll import configure_vertical_scroller

OUTCOME_LABELS={
    "works":"Worked in this test", "black_screen":"Black screen", "freeze":"Game froze",
    "crash":"Game crashed", "distorted":"Picture looked wrong", "slow":"Performance was poor",
    "hud":"Menus or HUD looked wrong", "fmv":"Video playback problem",
    "no_improvement":"No improvement noticed", "no_patch":"No usable patch yet", "unknown":"Result not specified",
}

def plain(text,name=None):
    label=W.QLabel(str(text));label.setTextFormat(QtCore.Qt.PlainText);label.setWordWrap(True)
    label.setMinimumWidth(0);label.setSizePolicy(W.QSizePolicy.Expanding,W.QSizePolicy.Preferred)
    if name:label.setObjectName(name)
    return label

def responsive_form(form):
    form.setRowWrapPolicy(W.QFormLayout.WrapLongRows)
    form.setFieldGrowthPolicy(W.QFormLayout.AllNonFixedFieldsGrow)
    form.setLabelAlignment(QtCore.Qt.AlignLeft)
    form.setVerticalSpacing(10)
    return form

def result_overview(report):
    """Presentation of the saved report, without promoting its evidence level."""
    outcome=report.get("outcome","unknown")
    heading=OUTCOME_LABELS.get(outcome,"Result not specified")
    hardware=report.get("hardware") or {}
    environment={"original_xbox":"Original Xbox","xemu":"xemu"}.get(hardware.get("environment"),"Test system not specified")
    when=report.get("when","unknown")
    context=environment+(" · "+str(when).replace("_"," ").capitalize() if when!="unknown" else "")
    if report.get("baseline")!="yes" and outcome!="no_patch":
        action="Next: check the original game in the same conditions, then compare this test."
    elif outcome=="works":
        action="Next: check gameplay, menus, video playback and a level transition before keeping this patch."
    elif outcome=="no_patch":
        action="Next: continue the guided investigation. This result does not mean the game cannot be improved."
    elif outcome=="unknown":
        action="Next: record what happened when you ran this exact test copy."
    else:
        action="Next: continue with another isolated test. Keep this result so XBETune can compare attempts."
    return heading,context,action

def report_root():
    return Path(QtCore.QStandardPaths.writableLocation(QtCore.QStandardPaths.AppLocalDataLocation))/"reports"

def evidence_records():
    return R.combined_reports(R.read_reports(report_root()),R.load_shared_cache(report_root()))

def select(form,label,values):
    c=W.QComboBox()
    c.setSizeAdjustPolicy(W.QComboBox.AdjustToMinimumContentsLengthWithIcon);c.setMinimumContentsLength(12)
    c.setSizePolicy(W.QSizePolicy.Expanding,W.QSizePolicy.Fixed);c.setMinimumWidth(0)
    for key,text in values:c.addItem(text,key)
    form.addRow(label,c);return c

class CpuFrequency(W.QComboBox):
    """Preset and custom actual operating CPU speed, in integral MHz."""
    def __init__(self,parent=None):
        super().__init__(parent)
        for key,text in ((None,"Unknown"),(733,"733 MHz"),(1000,"1 GHz"),(1400,"1.4 GHz")):self.addItem(text,key)
        self.setEditable(True)
        self.setSizeAdjustPolicy(W.QComboBox.AdjustToMinimumContentsLengthWithIcon);self.setMinimumContentsLength(12)
        self.setSizePolicy(W.QSizePolicy.Expanding,W.QSizePolicy.Fixed);self.setMinimumWidth(0)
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
        super().__init__(parent);f=responsive_form(W.QFormLayout(self))
        self.outcome=select(f,"What happened?",[(x,OUTCOME_LABELS[x]) for x in ("unknown",)+R.OUTCOMES[:-1]])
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
        super().__init__();self.host=host;self.worker=None;self.shared=R.load_shared_cache(report_root())
        outer=W.QVBoxLayout(self);outer.setContentsMargins(0,0,0,0)
        scroll=W.QScrollArea();scroll.setWidgetResizable(True);scroll.setFrameShape(W.QFrame.NoFrame)
        content=W.QWidget();content.setObjectName("mainContent");scroll.setWidget(content);outer.addWidget(scroll);v=W.QVBoxLayout(content)
        configure_vertical_scroller(scroll,content)
        v.setSpacing(12)
        v.addWidget(plain("Test results","heroTitle"))
        v.addWidget(plain("Select a saved result to see what happened and what to try next. Each result belongs to one exact test copy.","mutedText"))
        self.summary=plain("");v.addWidget(self.summary)
        self.table=W.QTreeWidget();self.table.setObjectName("savedResults")
        self.table.setMinimumWidth(0)
        self.table.setSizePolicy(W.QSizePolicy.Ignored,W.QSizePolicy.Expanding)
        self.table.setHeaderLabels(["Reported result","Test","Test system","RAM"])
        self.table.setRootIsDecorated(False);self.table.setMinimumHeight(120)
        self.table.header().setSectionResizeMode(0,W.QHeaderView.Stretch)
        self.table.setColumnWidth(1,90);self.table.setColumnWidth(2,110);self.table.setColumnWidth(3,65)
        v.addWidget(self.table,1)
        self.table.itemSelectionChanged.connect(self.detail)
        card=W.QFrame();card.setObjectName("surfaceCard");body=W.QVBoxLayout(card)
        self.result_heading=plain("Choose a result","heading");body.addWidget(self.result_heading)
        self.result_context=plain("","mutedText");body.addWidget(self.result_context)
        self.result_action=plain("");body.addWidget(self.result_action);v.addWidget(card)
        self.technical_toggle=W.QPushButton("Show technical details");self.technical_toggle.setCheckable(True)
        self.technical_toggle.setEnabled(False);v.addWidget(self.technical_toggle)
        self.details=W.QPlainTextEdit();self.details.setObjectName("reportTechnicalDetails");self.details.setReadOnly(True)
        self.details.setMaximumHeight(220);self.details.hide();v.addWidget(self.details)
        self.technical_toggle.toggled.connect(self.details.setVisible)
        self.technical_toggle.toggled.connect(lambda on:self.technical_toggle.setText("Hide technical details" if on else "Show technical details"))
        self.share_btn=W.QPushButton("Share selected result…");self.share_btn.setEnabled(False);self.share_btn.clicked.connect(self.share);v.addWidget(self.share_btn)
        tools=W.QGridLayout()
        self.sync_btn=W.QPushButton("Fetch community reports");self.sync_btn.clicked.connect(self.sync);tools.addWidget(self.sync_btn,0,1)
        b=W.QPushButton("Refresh saved results");b.clicked.connect(self.refresh);tools.addWidget(b,0,0)
        more=W.QToolButton();more.setText("More report tools");more.setPopupMode(W.QToolButton.InstantPopup)
        menu=W.QMenu(more);menu.addAction("Developer investigation queue…",self.triage)
        menu.addAction("Open shared report inbox",lambda:QtGui.QDesktopServices.openUrl(QtCore.QUrl(R.REPO+"/issues?q=is%3Aissue+%22%5BTest+report%5D%22")))
        more.setMenu(menu);tools.addWidget(more,1,0,1,2);v.addLayout(tools)
        self.refresh()
    def refresh(self):
        local=R.read_reports(report_root());self.records=list({r["report_id"]:r for r in local+self.shared}.values());self.table.clear()
        a=R.aggregate(self.records);self.summary.setText(f"{a['total']} saved / community results" if a["total"] else "No results yet. Run a test and record what you observed.")
        for i,r in enumerate(self.records):
            environment={"original_xbox":"Original Xbox","xemu":"xemu"}.get(r["hardware"].get("environment"),"Unspecified")
            test_name=str(r.get("stage") or "Unspecified").replace("_"," ").replace("-"," ")
            item=W.QTreeWidgetItem([OUTCOME_LABELS.get(r["outcome"],"Result not specified"),test_name,environment,str(r["hardware"].get("ram_mb") or "?")])
            item.setData(0,256,i);item.setToolTip(0,"Exact source: "+r["source_sha256"]+"\nTest: "+r["stage"]);self.table.addTopLevelItem(item)
        if self.records:self.table.setCurrentItem(self.table.topLevelItem(0))
        else:self.detail()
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
        self.share_btn.setEnabled(i is not None);self.technical_toggle.setEnabled(i is not None)
        if i is None:
            self.result_heading.setText("Choose a result");self.result_context.clear();self.result_action.clear()
            self.details.clear();self.technical_toggle.setChecked(False);return
        r=self.records[i.data(0,256)]
        heading,context,action=result_overview(r)
        self.result_heading.setText(heading)
        self.result_context.setText(context+" · source "+r["source_sha256"][:12]+"\n"+"Report scope: one test copy. Full-game compatibility remains unverified.")
        self.result_action.setText(action)
        self.share_btn.setText("Open community report…" if isinstance(r.get("issue"),int) else "Share selected result…")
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
    d.resize(560,600);d.setMinimumSize(340,320)
    outer=W.QVBoxLayout(d);scroll=W.QScrollArea();scroll.setWidgetResizable(True);scroll.setFrameShape(W.QFrame.NoFrame)
    content=W.QWidget();content.setObjectName("mainContent");scroll.setWidget(content);outer.addWidget(scroll);v=W.QVBoxLayout(content)
        configure_vertical_scroller(scroll,content)
    note=plain("Choose where you will test. Leave any unfamiliar hardware detail as I don't know; it stays unknown in the result.","mutedText");v.addWidget(note)
    fields=FailureFields(d)
    for widget in (fields.outcome,fields.when,fields.baseline,fields.audio,fields.signal):
        label=fields.layout().labelForField(widget)
        if label:label.hide()
        widget.hide()
    f=responsive_form(W.QFormLayout());env=select(f,"Testing on",[("unknown","I don't know"),("original_xbox","Original Xbox"),("xemu","xemu")]);v.addLayout(f);v.addWidget(fields)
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
    bar.button(W.QDialogButtonBox.Ok).setObjectName("primaryButton")
    from .cpu_compat import status_text
    cpu_note=W.QLabel();cpu_note.setWordWrap(True);v.addWidget(cpu_note)
    def update_cpu_note():
        try:
            cpu_note.setText(status_text({"cpu_mhz":fields.cpu.currentData(),"environment":env.currentData()}));bar.button(W.QDialogButtonBox.Ok).setEnabled(True)
        except ValueError as exc:
            cpu_note.setText(str(exc));bar.button(W.QDialogButtonBox.Ok).setEnabled(False)
    fields.cpu.editTextChanged.connect(update_cpu_note);env.currentIndexChanged.connect(update_cpu_note);update_cpu_note()
    bar.accepted.connect(d.accept);bar.rejected.connect(d.reject);outer.addWidget(bar)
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
