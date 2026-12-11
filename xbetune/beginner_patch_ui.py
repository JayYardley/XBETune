"""Single-dialog beginner workflow: choose, save, test."""
from pathlib import Path
from PySide6 import QtWidgets as W,QtCore
from .localization import tr,upstream_text
from . import beginner_patch as bp,hd_catalog as hd,test_lab,video_goal

class BeginnerPatchDialog(W.QDialog):
    def __init__(self,host,match=None,catalog_error=""):
        super().__init__(host);self.host=host;self.xbe=host.xbe;self.match=match;self.catalog_error=catalog_error
        self.saved=None;self.next_page=None;self.ready=[];self.boxes=[];self.evidence_hw=None
        self.setWindowTitle(tr("Patch this game"));self.resize(700,560)
        v=W.QVBoxLayout(self)
        title=W.QLabel(tr("Prepare a game test"));title.setStyleSheet("font-size:20px;font-weight:600");v.addWidget(title)
        label=W.QLabel(self.xbe.identity().get("title_name") or Path(self.xbe.path or "default.xbe").name);label.setWordWrap(True);v.addWidget(label)
        self.info=W.QLabel();self.info.setWordWrap(True);v.addWidget(self.info)
        self.next_step=W.QLabel();self.next_step.setWordWrap(True);self.next_step.setObjectName("beginnerNextStep");v.addWidget(self.next_step)
        self.source=W.QComboBox()
        if match:self.source.addItem("Xbox HD Patcher — Mulzoffh","known")
        self.source.addItem(tr("XBETune experimental patches"),"generated")
        v.addWidget(self.source)
        evidence=W.QPushButton(tr("Use community and local test recommendations…"));evidence.clicked.connect(self.choose_evidence);v.addWidget(evidence)
        self.panel=W.QStackedWidget();v.addWidget(self.panel)
        known=W.QWidget();kv=W.QVBoxLayout(known)
        credit=W.QLabel('<a href="https://github.com/mulzoffh/xbox-hd-patcher">Xbox HD Patcher — Mulzoffh</a>');credit.setOpenExternalLinks(True);kv.addWidget(credit)
        self.external=QtCore.QSettings("xbetune","xbetune").value("external_telemetry",False,type=bool)
        if match:
            opts,_=upstream_text(match.game)
            key=bp.recommended_key(match,self.external)
            for o,bit in zip(opts,key):
                b=W.QCheckBox(o["label"]);b.setToolTip(o.get("info",""));b.setChecked(bit=="1")
                if o["id"]=="overlay" and self.external:b.setChecked(False);b.setEnabled(False)
                b.toggled.connect(self.update_known);kv.addWidget(b);self.boxes.append(b)
        self.panel.addWidget(known)
        experimental=W.QWidget();ev=W.QVBoxLayout(experimental);form=W.QFormLayout()
        self.cable=W.QComboBox()
        for code,label in video_goal.CABLES:self.cable.addItem(label,code)
        self.cable.setCurrentIndex(max(0,self.cable.findData(host.test_lab.cable.currentData())))
        self.ram=W.QComboBox()
        for label,value in (("64 MB",64),("128 MB",128)):self.ram.addItem(label,value)
        self.ram.setCurrentIndex(max(0,self.ram.findData(host.test_lab.hardware.currentData())))
        self.target=W.QComboBox()
        form.addRow(tr("Cable"),self.cable);form.addRow(tr("CONSOLE RAM"),self.ram);form.addRow(tr("DESIRED RESULT"),self.target);ev.addLayout(form)
        self.variants=W.QComboBox();ev.addWidget(self.variants);self.panel.addWidget(experimental)
        self.details=W.QPlainTextEdit();self.details.setReadOnly(True);v.addWidget(self.details,1)
        row=W.QHBoxLayout();self.save=W.QPushButton(tr("Save test XBE…"));self.save.setObjectName("primaryButton");self.save.setMinimumHeight(44);self.save.clicked.connect(self.export);row.addWidget(self.save,1)
        self.no_patch=W.QPushButton(tr("Report no usable patch…"));self.no_patch.clicked.connect(self.report_no_patch);row.addWidget(self.no_patch)
        research=W.QPushButton(tr("Explore research tools…"));research.clicked.connect(self.research);row.addWidget(research)
        cancel=W.QPushButton(tr("Cancel"));cancel.clicked.connect(self.reject);row.addWidget(cancel);v.addLayout(row)
        self.source.currentIndexChanged.connect(self.refresh)
        self.cable.currentIndexChanged.connect(self.update_targets)
        self.ram.currentIndexChanged.connect(self.refresh_generated)
        self.target.currentIndexChanged.connect(self.refresh_generated)
        self.variants.currentIndexChanged.connect(self.update_variant)
        self.update_targets();self.refresh()
    def selected_key(self):return "".join("1" if b.isChecked() else "0" for b in self.boxes)
    def update_targets(self,*_):
        old=self.target.currentData() or self.host.test_lab.target.currentData()
        self.target.blockSignals(True);self.target.clear()
        if self.cable.currentData()=="component":self.target.addItem("720p · 1280 × 720",(1280,720))
        self.target.addItem("SD widescreen · 720 × 480",(720,480))
        self.target.setCurrentIndex(max(0,video_goal.find_target_index(self.target,old)));self.target.blockSignals(False)
        self.refresh_generated()
    def refresh(self,*_):
        if self.source.currentData()=="known":
            self.panel.setCurrentIndex(0);self.update_known()
        else:
            self.panel.setCurrentIndex(1);self.refresh_generated()
    def update_known(self,*_):
        if not self.match or self.source.currentData()!="known":return
        key=self.selected_key();g=self.match.game
        valid=key in g["combos"] and key!=self.match.key
        self.save.setEnabled(valid)
        self.info.setText(tr("Exact game revision matched. These patches are supplied by Mulzoffh."))
        self.next_step.setText(tr("Next: Save a separate XBE, then test the parts of the game you use.") if valid else
            tr("Next: Choose a supported combination that changes this game file."))
        opts,memory=upstream_text(g)
        details=memory+[o["label"]+"\n"+o.get("info","") for o,b in zip(opts,self.boxes) if b.isChecked()]
        if not valid:details.insert(0,tr("Choose a supported combination that changes the current XBE."))
        self.details.setPlainText("\n\n".join(details))
    def refresh_generated(self,*_):
        if self.source.currentData()!="generated":return
        self.ready=[];blocked=[]
        self.variants.blockSignals(True);self.variants.clear()
        try:
            self.ready,blocked=bp.available(self.xbe,self.host.res,target=self.target.currentData(),ram=self.ram.currentData(),cable=self.cable.currentData(),mode=self.host.test_lab.mode.currentData())
        except Exception as exc:blocked=[str(exc)]
        if self.evidence_hw:
            from .report_ui import evidence_records
            from .reports import rank_candidates
            if self.evidence_hw.get("ram_mb")==self.ram.currentData() and self.evidence_hw.get("cable")==self.cable.currentData():self.ready=rank_candidates(self.ready,evidence_records(),self.xbe.sha256(),self.evidence_hw)
        for c,warnings in self.ready:self.variants.addItem(c.title)
        self.variants.blockSignals(False)
        self.variants.setVisible(bool(self.ready))
        self.blocked=blocked
        self.update_variant()
    def update_variant(self,*_):
        if self.source.currentData()!="generated":return
        i=self.variants.currentIndex()
        if 0<=i<len(self.ready):
            c,warnings=self.ready[i];self.save.setEnabled(True)
            self.info.setText(tr("Experimental test available. Your gameplay test is still needed."))
            self.next_step.setText(tr("Next: Save the test copy, try it on your Xbox or in xemu, then record what happened."))
            extra=""
            if self.evidence_hw and self.evidence_hw.get("ram_mb")==self.ram.currentData() and self.evidence_hw.get("cable")==self.cable.currentData():
                from .report_ui import evidence_records
                from .reports import evidence_score,plan_hash
                ok,bad=evidence_score(evidence_records(),self.xbe.sha256(),self.evidence_hw,plan=plan_hash(c.recipes))
                extra=f"\nMatching hardware reports: {ok} success / {bad} failure (self-reported).\n"
            self.details.setPlainText(c.description+"\n\n"+f"{len(c.recipes)} byte edits\n"+extra+"\n"+"\n".join(warnings))
        else:
            self.save.setEnabled(False)
            self.info.setText(tr("No eligible experimental patch found for this game file."))
            self.next_step.setText(tr("Next: Review the reason below. Use Report no usable patch to save this finding, or return to choose another game."))
            self.details.setPlainText("\n\n".join(([self.catalog_error] if self.catalog_error else [])+self.blocked) or tr("No supported patch or eligible analysis findings."))
    def choose_evidence(self):
        from .report_ui import choose_hardware,evidence_records
        from . import reports as R
        hw=choose_hardware(self)
        if hw is None:return
        self.evidence_hw=hw
        if self.source.currentData()=="known" and self.match:
            keys=R.rank_known(self.match.game,self.selected_key(),evidence_records(),hd.sha256(self.match.original),hw,hd.REVISION,self.external)
            if keys:
                ok,bad=R.evidence_score(evidence_records(),hd.sha256(self.match.original),hw,option=keys[0],revision=hd.REVISION)
                old_ok,old_bad=R.evidence_score(evidence_records(),hd.sha256(self.match.original),hw,option=self.selected_key(),revision=hd.REVISION)
                if ok or bad or old_bad>old_ok:
                    for box,bit in zip(self.boxes,keys[0]):box.setChecked(bit=="1")
                    self.info.setText(f"Suggested combination: {ok} reported successes / {bad} failures on matching hardware. Zero reports means untested; not verified.")
                else:self.info.setText("No matching community evidence; current options retained.")
        else:
            i=self.ram.findData(hw.get("ram_mb"))
            if i>=0:self.ram.setCurrentIndex(i)
            i=self.cable.findData(hw.get("cable"))
            if i>=0:self.cable.setCurrentIndex(i)
            self.refresh_generated()
    def report_no_patch(self):
        from .report_ui import report_no_patch
        try:report_no_patch(self,self.xbe)
        except Exception as e:W.QMessageBox.warning(self,"Report not saved",str(e))
    def research(self):
        self.next_page="lab";self.accept()
    def export(self):
        if not self.save.isEnabled():return
        try:
            if self.host.xbe is not self.xbe:raise ValueError("Loaded executable changed")
            if self.xbe.path and hd.sha256(Path(self.xbe.path).read_bytes())!=hd.sha256(bytes(self.xbe.data)):
                raise ValueError("Original executable changed on disk; reopen it")
            origin=Path(self.xbe.path or "default.xbe")
            known=self.source.currentData()=="known"
            suffix="hd-patcher" if known else self.ready[self.variants.currentIndex()][0].key
            suggested=str(origin.with_name(origin.stem+"."+suffix+".xbe"))
            p,_=W.QFileDialog.getSaveFileName(self,tr("Save patched XBE…"),suggested,"Xbox executable (*.xbe)")
            if not p:return
            if known:
                key=self.selected_key()
                if key==self.match.key:raise ValueError("No changes selected")
                if self.external and any(o["id"]=="overlay" and bit=="1" for o,bit in zip(self.match.game["options"],key)):raise ValueError("External telemetry selected; disable overlay")
                hd.export(self.match,key,p)
                manifest=str(p)+".xbetune-lab.json"
            else:
                c,_=self.ready[self.variants.currentIndex()]
                result=test_lab.save_experiment(self.xbe,self.host.res,c,p,ram_mb=self.ram.currentData(),active_mode=self.host.test_lab.mode.currentData(),cable=self.cable.currentData())
                manifest=result["manifest"]
            self.saved=manifest;self.next_page="test";self.accept()
        except Exception as exc:W.QMessageBox.warning(self,tr("Patch not saved"),str(exc))
