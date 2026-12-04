from .localization import tr
from PySide6 import QtWidgets as W,QtCore
from . import hd_catalog as hd

class HDPatcherTab(W.QWidget):
    def __init__(self,host):
        super().__init__();self.host=host;self.match=None;self.boxes=[];self.games=None
        v=W.QVBoxLayout(self)
        heading=W.QLabel("Xbox HD Patcher");heading.setObjectName("heading");v.addWidget(heading)
        credit=W.QLabel(tr('Game-specific patches by <a href="https://github.com/mulzoffh/xbox-hd-patcher">Mulzoffh · Original project</a> — integrated with permission.'))
        credit.setOpenExternalLinks(True);credit.setWordWrap(True);v.addWidget(credit)
        self.status=W.QLabel(tr("Open an XBE to check supported revisions."));self.status.setWordWrap(True);v.addWidget(self.status)
        self.options=W.QGroupBox(tr("Choose original author’s patch options"));self.form=W.QVBoxLayout(self.options);v.addWidget(self.options)
        self.details=W.QPlainTextEdit();self.details.setReadOnly(True);v.addWidget(self.details,1)
        from .online_safety import WARNING
        warning=W.QLabel(tr(WARNING));warning.setWordWrap(True);warning.setStyleSheet("font-weight:600;");v.addWidget(warning)
        self.save=W.QPushButton(tr("Export verified patch combination…"));self.save.clicked.connect(self.export);self.save.setEnabled(False);v.addWidget(self.save)
        note=W.QLabel(tr("Exact upstream MD5 validation. No original overwritten. Hardware support follows the author’s notes; XBETune CI does not verify gameplay."));note.setWordWrap(True);v.addWidget(note)
    def reset(self):
        self.match=None;self.save.setEnabled(False);self.status.setText(tr("Checking supported revisions…"));self.details.clear()
        for b in self.boxes:self.form.removeWidget(b);b.deleteLater()
        self.boxes=[]
    def refresh(self):
        self.reset()
        try:
            if self.games is None:self.games=hd.load_catalog()
            if self.host.xbe is None:self.status.setText(tr("Open an XBE to check supported revisions."));return
            data=bytes(self.host.xbe.data);self.match=hd.identify(data,self.games)
            if not self.match:
                legacy=hd.legacy(data,self.games)
                self.status.setText(tr("Known older build; use the original retail XBE.") if legacy else tr("No exact supported revision. Use XBETune research tools instead."))
                self.details.setPlainText("\n".join(f"{g}: {n}" for g,n in legacy) or "\n".join(g["name"] for g in self.games));return
            g=self.match.game;self.status.setText(g["name"]+tr(" · Exact revision recognised · Mulzoffh"))
            external=QtCore.QSettings("xbetune","xbetune").value("external_telemetry",False,type=bool)
            from .localization import upstream_text
            display_options,memory=upstream_text(g)
            for option,flag in zip(display_options,self.match.key):
                b=W.QCheckBox(option["label"]);b.setToolTip(option.get("info",""))
                b.setChecked(flag=="1" if "1" in self.match.key else bool(option.get("default",False)))
                if option["id"]=="overlay" and external:b.setChecked(False);b.setEnabled(False);b.setToolTip(tr("External FPS/RAM measurement selected in Test Lab."))
                self.form.addWidget(b);self.boxes.append(b)
            self.details.setPlainText("\n\n".join(memory+[o["label"]+"\n"+o.get("info","") for o in display_options]))
            self.save.setEnabled(True)
        except Exception as e:self.status.setText(str(e))
    def export(self):
        if not self.match:return
        try:
            if hd.sha256(bytes(self.host.xbe.data))!=self.match.input_sha256:raise ValueError("Input changed; reopen this page")
            key="".join("1" if b.isChecked() else "0" for b in self.boxes)
            if QtCore.QSettings("xbetune","xbetune").value("external_telemetry",False,type=bool) and any(o["id"]=="overlay" and k=="1" for o,k in zip(self.match.game["options"],key)):
                raise ValueError("External telemetry selected; untick the upstream overlay")
            p,_=W.QFileDialog.getSaveFileName(self,tr("Save Xbox HD Patcher output"),"","Xbox executable (*.xbe)")
            if not p:return
            result=hd.export(self.match,key,p)
            self.host.test_lab.select_saved_test(str(p)+".xbetune-lab.json")
            self.host.tabs.setCurrentWidget(self.host.test_lab)
            self.host.test_lab.stack.setCurrentIndex(2)
            W.QMessageBox.information(self,"Xbox HD Patcher · Mulzoffh","Saved separate XBE and attributed test manifest.\nMD5 "+result["output_md5"]+" matches upstream expected output.")
        except Exception as e:W.QMessageBox.warning(self,tr("Patch not saved"),str(e))
