"""Separate configuration revision editor. Does not alter a recorded test."""
from pathlib import Path
import uuid
from PySide6 import QtWidgets as W
from . import hardware_config as H
from .localization import tr

class HardwareProfileDialog(W.QDialog):
    def __init__(self,source,descriptor,rows,parent=None):
        super().__init__(parent)
        self.source=Path(source);self.descriptor=descriptor;self.rows=rows;self.result_path=None
        self.overrides=dict(descriptor.get("hardware_overrides",{}))
        self.setWindowTitle(tr("Hardware INI defaults"));self.resize(570,380)
        v=W.QVBoxLayout(self)
        note=W.QLabel(tr("These values describe the target hardware, not requested clock changes. This test's runtime hardware consumer is not installed. Changing these declarations alone will not change gameplay or memory allocation. Save a separate INI revision only. No XBE, disc image or game assets will be generated or copied. The existing test stays unchanged."))
        note.setWordWrap(True);v.addWidget(note)
        f=W.QFormLayout();v.addLayout(f)
        self.member=W.QComboBox()
        for row in rows:self.member.addItem(row["path"],H.section_for(row["path"],row["source_sha256"],descriptor["name"]))
        f.addRow(tr("Executable"),self.member)
        self.cpu=W.QLineEdit();self.cpu.setPlaceholderText("733333333");f.addRow(tr("CPU Hz (0 = stock fallback)"),self.cpu)
        self.ram=W.QComboBox()
        for n in (0,64,128,256):self.ram.addItem(tr("Stock fallback (64 MiB)") if not n else f"{n} MiB",n)
        f.addRow(tr("Actual RAM"),self.ram)
        self.gpu=W.QLineEdit();self.gpu.setPlaceholderText("233000000");f.addRow(tr("GPU Hz (0 = stock fallback)"),self.gpu)
        self.mode=W.QComboBox()
        for n,label in enumerate(("Preserve original timing","Request CPU timing correction","Firmware already compensates")):self.mode.addItem(tr(label),n)
        f.addRow(tr("CPU timing policy"),self.mode)
        self.all=W.QCheckBox(tr("Apply these declarations to every executable"));v.addWidget(self.all)
        self.status=W.QLabel();self.status.setWordWrap(True);v.addWidget(self.status)
        reset=W.QPushButton(tr("Reset to stock Xbox specifications"));reset.clicked.connect(self.reset_stock);v.addWidget(reset)
        stage=W.QPushButton(tr("Set values for selected executable"));stage.clicked.connect(self.stage);v.addWidget(stage)
        bar=W.QDialogButtonBox(W.QDialogButtonBox.Save|W.QDialogButtonBox.Cancel);v.addWidget(bar)
        bar.accepted.connect(self.save_revision);bar.rejected.connect(self.reject)
        self.member.currentIndexChanged.connect(self.load_member);self.load_member()

    def load_member(self,*_):
        values=self.overrides.get(self.member.currentData(),self.descriptor["hardware_defaults"])
        self.cpu.setText(str(values["cpu_hz"]));self.gpu.setText(str(values["gpu_hz"]))
        self.ram.setCurrentIndex(self.ram.findData(values["ram_mb"]))
        self.mode.setCurrentIndex(self.mode.findData(values["timing_mode"]))

    def reset_stock(self):
        values=H.stock()
        self.cpu.setText(str(values["cpu_hz"]));self.gpu.setText(str(values["gpu_hz"]))
        self.ram.setCurrentIndex(self.ram.findData(values["ram_mb"]))
        self.mode.setCurrentIndex(self.mode.findData(values["timing_mode"]))
        self.status.setText(tr("Stock values selected. Save or stage to apply to this configuration revision."))

    def stage(self):
        try:
            import re
            if not all(re.fullmatch(r"[0-9]{1,10}",w.text().strip()) for w in (self.cpu,self.gpu)):
                raise ValueError("Enter CPU and GPU frequencies as whole Hz, or 0 to use stock fallback.")
            values=H.validate({"cpu_hz":int(self.cpu.text()),"gpu_hz":int(self.gpu.text()),"ram_mb":self.ram.currentData(),"timing_mode":self.mode.currentData()})
            keys=[self.member.itemData(i) for i in range(self.member.count())] if self.all.isChecked() else [self.member.currentData()]
            for key in keys:self.overrides[key]=dict(values)
            self.status.setText(tr("Values staged for an INI-only revision."));return True
        except ValueError as exc:self.status.setText(str(exc));return False

    def save_revision(self):
        if not self.stage():return
        parent=W.QFileDialog.getExistingDirectory(self,tr("Choose a folder for the new INI revision"))
        if not parent:return
        target=Path(parent)/("xbetune-config-"+uuid.uuid4().hex[:12])
        try:
            H.revised_copy(self.source,self.descriptor,self.rows,target,self.overrides)
            self.result_path=target;self.accept()
        except (OSError,ValueError) as exc:self.status.setText(str(exc))
