"""Standalone novice-oriented INI editor."""
from pathlib import Path
from PySide6 import QtWidgets as W,QtCore as Q
from . import ini_editor as I,hardware_config as H
from .localization import tr

class IniWindow(W.QWidget):
    def __init__(self):
        super().__init__();self.doc=None;self.path=None;self.active=None;self.loading=False;self.dirty=False;self.changed_fields=False
        self.setWindowTitle("XBETune Suite — INI Editor");self.resize(720,520);self.setAcceptDrops(True)
        layout=W.QVBoxLayout(self)
        from .credits import about_button
        layout.addWidget(about_button(self,"XBETune Suite — INI Editor"))
        from .app_updates_ui import show_updates
        updates=W.QPushButton(tr("Check for updates…"));updates.clicked.connect(lambda:show_updates(self,"xbetune-ini-editor"));layout.addWidget(updates)
        title=W.QLabel(tr("XBETune INI editor"));font=title.font();font.setPointSize(18);font.setBold(True);title.setFont(font);layout.addWidget(title)
        intro=W.QLabel(tr("Open the INI from your game folder. Choose your Xbox hardware, then save. No XBE patching or analysis is required."));intro.setWordWrap(True);layout.addWidget(intro)
        r=W.QHBoxLayout();self.file=W.QLineEdit();self.file.setReadOnly(True);self.file.setPlaceholderText(tr("Drop xbetune.ini here or browse…"));r.addWidget(self.file)
        browse=W.QPushButton(tr("Open INI…"));browse.clicked.connect(self.browse);r.addWidget(browse);layout.addLayout(r)
        self.editor=W.QGroupBox(tr("Game settings"));v=W.QVBoxLayout(self.editor)
        self.member=W.QComboBox();v.addWidget(self.member);self.member.currentIndexChanged.connect(self.switch)
        self.stack=W.QStackedWidget();v.addWidget(self.stack)
        hw=W.QWidget();form=W.QFormLayout(hw)
        self.preset=W.QComboBox()
        for name,values in (("Custom",None),("Stock Xbox (733 MHz / 64 MB)",H.stock()),("128 MB RAM upgrade",{"ram_mb":128}),("1 GHz CPU upgrade",{"cpu_hz":1000000000,"timing_mode":1}),("1.4 GHz CPU upgrade",{"cpu_hz":1400000000,"timing_mode":1})):
            self.preset.addItem(tr(name),values)
        form.addRow(tr("Quick preset"),self.preset)
        self.cpu=W.QDoubleSpinBox();self.cpu.setRange(0,2000);self.cpu.setDecimals(6);self.cpu.setSuffix(" MHz");self.cpu.setSpecialValueText(tr("Stock fallback"));form.addRow(tr("CPU speed"),self.cpu)
        self.ram=W.QComboBox()
        for n in (0,64,128,256):self.ram.addItem(tr("Stock fallback") if n==0 else f"{n} MB",n)
        form.addRow(tr("RAM"),self.ram)
        self.gpu=W.QDoubleSpinBox();self.gpu.setRange(0,1000);self.gpu.setDecimals(6);self.gpu.setSuffix(" MHz");self.gpu.setSpecialValueText(tr("Stock fallback"));form.addRow(tr("GPU speed"),self.gpu)
        self.mode=W.QComboBox()
        for n,name in enumerate(("Original timing","Correct CPU timing","Firmware already compensates")):self.mode.addItem(tr(name),n)
        form.addRow(tr("CPU timing"),self.mode)
        self.overlay_group=W.QGroupBox(tr("Diagnostic overlay — restart game to apply"));overlay_layout=W.QVBoxLayout(self.overlay_group)
        self.overlay_mode=W.QComboBox();self.overlay_mode.addItems([tr("None"),tr("Basic"),tr("Advanced")]);self.overlay_mode.currentIndexChanged.connect(self.edited);overlay_layout.addWidget(self.overlay_mode);self.overlay_mode.hide()
        self.overlay_controls={}
        for key,label in (("overlay_enabled","Enable overlay"),("show_fps","FPS"),("show_memory","Memory"),("show_frame_time","Frame timing and graph"),("show_framebuffer","Framebuffer estimate"),("show_allocator_failures","Allocator failures"),("show_debugger_status","Debugger connection indicator")):
            field=W.QCheckBox(tr(label));self.overlay_controls[key]=field;overlay_layout.addWidget(field);field.toggled.connect(self.edited)
        form.addRow(self.overlay_group);self.overlay_group.hide()
        self.all=W.QPushButton(tr("Apply to every XBE"));self.all.clicked.connect(self.apply_all);form.addRow(self.all)
        self.stack.addWidget(hw)
        diag=W.QWidget();dl=W.QVBoxLayout(diag);self.enabled=W.QCheckBox(tr("Enable diagnostic runtime probe"));dl.addWidget(self.enabled);dl.addStretch();self.stack.addWidget(diag)
        self.note=W.QLabel();self.note.setWordWrap(True);v.addWidget(self.note)
        layout.addWidget(self.editor,1)
        warning=W.QLabel(tr("Hardware values are declarations, not clock changes. Static patches cannot be changed by editing their INI. Experimental patches are for offline use only."));warning.setWordWrap(True);layout.addWidget(warning)
        self.status=W.QLabel(tr("Open an INI to begin."));self.status.setWordWrap(True);layout.addWidget(self.status)
        buttons=W.QHBoxLayout();self.save_btn=W.QPushButton(tr("Save changes"));self.copy_btn=W.QPushButton(tr("Save copy…"));self.save_btn.clicked.connect(lambda:self.save(False));self.copy_btn.clicked.connect(lambda:self.save(True));buttons.addWidget(self.save_btn);buttons.addWidget(self.copy_btn);layout.addLayout(buttons)
        for control,signal in ((self.cpu,self.cpu.valueChanged),(self.gpu,self.gpu.valueChanged),(self.ram,self.ram.currentIndexChanged),(self.mode,self.mode.currentIndexChanged),(self.enabled,self.enabled.toggled)):signal.connect(self.edited)
        self.preset.currentIndexChanged.connect(self.apply_preset)
        self.editor.setEnabled(False);self.save_btn.setEnabled(False);self.copy_btn.setEnabled(False)
    def edited(self,*_):
        if not self.loading:
            self.changed_fields=True;self.dirty=True
            self.loading=True;self.preset.setCurrentIndex(0);self.loading=False
    def discard_ok(self):
        return not self.dirty or W.QMessageBox.question(self,tr("Unsaved changes"),tr("Discard unsaved changes?"),W.QMessageBox.Yes|W.QMessageBox.No,W.QMessageBox.No)==W.QMessageBox.Yes
    def browse(self):
        p,_=W.QFileDialog.getOpenFileName(self,tr("Open XBETune INI"),"","INI (*.ini)")
        if p:self.open_path(p)
    def open_path(self,path):
        if not self.discard_ok():return False
        try:doc=I.load(path)
        except (OSError,ValueError) as exc:self.status.setText(str(exc));return False
        self.loading=True;self.doc=doc;self.path=Path(path);self.active=None;self.member.clear()
        for name,meta in doc.members.items():
            label=meta["path"]+" — "+("Hardware" if meta["kind"]=="hardware" else "Diagnostic")+" ("+meta["checksum"][:8]+")"
            self.member.addItem(label,name)
        self.file.setText(str(self.path));self.loading=False;self.dirty=False;self.changed_fields=False
        self.editor.setEnabled(True);self.save_btn.setEnabled(True);self.copy_btn.setEnabled(True);self.switch()
        self.status.setText(tr("Ready. Save creates a backup of the original INI.")+(" "+tr("Warning: exceeds current 16 KiB guest reader capacity.") if len(doc.raw)>doc.reader_limit() else ""));return True
    def hardware_values(self):
        return H.validate({"cpu_hz":round(self.cpu.value()*1000000),"gpu_hz":round(self.gpu.value()*1000000),"ram_mb":self.ram.currentData(),"timing_mode":self.mode.currentData()})
    def stage(self):
        if self.active is None or not self.changed_fields:return True
        try:
            if self.doc.members[self.active]["kind"]=="hardware":
                self.doc.set_hardware(self.active,self.hardware_values())
                keys=self.doc.members[self.active].get("overlay_controls",())
                if keys:
                    if self.doc.members[self.active]["consumer"]=="standard_debug_mode_v5":self.doc.set_overlay(self.active,{"overlay_enabled":self.overlay_mode.currentIndex()})
                    else:self.doc.set_overlay(self.active,{k:int(self.overlay_controls[k].isChecked()) for k in keys})
            else:self.doc.set_diagnostic(self.active,int(self.enabled.isChecked()))
            self.changed_fields=False;return True
        except ValueError as exc:self.status.setText(str(exc));return False
    def show_values(self,values):
        self.cpu.setValue(values["cpu_hz"]/1000000);self.gpu.setValue(values["gpu_hz"]/1000000)
        self.ram.setCurrentIndex(self.ram.findData(values["ram_mb"]));self.mode.setCurrentIndex(self.mode.findData(values["timing_mode"]))
    def switch(self,*_):
        if self.loading or not self.doc:return
        if not self.stage():
            self.loading=True;self.member.setCurrentIndex(self.member.findData(self.active));self.loading=False;return
        name=self.member.currentData()
        if name is None:return
        self.active=name;meta=self.doc.members[name];self.loading=True
        if meta["kind"]=="hardware":
            self.stack.setCurrentIndex(0);self.preset.setCurrentIndex(0);self.show_values(self.doc.hardware(name))
            keys=meta.get("overlay_controls",());self.overlay_group.setVisible(bool(keys))
            values=self.doc.overlay_values(name) if keys else {}
            three=meta["consumer"]=="standard_debug_mode_v5" and bool(keys)
            self.overlay_mode.setVisible(three)
            if three:self.overlay_mode.setCurrentIndex(values["overlay_enabled"])
            for key,control in self.overlay_controls.items():
                control.setVisible(key in keys and not three);control.setChecked(bool(values.get(key,0)))
            self.note.setText(tr("Runtime hardware consumer: ")+meta["consumer"]+". "+I.binding_status(self.path.parent,name,meta,self.path.name)+". "+tr("These settings only affect patches with a matching installed consumer.")+(" "+tr("Invalid profile: showing stock fallback.") if self.doc.hardware_status(name)=="stock_fallback" and name not in self.doc.pending else ""))
        else:
            self.stack.setCurrentIndex(1);self.enabled.setChecked(str(self.doc.pending.get(name,{}).get("enabled",self.doc.values(name)["enabled"]))=="1")
            self.note.setText(tr("Experimental diagnostic only.")+" "+I.binding_status(self.path.parent,name,meta,self.path.name))
        self.loading=False;self.changed_fields=False
    def apply_preset(self,*_):
        if self.loading:return
        values=self.preset.currentData()
        if values is not None:
            current={"cpu_hz":round(self.cpu.value()*1000000),"gpu_hz":round(self.gpu.value()*1000000),"ram_mb":self.ram.currentData(),"timing_mode":self.mode.currentData()}
            self.loading=True;self.show_values({**current,**values});self.loading=False;self.changed_fields=True;self.dirty=True
    def apply_all(self):
        try:
            if not self.stage():return
            values=self.hardware_values()
            if W.QMessageBox.question(self,tr("Apply to all"),tr("Use these hardware settings for every editable XBE?"),W.QMessageBox.Yes|W.QMessageBox.No,W.QMessageBox.No)!=W.QMessageBox.Yes:return
            for name,meta in self.doc.members.items():
                if meta["kind"]=="hardware":self.doc.set_hardware(name,values)
            self.dirty=True;self.changed_fields=False;self.status.setText(tr("Hardware settings applied to every editable XBE."))
        except ValueError as exc:self.status.setText(str(exc))
    def save(self,copy):
        if not self.doc or not self.stage():return
        dest=None
        if copy:
            folder=W.QFileDialog.getExistingDirectory(self,tr("Choose a folder for the INI copy"))
            if not folder:return
            dest=Path(folder)/self.path.name
            if dest.resolve()==self.path.resolve():self.status.setText(tr("Choose a different folder."));return
        elif self.dirty and W.QMessageBox.question(self,tr("Save INI"),tr("Save changes with an automatic backup? Editing a recorded test invalidates its original configuration hash. Use a deployed game copy, or Save copy instead."),W.QMessageBox.Yes|W.QMessageBox.No,W.QMessageBox.No)!=W.QMessageBox.Yes:return
        try:
            backup=I.save(self.path,self.doc,destination=dest)
            self.path=dest or self.path;self.doc=I.load(self.path);self.file.setText(str(self.path));self.dirty=False;self.changed_fields=False
            self.status.setText(tr("Saved.")+(" "+tr("Backup: ")+backup.name if backup else ""))
        except (OSError,ValueError) as exc:self.status.setText(str(exc))
    def dragEnterEvent(self,event):
        if event.mimeData().hasUrls() and len(event.mimeData().urls())==1 and event.mimeData().urls()[0].isLocalFile():event.acceptProposedAction()
    def dropEvent(self,event):
        if self.open_path(event.mimeData().urls()[0].toLocalFile()):event.acceptProposedAction()
    def closeEvent(self,event):
        if self.discard_ok():event.accept()
        else:event.ignore()
