"""Guided matched original-mode comparison input."""
from PySide6 import QtWidgets as W
from . import heap_comparison as C

class ComparisonDialog(W.QDialog):
    def __init__(self,ids,parent=None):
        super().__init__(parent)
        self.ids=ids;self.result_data=None
        self.setWindowTitle("Compare original and reduced heap")
        self.resize(820,500)
        v=W.QVBoxLayout(self)
        text=W.QLabel("Test both exact executables at original resolution, on the same hardware and equivalent game states. Repeat each run. Enter available physical pages (4 KiB each), not virtual free space or the nominal heap reduction. Unknown or failed checkpoints can be saved, but cannot advance.")
        text.setWordWrap(True);v.addWidget(text)
        form=W.QFormLayout()
        self.env=W.QComboBox();self.env.addItems(["original_xbox","xemu"]);form.addRow("Environment",self.env)
        self.method=W.QComboBox();self.method.addItem("Kernel physical page statistics","kernel_physical_pages");self.method.addItem("External physical page measurement","external_physical_pages");form.addRow("Same measurement method for both builds",self.method)
        v.addLayout(form)
        self.table=W.QTableWidget(C.RUNS*len(C.STAGES),6)
        self.table.setHorizontalHeaderLabels(["Run","Checkpoint","Original pages","Reduced pages","Original result","Reduced result"])
        self.table.horizontalHeader().setSectionResizeMode(W.QHeaderView.ResizeMode.Stretch)
        self.fields=[]
        total=ids["ram_mib"]*1048576//C.PAGE
        for i in range(self.table.rowCount()):
            run=i//len(C.STAGES)+1;stage=C.STAGES[i%len(C.STAGES)]
            self.table.setCellWidget(i,0,W.QLabel(str(run)))
            self.table.setCellWidget(i,1,W.QLabel(stage.replace("_"," ")))
            from .test_guidance import guidance
            self.table.cellWidget(i,1).setToolTip(guidance(stage))
            a,b=W.QSpinBox(),W.QSpinBox()
            for col,field in ((2,a),(3,b)):
                field.setRange(-1,total);field.setSpecialValueText("Unknown");field.setValue(-1);self.table.setCellWidget(i,col,field)
            ao,bo=W.QComboBox(),W.QComboBox()
            for col,field in ((4,ao),(5,bo)):
                field.addItems(list(C.RESULTS));field.setCurrentText("unknown");self.table.setCellWidget(i,col,field)
            self.fields.append((run,stage,a,b,ao,bo))
        v.addWidget(self.table)
        self.checks=W.QLabel("Select a checkpoint row to see what to test.");self.checks.setWordWrap(True);v.addWidget(self.checks)
        self.table.currentCellChanged.connect(lambda row,col,oldrow,oldcol:self.checks.setText(guidance(C.STAGES[row%len(C.STAGES)])) if row>=0 else self.checks.clear())
        self.attest=W.QCheckBox("I used the exact two builds, matching hardware, original mode, equivalent checkpoints and the same physical measurement method.");v.addWidget(self.attest)
        buttons=W.QDialogButtonBox(W.QDialogButtonBox.Ok|W.QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.submit);buttons.rejected.connect(self.reject);v.addWidget(buttons)
    def submit(self):
        rows=[{"run":run,"stage":stage,"original_free_pages":a.value() if a.value()>=0 else None,
               "reduced_free_pages":b.value() if b.value()>=0 else None,
               "original_outcome":ao.currentText(),"reduced_outcome":bo.currentText()}
              for run,stage,a,b,ao,bo in self.fields]
        try:self.result_data=C.compare(self.ids,rows,method=self.method.currentData(),environment=self.env.currentText(),attested=self.attest.isChecked())
        except ValueError as exc:W.QMessageBox.warning(self,"Comparison refused",str(exc));return
        self.accept()
