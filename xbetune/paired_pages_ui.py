"""Checkpoint capture file import, no numeric page entry."""
from PySide6 import QtWidgets as W
from . import heap_comparison as C,heap_reduction,paired_pages as P

class PairedDialog(W.QDialog):
    def __init__(self,pair,parent=None):
        super().__init__(parent);self.pair=pair;self.captures={};self.result_data=None
        self.setWindowTitle("Compare matching diagnostic builds");self.resize(900,480)
        v=W.QVBoxLayout(self)
        text=W.QLabel("Run original.xbe and reduced.xbe separately in isolated copies at original resolution. At each checkpoint, use Runtime debugger > Read stage probe and export a uniquely named snapshot. Wait for another successful statistics query before the next capture. Restart each build for run 2. Import the saved captures here; leave failures or unknown measurements recorded.")
        text.setWordWrap(True);v.addWidget(text)
        self.env=W.QComboBox();self.env.addItems(["original_xbox","xemu"]);v.addWidget(self.env)
        t=W.QTableWidget(C.RUNS*len(C.STAGES),6);t.setHorizontalHeaderLabels(["Run","Checkpoint","Original capture","Reduced capture","Original result","Reduced result"])
        t.horizontalHeader().setSectionResizeMode(W.QHeaderView.ResizeMode.Stretch);v.addWidget(t)
        self.fields=[]
        for i in range(t.rowCount()):
            run=i//len(C.STAGES)+1;stage=C.STAGES[i%len(C.STAGES)]
            t.setCellWidget(i,0,W.QLabel(str(run)));t.setCellWidget(i,1,W.QLabel(stage.replace("_"," ")))
            from .test_guidance import guidance
            t.cellWidget(i,1).setToolTip(guidance(stage))
            for col,name in ((2,"original"),(3,"reduced")):
                b=W.QPushButton("Import capture…");t.setCellWidget(i,col,b)
                b.clicked.connect(lambda checked=False,i=i,name=name,b=b:self.load(i,name,b))
            ao,bo=W.QComboBox(),W.QComboBox()
            for col,f in ((4,ao),(5,bo)):
                f.addItems(list(C.RESULTS));f.setCurrentText("unknown");t.setCellWidget(i,col,f)
            self.fields.append((run,stage,ao,bo))
        self.checks=W.QLabel("Select a checkpoint row to see what to test.");self.checks.setWordWrap(True);v.addWidget(self.checks)
        t.currentCellChanged.connect(lambda row,col,oldrow,oldcol:self.checks.setText(guidance(C.STAGES[row%len(C.STAGES)])) if row>=0 else self.checks.clear())
        self.attest=W.QCheckBox("Same hardware and game state, original mode, fresh query for each checkpoint, and separate restarted runs.");v.addWidget(self.attest)
        b=W.QDialogButtonBox(W.QDialogButtonBox.Ok|W.QDialogButtonBox.Cancel);v.addWidget(b)
        b.accepted.connect(self.submit);b.rejected.connect(self.reject)
    def load(self,i,name,b):
        p,_=W.QFileDialog.getOpenFileName(self,"Select "+name+" checkpoint capture","","JSON (*.json)")
        if not p:return
        try:
            s=heap_reduction.load_json(p);n,value,_=P.sample_value(self.pair,name,s)
            self.captures[i,name]=s;b.setText(f"{value/256:.2f} MiB / #{n}")
        except Exception as e:W.QMessageBox.warning(self,"Capture refused",str(e))
    def submit(self):
        rows=[{"run":r,"stage":s,"original_outcome":a.currentText(),"reduced_outcome":b.currentText()} for r,s,a,b in self.fields]
        try:self.result_data=P.compare(self.pair,rows,self.captures,environment=self.env.currentText(),attested=self.attest.isChecked())
        except Exception as e:W.QMessageBox.warning(self,"Comparison refused",str(e));return
        self.accept()
