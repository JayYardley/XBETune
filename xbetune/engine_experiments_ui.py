"""Supported engine-specific experiments; all executable exports require review."""
from PySide6 import QtWidgets as W
from . import engine_experiments as ex
from . import runtime_graphics as rg

class EngineExperimentsTab(W.QWidget):
    def __init__(self,owner):
        super().__init__()
        self.owner=owner
        root=W.QVBoxLayout(self)
        intro=W.QLabel("Scan for named engine call sites and available storage, then generate checked test copies. A discovered candidate is not proof of ABI, unused memory, or runtime safety.")
        intro.setWordWrap(True);root.addWidget(intro)
        self.scan=W.QPushButton("Discover injection candidates from current analysis");self.scan.clicked.connect(self.refresh);root.addWidget(self.scan)
        self.candidates=W.QTableWidget(0,4);self.candidates.setHorizontalHeaderLabels(["Experiment","CALL VA","Target VA","Symbol"])
        self.candidates.setSelectionBehavior(W.QAbstractItemView.SelectionBehavior.SelectRows)
        self.candidates.setSelectionMode(W.QAbstractItemView.SelectionMode.SingleSelection)
        self.candidates.setEditTriggers(W.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.candidates.cellDoubleClicked.connect(self.select_candidate);root.addWidget(self.candidates,1)
        self.padding=W.QComboBox();root.addWidget(self.padding);self.padding.activated.connect(self.select_padding)
        form=W.QFormLayout()
        self.kind=W.QComboBox();self.kind.addItems(["device retry","clock correction","heap telemetry","render scaling","FMV","GPU"])
        form.addRow("Experiment",self.kind)
        self.call=W.QLineEdit();self.cave=W.QLineEdit();self.data=W.QLineEdit()
        self.first=W.QLineEdit();self.second=W.QLineEdit();self.third=W.QLineEdit()
        for name,field in (("Direct CALL VA (hex)",self.call),("Executable padding VA (hex)",self.cave),
                           ("Writable telemetry VA (hex)",self.data),("Parameter A",self.first),("Parameter B",self.second),("Parameter C",self.third)):
            form.addRow(name,field)
        root.addLayout(form)
        self.help=W.QLabel();self.help.setWordWrap(True);root.addWidget(self.help)
        self.kind.currentTextChanged.connect(self.describe)
        self.confirm=W.QCheckBox("I verified the exact ABI, semantic role, all storage, and safe runtime context for this experiment.")
        root.addWidget(self.confirm)
        self.run=W.QPushButton("Export checked experimental XBE…");self.run.clicked.connect(self.export);root.addWidget(self.run)
        self.describe()
    def reset(self):
        self.confirm.setChecked(False);self.candidates.setRowCount(0);self.padding.clear()
        for f in (self.call,self.cave,self.data,self.first,self.second,self.third):f.clear()
    def refresh(self):
        self.confirm.setChecked(False)
        try:rows,caves=ex.discover(self.owner.host.res)
        except Exception as e:
            return W.QMessageBox.warning(self,"Discovery failed",str(e))
        self.candidates.setRowCount(len(rows))
        for i,row in enumerate(rows):
            for j,value in enumerate((row[0],f"{row[1]:X}",f"{row[2]:X}",row[3])):
                self.candidates.setItem(i,j,W.QTableWidgetItem(str(value)))
        self.padding.clear();self.padding.addItem("Storage candidates (manual runtime verification required)",None)
        for va,n,execute,writable in caves[:1000]:
            self.padding.addItem(f"0x{va:X} · {n} bytes · "+("X" if execute else "")+("W" if writable else ""),(va,execute,writable))
    def select_candidate(self,row,col):
        self.kind.setCurrentText(self.candidates.item(row,0).text())
        self.call.setText(self.candidates.item(row,1).text())
        self.confirm.setChecked(False)
    def select_padding(self,index):
        item=self.padding.itemData(index)
        if item:
            va,x,w=item
            (self.cave if x else self.data).setText(f"{va:X}")
            self.confirm.setChecked(False)
    def describe(self,*_):
        self.confirm.setChecked(False)
        info={
            "device retry":"A = HD back buffers (1 or 2). Requires retry-safe HRESULT stdcall wrapper taking one pointer to writable 52-byte present parameters. Tries 720p only from 640×480; restores original parameters and retries once on HRESULT failure. No automatic output flag changes.",
            "clock correction":"A = measured CPU MHz, B = nominal CPU MHz (e.g. 733.333333). Requires zero-argument function returning unsigned elapsed CPU-cycle delta in EAX, not a timestamp or already compensated timer.",
            "heap telemetry":"A and optional B = live free-byte DWORD VAs in hex, for two engine heaps. Data VA holds current/min pairs (8 bytes each). Single-threaded sampling; identify actual engine free-byte counters first.",
            "render scaling":"A = width, B = height. With CALL blank, uses non-speculative viewport and render-target findings. With CALL supplied, use A = argument index, B = expected uint32 bits, C = replacement bits (e.g. float32 encoding) at named scaling call.",
            "FMV":"A = zero-based stack argument index, B = expected uint32, C = replacement uint32. Requires named FMV function and contiguous push imm32 argument. Verify that argument is a byte allocation/buffer size and compatible with decoder requirements.",
            "GPU":"A = zero-based stack argument index, B = expected uint32, C = replacement uint32. Requires named tiling/compression function and contiguous push imm32 argument. Verify GPU format, pitch, memory alignment and bit semantics."
        }
        self.help.setText(info[self.kind.currentText()])
    def export(self):
        try:
            h=self.owner.host
            if not h.xbe or not h.res or not self.confirm.isChecked():
                raise ValueError("Complete a scan and verify prerequisites first")
            kind=self.kind.currentText();a,b,c=(f.text().strip() for f in (self.first,self.second,self.third))
            if kind=="render scaling" and not self.call.text().strip():
                recs=ex.scaling_recipes(h.res,int(a),int(b))
            else:
                call=int(self.call.text(),16)
                if kind in ("FMV","GPU","render scaling"):
                    recs=[ex.argument_recipe(h.xbe,h.res,call,int(a),int(b,0),int(c,0),kind)]
                else:
                    cave=int(self.cave.text(),16)
                    if kind=="device retry":recs=ex.retry_recipes(h.xbe,h.res,call,cave,int(a))
                    elif kind=="clock correction":recs=ex.clock_recipes(h.xbe,h.res,call,cave,float(a),float(b))
                    else:recs=ex.heap_recipes(h.xbe,h.res,call,cave,int(self.data.text(),16),[int(s,16) for s in (a,b) if s])
            session=rg.checked_session(h.xbe,recs)
            path=self.owner._new_output("Save checked engine experiment")
            if path:
                session.save(path)
                W.QMessageBox.information(self,"Experiment saved","Test copy and rollback journal saved. Validate loader, gameplay and real hardware before using the patch.")
        except Exception as e:
            W.QMessageBox.warning(self,"Experiment refused",str(e))
