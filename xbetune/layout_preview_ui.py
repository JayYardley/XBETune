"""Optional side-by-side geometric review, not a screenshot or emulator."""
from PySide6 import QtCore as C, QtGui as G, QtWidgets as W
from . import layout_preview as M
from .localization import tr

class Canvas(W.QWidget):
    def __init__(self):
        super().__init__()
        self.setMinimumSize(240,190)
        self.state=None
    def show_geometry(self,canvas,rect,dar):
        self.state=(canvas,rect,dar)
        self.update()
    def paintEvent(self,event):
        p=G.QPainter(self)
        p.setRenderHint(G.QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(),self.palette().base())
        if self.state is None:return
        (cw,ch),(x,y,w,h),dar=self.state
        avail_w=max(1,self.width()-24);avail_h=max(1,self.height()-36)
        dw=min(avail_w,avail_h*dar);dh=dw/dar
        left=(self.width()-dw)/2;top=(self.height()-dh)/2
        frame=C.QRectF(left,top,dw,dh)
        p.setPen(G.QPen(self.palette().mid().color(),1))
        p.drawRect(frame)
        p.save();p.setClipRect(frame)
        sx=dw/cw;sy=dh/ch
        box=C.QRectF(left+x*sx,top+y*sy,w*sx,h*sy)
        valid=x+w<=cw and y+h<=ch
        color=G.QColor("#42ad87" if valid else "#e36c66")
        fill=G.QColor(color);fill.setAlpha(55)
        p.fillRect(box,fill);p.setPen(G.QPen(color,2));p.drawRect(box)
        p.setPen(G.QPen(color,1,C.Qt.PenStyle.DashLine))
        p.drawLine(C.QPointF(box.center().x(),box.top()),C.QPointF(box.center().x(),box.bottom()))
        p.drawLine(C.QPointF(box.left(),box.center().y()),C.QPointF(box.right(),box.center().y()))
        p.restore()
        p.setPen(self.palette().text().color())
        p.drawText(C.QRectF(0,0,self.width(),18),C.Qt.AlignmentFlag.AlignCenter,f"{cw} × {ch}  ·  {dar:.3g}:1")

class LayoutDialog(W.QDialog):
    def __init__(self,planner,parent=None):
        super().__init__(parent)
        self.planner=planner
        self.items=M.collect(planner.res,planner.rows)
        self.setWindowTitle(tr("Screen layout preview"))
        self.resize(820,500)
        v=W.QVBoxLayout(self)
        note=W.QLabel(tr("Compare detected geometry with the proposed patch. This is a schematic, not a game screenshot. Canvas associations and display aspect are assumptions; no runtime layout is verified."))
        note.setWordWrap(True);v.addWidget(note)
        self.pick=W.QComboBox()
        for item in self.items:self.pick.addItem(item.label)
        v.addWidget(self.pick)
        row=W.QHBoxLayout();self.original=Canvas();self.proposed=Canvas()
        self.aspects=[]
        for title,canvas in ((tr("Original"),self.original),(tr("Proposed"),self.proposed)):
            col=W.QVBoxLayout();col.addWidget(W.QLabel(title))
            combo=W.QComboBox()
            for name,value in (("4:3",4/3),("16:9",16/9),("Square pixels",None)):
                combo.addItem(name,value)
            self.aspects.append(combo);col.addWidget(combo);col.addWidget(canvas,1);row.addLayout(col,1)
        v.addLayout(row,1)
        opts=planner.options()
        self.aspects[1].setCurrentIndex(1 if opts.aspect_to else 0)
        self.info=W.QLabel();self.info.setWordWrap(True);v.addWidget(self.info)
        form=W.QHBoxLayout();self.w=W.QSpinBox();self.h=W.QSpinBox()
        for label,spin in ((tr("Width"),self.w),(tr("Height"),self.h)):
            spin.setRange(1,8192);form.addWidget(W.QLabel(label));form.addWidget(spin)
        self.reset=W.QPushButton(tr("Reset to plan"));form.addWidget(self.reset)
        v.addLayout(form)
        self.warning=W.QLabel();self.warning.setWordWrap(True);v.addWidget(self.warning)
        buttons=W.QDialogButtonBox(W.QDialogButtonBox.StandardButton.Cancel)
        self.apply=buttons.addButton(tr("Keep size in patch plan"),W.QDialogButtonBox.ButtonRole.AcceptRole)
        self.apply.setAutoDefault(False);buttons.rejected.connect(self.reject);self.apply.clicked.connect(self.commit)
        v.addWidget(buttons)
        self.pick.currentIndexChanged.connect(self.load_item);self.reset.clicked.connect(self.load_item)
        for spin in (self.w,self.h):spin.valueChanged.connect(self.refresh)
        for combo in self.aspects:combo.currentIndexChanged.connect(self.refresh)
        self.load_item()
    def selected(self):
        i=self.pick.currentIndex()
        return self.items[i] if 0<=i<len(self.items) else None
    def load_item(self,*_):
        item=self.selected()
        if item is None:
            self.info.setText(tr("No linked viewport with known origin and candidate canvas was detected. Unknown screen floats cannot be drawn as objects."))
            self.w.setEnabled(False);self.h.setEnabled(False);self.reset.setEnabled(False);self.apply.setEnabled(False)
            return
        try:canvas,rect=M.target(item,self.planner.rows)
        except ValueError as exc:
            self.info.setText(str(exc));self.apply.setEnabled(False);return
        blockers=[C.QSignalBlocker(s) for s in (self.w,self.h)]
        self.w.setValue(rect[2]);self.h.setValue(rect[3]);del blockers
        self.refresh()
    def refresh(self,*_):
        item=self.selected()
        if item is None:return
        try:canvas,_=M.target(item,self.planner.rows)
        except ValueError as exc:
            self.warning.setText(str(exc));self.apply.setEnabled(False);return
        rect=(*item.rect[:2],self.w.value(),self.h.value())
        for widget,size,r,combo in ((self.original,item.canvas,item.rect,self.aspects[0]),(self.proposed,canvas,rect,self.aspects[1])):
            dar=combo.currentData()
            widget.show_geometry(size,r,dar if dar is not None else size[0]/size[1])
        row=next((r for r in self.planner.rows if r.id==item.row_id),None)
        editable=bool(row and row.include and row.editable)
        self.w.setEnabled(editable);self.h.setEnabled(editable)
        self.info.setText(tr("Origin:") + f" ({rect[0]}, {rect[1]}) · " + tr("locked; camera and input dependencies are unresolved."))
        try:
            M.validate_extent(canvas,rect)
            self.warning.setText(tr("Review only. Existing patch validation and a real game test are still required.") if editable else tr("Read-only: no selected editable viewport row."))
            self.apply.setEnabled(editable)
        except ValueError:
            self.warning.setText(tr("The proposed rectangle extends beyond its canvas. Correct its size before keeping the edit."))
            self.apply.setEnabled(False)
    def commit(self):
        item=self.selected()
        if item is None:return
        try:M.stage_size(item,self.planner.rows,(self.w.value(),self.h.value()))
        except ValueError as exc:
            self.warning.setText(str(exc));return
        self.planner.fill();self.planner.changed.emit();self.accept()
