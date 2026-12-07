"""PySide6 front-end. All logic lives in the core modules; this file only presents it."""
from __future__ import annotations
import json
import html
import math
import os
import re
import sys

import numpy as np
from .localization import tr
from PySide6 import QtCore, QtGui, QtWidgets as W

from .analysis import Analyzer, ScanCancelled, lvl
from .kb import KnowledgeBase, default_kb_path
from . import bulk as BK, quickfix as QF, avmodes, budget as B, textures as T, patch as P, video_goal
from .plan import PlanOptions, PlanRow, build_plan, plan_recipes, plan_problems, ram_for_plan, MSAA_CODES
from .summary import verdict
from .kernel import kname
from .xbe import Xbe, XbeError
from .presentation import explain_analysis, describe_finding, useful_findings, STAGE_LABELS, patch_review_lines

COLORS = {"speculative": "#9aa0a6", "probable": "#e0a800", "confirmed": "#2e9e4f"}
GRADE = {"green": "#2e9e4f", "yellow": "#e0a800", "red": "#d04a4a"}
RANK = {"confirmed": 0, "probable": 1, "speculative": 2, "good": 0, "weak": 1, "none": 2}
MONO = QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.FixedFont)


# ------------------------------------------------------------------ theme
def apply_theme(app, dark: bool):
    from .style import stylesheet
    app.setStyle("Fusion")
    app.setStyleSheet(stylesheet(dark))
    if not dark:
        app.setPalette(app.style().standardPalette())
        return
    p = QtGui.QPalette()
    c = QtGui.QColor
    for role, col in ((QtGui.QPalette.Window, "#2b2d30"), (QtGui.QPalette.WindowText, "#dfe1e5"), (QtGui.QPalette.Base, "#1e1f22"),
                      (QtGui.QPalette.AlternateBase, "#2b2d30"), (QtGui.QPalette.ToolTipBase, "#2b2d30"), (QtGui.QPalette.ToolTipText, "#dfe1e5"),
                      (QtGui.QPalette.Text, "#dfe1e5"), (QtGui.QPalette.Button, "#393b40"), (QtGui.QPalette.ButtonText, "#dfe1e5"),
                      (QtGui.QPalette.BrightText, "#ff6b6b"), (QtGui.QPalette.Link, "#6ea8ff"), (QtGui.QPalette.Highlight, "#3a6ea5"),
                      (QtGui.QPalette.HighlightedText, "#ffffff"), (QtGui.QPalette.PlaceholderText, "#7d8085")):
        p.setColor(role, c(col))
    for role in (QtGui.QPalette.Text, QtGui.QPalette.ButtonText, QtGui.QPalette.WindowText):
        p.setColor(QtGui.QPalette.Disabled, role, c("#7d8085"))
    app.setPalette(p)


# ------------------------------------------------------------------ sorting
def sort_key(text: str):
    t = text.strip()
    if t.lower() in RANK:
        return (0, RANK[t.lower()], "")
    if re.fullmatch(r"0x[0-9a-fA-F]+", t):
        return (0, int(t, 16), "")
    m = re.fullmatch(r"(-?\d+(?:\.\d+)?)\s*(?:[A-Za-z%]*)", t)
    if m:
        return (0, float(m.group(1)), "")
    m = re.fullmatch(r"(\d+)\s*[xX]\s*(\d+)", t)
    if m:
        return (0, int(m.group(1)) * int(m.group(2)), "")
    return (1, 0, t.lower())


class SortItem(W.QTableWidgetItem):
    def __init__(self, text="", key=None):
        super().__init__(text)
        self._key = key

    def __lt__(self, other):
        a = self._key if self._key is not None else sort_key(self.text())
        b = other._key if getattr(other, "_key", None) is not None else sort_key(other.text())
        # NB: Qt's *default* flags include ItemIsUserCheckable, so test for an actual check state instead
        if self.data(QtCore.Qt.CheckStateRole) is not None and other.data(QtCore.Qt.CheckStateRole) is not None:
            return self.checkState().value < other.checkState().value
        return a < b


class TreeItem(W.QTreeWidgetItem):
    """Top-level confidence groups keep a fixed order (confirmed > probable > speculative) whatever the sort column."""
    def __lt__(self, other):
        tw = self.treeWidget()
        col = tw.sortColumn() if tw else 0
        if self.parent() is None and other.parent() is None:
            asc = tw.header().sortIndicatorOrder() == QtCore.Qt.AscendingOrder
            a, b = RANK[self.text(4)], RANK[other.text(4)]
            return a < b if asc else a > b
        return sort_key(self.text(col)) < sort_key(other.text(col))


def table(headers, sortable=True):
    t = W.QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.setEditTriggers(W.QAbstractItemView.NoEditTriggers)
    t.setSelectionBehavior(W.QAbstractItemView.SelectRows)
    t.horizontalHeader().setStretchLastSection(True)
    t.horizontalHeader().setSectionsClickable(True)
    t.verticalHeader().hide()
    t.setSortingEnabled(sortable)
    return t


class Fill:
    """with Fill(table): ...  -> sorting is suspended while rows are inserted, then restored (keeps the user's sort column)"""
    def __init__(self, t):
        self.t = t

    def __enter__(self):
        self.was = self.t.isSortingEnabled()
        self.col = self.t.horizontalHeader().sortIndicatorSection()
        self.order = self.t.horizontalHeader().sortIndicatorOrder()
        self.t.setSortingEnabled(False)
        self.t.setRowCount(0)
        return self.t

    def __exit__(self, *a):
        if self.was:
            self.t.setSortingEnabled(True)
            if self.col >= 0:
                self.t.sortItems(self.col, self.order)


# ------------------------------------------------------------------ threads
class Worker(QtCore.QThread):
    progress = QtCore.Signal(str, float)
    done = QtCore.Signal(object)
    failed = QtCore.Signal(str)
    stopped = QtCore.Signal()

    def __init__(self, xbe, kb, include_low):
        super().__init__()
        self.xbe, self.kb_path, self.low = xbe, kb.path, include_low

    def run(self):
        kb = None
        try:
            # SQLite connections belong to their creating thread. Never pass
            # the GUI thread's live DB connection into a QThread.
            kb = KnowledgeBase(self.kb_path)
            result = Analyzer(self.xbe, kb, self.low, lambda s, f: self.progress.emit(s, f),
                              cancel=self.isInterruptionRequested).run()
            kb.close()
            kb = None
            self.done.emit(result)
        except ScanCancelled:
            self.stopped.emit()
        except Exception:
            import traceback
            self.failed.emit(traceback.format_exc())
        finally:
            if kb is not None:
                kb.close()


class BatchWorker(QtCore.QThread):
    progress = QtCore.Signal(int, int, object)
    started_file = QtCore.Signal(str, int)
    finished_all = QtCore.Signal(object)
    failed = QtCore.Signal(str)

    def __init__(self, paths, kb, jobs, skip_known, low):
        super().__init__()
        self.paths, self.kb_path, self.jobs, self.skip, self.low = paths, kb.path, jobs, skip_known, low

    def run(self):
        kb = None
        try:
            kb = KnowledgeBase(self.kb_path)
            res = BK.scan_many(self.paths, kb, self.jobs, self.low, self.skip,
                               progress=lambda d, t, r: self.progress.emit(d, t, r),
                               on_start=lambda p, n: self.started_file.emit(p, n),
                               cancelled=self.isInterruptionRequested)
            kb.close()
            kb = None
            self.finished_all.emit(res)
        except Exception:
            import traceback
            self.failed.emit(traceback.format_exc())
        finally:
            if kb is not None:
                kb.close()


# ------------------------------------------------------------------ widgets
class HexView(W.QPlainTextEdit):
    def __init__(self):
        super().__init__()
        self.setReadOnly(True); self.setFont(MONO); self.setLineWrapMode(W.QPlainTextEdit.NoWrap)

    def show_range(self, xbe, off, length=0x400):
        off = max(0, off) & ~0xF
        rows = []
        for o in range(off, min(len(xbe.data), off + length), 16):
            chunk = xbe.data[o:o + 16]
            va = xbe.off_to_va(o)
            hx = " ".join(f"{b:02X}" for b in chunk).ljust(47)
            asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            rows.append(f"{o:08X} {('%08X' % va) if va else '        '}  {hx}  {asc}")
        self.setPlainText("\n".join(rows))


class GraphView(W.QGraphicsView):
    """Layered evidence graph, built only from actual analysis relationships."""
    def __init__(self):
        super().__init__()
        self._scene=W.QGraphicsScene(self);self.setScene(self._scene)
        self.setBackgroundBrush(QtGui.QBrush(QtGui.QColor("#17212c")))
        self.setRenderHint(QtGui.QPainter.Antialiasing)
        self.setDragMode(W.QGraphicsView.ScrollHandDrag)
        self.setTransformationAnchor(W.QGraphicsView.AnchorUnderMouse)
        self._res=None
    def wheelEvent(self,event):
        if event.angleDelta().y():
            factor=1.15 if event.angleDelta().y()>0 else 1/1.15
            if .15<=self.transform().m11()*factor<=4:self.scale(factor,factor)
            event.accept()
        else:super().wheelEvent(event)
    def keyPressEvent(self,event):
        if event.key()==QtCore.Qt.Key_F:
            self.fitInView(self.sceneRect(),QtCore.Qt.KeepAspectRatio);return
        super().keyPressEvent(event)
    def mouseDoubleClickEvent(self,event):
        item=self.itemAt(event.position().toPoint())
        while item and item.data(0) is None:item=item.parentItem()
        if item and item.data(0) is not None and self._res is not None:
            self.build(self._res,int(item.data(0)));return
        super().mouseDoubleClickEvent(event)
    def build(self,res,focus_func=None):
        self._res=res
        sc=self.scene();sc.clear();nodes={};edges=set();cols=[[],[],[]]
        categories={}
        for f in res.findings:
            if f.func_va and f.category not in ("library","texture","kb_match","d3d_symbol"):
                categories.setdefault(f.func_va,[]).append(f)
        if focus_func:
            callers=sorted(res.callers.get(focus_func,set()))[:12]
            fi=res.funcs.get(focus_func)
            callees=sorted({t for _,t in fi.calls if t in res.funcs and t!=focus_func})[:12] if fi else []
            funcs=[focus_func]+[v for v in callers+callees if v!=focus_func]
        else:funcs=sorted(categories,key=lambda v:(-len(categories[v]),v))[:24]
        funcs=list(dict.fromkeys(funcs))
        def add(key,title,sub,col,focus=None):
            if key not in nodes:nodes[key]=(title,sub,col,focus);cols[col].append(key)
        for v in funcs:
            f=res.funcs.get(v);name=f.name if f and f.name else f"Function 0x{v:X}"
            col=0 if focus_func and v in res.callers.get(focus_func,set()) and v!=focus_func else 1
            add(("f",v),name,f"0x{v:X}",col,v)
        for v in funcs:
            f=res.funcs.get(v);key=("f",v)
            for finding in categories.get(v,[])[:6]:
                k=("e",finding.id);add(k,finding.category.replace("_"," ").title(),f"0x{finding.va:X} · {finding.confidence}",2,v);edges.add((key,k))
            if f:
                for _,o,_ in f.kernel_calls:
                    name=kname(o)
                    if name.startswith(("Av","ExQuery","Mm")):
                        k=("k",o);add(k,name,f"Kernel ordinal {o}",2,v);edges.add((key,k))
                for _,t in f.calls:
                    if t in funcs and t!=v:edges.add((key,("f",t)))
        if not nodes:
            message=sc.addText("No linked graphics evidence. Scan an XBE first.");message.setDefaultTextColor(QtGui.QColor("#d4dce5"));return
        pos={};width=238;height=58;pitch=82
        for c,keys in enumerate(cols):
            x=c*340
            header=sc.addText(("CALLERS","FUNCTIONS","FINDINGS & IMPORTS")[c]);header.setDefaultTextColor(QtGui.QColor("#8898ac"));header.setPos(x,-45)
            for i,key in enumerate(keys):pos[key]=(x,i*pitch)
        for a,b in sorted(edges,key=str):
            x,y=pos[a];xx,yy=pos[b]
            p=QtGui.QPainterPath(QtCore.QPointF(x+width,y+height/2))
            if xx>x:
                mid=(x+width+xx)/2;p.cubicTo(mid,y+height/2,mid,yy+height/2,xx,yy+height/2)
            else:
                lane=max(x,xx)+width+32;p.cubicTo(lane,y+height/2,lane,yy+height/2,xx+width,yy+height/2)
            edge=sc.addPath(p,QtGui.QPen(QtGui.QColor("#62758b"),1.2));edge.setZValue(-1)
        items={}
        for key,(title,sub,col,focus) in nodes.items():
            x,y=pos[key];color={"f":"#4169a0","e":"#ab783c","k":"#368877"}[key[0]]
            rect=sc.addRect(x,y,width,height,QtGui.QPen(QtGui.QColor(color),1.5),QtGui.QBrush(QtGui.QColor("#263446")))
            rect.setData(0,focus);rect.setToolTip(title+"\n"+sub+"\nDouble-click to focus related function")
            rect.setFlag(W.QGraphicsItem.ItemIsSelectable)
            if focus_func and key==("f",focus_func):rect.setPen(QtGui.QPen(QtGui.QColor("#79b9ff"),3))
            for j,(label,color_text) in enumerate(((title,"#eef4fa"),(sub,"#a9b9cb"))):
                t=W.QGraphicsSimpleTextItem(label if len(label)<=32 else label[:29]+"…",rect)
                t.setBrush(QtGui.QBrush(QtGui.QColor(color_text)));t.setPos(x+10,y+8+j*23);t.setData(0,focus)
            items[key]=rect
        sc.setSceneRect(sc.itemsBoundingRect().adjusted(-25,-25,40,30));self.resetTransform()
        if focus_func:self.centerOn(items[("f",focus_func)])
        else:self.centerOn(340,160)


# ------------------------------------------------------------------ textures
class TextureTab(W.QWidget):
    """Sources: the loaded XBE, any number of XPR/other files. Every texture is decodable with explicit layout controls,
    and arbitrary bytes can be decoded manually (offset / size / format / layout / pitch)."""
    replace_requested = QtCore.Signal(object, object)       # (texture, rgba ndarray)

    def __init__(self):
        super().__init__()
        self.sources: list = []                              # dicts: label, blob, textures, is_xbe
        v = W.QVBoxLayout(self)
        top = W.QHBoxLayout()
        for text, fn in (("Open XPR/other files…", self.open_files), ("Scan folder for XPR…", self.scan_folder),
                         ("Export PNG…", self.export_png), ("Export all PNG…", self.export_all), ("Replace with image…", self.replace)):
            b = W.QPushButton(text); b.clicked.connect(fn); top.addWidget(b)
        top.addStretch(1); v.addLayout(top)
        self.list = table(["Source", "Container", "Offset", "Format", "Size", "Mips", "Layout", "Conf"])
        self.list.itemSelectionChanged.connect(self.show_selected)
        self.list.setMinimumWidth(560)
        for i, wd in enumerate((150, 70, 80, 90, 80, 45, 80)):
            self.list.setColumnWidth(i, wd)
        # preview side
        right = W.QWidget(); rv = W.QVBoxLayout(right)
        ctl = W.QHBoxLayout()
        self.mip = W.QComboBox(); self.face = W.QComboBox(); self.zoom = W.QSpinBox(); self.zoom.setRange(1, 16); self.zoom.setValue(2)
        self.zoom.setSuffix("x"); self.layout_box = W.QComboBox(); self.layout_box.addItems(T.LAYOUTS)
        self.ch = {c: W.QCheckBox(c) for c in "RGBA"}
        for c in self.ch.values():
            c.setChecked(True); c.toggled.connect(self.render)
        self.checker = W.QCheckBox("checkerboard"); self.checker.setChecked(True); self.checker.toggled.connect(self.render)
        for lbl, w in (("Mip", self.mip), ("Face", self.face), ("Zoom", self.zoom), ("Layout", self.layout_box)):
            ctl.addWidget(W.QLabel(lbl)); ctl.addWidget(w)
        for c in self.ch.values():
            ctl.addWidget(c)
        ctl.addWidget(self.checker); ctl.addStretch(1)
        self.mip.currentIndexChanged.connect(self.render); self.face.currentIndexChanged.connect(self.render)
        self.zoom.valueChanged.connect(self.render); self.layout_box.currentIndexChanged.connect(self.render)
        rv.addLayout(ctl)
        self.view = W.QLabel(alignment=QtCore.Qt.AlignCenter); sa = W.QScrollArea(); sa.setWidget(self.view); sa.setWidgetResizable(True)
        rv.addWidget(sa, 1)
        self.info = W.QLabel(""); self.info.setWordWrap(True); rv.addWidget(self.info)
        # manual decode
        mg = W.QGroupBox("Manual decode (anything the scanner missed)"); ml = W.QGridLayout(mg)
        self.m_src = W.QComboBox(); self.m_off = W.QLineEdit("0x0"); self.m_w = W.QSpinBox(); self.m_h = W.QSpinBox()
        for sp in (self.m_w, self.m_h):
            sp.setRange(1, 4096); sp.setValue(128)
        self.m_fmt = W.QComboBox()
        for code, (name, bpp, lin) in sorted(T.FORMATS.items()):
            self.m_fmt.addItem(f"{name} (0x{code:02X})", code)
        self.m_fmt.setCurrentIndex(self.m_fmt.findData(0x0C))
        self.m_lay = W.QComboBox(); self.m_lay.addItems(T.LAYOUTS); self.m_pitch = W.QSpinBox(); self.m_pitch.setRange(0, 65536)
        self.m_pitch.setSpecialValueText("auto"); self.m_mips = W.QSpinBox(); self.m_mips.setRange(1, 13); self.m_cube = W.QCheckBox("cubemap")
        items = (("Source", self.m_src), ("Offset (file)", self.m_off), ("W", self.m_w), ("H", self.m_h), ("Format", self.m_fmt),
                 ("Layout", self.m_lay), ("Pitch", self.m_pitch), ("Mips", self.m_mips))
        for i, (lbl, w) in enumerate(items):
            ml.addWidget(W.QLabel(lbl), i // 4 * 2, i % 4); ml.addWidget(w, i // 4 * 2 + 1, i % 4)
        go = W.QPushButton("Decode"); go.clicked.connect(self.manual_decode); ml.addWidget(self.m_cube, 4, 0); ml.addWidget(go, 4, 3)
        rv.addWidget(mg)
        sp = W.QSplitter(); sp.addWidget(self.list); sp.addWidget(right); sp.setSizes([620, 700]); v.addWidget(sp, 1)
        self._cur = None

    # ---- sources
    def add_source(self, label, blob, textures, is_xbe=False):
        self.sources.append({"label": label, "blob": blob, "textures": list(textures), "is_xbe": is_xbe})
        self.m_src.addItem(label); self.refresh()

    def set_xbe(self, xbe, textures):
        self.sources = [s for s in self.sources if not s["is_xbe"]]
        self.m_src.clear()
        self.sources.insert(0, {"label": "XBE: " + os.path.basename(xbe.path or "loaded"), "blob": xbe.data, "textures": list(textures), "is_xbe": True})
        for s in self.sources:
            self.m_src.addItem(s["label"])
        self.refresh()

    def refresh(self):
        with Fill(self.list) as t:
            for si, s in enumerate(self.sources):
                for ti, tx in enumerate(s["textures"]):
                    r = t.rowCount(); t.insertRow(r)
                    vals = (s["label"], tx.container, f"0x{(tx.data_off or 0):X}", tx.fmt_name, f"{tx.width}x{tx.height}",
                            str(tx.levels), ("cube " if tx.cube else "") + ("dxt" if tx.is_dxt else "swizzled" if tx.swizzled else "linear"), tx.confidence)
                    for c, v in enumerate(vals):
                        it = SortItem(v); it.setData(QtCore.Qt.UserRole, (si, ti))
                        if c == 7:
                            it.setForeground(QtGui.QColor(COLORS[tx.confidence]))
                        t.setItem(r, c, it)
        n = sum(len(s["textures"]) for s in self.sources)
        self.info.setText(f"{n} texture(s) from {len(self.sources)} source(s). XPR0 containers inside the XBE (title/save images) and standalone XPR files are scanned; use Manual decode for the rest.")

    def selected(self):
        rows = self.list.selectionModel().selectedRows()
        if not rows:
            return None
        si, ti = self.list.item(rows[0].row(), 0).data(QtCore.Qt.UserRole)
        return self.sources[si], self.sources[si]["textures"][ti]

    def show_selected(self):
        sel = self.selected()
        if not sel:
            return
        src, tx = sel
        self._cur = (src, tx)
        self.mip.blockSignals(True); self.face.blockSignals(True); self.layout_box.blockSignals(True)
        self.mip.clear(); self.mip.addItems([f"{i}: {max(1, tx.width >> i)}x{max(1, tx.height >> i)}" for i in range(tx.levels)])
        self.face.clear(); self.face.addItems([str(i) for i in range(tx.faces)])
        self.layout_box.setCurrentText(tx.layout)
        self.mip.blockSignals(False); self.face.blockSignals(False); self.layout_box.blockSignals(False)
        self.render()

    def render(self, *_):
        if not self._cur:
            return
        src, tx = self._cur
        tx.layout = self.layout_box.currentText()
        try:
            data = bytes(src["blob"][tx.data_off:tx.data_off + tx.data_size + 16])
            img = T.decode(data, tx, max(0, self.mip.currentIndex()), max(0, self.face.currentIndex()))
        except Exception as e:
            self.view.setText(f"cannot decode: {e}"); return
        self.view.setPixmap(QtGui.QPixmap.fromImage(self.to_qimage(img)))
        self.info.setText(f"{tx.label()}  |  header @0x{tx.header_off:X}, data @0x{tx.data_off:X}, {tx.data_size} bytes  |  {tx.source} ({tx.confidence})"
                          + (f"  |  {tx.note}" if tx.note else ""))

    def to_qimage(self, img):
        a = img.astype(np.float32).copy()
        show = [self.ch[c].isChecked() for c in "RGBA"]
        rgb = a[..., :3] * np.array(show[:3], dtype=np.float32)
        if show[3] and not any(show[:3]):
            rgb = np.repeat(a[..., 3:4], 3, axis=2)
        alpha = a[..., 3:4] / 255.0 if show[3] and any(show[:3]) else np.ones_like(a[..., 3:4])
        if self.checker.isChecked():
            h, w = img.shape[:2]
            yy, xx = np.mgrid[0:h, 0:w]
            chk = (((xx // 4 + yy // 4) % 2) * 60 + 100).astype(np.float32)[..., None]
            rgb = rgb * alpha + chk * (1 - alpha)
        out = np.ascontiguousarray(np.clip(rgb, 0, 255).astype(np.uint8))
        h, w = out.shape[:2]
        z = self.zoom.value()
        qi = QtGui.QImage(out.data, w, h, w * 3, QtGui.QImage.Format_RGB888).copy()
        return qi.scaled(w * z, h * z, QtCore.Qt.IgnoreAspectRatio, QtCore.Qt.FastTransformation)

    # ---- actions
    def open_files(self):
        fs, _ = W.QFileDialog.getOpenFileNames(self, "XPR / texture container files", "", "All files (*)")
        self.add_files(fs)

    def add_files(self, fs):
        for f in fs:
            try:
                blob = open(f, "rb").read()
                found = T.scan_file(f)
                self.add_source(os.path.basename(f), blob, found)
            except Exception as e:
                self.info.setText(f"{f}: {e}")

    def scan_folder(self):
        d = W.QFileDialog.getExistingDirectory(self, "Folder to scan for .xpr/.xbx files")
        if not d:
            return
        n = 0
        for root, _, files in os.walk(d):
            for fn in files:
                if fn.lower().endswith((".xpr", ".xbx", ".xt")):
                    self.add_files([os.path.join(root, fn)]); n += 1
        self.info.setText(f"scanned {n} container file(s) under {d}")

    def export_png(self):
        if not self._cur:
            return
        from PIL import Image
        src, tx = self._cur
        p, _ = W.QFileDialog.getSaveFileName(self, "Export PNG", f"tex_{tx.fmt_name}_{tx.width}x{tx.height}.png", "PNG (*.png)")
        if p:
            Image.fromarray(T.decode(bytes(src["blob"][tx.data_off:tx.data_off + tx.data_size + 16]), tx, self.mip.currentIndex(), self.face.currentIndex())).save(p)

    def export_all(self):
        d = W.QFileDialog.getExistingDirectory(self, "Export every texture to…")
        if not d:
            return
        from PIL import Image
        n = 0
        for si, s in enumerate(self.sources):
            for ti, tx in enumerate(s["textures"]):
                try:
                    Image.fromarray(T.decode(bytes(s["blob"][tx.data_off:tx.data_off + tx.data_size + 16]), tx)).save(
                        os.path.join(d, f"{si}_{ti:03d}_{tx.fmt_name}_{tx.width}x{tx.height}.png")); n += 1
                except Exception:
                    pass
        self.info.setText(f"exported {n} PNGs to {d}")

    def replace(self):
        if not self._cur:
            return
        src, tx = self._cur
        if not src["is_xbe"]:
            self.info.setText("Replace works on textures inside the loaded XBE (standalone files are read-only here)."); return
        p, _ = W.QFileDialog.getOpenFileName(self, "Replacement image", "", "Images (*.png *.jpg *.bmp)")
        if p:
            from PIL import Image
            self.replace_requested.emit(tx, np.asarray(Image.open(p).convert("RGBA")))

    def manual_decode(self):
        if not self.sources:
            return
        s = self.sources[max(0, self.m_src.currentIndex())]
        try:
            off = int(self.m_off.text(), 0)
        except ValueError:
            self.info.setText("bad offset"); return
        code = self.m_fmt.currentData(); w, h, lv = self.m_w.value(), self.m_h.value(), self.m_mips.value()
        pitch = self.m_pitch.value() or None
        tx = T.Texture("manual", off, off, code, w, h, lv, T.chain_size(code, w, h, lv, self.m_cube.isChecked(), pitch), "speculative",
                       self.m_cube.isChecked(), pitch, "manual", self.m_lay.currentText(), "manually specified")
        s["textures"].append(tx); self.refresh()
        for r in range(self.list.rowCount()):
            if self.list.item(r, 2).text() == f"0x{off:X}" and self.list.item(r, 6 - 3).text().startswith(tx.fmt_name):
                self.list.selectRow(r); break
        self._cur = (s, tx); self.render()


# ------------------------------------------------------------------ planner (Summary tab)
class Planner(W.QWidget):
    changed = QtCore.Signal()

    def __init__(self):
        super().__init__()
        self.res = self.xbe = None
        self.rows: list[PlanRow] = []
        self.extra_rows: list[PlanRow] = []
        self._loading = False
        v = W.QVBoxLayout(self)
        g1 = W.QGroupBox("Display && render sizes (Xbox video modes)"); l1 = W.QGridLayout(g1)
        sizes = [f"{w}x{h}" for (w, h) in avmodes.resolutions()]
        def size_combo(first):
            c = W.QComboBox(); c.setEditable(True); c.addItem(first); c.addItems(sizes); return c
        self.bb = size_combo("(keep)"); self.vp = size_combo("(same as back buffer)"); self.inner = size_combo("(same as back buffer)")
        self.buf = W.QComboBox(); self.buf.addItems(["(keep)", "1", "2", "3"])
        self.vs = W.QComboBox(); self.vs.addItems(["(keep)", "on", "off"])
        self.msaa = W.QComboBox(); self.msaa.addItems(["(keep)", "none", "2x", "4x", "9x"])
        self.wsflag = W.QCheckBox("Set WIDESCREEN present flag")
        self.scen = W.QComboBox()
        self.scen.addItem("Automatic · find existing game branch", "auto")
        for key, label in avmodes.SCENARIOS:
            self.scen.addItem(label, key)
        self.scen.setToolTip("ADVANCED: which existing game's code branch to edit, not the HD output desired.\n"
                             "Automatic prefers an existing HD branch, otherwise tries the game's SD/480p path. "
                             "This is a heuristic, not a confirmed runtime path.")
        for i, (lbl, w) in enumerate((("Back buffer (present params)", self.bb), ("Viewport", self.vp), ("Internal / render targets", self.inner))):
            l1.addWidget(W.QLabel(lbl), 0, i); l1.addWidget(w, 1, i)
        for i, (lbl, w) in enumerate((("Back buffers", self.buf), ("V-sync", self.vs), ("MSAA", self.msaa))):
            l1.addWidget(W.QLabel(lbl), 2, i); l1.addWidget(w, 3, i)
        l1.addWidget(self.wsflag, 4, 0)
        l1.addWidget(W.QLabel(tr("Existing game code branch (advanced)")), 4, 1); l1.addWidget(self.scen, 4, 2)
        self.mode_info = W.QLabel(""); self.mode_info.setWordWrap(True); l1.addWidget(self.mode_info, 5, 0, 1, 3)
        v.addWidget(g1)
        g2 = W.QGroupBox("Camera / projection"); l2 = W.QGridLayout(g2)
        self.fovm = W.QComboBox(); self.fovm.addItems(["(keep FOV)", "Scale FOV ×", "Hor+ 4:3 → 16:9 (keep vertical FOV)"])
        self.fovs = self.spin(1.0, 0.3, 3.0, 0.05); self.fars = self.spin(1.0, 0.1, 10.0, 0.25); self.nears = self.spin(1.0, 0.1, 10.0, 0.25)
        self.aspect = W.QCheckBox("Rewrite 4:3 aspect constants/args to 16:9")
        self.rtscale = W.QCheckBox("Scale screen-sized render targets"); self.rtscale.setChecked(True)
        self.floats = W.QCheckBox("Scale screen-space float constants (speculative)")
        self.spec = W.QCheckBox("Allow low-confidence sites")
        for i, (lbl, w) in enumerate((("FOV", self.fovm), ("× factor", self.fovs), ("Far plane ×", self.fars), ("Near plane ×", self.nears))):
            l2.addWidget(W.QLabel(lbl), 0, i); l2.addWidget(w, 1, i)
        l2.addWidget(self.aspect, 2, 0, 1, 2); l2.addWidget(self.rtscale, 2, 2, 1, 2); l2.addWidget(self.floats, 3, 0, 1, 2); l2.addWidget(self.spec, 3, 2, 1, 2)
        v.addWidget(g2)
        self.plan = table(["Apply", "Kind", "What", "Current", "Proposed (editable)", "Conf", "Note"])
        self.plan.itemChanged.connect(self.on_item)
        self.plan.setMinimumHeight(220)
        for i, wd in enumerate((52, 95, 400, 110, 150, 80)):
            self.plan.setColumnWidth(i, wd)
        self.plan.horizontalHeader().setSortIndicator(0, QtCore.Qt.DescendingOrder)     # ticked rows first
        v.addWidget(self.plan, 1)
        self.problem = W.QLabel(""); self.problem.setWordWrap(True); self.problem.setStyleSheet("color:#d04a4a"); v.addWidget(self.problem)
        for w in (self.bb, self.vp, self.inner):
            w.currentTextChanged.connect(self.rebuild)
        for w in (self.buf, self.vs, self.msaa, self.fovm, self.scen):
            w.currentIndexChanged.connect(self.rebuild)
        for w in (self.wsflag, self.aspect, self.rtscale, self.floats, self.spec):
            w.toggled.connect(self.rebuild)
        for w in (self.fovs, self.fars, self.nears):
            w.valueChanged.connect(self.rebuild)

    @staticmethod
    def spin(val, lo, hi, step):
        s = W.QDoubleSpinBox(); s.setRange(lo, hi); s.setSingleStep(step); s.setValue(val); s.setDecimals(2); return s

    def _dims(self, combo, fallback=None):
        t = combo.currentText().strip()
        m = re.match(r"^(\d+)\s*[xX]\s*(\d+)$", t)
        return (int(m.group(1)), int(m.group(2))) if m else fallback

    def options(self) -> PlanOptions:
        bb = self._dims(self.bb)
        vp = self._dims(self.vp, bb)
        inner = self._dims(self.inner, bb)
        fm = self.fovm.currentIndex()
        sel = lambda c: None if c.currentIndex() == 0 else c.currentText()
        return PlanOptions(backbuffer=bb, viewport=vp, internal=inner, vsync=sel(self.vs), buffers=int(self.buf.currentText()) if self.buf.currentIndex() else None,
                           msaa=sel(self.msaa), wsflag=self.wsflag.isChecked(), aspect_to=16 / 9 if self.aspect.isChecked() or fm == 2 else None,
                           fov_scale=self.fovs.value() if fm == 1 and abs(self.fovs.value() - 1) > 1e-6 else None,
                           fov_horplus=(4 / 3, 16 / 9) if fm == 2 else None, far_scale=self.fars.value() if abs(self.fars.value() - 1) > 1e-6 else None,
                           near_scale=self.nears.value() if abs(self.nears.value() - 1) > 1e-6 else None,
                           scale_screen_floats=self.floats.isChecked(), scale_render_targets=self.rtscale.isChecked(),
                           include_speculative=self.spec.isChecked(), scenario=self.scen.currentData() or "auto")

    def set_analysis(self, xbe, res):
        self.xbe, self.res = xbe, res
        self.rebuild()

    def rebuild(self, *_):
        if self._loading or not self.res:
            return
        o = self.options()
        bb = o.backbuffer
        self.mode_info.setText(avmodes.describe(*bb) if bb else "Choose a back-buffer size to see which AV modes can carry it (list: kernel AV mode table).")
        old = {r.id: (r.include, r.proposed) for r in self.rows}
        self.rows = build_plan(self.res, o) + self.extra_rows
        self.fill()
        self.changed.emit()

    def fill(self):
        self._loading = True
        with Fill(self.plan) as t:
            for r in self.rows:
                i = t.rowCount(); t.insertRow(i)
                chk = SortItem(""); chk.setFlags(QtCore.Qt.ItemIsUserCheckable | QtCore.Qt.ItemIsEnabled | QtCore.Qt.ItemIsSelectable)
                chk.setCheckState(QtCore.Qt.Checked if r.include else QtCore.Qt.Unchecked); chk.setData(QtCore.Qt.UserRole, r.id)
                t.setItem(i, 0, chk)
                for c, v in enumerate((r.kind + (" 🔗" if r.group == "display-mode" else ""), r.label, r.current, r.proposed, r.confidence, r.note), start=1):
                    it = SortItem(v)
                    it.setData(QtCore.Qt.UserRole, r.id)
                    if c == 4 and r.editable:
                        it.setFlags(it.flags() | QtCore.Qt.ItemIsEditable)
                    if c == 5:
                        it.setForeground(QtGui.QColor(COLORS[r.confidence]))
                    if c == 4:
                        it.setBackground(QtGui.QColor(60, 90, 140, 40))
                    t.setItem(i, c, it)
        self._loading = False
        self.validate()

    def row_by_id(self, rid):
        return next((r for r in self.rows if r.id == rid), None)

    def on_item(self, item):
        if self._loading:
            return
        r = self.row_by_id(item.data(QtCore.Qt.UserRole))
        if not r:
            return
        if item.column() == 0:
            r.include = item.checkState() == QtCore.Qt.Checked
            if r.group:                                     # linked rows toggle together
                for o in self.rows:
                    if o.group == r.group and o is not r:
                        o.include = r.include
                self.fill(); self.changed.emit(); return
        elif item.column() == 4:
            r.proposed = item.text().strip()
        self.validate(); self.changed.emit()

    def validate(self):
        pr = plan_problems(self.rows)
        self.problem.setText("\n".join(pr))
        return pr

    def recipes(self):
        return plan_recipes(self.rows)


# ------------------------------------------------------------------ irreversible work is preceded by an explicit preview
class PatchReviewDialog(W.QDialog):
    """Review actual patches before a file is written; default action is Cancel."""
    def __init__(self, lines, warnings=(), parent=None):
        super().__init__(parent)
        self.setWindowTitle("Review proposed patch · no file written yet")
        self.resize(760, 570)
        v = W.QVBoxLayout(self)
        label = W.QLabel("Check the original, destination and byte-level changes")
        label.setStyleSheet("font-size:16px;font-weight:600")
        v.addWidget(label)
        note = W.QLabel("Applying bytes is not evidence the game will work on a retail Xbox. "
                        "Keep the original and test the new copy separately.")
        note.setWordWrap(True); v.addWidget(note)
        details = W.QPlainTextEdit()
        details.setReadOnly(True); details.setFont(MONO)
        details.setPlainText("\n".join(lines + list(warnings)))
        v.addWidget(details, 1)
        bar = W.QDialogButtonBox(W.QDialogButtonBox.Cancel | W.QDialogButtonBox.Ok)
        bar.button(W.QDialogButtonBox.Ok).setText("Create patched copy")
        bar.button(W.QDialogButtonBox.Ok).setDefault(False)
        bar.button(W.QDialogButtonBox.Cancel).setDefault(True)
        bar.accepted.connect(self.accept); bar.rejected.connect(self.reject)
        v.addWidget(bar)


# ------------------------------------------------------------------ main window
class MainWindow(W.QMainWindow):
    def __init__(self, kb_path=None):
        super().__init__()
        self.setWindowTitle("XBETune Suite - Original Xbox graphics workbench")
        screen = QtGui.QGuiApplication.primaryScreen()
        area = screen.availableGeometry() if screen else QtCore.QRect(0, 0, 1366, 768)
        self.resize(max(750, min(1280, area.width() - 50)),
                    max(550, min(840, area.height() - 70)))
        self.kb_path = kb_path or default_kb_path()
        self.kb = KnowledgeBase(self.kb_path)
        self.xbe = self.res = None
        self.last_fix = None
        self.batch_results: list = []
        self._graph_focus = None
        self._graph_needs_refresh = True
        self._last_kb_stats = None
        self._advanced_pending = set()
        from .localization import initialize
        initialize()
        self._build_ui()
        # Apply the selected theme even when callers construct MainWindow
        # directly (tests, embedded launchers), rather than through main().
        apply_theme(W.QApplication.instance(), self.dark_chk.isChecked())
        self._set_status()

    def change_language(self, code):
        from .localization import set_preference, preference
        if code==preference():return
        set_preference(code)
        W.QMessageBox.information(self,tr("Language"),tr("Restart XBETune to apply the new language. Your current session is unchanged."))

    def closeEvent(self, event):
        if getattr(self,"report_dashboard",None) and self.report_dashboard.busy():
            event.ignore();W.QMessageBox.information(self,"Report refresh","Finish refreshing shared reports before closing.");return
        if getattr(self,"workbench",None) and self.workbench.busy():
            self.workbench.stop_campaign();event.ignore()
            W.QMessageBox.information(self,"Campaign running","Stop requested. Close after the current pack or sampling operation finishes.")
            return
        # A live QThread must finish before its parent window can be destroyed.
        if getattr(self, "test_lab", None) is not None and self.test_lab.is_packing():
            event.ignore()
            self.statusBar().showMessage("Test disc is still building; close after it finishes", 4000)
            return
        catalog = getattr(self, "community_patches", None)
        catalog_worker = getattr(catalog, "_fetcher", None) if catalog else None
        if (catalog_worker is not None and catalog_worker.isRunning()) or any(
            getattr(self, attr, None) is not None and getattr(self, attr).isRunning()
            for attr in ("worker", "bworker")
        ):
            event.ignore()
            self.statusBar().showMessage("Analysis is still running; close after it finishes", 4000)
            return
        self.kb.close()
        super().closeEvent(event)

    # ---------------- UI ----------------
    def _build_ui(self):
        tb = self.addToolBar("main")
        tb.setMovable(False)
        style = self.style()
        for caption, icon, fn in ((tr("Open game"), W.QStyle.SP_DialogOpenButton, self.open_dialog),
                                  (tr("Scan folder"), W.QStyle.SP_DirOpenIcon, self.pick_folder),
                                  (tr("Scan again"), W.QStyle.SP_BrowserReload, self.analyse)):
            action = tb.addAction(style.standardIcon(icon), caption)
            action.triggered.connect(fn)
        tb.addSeparator()
        self.low_chk = W.QCheckBox(tr("Include speculative KB matches"))
        self.low_chk.setToolTip("Experimental patterns may be false positives. Leave this off for normal scans.")
        self.dark_chk = W.QCheckBox(tr("Dark appearance"))
        self.dark_chk.setChecked(bool(QtCore.QSettings("xbetune", "xbetune").value("dark", True, type=bool)))
        self.dark_chk.toggled.connect(self.set_dark)
        settings_menu = W.QMenu(self)
        settings_menu.addAction(tr("Open knowledge base…"), self.open_kb)
        from .xemu_firmware_ui import configure_firmware
        settings_menu.addAction(tr("xemu testing setup…"), lambda: configure_firmware(self))
        settings_menu.addSeparator()
        from .localization import LANGUAGES, preference
        language_menu=settings_menu.addMenu(tr("Language"))
        language_group=QtGui.QActionGroup(language_menu);language_group.setExclusive(True)
        for code,label in LANGUAGES.items():
            action=language_menu.addAction(tr(label));action.setCheckable(True);action.setChecked(code==preference());language_group.addAction(action)
            action.triggered.connect(lambda checked,code=code:self.change_language(code) if checked else None)
        settings_menu.addSeparator()
        for widget in (self.low_chk, self.dark_chk):
            item = W.QWidgetAction(settings_menu)
            item.setDefaultWidget(widget)
            settings_menu.addAction(item)
        settings = W.QToolButton(self)
        settings.setText(tr("Settings"))
        settings.setIcon(style.standardIcon(W.QStyle.SP_FileDialogDetailedView))
        settings.setToolButtonStyle(QtCore.Qt.ToolButtonTextBesideIcon)
        settings.setPopupMode(W.QToolButton.InstantPopup)
        settings.setMenu(settings_menu)
        tb.addWidget(settings)
        from .credits import credits_panel, about_button
        tb.addWidget(about_button(self))
        self.tabs = W.QTabWidget(); self.setCentralWidget(self.tabs)
        self.tabs.currentChanged.connect(self._on_workspace_tab)

        # ---- Guided home. The complex patch planner is deliberately NOT the start screen.
        sm = W.QWidget(); sv = W.QVBoxLayout(sm)
        sv.setContentsMargins(24, 20, 24, 20); sv.setSpacing(14)
        title = W.QLabel(tr("Make your Xbox games look better"))
        title.setObjectName("heroTitle")
        sv.addWidget(title)
        intro = W.QLabel(tr("Open a game, find genuinely useful 720p candidates, and test them without changing your original files."))
        intro.setObjectName("mutedText")
        intro.setWordWrap(True); sv.addWidget(intro)
        actions = W.QHBoxLayout()
        for caption, handler in ((tr("Open an Xbox game…"), self.open_dialog),
                                 (tr("Whole game / ISO / CCI…"), self.open_whole_game),
                                 (tr("Explore JMP patches…"), self.open_reference)):
            b = W.QPushButton(caption)
            b.setMinimumHeight(44); b.clicked.connect(handler)
            if handler == self.open_dialog:
                b.setObjectName("primaryButton")
            actions.addWidget(b)
        sv.addLayout(actions)
        self.sum_title = W.QLabel("No game loaded")
        self.sum_title.setStyleSheet("font-size:18px;font-weight:600")
        self.sum_title.setWordWrap(True); sv.addWidget(self.sum_title)
        self.scan_state = W.QLabel("Step 1 of 3 · Choose an XBE to inspect. No files will be modified.")
        self.scan_state.setWordWrap(True); sv.addWidget(self.scan_state)
        self.sum_text = W.QTextBrowser()
        self.sum_text.setOpenExternalLinks(False)
        self.sum_text.setMinimumHeight(145)
        self.sum_text.setHtml("<p>Analysis is read-only. After scanning you can see the most relevant findings, "
                              "configure a change, and inspect a byte-level preview before writing a new copy.</p>")
        sv.addWidget(self.sum_text)
        sv.addWidget(W.QLabel("Important findings"))
        self.guided_findings = W.QListWidget()
        self.guided_findings.setMinimumHeight(130)
        self.guided_findings.setToolTip("Double-click a finding to see its address, code references and evidence")
        self.guided_findings.itemDoubleClicked.connect(self.open_guided_finding)
        sv.addWidget(self.guided_findings, 1)
        self.guided_findings.addItem("No scan yet. Findings will appear here.")
        bottom = W.QHBoxLayout()
        self.review_btn = W.QPushButton(tr("Patch this game…"))
        self.review_btn.setObjectName("primaryButton")
        self.review_btn.setEnabled(False); self.review_btn.setMinimumHeight(42)
        self.review_btn.clicked.connect(self.beginner_patch)
        bottom.addWidget(self.review_btn)
        self.patch_hint=W.QLabel(tr("Open a game to check for available patches."));self.patch_hint.setWordWrap(True);sv.addWidget(self.patch_hint)
        lab_btn=W.QPushButton(tr("Graphics Test Lab"));lab_btn.clicked.connect(lambda:self.tabs.setCurrentWidget(self.test_lab));bottom.addWidget(lab_btn)
        raw_btn = W.QPushButton("Technical findings…")
        raw_btn.clicked.connect(lambda: self.open_advanced(0))
        bottom.addWidget(raw_btn)
        bottom.addStretch(1)
        sv.insertLayout(5,bottom)
        sv.addWidget(credits_panel(sm))
        self.tabs.addTab(sm, tr("Home"))
        # External patch archaeology: parse JMP+INI and compare structures
        # without touching the opened XBE or automatically promoting findings.
        from .reference_ui import ReferenceTab
        self.reference_tab = ReferenceTab(self)
        # Read-only candidates and isolated tests are the default path. Manual
        # patch planning remains available for experienced researchers.
        from .test_lab_ui import TestLabTab
        self.test_lab = TestLabTab(self)
        self.tabs.addTab(self.test_lab, tr("720p Lab"))
        self.patch_page = W.QWidget(); pv = W.QVBoxLayout(self.patch_page)
        pv.setContentsMargins(14, 12, 14, 12)
        step = W.QLabel("Step 2 of 3  ·  Set up a test patch")
        step.setStyleSheet("font-size:18px;font-weight:600")
        pv.addWidget(step)
        guidance = W.QLabel("Select what you want to investigate. Nothing is changed until you review and save a copy. "
                            "Only evidence-backed candidates should be considered for testing.")
        guidance.setWordWrap(True); pv.addWidget(guidance)
        guide_row = W.QHBoxLayout()
        guide_row.addWidget(W.QLabel("AV cable"))
        self.av_cable = W.QComboBox()
        for code, name in video_goal.CABLES:
            self.av_cable.addItem(name, code)
        self.av_cable.currentIndexChanged.connect(self._cable_changed)
        guide_row.addWidget(self.av_cable, 1)
        guide_row.addWidget(W.QLabel("Desired result"))
        self.easy_preset = W.QComboBox()
        self.easy_preset.currentIndexChanged.connect(self.apply_easy_preset)
        guide_row.addWidget(self.easy_preset, 2)
        guide_row.addWidget(W.QLabel("Console RAM"))
        self.target_ram = W.QComboBox()
        self.target_ram.addItem("64 MB · stock", 64)
        self.target_ram.addItem("128 MB · upgraded", 128)
        self.target_ram.currentIndexChanged.connect(self._hardware_changed)
        guide_row.addWidget(self.target_ram, 1)
        pv.addLayout(guide_row)
        self.preset_warning = W.QLabel("High-resolution patches may need substantial additional RAM and coordinated render-target changes.")
        self.preset_warning.setWordWrap(True); pv.addWidget(self.preset_warning)
        self.patch_changes = W.QListWidget()
        self.patch_changes.setMinimumHeight(120)
        self.patch_changes.addItem("Choose a target and scan an XBE to see candidate changes.")
        pv.addWidget(W.QLabel("What the proposed patch would change"))
        pv.addWidget(self.patch_changes, 1)
        self.layout_preview_btn = W.QPushButton(tr("Preview screen layout…"))
        self.layout_preview_btn.setEnabled(False)
        self.layout_preview_btn.clicked.connect(self.open_layout_preview)
        pv.addWidget(self.layout_preview_btn)
        self.details_toggle = W.QPushButton("Show technical patch settings, raw sites and RAM calculations ▾")
        self.details_toggle.setCheckable(True)
        self.details_toggle.toggled.connect(self.toggle_patch_details)
        pv.addWidget(self.details_toggle)
        self.planner = Planner()
        self._cable_changed()
        self.planner.changed.connect(self.update_ram)
        self.planner.changed.connect(self.refresh_patch_changes)
        sc = W.QScrollArea(); sc.setWidgetResizable(True); sc.setWidget(self.planner)
        ramw = W.QGroupBox("Estimated memory use · not a guarantee of in-game success")
        rl = W.QVBoxLayout(ramw)
        self.ram_tbl = table(["Component", "Original MB", "Planned MB"], sortable=False)
        self.ram_tbl.setMinimumHeight(235); self.ram_tbl.setColumnWidth(0, 245)
        rl.addWidget(self.ram_tbl)
        self.ram64 = W.QLabel(); self.ram128 = W.QLabel()
        for label in (self.ram64, self.ram128):
            label.setWordWrap(True); label.setStyleSheet("font-weight:600;padding:4px")
            rl.addWidget(label)
        self.ram_note = W.QLabel(""); self.ram_note.setWordWrap(True)
        rl.addWidget(self.ram_note)
        row = W.QHBoxLayout()
        self.q_btn = W.QPushButton("Step 3: Review && save a patched copy…")
        self.q_btn.setEnabled(False); self.q_btn.clicked.connect(self.quick_patch)
        self.q_ok = W.QPushButton("Tested: Works")
        self.q_bad = W.QPushButton("Tested: Broken")
        self.q_ok.clicked.connect(lambda: self.quick_outcome("works"))
        self.q_bad.clicked.connect(lambda: self.quick_outcome("broken"))
        self.q_ok.setEnabled(False); self.q_bad.setEnabled(False)
        for b in (self.q_btn, self.q_ok, self.q_bad): row.addWidget(b)
        self.q_msg = W.QLabel("No modifications have been made.")
        self.q_msg.setWordWrap(True)
        sp = W.QSplitter(QtCore.Qt.Horizontal)
        sp.addWidget(sc); sp.addWidget(ramw); sp.setSizes([830, 450])
        self.patch_details = sp
        pv.addWidget(sp, 3)
        sp.hide()
        pv.addLayout(row)
        pv.addWidget(self.q_msg)
        self.tabs.addTab(self.patch_page, tr("Manual tools"))

        # ---- Batch
        bt = W.QWidget(); self.batch_page = bt; bl = W.QVBoxLayout(bt)
        row = W.QHBoxLayout()
        b1 = W.QPushButton("Scan folder…"); b1.clicked.connect(self.pick_folder); row.addWidget(b1)
        b1b = W.QPushButton("Add files…"); b1b.clicked.connect(self.pick_files); row.addWidget(b1b)
        row.addWidget(W.QLabel("Workers")); self.jobs = W.QSpinBox(); self.jobs.setRange(1, 32)
        # Spawned Python workers are memory-heavy; don't default to 15+ parallel GUI scans.
        self.jobs.setValue(max(1, min(4, (os.cpu_count() or 2) - 1))); row.addWidget(self.jobs)
        self.skip_chk = W.QCheckBox("Skip already-analysed"); row.addWidget(self.skip_chk)
        b2 = W.QPushButton("Export CSV…"); b2.clicked.connect(self.export_batch); row.addWidget(b2)
        b3 = W.QPushButton("Review selected XBE…"); b3.clicked.connect(self.review_selected_batch); row.addWidget(b3)
        row.addStretch(1); bl.addLayout(row)
        self.batch = table(["File", "Title", "Build", "D3D8", "Resolution", "Evidence", "Sites", "Symbols", "Status"])
        self.batch.itemDoubleClicked.connect(self.open_from_batch)
        bl.addWidget(self.batch)
        self.batch_lbl = W.QLabel("Double-click a row to open it in the other tabs."); bl.addWidget(self.batch_lbl)
        self.tabs.addTab(bt, tr("Batch scan"))
        self.tabs.addTab(self.reference_tab, tr("Study a JMP"))
        from .patch_catalog_ui import CommunityPatchesTab
        self.community_patches = CommunityPatchesTab(self)
        self.tabs.addTab(self.community_patches, tr("Patch library"))
        self.advanced = W.QTabWidget()
        self.advanced.currentChanged.connect(self._on_workspace_tab)
        self.tabs.addTab(self.advanced, tr("Research"))

        # ---- Findings: grouped by confidence, then category
        fw = W.QWidget(); fv = W.QVBoxLayout(fw)
        self.ftree = W.QTreeWidget(); self.ftree.setColumnCount(5)
        self.ftree.setHeaderLabels(["Finding", "Category", "Address", "Function", "Confidence"])
        self.ftree.setColumnWidth(0, 520); self.ftree.setSortingEnabled(True); self.ftree.header().setSectionsClickable(True)
        self.ftree.itemSelectionChanged.connect(self.on_finding)
        self.detail = W.QPlainTextEdit(readOnly=True); self.detail.setFont(MONO)
        sp2 = W.QSplitter(QtCore.Qt.Vertical); sp2.addWidget(self.ftree); sp2.addWidget(self.detail); sp2.setSizes([520, 220])
        fv.addWidget(sp2)
        self.advanced.addTab(fw, tr("Findings"))

        # ---- Functions
        self.funcs = table(["Address", "Size", "Insns", "Calls", "Name", "Fingerprint"])
        self.funcs.itemSelectionChanged.connect(self.on_func)
        self.filter = W.QLineEdit(placeholderText="Search by address, name or fingerprint…")
        self.filter.setClearButtonEnabled(True)
        self.filter.textChanged.connect(self.refresh_funcs)
        self.func_limit = W.QComboBox()
        self.func_limit.addItems(["250", "1000", "4000"])
        self.func_limit.currentIndexChanged.connect(self.refresh_funcs)
        self.func_note = W.QLabel("Search functions; showing the first 250 matches.")
        limitrow = W.QHBoxLayout(); limitrow.addWidget(W.QLabel("Rows")); limitrow.addWidget(self.func_limit)
        limitrow.addWidget(self.func_note, 1)
        self.dis = W.QPlainTextEdit(readOnly=True); self.dis.setFont(MONO)
        left = W.QWidget(); lv = W.QVBoxLayout(left); lv.addWidget(self.filter)
        lv.addLayout(limitrow); lv.addWidget(self.funcs)
        sp3 = W.QSplitter(); sp3.addWidget(left); sp3.addWidget(self.dis); sp3.setSizes([500, 800])
        self.advanced.addTab(sp3, tr("Functions"))

        # ---- Hex
        hexw = W.QWidget(); hv = W.QVBoxLayout(hexw)
        self.goto = W.QLineEdit(placeholderText="goto VA (0x…) or file offset (f:0x…)"); self.goto.returnPressed.connect(self.do_goto)
        hv.addWidget(self.goto); self.hex = HexView(); hv.addWidget(self.hex)
        self.advanced.addTab(hexw, "Hex")

        self.textures = TextureTab(); self.textures.replace_requested.connect(self.on_replace_texture)
        self.advanced.addTab(self.textures, tr("Textures"))
        self.caves = table(["VA", "File off", "Size", "Section", "Note"]); self.advanced.addTab(self.caves, tr("Code caves"))
        self.graph = GraphView(); self.advanced.addTab(self.graph, tr("Evidence graph"))
        self.history = table(["#", "Time", "Type", "Detail"]); self.advanced.addTab(self.history, tr("KB / history"))
        perf_page = W.QWidget(); perf_v = W.QVBoxLayout(perf_page)
        perf_v.addWidget(W.QLabel("Analysis timings · useful when scans feel slow"))
        self.perf_table = table(["Analysis stage", "Time (seconds)"], sortable=False)
        perf_v.addWidget(self.perf_table)
        btn = W.QPushButton("Copy performance diagnostics")
        btn.clicked.connect(self.copy_performance)
        perf_v.addWidget(btn)
        self.advanced.addTab(perf_page, tr("Performance"))
        from .adaptive_graphics_ui import AdaptiveGraphicsTab
        self.adaptive_graphics = AdaptiveGraphicsTab(self)
        self.tabs.addTab(self.adaptive_graphics, tr("Adaptive graphics"))
        self.test_lab.external_telemetry.toggled.connect(self.adaptive_graphics.external_telemetry.setChecked)
        self.adaptive_graphics.external_telemetry.toggled.connect(self.test_lab.external_telemetry.setChecked)
        from .workbench_ui import WorkbenchTab
        self.workbench=WorkbenchTab(self)
        self.tabs.addTab(self.workbench,tr("Graphics workbench"))
        from .hd_catalog_ui import HDPatcherTab
        self.hd_patcher=HDPatcherTab(self)
        self.tabs.addTab(self.hd_patcher,"Xbox HD Patcher")
        from .report_ui import ReportDashboard
        self.report_dashboard=ReportDashboard(self);self.tabs.addTab(self.report_dashboard,"Test reports")
        # Preserve QTabWidget API and page indices; use persistent navigation instead.
        shell=W.QWidget();layout=W.QHBoxLayout(shell);layout.setContentsMargins(0,0,0,0)
        self.workspace_nav=W.QListWidget();self.workspace_nav.setMinimumWidth(150);self.workspace_nav.setMaximumWidth(195)
        for i in range(self.tabs.count()):self.workspace_nav.addItem(self.tabs.tabText(i))
        self.workspace_nav.setCurrentRow(self.tabs.currentIndex())
        self.workspace_nav.currentRowChanged.connect(self.tabs.setCurrentIndex)
        self.tabs.currentChanged.connect(self.workspace_nav.setCurrentRow)
        self.tabs.tabBar().hide()
        self.takeCentralWidget()
        layout.addWidget(self.workspace_nav);layout.addWidget(self.tabs,1)
        self.setCentralWidget(shell)
        self.status = W.QLabel(); self.statusBar().addWidget(self.status, 1)
        self.stop_btn = W.QPushButton("Stop scan")
        self.stop_btn.setToolTip("Stop after the current analysis checkpoint; completed batch results are kept")
        self.stop_btn.clicked.connect(self.stop_scan)
        self.stop_btn.hide(); self.statusBar().addPermanentWidget(self.stop_btn)
        self.prog = W.QProgressBar(); self.prog.setMaximumWidth(220); self.prog.hide(); self.statusBar().addPermanentWidget(self.prog)
        self.setAcceptDrops(True)
        # Cable, RAM and desired result are one user setup across the guided
        # manual page and Test Lab, never two conflicting copies of reality.
        self._sharing_video_setup = False
        for widget in (self.av_cable, self.easy_preset, self.target_ram):
            widget.currentIndexChanged.connect(self._sync_into_lab)
        for widget in (self.test_lab.cable, self.test_lab.target, self.test_lab.hardware):
            widget.currentIndexChanged.connect(self._sync_into_home)

    def _sync_into_lab(self, *_):
        if self._sharing_video_setup:
            return
        self._sharing_video_setup = True
        try:
            pairs = ((self.av_cable, self.test_lab.cable),
                     (self.easy_preset, self.test_lab.target),
                     (self.target_ram, self.test_lab.hardware))
            for source, destination in pairs:
                value = source.currentData()
                index = (video_goal.find_target_index(destination, value) if isinstance(value, (tuple, list))
                         else destination.findData(value))
                if value is not None and index >= 0 and destination.currentIndex() != index:
                    destination.setCurrentIndex(index)
        finally:
            self._sharing_video_setup = False

    def _sync_into_home(self, *_):
        if self._sharing_video_setup:
            return
        self._sharing_video_setup = True
        try:
            pairs = ((self.test_lab.cable, self.av_cable),
                     (self.test_lab.target, self.easy_preset),
                     (self.test_lab.hardware, self.target_ram))
            for source, destination in pairs:
                value = source.currentData()
                index = (video_goal.find_target_index(destination, value) if isinstance(value, (tuple, list))
                         else destination.findData(value))
                if value is not None and index >= 0 and destination.currentIndex() != index:
                    destination.setCurrentIndex(index)
        finally:
            self._sharing_video_setup = False

    def open_reference(self):
        self.tabs.setCurrentWidget(self.reference_tab)
        self.reference_tab.jmp_path.setFocus()

    def open_advanced(self, index=0):
        self.tabs.setCurrentWidget(self.advanced)
        self.advanced.setCurrentIndex(index)
        self._refresh_advanced_panel()

    def open_layout_preview(self):
        if not self.res or self.planner.res is not self.res:
            return
        from .layout_preview_ui import LayoutDialog
        LayoutDialog(self.planner, self).exec()

    def toggle_patch_details(self, visible):
        self.patch_details.setVisible(bool(visible))
        self.details_toggle.setText("Hide technical patch settings ▴" if visible else
                                    "Show technical patch settings, raw sites and RAM calculations ▾")

    def refresh_patch_changes(self):
        if not self.res:
            return
        rows = [r for r in self.planner.rows if r.include]
        self.patch_changes.clear()
        if not rows:
            self.patch_changes.addItem("No changes selected. Choose a display target or expand advanced settings.")
            return
        for r in rows[:18]:
            self.patch_changes.addItem(f"{r.label}: {r.current} → {r.proposed} ({r.confidence} evidence)")
        if len(rows) > 18:
            self.patch_changes.addItem(f"...plus {len(rows) - 18} more. Expand technical settings to review every candidate.")
        self.patch_changes.addItem("All changes require review. A static patch does not prove the game will work.")

    def _cable_changed(self, *_):
        """Cable defines possible output modes; it never chooses source XBE code."""
        cable = self.av_cable.currentData() or "component"
        old_target = self.easy_preset.currentData()
        self.easy_preset.blockSignals(True)
        self.easy_preset.clear()
        self.easy_preset.addItem("Choose a result (no change)", None)
        for label, target in video_goal.available_targets(cable):
            self.easy_preset.addItem(label, target)
        index = video_goal.find_target_index(self.easy_preset, old_target)
        if cable != "component" and (index < 0 or old_target is None):
            index = video_goal.find_target_index(self.easy_preset, video_goal.SD_WIDE)
        self.easy_preset.setCurrentIndex(index if index >= 0 else 0)
        self.easy_preset.blockSignals(False)
        self.apply_easy_preset()

    def apply_easy_preset(self, *_):
        target = self.easy_preset.currentData()
        # Apply presets as a single edit; each field previously rebuilt a full
        # function-plan table and made the screen appear frozen on large XBEs.
        widgets = (self.planner.bb, self.planner.vp, self.planner.inner,
                   self.planner.fovm, self.planner.wsflag)
        blockers = [QtCore.QSignalBlocker(widget) for widget in widgets]
        try:
            self.planner.bb.setEditText(f"{target[0]}x{target[1]}" if target else "(keep)")
            self.planner.vp.setEditText("(same as back buffer)")
            self.planner.inner.setEditText("(same as back buffer)")
            if target is None:
                # Switching back to "no change" must not leave a hidden Hor+
                # or widescreen flag from a previously selected SD preset.
                self.planner.fovm.setCurrentIndex(0)
                self.planner.wsflag.setChecked(False)
            elif target == (720, 480):
                # SD widescreen is a *framing* goal, not just a 720px viewport.
                self.planner.fovm.setCurrentIndex(2)  # Hor+ 4:3 -> 16:9
                self.planner.wsflag.setChecked(True)
        finally:
            del blockers
        self.planner.rebuild()
        self._hardware_changed()

    def _hardware_changed(self, *_):
        target = self.easy_preset.currentData()
        ram = self.target_ram.currentData()
        cable = self.av_cable.currentData() or "component"
        if target is not None:
            try:
                video_goal.validate_target(cable, target)
            except ValueError as exc:
                self.preset_warning.setText(str(exc)); return
        if target and target[0] >= 1280 and ram == 64:
            text = ("64 MB stock Xbox selected: HD rendering may exhaust shared RAM. "
                    "A resolution constant alone is not enough; review the complete dependency chain.")
        elif target and target[0] >= 1920:
            text = "1080i is an experimental workload. Rendering may occur internally at 1920x1080."
        else:
            text = "Memory estimates include assumptions. A scanned patch site is not a tested working modification."
        self.preset_warning.setText(video_goal.advice(cable, target) + " " + text)
        if self.res:
            self.show_summary()

    def review_selected_batch(self):
        indices = self.batch.selectionModel().selectedRows()
        if not indices:
            W.QMessageBox.information(self, "Choose a game", "Select a result in the table first, then click Review selected XBE.")
            return
        self.load(self.batch.item(indices[0].row(), 0).data(QtCore.Qt.UserRole))

    def open_guided_finding(self, item):
        fid = item.data(QtCore.Qt.UserRole)
        if not fid:
            return
        self.open_advanced(0)
        if not self.res:
            return
        # Tree is lazily loaded for large results.
        for a in range(self.ftree.topLevelItemCount()):
            top = self.ftree.topLevelItem(a)
            for b in range(top.childCount()):
                group = top.child(b)
                for c in range(group.childCount()):
                    candidate = group.child(c)
                    if candidate.data(0, QtCore.Qt.UserRole) == fid:
                        top.setExpanded(True); group.setExpanded(True)
                        self.ftree.setCurrentItem(candidate)
                        self.ftree.scrollToItem(candidate)
                        return

    def _refresh_advanced_panel(self):
        if not self.res or self.tabs.currentWidget() is not self.advanced:
            return
        index = self.advanced.currentIndex()
        if index == 0 and "findings" in self._advanced_pending:
            self.refresh_findings(); self._advanced_pending.discard("findings")
        elif index == 1 and "funcs" in self._advanced_pending:
            self.refresh_funcs(); self._advanced_pending.discard("funcs")
        elif index == 4 and "caves" in self._advanced_pending:
            self.refresh_caves(); self._advanced_pending.discard("caves")
        elif index == 6 and "history" in self._advanced_pending:
            self.refresh_history(); self._advanced_pending.discard("history")

    def _show_scan_failure(self, error):
        self.scan_state.setText("Analysis failed. Your original file was not modified.")
        self.sum_text.setPlainText("The scanner could not complete. Try another XBE or check the technical error details.")
        dialog = W.QMessageBox(self)
        dialog.setWindowTitle("Couldn't analyse this game")
        dialog.setText("XBETune Suite could not finish analysing the XBE. No patch has been written.")
        dialog.setInformativeText("Review the details to diagnose missing dependencies or an unsupported file.")
        dialog.setDetailedText(error)
        dialog.setIcon(W.QMessageBox.Warning)
        dialog.exec()

    def set_dark(self, on):
        QtCore.QSettings("xbetune", "xbetune").setValue("dark", bool(on))
        apply_theme(W.QApplication.instance(), bool(on))

    def _set_status(self, extra=""):
        # Avoid three COUNT(*) database queries for every worker progress signal.
        if self._last_kb_stats is None:
            self._last_kb_stats = self.kb.stats()
        s = self._last_kb_stats
        self.setWindowTitle("XBETune Suite" + (f" — {os.path.basename(self.xbe.path)}" if self.xbe and self.xbe.path else ""))
        self.status.setToolTip(f"KB manifest: {self.kb.path}\nIndexed store: {self.kb.store_path}")
        self.status.setText(f"KB v{s['kb_version']} | {s['xbes']} games | {extra}")

    # ---------------- load / analyse ----------------
    def _scan_running(self):
        return any(getattr(self, name, None) is not None and getattr(self, name).isRunning()
                   for name in ("worker", "bworker"))

    def stop_scan(self):
        for name in ("worker", "bworker"):
            worker = getattr(self, name, None)
            if worker is not None and worker.isRunning():
                worker.requestInterruption()
        self.stop_btn.setEnabled(False)
        self.status.setText("Stopping scan safely…")

    def _analysis_finished(self):
        self.prog.hide()
        if not any(getattr(self, name, None) is not None and getattr(self, name).isRunning()
                   for name in ("worker", "bworker")):
            self.stop_btn.hide()
        self.stop_btn.setEnabled(True)

    def open_whole_game(self):
        """Inspect all XBEs in a complete game, including secondary launch targets."""
        from .game_coverage_ui import GameCoverageDialog
        folder = Path(self.xbe.path).parent if self.xbe and self.xbe.path else None
        dialog = GameCoverageDialog(self,default_folder=folder,
                                    last_iso=getattr(self.test_lab,'_last_iso',None))
        dialog.exec()

    def open_dialog(self):
        p, _ = W.QFileDialog.getOpenFileName(self, "Open XBE", "", "XBE (*.xbe);;All (*)")
        if p:
            self.load(p)

    def load(self, path):
        if getattr(self,"workbench",None) and self.workbench.busy():
            return W.QMessageBox.information(self,"Campaign running","Stop or finish the campaign before opening another XBE.")
        if getattr(self, "test_lab", None) is not None and self.test_lab.is_packing():
            W.QMessageBox.information(self, "Test disc is building", "Finish building the disc before opening another game.")
            return
        if self._scan_running():
            W.QMessageBox.information(self, "Analysis in progress", "Finish or stop the current scan before opening another XBE.")
            return
        try:
            new_xbe = Xbe.load(path)
        except (OSError, ValueError, XbeError, IndexError) as exc:
            W.QMessageBox.warning(self, "Cannot open XBE", f"XBETune Suite could not read this file as an Original Xbox XBE.\n\n{exc}")
            return
        self.xbe = new_xbe; self.res = None
        self.layout_preview_btn.setEnabled(False)
        self.adaptive_graphics.reset_context()
        self.workbench.reset()
        self.hd_patcher.reset()
        if self.tabs.currentWidget() is self.hd_patcher:self.hd_patcher.refresh()
        self.last_fix = None
        self.q_ok.setEnabled(False); self.q_bad.setEnabled(False); self.q_btn.setEnabled(False)
        self.q_msg.setText("No patches made for this game.")
        self.review_btn.setEnabled(False)
        self.patch_hint.setText(tr("Checking available patches…"))
        self.guided_findings.clear(); self.guided_findings.addItem("Scanning the game for graphics-related evidence…")
        self.scan_state.setText("Step 2 of 3 · Scanning game code. The original file is read-only.")
        self._graph_needs_refresh = True
        self.reference_tab.set_xbe(self.xbe)
        self.community_patches.set_xbe(self.xbe)
        self.test_lab.set_analysis(None, None)
        i = self.xbe.identity(); known = self.kb.known_xbe(i["sha256"])
        msg = f"{i['title_name']} ({i['build_type']})"
        if known:
            need, why = self.kb.needs_reanalysis(i["sha256"]); msg += f" | seen before; re-analysis {'recommended: ' if need else 'not needed: '}{why}"
        self._set_status(msg)
        self.hex.show_range(self.xbe, 0, 0x400)
        self.sum_title.setText(f"{i['title_name'] or os.path.basename(path)}  -  {i['build_type']} build")
        self.sum_text.setPlainText("Analysing…")
        self.tabs.setCurrentIndex(0)
        self.check_beginner_patch()
        if self._beginner_match is not None:
            self.test_lab.set_analysis(self.xbe,None)
            self.scan_state.setText(tr("Known game revision. Ready to patch. Use Scan again for deeper research."))
            self.sum_text.setPlainText(tr("A matching patch is available from Xbox HD Patcher by Mulzoffh. You do not need to scan the game to apply it."))
            self.guided_findings.clear();self.guided_findings.addItem(tr("Optional: scan the game to investigate new patches."))
        else:self.analyse()

    def open_kb(self):
        if getattr(self,"workbench",None) and self.workbench.busy():
            return W.QMessageBox.warning(self,"Campaign running","Finish the campaign before switching knowledge bases.")
        p, _ = W.QFileDialog.getOpenFileName(self, "Open knowledge base", "", "JSON (*.json)")
        if p:
            if (getattr(self, "worker", None) and self.worker.isRunning()) or (getattr(self, "bworker", None) and self.bworker.isRunning()):
                return W.QMessageBox.warning(self, "KB busy", "Finish the current analysis before switching knowledge bases.")
            new_kb = KnowledgeBase(p)
            self.kb.close()
            self.kb = new_kb
            self._last_kb_stats = None
            self._set_status("KB loaded"); self.refresh_history()

    def analyse(self):
        if not self.xbe:
            return self.open_dialog()
        if self._scan_running():
            self.statusBar().showMessage("An analysis is already running. Use Stop scan first.", 3500)
            return
        self.kb.save()  # release pending write transaction before QThread opens DB
        self.prog.show(); self.prog.setRange(0, 100)
        self.stop_btn.setEnabled(True); self.stop_btn.show()
        self.worker = Worker(self.xbe, self.kb, self.low_chk.isChecked())
        self.worker.progress.connect(lambda s, f: (self.prog.setValue(int(f * 100)),
                                                      self.scan_state.setText(STAGE_LABELS.get(s, s.replace("_", " ").capitalize()) + "…"),
                                                      self._set_status(f"{STAGE_LABELS.get(s, s)}…")))
        self.worker.done.connect(self.on_done)
        self.worker.stopped.connect(lambda: (self._set_status("scan stopped, no patch written"),
                                                 self.scan_state.setText("Analysis stopped. No XBE was changed.")))
        self.worker.failed.connect(self._show_scan_failure)
        self.worker.finished.connect(self._analysis_finished)
        self.worker.start()

    def run_sync(self):
        self.on_done(Analyzer(self.xbe, self.kb, self.low_chk.isChecked()).run())

    def on_done(self, res):
        self.kb.refresh()  # worker committed new observations and KB version
        self._last_kb_stats = None
        self.res = res; self.prog.hide()
        self.adaptive_graphics.refresh_budget()
        if self.tabs.currentWidget() is self.workbench:self.workbench.refresh()
        if self.tabs.currentWidget() is self.adaptive_graphics:
            self.adaptive_graphics.refresh_evidence()
        self._graph_needs_refresh = True
        self._graph_focus = None
        # Large research views are filled only when opened, preventing a GUI freeze at scan completion.
        self._advanced_pending = {"findings", "funcs", "caves", "history"}
        if len(res.findings) <= 300:
            self.refresh_findings(); self._advanced_pending.discard("findings")
        if len(res.funcs) <= 350:
            self.refresh_funcs(); self._advanced_pending.discard("funcs")
        if len(res.caves) <= 150:
            self.refresh_caves(); self._advanced_pending.discard("caves")
        self._refresh_advanced_panel()
        self.textures.set_xbe(self.xbe, res.textures)
        if self._graph_visible():
            self._refresh_graph()
        self.planner.extra_rows = []
        self.planner.set_analysis(self.xbe, res)
        self.layout_preview_btn.setEnabled(True)
        self.test_lab.set_analysis(self.xbe, res)
        self.q_btn.setEnabled(True)
        self.check_beginner_patch()
        self.scan_state.setText(tr("Scan complete. Choose Patch this game to create a patched XBE."))
        self.show_summary()
        self.refresh_performance()
        perf = res.stats.get("timings_seconds", {})
        duration = f" | {perf['total']:.1f}s scan" if "total" in perf else ""
        self._set_status(f"{len(res.findings)} findings{duration}; {res.reanalysis[1] if res.reanalysis else ''}")

    # ---------------- summary / plan / RAM ----------------
    def show_summary(self):
        if not self.res:
            return
        raw = verdict(self.res.findings)
        overview = explain_analysis(raw, self.target_ram.currentData())
        lines = [f"<h3 style='margin:0 0 8px'>{html.escape(overview.headline)}</h3>",
                 f"<p>{html.escape(overview.explanation)}</p>",
                 f"<p><b>Next:</b> {html.escape(overview.next_step)}</p>"]
        for w in overview.warnings:
            lines.append(f"<p>⚠ {html.escape(w)}</p>")
        lines.append("<hr><p><b>Scanner observations</b></p>")
        lines.extend(f"<p style='margin:3px'>• {html.escape(v)}</p>" for v in raw["lines"][:8])
        self.sum_text.setHtml("".join(lines))
        self.guided_findings.clear()
        top = useful_findings(self.res.findings)
        for finding in top:
            item = W.QListWidgetItem(describe_finding(finding))
            item.setData(QtCore.Qt.UserRole, finding.id)
            item.setToolTip("Double-click for exact evidence and address. Confidence means structural evidence, not in-game proof.")
            self.guided_findings.addItem(item)
        if not top:
            self.guided_findings.addItem("No actionable graphics findings yet. See Advanced Research for the full report.")
        self.update_ram()

    def update_ram(self):
        if not self.res or not self.xbe:
            return
        o = self.planner.options()
        m = ram_for_plan(self.res, self.planner.rows, o, self.xbe.size_of_image)
        cfg = m["config"]
        rows = [("Front buffer", m["original"]["front"], m["new"]["front"]),
                (f"Back buffer(s) x{cfg['new']['back_buffers']} @ {cfg['new']['msaa']}x MSAA", m["original"]["back"], m["new"]["back"]),
                ("Depth / stencil", m["original"]["depth"], m["new"]["depth"]),
                (f"Render targets ({len(cfg['new']['targets'])})", m["original"]["render_targets"], m["new"]["render_targets"]),
                ("XBE image (in RAM)", m["image_MB"], m["image_MB"]), ("Kernel / GPU reserved (assumed)", m["kernel_MB"], m["kernel_MB"]),
                ("TOTAL fixed", m["original_video_MB"] + m["image_MB"] + m["kernel_MB"], m["new_video_MB"] + m["image_MB"] + m["kernel_MB"])]
        with Fill(self.ram_tbl) as t:
            for r in rows:
                i = t.rowCount(); t.insertRow(i)
                for c, v in enumerate((r[0], f"{r[1]:.1f}", f"{r[2]:.1f}")):
                    it = SortItem(v)
                    if r[0].startswith("TOTAL"):
                        f = it.font(); f.setBold(True); it.setFont(f)
                    t.setItem(i, c, it)
        for ram, lab in ((64, self.ram64), (128, self.ram128)):
            s = m["systems"][ram]
            g = s["grade"].upper()
            lab.setText(f"{ram} MB {'stock' if ram == 64 else 'upgraded'}: {g}  -  fixed {s['fixed_MB']:.1f} MB ({s['percent_fixed']:.0f}%), "
                        f"~{max(0, s['free_for_assets_MB']):.1f} MB left for textures/meshes/audio, {m['delta_MB']:+.1f} MB vs original")
            lab.setStyleSheet(f"font-weight:600;padding:6px;color:white;background:{GRADE[s['grade']]};border-radius:4px")
        self.ram_note.setText(("Original resolution not detected - assuming 640x480. " if m["assumed_base"] else "") +
                              "Estimate of the *configuration* only; the game's heap is unknown. Assumptions: " + " ".join(B.ASSUMPTIONS))

    def check_beginner_patch(self):
        self._beginner_match=None;self._beginner_catalog_error=""
        if self.xbe is None:return
        from .beginner_patch import known_match
        try:self._beginner_match=known_match(self.xbe)
        except Exception as exc:self._beginner_catalog_error="HD catalog: "+str(exc)
        if self._beginner_match:
            self.patch_hint.setText(tr("Exact Xbox HD Patcher match — Mulzoffh. Choose Patch this game."))
            self.review_btn.setEnabled(True)
        elif self.res is not None:
            self.patch_hint.setText(tr("Scan complete. Check available experimental patches."))
            self.review_btn.setEnabled(True)
        else:
            self.patch_hint.setText(tr("No exact catalog match. Scanning for experimental patches."))
            self.review_btn.setEnabled(False)

    def beginner_patch(self):
        if self.xbe is None:return
        # Avoid losing a new manifest when the analysis worker finishes.
        if self._scan_running():
            W.QMessageBox.information(self,tr("Analysis in progress"),tr("Finish or stop the scan before saving a patch."));return
        from .beginner_patch_ui import BeginnerPatchDialog
        dialog=BeginnerPatchDialog(self,getattr(self,"_beginner_match",None),getattr(self,"_beginner_catalog_error",""))
        if dialog.exec()!=W.QDialog.Accepted:return
        if dialog.next_page=="test":
            try:self.test_lab.select_saved_test(dialog.saved)
            except Exception as exc:
                W.QMessageBox.warning(self,tr("Patched XBE saved"),str(exc));return
            self.tabs.setCurrentWidget(self.test_lab)
            self.test_lab.stack.setCurrentIndex(2)
            self.patch_hint.setText(tr("Patched XBE saved. Open the Test Lab to build a disc or record results."))
        elif dialog.next_page=="lab":
            self.tabs.setCurrentWidget(self.test_lab);self.test_lab.stack.setCurrentIndex(1)

    def quick_patch(self):
        if not self.res or not self.xbe:
            return
        try:
            requested = self.planner.options().backbuffer
            video_goal.validate_target(self.av_cable.currentData() or "component", requested)
            problems = self.planner.validate()
            if problems:
                self.q_msg.setText("Resolve these issues before patching:\n" + "\n".join(problems))
                return
            recs = self.planner.recipes()
            if not recs:
                self.q_msg.setText("No changes selected. Choose a display target above or tick a patch in the plan.")
                return
            check = P.PatchSession(Xbe(bytes(self.xbe.data), self.xbe.path), self.res)
            errors = check.plan(recs)
            warnings = []
            for recipe in recs:
                for severity, message in check.validate(recipe):
                    if severity == "error":
                        errors.append(f"{recipe.id}: {message}")
                    else:
                        warnings.append(f"Review {recipe.id}: {message}")
            if errors:
                self.q_msg.setText("Cannot create patch: " + "\n".join(errors[:12]))
                return
            o = self.planner.options()
            base = os.path.splitext(self.xbe.path or "game.xbe")[0]
            default = f"{base}.{o.backbuffer[0]}x{o.backbuffer[1]}.xbe" if o.backbuffer else f"{base}.patched.xbe"
            out, _ = W.QFileDialog.getSaveFileName(self, "Save a NEW patched XBE copy", default, "XBE (*.xbe)")
            if not out:
                return
            if os.path.normcase(os.path.abspath(out)) == os.path.normcase(os.path.abspath(self.xbe.path or "")):
                self.q_msg.setText("Choose a different filename. XBETune Suite will not overwrite the original game XBE.")
                return
            if os.path.exists(out):
                self.q_msg.setText("That output file already exists. Choose a new name to avoid overwriting a prior test.")
                return
            preview = [f"AV cable: {self.av_cable.currentText()}",
                       f"Desired output: {self.easy_preset.currentText()}"] + patch_review_lines(
                           recs, self.target_ram.currentData(), self.xbe.path or "", out)
            dialog = PatchReviewDialog(preview, warnings, parent=self)
            if dialog.exec() != W.QDialog.Accepted:
                self.q_msg.setText("Cancelled. No patched XBE was written.")
                return
            info = QF.fix_file(self.xbe.path or "game.xbe", o.backbuffer, out=out, kb=self.kb,
                               xbe=self.xbe, res=self.res, recipes=recs)
            if not info["ok"]:
                self.q_msg.setText("Not patched: " + info["why"])
                return
            self.last_fix = info
            self.q_ok.setEnabled(True); self.q_bad.setEnabled(True)
            self.q_msg.setText(f"Saved test copy: {info['out']}\nRollback journal: {info['journal']}\n"
                               "Not yet confirmed working. Test in xemu or on your Xbox before recording an outcome.")
            self._set_status(f"{len(recs)} changes saved to a NEW test copy")
        except Exception as exc:
            self.q_msg.setText(f"Patch not written: {exc}")

    def quick_outcome(self, result):
        if not self.last_fix:
            self.q_msg.setText("Create a patched XBE first.")
            return
        choices = ["On an original Xbox", "In xemu"]
        where, accepted = W.QInputDialog.getItem(self, "Record real-world test result",
                "Where did you actually run the patched game?\n"
                "Only report Works if you have seen correct rendering in-game.", choices, 0, False)
        if not accepted:
            return
        via = "hardware" if where == choices[0] else "xemu"
        try:
            with open(self.last_fix["journal"], encoding="utf-8") as handle:
                journal = json.load(handle)
            for recipe in self.last_fix["recipes"]:
                self.kb.record_outcome(journal["source_sha256"], recipe.id, result, via=via)
            self.kb.save()
            self._set_status(f"Tested {via}: '{result}' recorded for {len(self.last_fix['recipes'])} change(s)")
            self.refresh_history()
        except (OSError, ValueError) as exc:
            W.QMessageBox.warning(self, "Cannot record test", str(exc))

    def on_replace_texture(self, tx, rgba):
        try:
            new = T.encode_texture(rgba, tx)
        except Exception as e:
            self.q_msg.setText(f"texture replace failed: {e}"); return
        rid = f"tex@{tx.data_off:X}"
        old = bytes(self.xbe.data[tx.data_off:tx.data_off + tx.data_size])
        r = P.Recipe(rid, f"replace texture {tx.label()}", self.xbe.off_to_va(tx.data_off) or 0, old, new, category="texture")
        row = PlanRow(rid, "texture", f"Replace texture {tx.label()}", "original", "(new image)", True, "probable", None, "", r.va, lambda _t, r=r: [r], False)
        self.planner.extra_rows = [x for x in self.planner.extra_rows if x.id != rid] + [row]
        self.planner.rebuild(); self.tabs.setCurrentWidget(self.patch_page)
        self.q_msg.setText("Texture replacement added to the plan table - 'Create patched XBE…' will include it.")

    # ---------------- batch ----------------
    def pick_folder(self):
        d = W.QFileDialog.getExistingDirectory(self, "Folder containing XBEs (searched recursively)")
        if d:
            self.start_batch([d])

    def pick_files(self):
        fs, _ = W.QFileDialog.getOpenFileNames(self, "XBE files", "", "XBE (*.xbe)")
        if fs:
            self.start_batch(fs)

    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()

    def dropEvent(self, e):
        paths = [u.toLocalFile() for u in e.mimeData().urls()]
        xpr = [p for p in paths if p.lower().endswith((".xpr", ".xbx"))]
        if xpr:
            self.textures.add_files(xpr)
            self.tabs.setCurrentWidget(self.advanced)
            self.advanced.setCurrentWidget(self.textures)
            return
        files = BK.find_xbes(paths)
        if len(files) == 1 and os.path.isfile(paths[0]):
            self.load(files[0])
        elif files:
            self.start_batch(paths)

    def start_batch(self, paths):
        if self._scan_running():
            self.statusBar().showMessage("Finish or stop the current scan before starting another.", 3500)
            return
        self.tabs.setCurrentWidget(self.batch_page)
        with Fill(self.batch):
            pass
        self.batch_results = []
        self.batch.setSortingEnabled(False)  # keep batch append O(1) until final sort
        self.kb.save()
        self.prog.show(); self.prog.setRange(0, 100)
        self.stop_btn.setEnabled(True); self.stop_btn.show()
        self.bworker = BatchWorker(paths, self.kb, self.jobs.value(), self.skip_chk.isChecked(), self.low_chk.isChecked())
        self.bworker.progress.connect(self.on_batch_progress)
        self.bworker.started_file.connect(lambda p, n: self.status.setText(f"working on {os.path.basename(p)} ({n} running)…"))
        self.bworker.finished_all.connect(self.on_batch_done)
        self.bworker.failed.connect(lambda m: W.QMessageBox.critical(self, "Batch failed", m))
        self.bworker.finished.connect(self._analysis_finished)
        self.bworker.start()

    def on_batch_progress(self, done, total, rec):
        self.prog.setValue(int(100 * done / max(1, total)))
        self.batch_lbl.setText(f"{done}/{total} scanned…")
        self.batch_results.append(rec)
        # O(1) append, instead of clearing/recreating ALL prior rows for each file.
        self._append_batch_row(rec)

    def _append_batch_row(self, r):
        t = self.batch
        sorted_before = t.isSortingEnabled()
        t.setSortingEnabled(False)
        try:
            i = t.rowCount(); t.insertRow(i)
            ok = r["status"] == "ok"
            vals = (r["name"], r.get("title", ""), r.get("build", ""), r.get("d3d", ""),
                    r.get("resolution", "") or "-", r.get("level", ""),
                    str(r.get("n_sites", "")), str(r.get("symbols", "")),
                    "ok" if ok else (r.get("error") or r.get("reason") or r["status"]))
            for c, v in enumerate(vals):
                it = SortItem(v); it.setData(QtCore.Qt.UserRole, r["path"])
                if c == 5 and ok:
                    it.setForeground(QtGui.QColor({"good": "#2e9e4f", "weak": "#e0a800", "none": "#9aa0a6"}[r["level"]]))
                if not ok and r["status"] == "error":
                    it.setForeground(QtGui.QColor("#d04a4a"))
                t.setItem(i, c, it)
        finally:
            t.setSortingEnabled(sorted_before)

    def fill_batch(self, results):
        t = self.batch
        t.setSortingEnabled(False)
        t.setUpdatesEnabled(False)
        try:
            t.setRowCount(0)
            for r in results:
                self._append_batch_row(r)
        finally:
            t.setSortingEnabled(True)
            t.setUpdatesEnabled(True)

    def on_batch_done(self, results):
        self.kb.refresh()
        self.batch_results = results; self.prog.hide()
        self._last_kb_stats = None
        ok = [r for r in results if r["status"] == "ok"]
        self.fill_batch(results)
        self.batch_lbl.setText(f"{len(results)} files: {len(ok)} analysed, {sum(r['patchable'] for r in ok)} resolution-patchable, "
                               f"{sum(r['status'] == 'error' for r in results)} failed, {sum(r['status'] == 'skipped' for r in results)} skipped. Double-click a row to inspect it.")
        self._set_status("batch stopped; completed results kept" if self.bworker.isInterruptionRequested() else "batch finished")
        self.refresh_history()

    def open_from_batch(self, item):
        self.load(item.data(QtCore.Qt.UserRole))

    def export_batch(self):
        if self.batch_results:
            p, _ = W.QFileDialog.getSaveFileName(self, "Export CSV", "xbe-scan.csv", "CSV (*.csv)")
            if p:
                BK.write_csv(self.batch_results, p)

    def patch_all(self):
        todo = [r for r in self.batch_results if r["status"] == "ok" and r["patchable"]]
        if not todo:
            return W.QMessageBox.information(self, "Nothing to patch", "No scanned XBE has data-flow-confirmed resolution evidence.")
        d = W.QFileDialog.getExistingDirectory(self, "Write patched XBEs to…")
        if not d:
            return
        o = self.planner.options()
        if not o.backbuffer:
            o.backbuffer = o.viewport = o.internal = (1280, 720)
        done, fails = 0, []
        for r in todo:
            info = QF.fix_file(r["path"], o.backbuffer, out_dir=d, kb=self.kb, opts=o)
            done += info["ok"]
            if not info["ok"]:
                fails.append(f"{r['name']}: {info['why']}")
        W.QMessageBox.information(self, tr("Done"), f"{done}/{len(todo)} patched into {d} using the Summary-tab options." + ("\n\n" + "\n".join(fails[:10]) if fails else ""))

    # ---------------- findings / functions / misc views ----------------
    def refresh_performance(self):
        if not self.res:
            return
        timings = self.res.stats.get("timings_seconds", {})
        names = {
            "function_discovery": "Locate functions",
            "disassembly_and_fingerprinting": "Disassemble and fingerprint",
            "graphics_analysis": "Identify graphics settings",
            "texture_scan": "Scan textures",
            "kb_matching_and_learning": "Compare and update knowledge base",
            "total": "Total",
        }
        with Fill(self.perf_table) as table_widget:
            for stage, seconds in timings.items():
                row = table_widget.rowCount(); table_widget.insertRow(row)
                table_widget.setItem(row, 0, SortItem(names.get(stage, stage.replace("_", " ").capitalize())))
                table_widget.setItem(row, 1, SortItem(f"{seconds:.3f}"))

    def copy_performance(self):
        if not self.res:
            return
        durations = self.res.stats.get("timings_seconds", {})
        value = "XBETune Suite performance (seconds)\n" + "\n".join(
            f"{name}: {time_value:.3f}" for name, time_value in durations.items())
        W.QApplication.clipboard().setText(value)
        self.statusBar().showMessage("Analysis timings copied", 2500)

    def refresh_findings(self, *_):
        if not self.res:
            return
        t = self.ftree
        t.setSortingEnabled(False); t.clear()
        by = {"confirmed": {}, "probable": {}, "speculative": {}}
        for f in self.res.findings:
            by[f.confidence].setdefault(f.category, []).append(f)
        for level in ("confirmed", "probable", "speculative"):
            n = sum(len(v) for v in by[level].values())
            top = TreeItem([f"{level.capitalize()}  ({n})", "", "", "", level])
            fnt = top.font(0); fnt.setBold(True); top.setFont(0, fnt)
            for c in range(5):
                top.setForeground(c, QtGui.QColor(COLORS[level]))
            t.addTopLevelItem(top)
            for cat, fs in sorted(by[level].items()):
                sub = TreeItem([f"{cat}  ({len(fs)})", cat, "", "", level])
                top.addChild(sub)
                for f in sorted(fs, key=lambda x: x.va):
                    leaf = TreeItem([f.title, f.category, f"0x{f.va:08X}", f"0x{f.func_va:X}" if f.func_va else "", f.confidence])
                    leaf.setData(0, QtCore.Qt.UserRole, f.id)
                    sub.addChild(leaf)
            top.setExpanded(level != "speculative")
            if level != "speculative":
                for k in range(top.childCount()):
                    top.child(k).setExpanded(top.child(k).childCount() <= 12)
        t.sortByColumn(2, QtCore.Qt.AscendingOrder)
        t.setSortingEnabled(True)

    def _graph_visible(self):
        return (getattr(self, "advanced", None) is not None and
                self.tabs.currentWidget() is self.advanced and
                self.advanced.currentWidget() is getattr(self, "graph", None))

    def _on_workspace_tab(self, _index):
        if getattr(self,"report_dashboard",None) and self.tabs.currentWidget() is self.report_dashboard:self.report_dashboard.refresh()
        if getattr(self,"hd_patcher",None) and self.tabs.currentWidget() is self.hd_patcher:self.hd_patcher.refresh()
        if getattr(self,"workbench",None) and self.tabs.currentWidget() is self.workbench:self.workbench.refresh()
        if getattr(self, 'adaptive_graphics', None) and self.tabs.currentWidget() is self.adaptive_graphics:
            self.adaptive_graphics.refresh_evidence()
        if getattr(self, "test_lab", None) and self.tabs.currentWidget() is self.test_lab:
            self.test_lab.set_catalog(getattr(self.community_patches, "_catalog", ()))
            self.test_lab.activate()
        self._refresh_advanced_panel()
        if self._graph_visible():
            self._refresh_graph()

    def _refresh_graph(self):
        if self.res is not None and self._graph_needs_refresh:
            self.graph.build(self.res, self._graph_focus)
            self._graph_needs_refresh = False

    def on_finding(self):
        items = self.ftree.selectedItems()
        if not items or not self.res:
            return
        fid = items[0].data(0, QtCore.Qt.UserRole)
        f = next((x for x in self.res.findings if x.id == fid), None)
        if not f:
            return
        txt = [f"{f.title}\ncategory={f.category} confidence={f.confidence} (heuristic: {f.heuristic_confidence}) patchable={f.patchable}",
               f"address 0x{f.va:X}  function {('0x%X' % f.func_va) if f.func_va else '-'}  fp={f.fp_exact}", ""]
        txt += [f" - {e}" for e in f.evidence]
        self.detail.setPlainText("\n".join(txt))
        off = self.xbe.va_to_off(f.va)
        if off is not None:
            self.hex.show_range(self.xbe, off - 0x40)
        if f.func_va:
            self._graph_focus = f.func_va
            self._graph_needs_refresh = True
            if self._graph_visible():
                self._refresh_graph()

    def refresh_funcs(self, *_):
        if not self.res:
            return
        q = self.filter.text().lower().strip()
        limit = int(self.func_limit.currentText())
        matches = []
        count = 0
        for va, fi in self.res.funcs.items():
            fp = fi.fp.exact if fi.fp else ""
            if q and q not in f"{va:x}" and q not in fp and q not in (fi.name or "").lower():
                continue
            count += 1
            if len(matches) < limit:
                matches.append((va, fi, fp))
        self.func_note.setText(f"Showing {len(matches):,} of {count:,} matches" +
                               (" - narrow the search to see more" if count > limit else ""))
        t = self.funcs
        t.setSortingEnabled(False); t.setUpdatesEnabled(False)
        try:
            t.setRowCount(len(matches))
            for r, (va, fi, fp) in enumerate(matches):
                for c, v in enumerate((f"0x{va:08X}", str(fi.size), str(fi.n_insn),
                                       str(len(fi.calls)), fi.name or "", fp)):
                    t.setItem(r, c, SortItem(v))
        finally:
            t.setSortingEnabled(True); t.setUpdatesEnabled(True)

    def on_func(self):
        rows = self.funcs.selectionModel().selectedRows()
        if not rows or not self.res:
            return
        va = int(self.funcs.item(rows[0].row(), 0).text(), 16)
        self.dis.setPlainText("\n".join(f"{a:08X}  {mn:<7} {ops}" for a, sz, mn, ops in self.res.disasm_function(va)))

    def do_goto(self):
        s = self.goto.text().strip()
        try:
            off = int(s[2:], 0) if s.startswith("f:") else self.xbe.va_to_off(int(s, 0))
            self.hex.show_range(self.xbe, off)
        except Exception:
            self.statusBar().showMessage("bad address", 3000)

    def refresh_caves(self):
        with Fill(self.caves) as t:
            for c in self.res.caves[:300]:
                i = t.rowCount(); t.insertRow(i)
                for k, v in enumerate((f"0x{c.va:08X}", f"0x{c.offset:X}", str(c.size), c.section, c.note)):
                    t.setItem(i, k, SortItem(v))

    def refresh_history(self):
        sha = self.xbe.sha256() if self.xbe else None
        with Fill(self.history) as t:
            for e in reversed(self.kb.events[-500:]):
                if sha and e.get("sha") not in (sha, None):
                    continue
                r = t.rowCount(); t.insertRow(r)
                det = {k: v for k, v in e.items() if k not in ("id", "ts", "type", "sha", "fp")}
                for c, v in enumerate((str(e["id"]), e["ts"], e["type"], str(det)[:300])):
                    t.setItem(r, c, SortItem(v))


def main(kb_path=None, xbe_path=None):
    app = W.QApplication.instance() or W.QApplication(sys.argv)
    app.setApplicationDisplayName("XBETune Suite")
    apply_theme(app, bool(QtCore.QSettings("xbetune", "xbetune").value("dark", True, type=bool)))
    from .auto_pipeline_ui import AutomaticWindow
    w = AutomaticWindow(kb_path,resume=not bool(xbe_path)); w.show()
    if xbe_path:
        w.choose_source(xbe_path)
    app.exec()
