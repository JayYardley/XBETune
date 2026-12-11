"""Compact actual journal/manifest summary; requested output is not measured raster."""
import json,struct
from pathlib import Path
from PySide6 import QtCore as C,QtWidgets as W

MAX=4*1024*1024

def read(p):
    p=Path(p)
    if p.is_symlink() or not p.is_file() or p.stat().st_size>MAX:return {}
    obj=json.loads(p.read_text(encoding="utf-8"))
    return obj if isinstance(obj,dict) else {}

def value(raw,label):
    if not isinstance(raw,str):return "—"
    if raw.startswith("z:"):return "Compressed byte block"
    if len(raw)==8 and any(v in label.lower() for v in ("width","height","pitch")):
        try:
            n=struct.unpack("<I",bytes.fromhex(raw))[0]
            if 0<n<=16384:return str(n)+" px" if "pitch" not in label.lower() else str(n)+" bytes"
        except ValueError:pass
    return "0x"+raw[:32]+("…" if len(raw)>32 else "")

def extract(directory,s):
    c=s["current"];directory=Path(directory);multi=str(c["key"]).startswith("multi:")
    groups=[]
    if multi:
        bundle=read(directory/"bundle.json")
        if bundle.get("source_sha256")!=s["source_sha256"]:return []
        from .multi_game import safe
        for r in bundle.get("members",[])[:256]:
            if r.get("status")!="patched":continue
            p=safe(directory/"patches",r["patch"])
            groups.append((r["path"],p,r["source_sha256"],r["patched_sha256"],r.get("configuration",{})))
    else:groups=[(c.get("configuration_path") or "default.xbe",directory/"default.xbe",s["source_sha256"],c["sha256"],{})]
    out=[]
    for name,p,src,dst,fallback in groups:
        meta=read(str(p)+".xbetune-lab.json")
        if meta and (meta.get("source_sha256")!=src or meta.get("patched_sha256")!=dst):continue
        j=read(str(p)+".xbetune-patch.json")
        rows=[]
        journal_src=src
        overlay_parent=s.get("overlay_parent")
        if not multi and isinstance(overlay_parent,dict) and str(c["key"]).startswith("overlay:"):
            info=meta.get("testing_overlay") or {}
            if info.get("parent_sha256")==overlay_parent.get("sha256"):
                journal_src=meta.get("expanded_parent_sha256",overlay_parent["sha256"])
        if j.get("source_sha256")==journal_src and j.get("patched_sha256")==dst:
            for r in j.get("applied",[])[:4096]:
                if not isinstance(r,dict) or r.get("category")=="section integrity":continue
                label=str(r.get("description") or r.get("id") or "Binary edit")[:180]
                va=r.get("va")
                rows.append((str(r.get("category") or "binary edit"),label,value(r.get("original"),label),value(r.get("new"),label),hex(va) if type(va)==int else "—"))
        if not multi and isinstance(overlay_parent,dict) and str(c["key"]).startswith("overlay:") and rows:
            # The overlay journal starts at the clean or expanded parent.
            # Show its actual writes plus the clean gameplay journal separately.
            base=directory.parent/overlay_parent["directory"]
            parent_groups=extract(base,{**s,"current":overlay_parent,"overlay_parent":None})
            rows=[r for _,_,rr,_ in parent_groups for r in rr]+rows
        if not rows:
            for opt in (meta.get("options") or meta.get("patch_ids") or fallback.get("patch_ids") or [])[:256]:
                rows.append(("Recorded option",str(opt)[:180],"—","—","—"))
        out.append((name,meta.get("target_resolution") or fallback.get("target_resolution") or [],rows,meta.get("rendering_hypothesis","unclassified")))
    return out

def plain(label):
    w=W.QLabel(label);w.setTextFormat(C.Qt.PlainText);w.setWordWrap(True);w.setMinimumWidth(0);return w

class PatchDetailsDialog(W.QDialog):
    """Recorded file edits with technical addresses available on demand."""
    def __init__(self,groups,parent=None):
        super().__init__(parent);self.setWindowTitle("Recorded patch changes");self.resize(900,540);self.setMinimumSize(360,320)
        layout=W.QVBoxLayout(self)
        title=plain("What changed in this test");title.setObjectName("heading");layout.addWidget(title)
        note=plain("These are recorded file changes. Requested output sizes are not measurements of the game's rendering. Test observations are recorded separately.")
        note.setObjectName("mutedText");layout.addWidget(note)
        self.tree=W.QTreeWidget();self.tree.setHeaderLabels(["Executable / change","Category","Before","After","Address"])
        self.tree.setUniformRowHeights(True);self.tree.setColumnHidden(4,True)
        self.tree.header().setSectionResizeMode(0,W.QHeaderView.Stretch)
        for column,width in ((1,135),(2,105),(3,105),(4,100)):self.tree.setColumnWidth(column,width)
        for name,target,rows,h in groups:
            top=W.QTreeWidgetItem([name]);self.tree.addTopLevelItem(top)
            if isinstance(target,(list,tuple)) and len(target)==2:top.setToolTip(0,f"Requested output: {target[0]} × {target[1]}")
            for kind,label,before,after,va in rows:
                item=W.QTreeWidgetItem([label,kind,before,after,va])
                for column,text in enumerate((label,kind,before,after,va)):item.setToolTip(column,text)
                top.addChild(item)
            top.setExpanded(True)
        layout.addWidget(self.tree,1)
        self.addresses=W.QCheckBox("Show technical addresses");self.addresses.toggled.connect(lambda on:self.tree.setColumnHidden(4,not on));layout.addWidget(self.addresses)
        close=W.QDialogButtonBox(W.QDialogButtonBox.Close);close.rejected.connect(self.reject);layout.addWidget(close)

def panel(folder,s,parent,*,compact=False):
    directory=Path(folder)/s["current"]["directory"]
    key=str(s["current"].get("key",""))
    if key.startswith(("overlay-storage:","overlay-hook:")):
        from .qualification_summary import from_session
        lines=from_session(folder,s)
        box=W.QGroupBox("What changed in this test");v=W.QVBoxLayout(box)
        v.addWidget(plain("\n".join(lines[:3])))
        more=W.QPushButton("View diagnostic preparation details…");v.addWidget(more)
        def details():
            d=W.QDialog(parent);d.setWindowTitle("Diagnostic preparation and test status");d.resize(660,440)
            layout=W.QVBoxLayout(d);body=W.QPlainTextEdit();body.setReadOnly(True);body.setPlainText("\n\n".join(lines));layout.addWidget(body)
            b=W.QPushButton("Close");b.clicked.connect(d.accept);layout.addWidget(b);d.exec()
        more.clicked.connect(details)
        if compact:
            more.setParent(parent);box.deleteLater();return more
        return box
    groups=extract(directory,s)
    if not groups:return None
    box=W.QGroupBox("What changed in this test");v=W.QVBoxLayout(box)
    total=sum(len(rows) for _,_,rows,_ in groups)
    options=sum(r[0]=="Recorded option" for _,_,rows,_ in groups for r in rows)
    summary=f"{len(groups)} executable(s) · {total-options} recorded binary edits"
    if options:summary+=f" · {options} options without byte details"
    v.addWidget(plain(summary))
    note=plain("Prepared file changes · test results recorded separately");note.setObjectName("mutedText");v.addWidget(note)
    if key.startswith("overlay:"):
        from .qualification_summary import from_session
        lines=from_session(folder,s)
        if lines:v.addWidget(plain("\n".join(lines[:2])))
    for name,target,rows,h in groups[:2]:
        v.addWidget(plain(name+(" · requested "+str(target[0])+" × "+str(target[1]) if isinstance(target,list) and len(target)==2 else "")))
    if len(groups)>2:v.addWidget(plain("Additional executables in details."))
    if (s["current"].get("overlay_status") or {}).get("storage_backend")=="shared_workspace":
        v.addWidget(plain("Added diagnostic workspace: 32 KiB (RX/RW)."))
    more=W.QPushButton("Patch details…")
    more.setAccessibleName("View recorded patch details")
    more.setToolTip("View recorded patch details for the current test copy")
    v.addWidget(more)
    def details():
        PatchDetailsDialog(groups,parent).exec()
    more.clicked.connect(details)
    if compact:
        more.setParent(parent);box.deleteLater();return more
    return box
