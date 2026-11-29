"""GUI tab for evidence-based external JMP/INI patch archaeology.

No XBE is written by this tab. The only disk writes are explicit JSON reports
and explicit, append-only knowledge-base study records.
"""
from __future__ import annotations
import json
from pathlib import Path
from PySide6 import QtWidgets as W, QtCore
from .reference_patch import study_paths, learn_reference, evidence_dot, ReferencePatchError


class ReferenceTab(W.QWidget):
    def __init__(self, host):
        super().__init__(host)
        self.host = host
        self.xbe_path = None
        self.result = None
        self.records = []
        outer = W.QVBoxLayout(self)
        h = W.QHBoxLayout()
        self.xbe_label = W.QLabel("Open a clean XBE in the main window first")
        h.addWidget(self.xbe_label, 1)
        outer.addLayout(h)
        for name, attr, filter_ in (("JMP reference", "jmp_path", "JMP (*.jmp *.JMP);;All (*)"),
                                    ("Optional INI", "ini_path", "INI (*.ini *.INI);;All (*)")):
            h = W.QHBoxLayout()
            h.addWidget(W.QLabel(name))
            w = W.QLineEdit(); w.setPlaceholderText("Choose a file…" if attr == "jmp_path" else "Optional: no INI")
            setattr(self, attr, w)
            h.addWidget(w, 1)
            b = W.QPushButton("Browse…")
            b.clicked.connect(lambda _, edit=w, flt=filter_: self.browse(edit, flt))
            h.addWidget(b)
            outer.addLayout(h)
        h = W.QHBoxLayout()
        self.run_btn = W.QPushButton("Study patch (read-only)")
        self.run_btn.clicked.connect(self.study)
        h.addWidget(self.run_btn)
        self.learn_btn = W.QPushButton("Teach KB: structural evidence")
        self.learn_btn.clicked.connect(self.learn)
        self.learn_btn.setEnabled(False);h.addWidget(self.learn_btn)
        self.export_btn = W.QPushButton("Export JSON report…")
        self.export_btn.clicked.connect(self.export);self.export_btn.setEnabled(False);h.addWidget(self.export_btn)
        self.graph_btn = W.QPushButton("Export graph (.dot)…")
        self.graph_btn.clicked.connect(self.export_graph);self.graph_btn.setEnabled(False);h.addWidget(self.graph_btn)
        h.addStretch(1);outer.addLayout(h)
        self.overview = W.QPlainTextEdit(readOnly=True)
        self.overview.setMaximumHeight(210)
        self.overview.setPlainText("The patch will be reconstructed IN MEMORY. No modified XBE is produced. A structural match never confirms 720p boots in game.")
        outer.addWidget(self.overview)
        self.view_tabs = W.QTabWidget()
        outer.addWidget(self.view_tabs, 1)
        sp = W.QSplitter(QtCore.Qt.Vertical)
        self.table = W.QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["File offset", "Original VA", "Category", "Length", "Changed", "Preview"])
        self.table.setSelectionBehavior(W.QAbstractItemView.SelectRows)
        self.table.setEditTriggers(W.QAbstractItemView.NoEditTriggers)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.itemSelectionChanged.connect(self.selected)
        sp.addWidget(self.table)
        self.detail = W.QPlainTextEdit(readOnly=True)
        sp.addWidget(self.detail);sp.setSizes([400, 170]);self.view_tabs.addTab(sp, "Byte and section edits")
        self.cfg_table = W.QTableWidget(0, 6)
        self.cfg_table.setHorizontalHeaderLabels(["INI key", "Current value", "Binary default", "Type", "CRC / VA", "Category"])
        self.cfg_table.setEditTriggers(W.QAbstractItemView.NoEditTriggers)
        self.cfg_table.horizontalHeader().setStretchLastSection(True)
        self.view_tabs.addTab(self.cfg_table, "INI ↔ typed CRC table")
        self.graph_table = W.QTableWidget(0, 4)
        self.graph_table.setHorizontalHeaderLabels(["From", "Relationship", "To", "Evidence type"])
        self.graph_table.setEditTriggers(W.QAbstractItemView.NoEditTriggers)
        self.graph_table.horizontalHeader().setStretchLastSection(True)
        self.view_tabs.addTab(self.graph_table, "Dependency evidence graph")

    def set_xbe(self, xbe):
        self.xbe_path = xbe.path if xbe else None
        self.xbe_label.setText(f"Clean XBE: {self.xbe_path}" if self.xbe_path else "Open an XBE first")
        self.result = None
        self.learn_btn.setEnabled(False);self.export_btn.setEnabled(False);self.graph_btn.setEnabled(False)
        self.table.setRowCount(0);self.cfg_table.setRowCount(0);self.graph_table.setRowCount(0)

    def browse(self, edit, filt):
        p,_ = W.QFileDialog.getOpenFileName(self, "Select reference", "", filt)
        if p:edit.setText(p)

    def study(self):
        if not self.xbe_path or not self.jmp_path.text().strip():
            return W.QMessageBox.warning(self, "Inputs required", "Open a clean XBE and select a JMP patch first.")
        try:
            self.result = study_paths(self.xbe_path, self.jmp_path.text().strip(), self.ini_path.text().strip() or None)
        except (ReferencePatchError, ValueError, OSError) as exc:
            self.result = None
            self.learn_btn.setEnabled(False);self.export_btn.setEnabled(False);self.graph_btn.setEnabled(False)
            return W.QMessageBox.critical(self, "Cannot study patch", str(exc))
        r=self.result; m=r['reconstruction']; o=r['ini']
        txt = [f"{r['source']['title']} | read-only study of {r['jmp']['metadata'].get('game-title','reference patch')}",
               f"SHA256 original {r['source']['sha256']}",
               f"SHA256 reconstructed {m['sha256']} (not tested, not written)",
               f"File size {r['source']['bytes']:,} -> {m['bytes']:,}; +{m['appended_bytes']:,} appended bytes",
               f"Sections {m['source_sections']} -> {m['new_sections']}; detours {len(r['detours'])}",
               f"INI: {len(o['options'])} options, {o['linked_embedded_keys']} linked to binary; {o['table']['hash_algorithm'] or 'no hash scheme'}"]
        for h in r['detours']:
            txt.append(f"Code detour 0x{h['source_va']:X} -> 0x{h['target_va']:X} [{h['target_section']}] executable={h['executable_target']}")
        txt.extend('WARNING: '+s for s in r['warnings'])
        self.overview.setPlainText('\n'.join(txt))
        self.records = r['records']
        self.table.setRowCount(len(self.records))
        for i, rec in enumerate(self.records):
            vals=(f"0x{rec['offset']:X}", f"0x{rec['va']:X}" if rec['va'] is not None else '-', rec['kind'],
                  str(rec['length']), str(rec['changed_bytes']), rec['new_preview'][:48])
            for j,val in enumerate(vals):
                self.table.setItem(i,j,W.QTableWidgetItem(val))
        opts = o["options"]
        self.cfg_table.setRowCount(len(opts))
        for i, opt in enumerate(opts):
            c = opt["crc_table_entry"] or {}
            values = (opt["key"], str(opt["value"]), str(c.get("binary_default", "unlinked")),
                      c.get("type", "?"),
                      str(c.get("hash", "?")) + " / " + (f"0x{c['va']:X}" if c.get("va") is not None else "?"),
                      opt["semantic_group"])
            for j, val in enumerate(values):
                self.cfg_table.setItem(i, j, W.QTableWidgetItem(val))
        g = r["evidence_graph"]; edges = g["edges"]
        nodes = {node["id"]: node["label"] for node in g["nodes"]}
        self.graph_table.setRowCount(len(edges))
        for i, edge in enumerate(edges):
            values = (nodes.get(edge["from"], edge["from"]), edge["relation"],
                      nodes.get(edge["to"], edge["to"]), edge["evidence"])
            for j, val in enumerate(values):
                self.graph_table.setItem(i, j, W.QTableWidgetItem(val))
        self.learn_btn.setEnabled(True);self.export_btn.setEnabled(True);self.graph_btn.setEnabled(True)

    def selected(self):
        selections = self.table.selectionModel().selectedRows()
        if not selections or not self.result:
            return
        r=self.records[selections[0].row()]
        self.detail.setPlainText('\n'.join((f"JMP line {r['line']}  /  {r['kind']}",
            f"Original file offset 0x{r['offset']:X}, VA {r['va']}",
            f"Length {r['length']:,}; changed bytes {r['changed_bytes']:,}",
            f"Original bytes (first 24): {r['old_preview']}",f"New bytes (first 24):      {r['new_preview']}",r['note'])))
        if self.host.xbe and r['offset'] < len(self.host.xbe.data):
            self.host.hex.show_range(self.host.xbe,max(0,r['offset']-32))

    def learn(self):
        if not self.result: return
        try:
            added = learn_reference(self.host.kb, self.result)
        except Exception as exc:
            return W.QMessageBox.critical(self,"KB error",str(exc))
        self.host._set_status("Reference evidence added" if added else "Reference already known")
        self.host.refresh_history()
        W.QMessageBox.information(self,"Knowledge base", "Structural evidence stored. This does NOT confirm the patch works in-game." if added else "This exact study is already in the knowledge base.")

    def export(self):
        if not self.result: return
        p,_ = W.QFileDialog.getSaveFileName(self,"Save read-only case study", "reference-study.json", "JSON (*.json)")
        if p:
            Path(p).write_text(json.dumps(self.result,indent=2),encoding='utf-8')

    def export_graph(self):
        if not self.result: return
        p,_ = W.QFileDialog.getSaveFileName(self,"Save Graphviz evidence graph", "reference-graph.dot", "DOT (*.dot)")
        if p:
            Path(p).write_text(evidence_dot(self.result), encoding="utf-8")
