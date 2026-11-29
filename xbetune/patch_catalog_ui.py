"""Community patch intelligence browser; definitions are untrusted reference metadata."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import zlib
from PySide6 import QtCore, QtGui, QtWidgets as W

from .patch_catalog import SCHEMA, build_catalog, fetch_upstream_archive, match_xbe


class CatalogFetcher(QtCore.QThread):
    completed = QtCore.Signal(object)
    failed = QtCore.Signal(str)

    def run(self):
        try:
            with tempfile.TemporaryDirectory() as td:
                p = fetch_upstream_archive(Path(td) / "patches.zip")
                self.completed.emit(build_catalog(p))
        except Exception as e:
            self.failed.emit(str(e))


class CommunityPatchesTab(W.QWidget):
    """Never auto-applies a JMP. Only compares game identity and explains clues."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._catalog = []
        self._rows = []
        self._title_id = self._crc = None
        self._fetcher = None
        self.catalog_file = Path.home() / ".xbetune" / "community-patches.json"
        layout = W.QVBoxLayout(self)
        headline = W.QLabel("Community patch research")
        headline.setStyleSheet("font-size:20px;font-weight:600")
        layout.addWidget(headline)
        info = W.QLabel("Learn from existing JMPs without trusting their filenames. These entries are clues, "
                        "not verified working patches. Nothing here changes your XBE.")
        info.setWordWrap(True)
        layout.addWidget(info)
        toolbar = W.QHBoxLayout()
        self.update_btn = W.QPushButton("Update from Magic Patches GitHub")
        self.update_btn.clicked.connect(self.update_online)
        toolbar.addWidget(self.update_btn)
        local_btn = W.QPushButton("Import catalog JSON…")
        local_btn.clicked.connect(self.choose_file)
        toolbar.addWidget(local_btn)
        self.game_only = W.QCheckBox("Matches for this game")
        self.game_only.setChecked(True)
        self.game_only.toggled.connect(self.refresh)
        toolbar.addWidget(self.game_only)
        toolbar.addStretch()
        layout.addLayout(toolbar)
        self.search = W.QLineEdit(placeholderText="Search game, patch type, author or notes…")
        self.search.textChanged.connect(self.refresh)
        layout.addWidget(self.search)
        self.status = W.QLabel("No catalog loaded. Update from GitHub or import definitions.")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.table = W.QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Game", "Claim", "Game match", "Static assessment", "Author"])
        self.table.setSelectionBehavior(W.QAbstractItemView.SelectRows)
        self.table.setSelectionMode(W.QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(W.QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.itemSelectionChanged.connect(self.show_selected)
        layout.addWidget(self.table, 2)
        self.details = W.QPlainTextEdit(readOnly=True)
        self.details.setPlaceholderText("Select a patch to see its limitations and evidence.")
        self.details.setMaximumHeight(170)
        layout.addWidget(self.details)
        source_btn = W.QPushButton("View selected JMP on GitHub")
        source_btn.clicked.connect(self.open_source)
        layout.addWidget(source_btn)
        if self.catalog_file.is_file():
            self.load_file(self.catalog_file)

    def set_xbe(self, xbe):
        self._title_id = self._crc = None
        if xbe is not None:
            self._title_id = xbe.identity().get("title_id")
            self._crc = zlib.crc32(bytes(xbe.data)) & 0xffffffff
        self.refresh()

    def load_file(self, path):
        try:
            if Path(path).stat().st_size > 16_000_000:
                raise ValueError("Catalog exceeds size limit")
            obj = json.loads(Path(path).read_text(encoding="utf-8"))
            self.set_catalog(obj)
        except (OSError, ValueError, TypeError) as exc:
            self.status.setText("Cannot read catalog: " + str(exc))

    def set_catalog(self, obj):
        if obj.get("schema") != SCHEMA or not isinstance(obj.get("definitions"), list):
            raise ValueError("Not a supported XBETune JMP definition catalog")
        if len(obj["definitions"]) > 10000:
            raise ValueError("Too many records in catalog")
        self._catalog = [e for e in obj["definitions"] if isinstance(e, dict)]
        self.refresh()

    def choose_file(self):
        name, _ = W.QFileDialog.getOpenFileName(self, "Open JMP definitions", "", "JSON (*.json)")
        if name:
            self.load_file(name)

    def update_online(self):
        if self._fetcher and self._fetcher.isRunning():
            return
        self.update_btn.setEnabled(False)
        self.status.setText("Downloading and indexing public JMP metadata…")
        self._fetcher = CatalogFetcher(self)
        self._fetcher.completed.connect(self._downloaded)
        self._fetcher.failed.connect(self._failed)
        self._fetcher.finished.connect(lambda: self.update_btn.setEnabled(True))
        self._fetcher.start()

    def _downloaded(self, obj):
        try:
            self.catalog_file.parent.mkdir(parents=True, exist_ok=True)
            temp = self.catalog_file.with_suffix(".json.tmp")
            temp.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
            temp.replace(self.catalog_file)
            self.set_catalog(obj)
        except Exception as exc:
            self._failed(str(exc))

    def _failed(self, message):
        self.status.setText("Update failed: " + message + ". The previous catalog, if any, is unchanged.")

    def refresh(self):
        if not hasattr(self, "table"):
            return
        search = self.search.text().strip().casefold()
        matched = match_xbe(self._catalog, self._title_id, self._crc) if self._title_id is not None else []
        exact = {d["path"]: d for d in matched}
        visible = matched if self._title_id is not None and self.game_only.isChecked() else self._catalog
        if search:
            visible = [d for d in visible if search in " ".join(
                str(d.get(k) or "") for k in ("name", "category_claimed", "author", "notes", "path")
            ).casefold()]
        visible = list(visible)[:250]
        self._rows = visible
        self.table.setRowCount(len(visible))
        for row, d in enumerate(visible):
            label = exact[d.get("path")]["identity_match"] if d.get("path") in exact else "unmatched/unknown"
            pretty = {"title_id_and_crc32": "Exact XBE CRC", "title_id_only_unverified": "Title only"}.get(label, "Unverified")
            for col, val in enumerate((d.get("name", ""), d.get("category_claimed", ""), pretty,
                                       d.get("assessment", ""), d.get("author", ""))):
                self.table.setItem(row, col, W.QTableWidgetItem(str(val)))
        self.status.setText(f"{len(self._catalog)} references loaded · {len(matched)} title matches "
                            f"· {len(visible)} shown (max 250). No patch has been applied.")
        self.details.clear()

    def show_selected(self):
        row = self.table.currentRow()
        if not 0 <= row < len(self._rows):
            return
        d = self._rows[row]
        match = "Unknown / not verified"
        if self._title_id is not None:
            items = match_xbe([d], self._title_id, self._crc)
            if items:
                match = items[0]["identity_match"]
        messages = [d.get("name", ""), "Author claim: " + d.get("category_claimed", ""),
                    "Identity match: " + match, "Rendering quality: NOT VERIFIED",
                    "Heuristic classification: " + d.get("assessment", ""),
                    "Active/disabled records: " + str(d.get("active_records", 0)) + "/" + str(d.get("disabled_records", 0)),
                    "Notes: " + d.get("notes", "")]
        messages += ["Caution: " + w for w in d.get("warnings", [])]
        self.details.setPlainText("\n".join(messages))

    def open_source(self):
        row = self.table.currentRow()
        if 0 <= row < len(self._rows):
            url = self._rows[row].get("source_url", "")
            if url.startswith("https://github.com/JayYardley/Xbox-Magic-Patches-by-Jay/"):
                QtGui.QDesktopServices.openUrl(QtCore.QUrl(url))
