"""Versioned, evidence-based XBETune knowledge base.

The mandatory xbetune-kb.json is a small, portable schema-2 *manifest*. Its
SQLite sidecar stores the append-only history and indexed function knowledge.
This avoids parsing/reindexing an unbounded JSON monolith in every GUI worker.

Schema-1 files migrate on first open. The original is preserved as .legacy-v1;
new data is written to a separate database before the manifest is replaced.
SQLite writes are transactional; callers must call save() to publish changes.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Optional

from . import ENGINE_VERSION
from .fingerprint import Fingerprint, similarity, band_keys

LEVELS = ["speculative", "probable", "confirmed"]
CORROBORATE_SIM = 0.85
HUMAN_SOURCES = ("user", "ghidra")


def default_kb_path() -> str:
    env = os.environ.get("XBETUNE_KB")
    if env:
        return env
    if os.path.exists("xbetune-kb.json"):
        return os.path.abspath("xbetune-kb.json")
    d = os.path.join(os.path.expanduser("~"), ".xbetune")
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, "xbetune-kb.json")


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


def _js(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def _band_key(band) -> str:
    # stable across processes, independent of Python's salted hash()
    return hashlib.sha1(_js(band).encode("ascii")).hexdigest()


def _init_db(conn):
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS xbes (sha TEXT PRIMARY KEY, first30 TEXT, value TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS ix_xbes_prefix ON xbes(first30);
        CREATE TABLE IF NOT EXISTS fingerprints (
            exact TEXT PRIMARY KEY, sig TEXT NOT NULL, n INTEGER NOT NULL,
            bb INTEGER NOT NULL, first_seen TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS fp_games (
            exact TEXT NOT NULL, sha TEXT NOT NULL, va INTEGER NOT NULL,
            PRIMARY KEY (exact, sha, va));
        CREATE INDEX IF NOT EXISTS ix_fp_games_sha ON fp_games(sha);
        CREATE TABLE IF NOT EXISTS fp_bands (
            band TEXT NOT NULL, exact TEXT NOT NULL, PRIMARY KEY(band, exact));
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY, ts TEXT NOT NULL, type TEXT NOT NULL,
            sha TEXT, fp TEXT, fp_a TEXT, fp_b TEXT, category TEXT,
            source TEXT, result TEXT, patch_id TEXT, value TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS ix_ev_sha ON events(sha, id);
        CREATE INDEX IF NOT EXISTS ix_ev_fp ON events(fp, category, id);
        CREATE INDEX IF NOT EXISTS ix_ev_fpa ON events(fp_a, category, id);
        CREATE INDEX IF NOT EXISTS ix_ev_fpb ON events(fp_b, category, id);
        CREATE INDEX IF NOT EXISTS ix_ev_type ON events(type, result, id);
    """)


def _connect(dbpath):
    conn = sqlite3.connect(str(dbpath), timeout=30)
    conn.execute("PRAGMA busy_timeout=30000")
    # WAL allows long-running analysis readers and the single KB writer to coexist.
    # Keep synchronous=FULL for durability of the append-only evidence history.
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _write_manifest(path, manifest):
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


class _JSONStream:
    """Stream the giant schema-1 object, decoding ONE record at a time.

    Legacy schema-1 always has top-level xbes and fingerprints mappings and an
    events array. We only materialise an individual entry (not the full KB).
    """
    def __init__(self, path):
        self.f = open(path, "r", encoding="utf-8")
        self.buf = ""
        self.pos = 0
        self.eof = False
        self.decoder = json.JSONDecoder()

    def close(self):
        self.f.close()

    def _fill(self):
        if self.pos:
            self.buf = self.buf[self.pos:]
            self.pos = 0
        nxt = self.f.read(1 << 16)
        if not nxt:
            self.eof = True
        self.buf += nxt

    def _peek(self):
        while True:
            while self.pos < len(self.buf) and self.buf[self.pos].isspace():
                self.pos += 1
            if self.pos < len(self.buf):
                return self.buf[self.pos]
            if self.eof:
                raise ValueError("Unexpected end of legacy KB")
            self._fill()

    def take(self, ch):
        if self._peek() != ch:
            raise ValueError(f"Expected {ch!r} in legacy KB")
        self.pos += 1

    def value(self):
        while True:
            self._peek()
            try:
                value, end = self.decoder.raw_decode(self.buf, self.pos)
                # A scalar number may have ended at a chunk boundary.
                if end == len(self.buf) and not self.eof:
                    self._fill()
                    continue
                self.pos = end
                return value
            except json.JSONDecodeError:
                if self.eof:
                    raise
                self._fill()

    def pairs(self):
        self.take("{")
        if self._peek() == "}":
            self.pos += 1
            return
        while True:
            key = self.value()
            self.take(":")
            yield key
            ch = self._peek()
            if ch == "}":
                self.pos += 1
                break
            self.take(",")

    def items(self):
        self.take("[")
        if self._peek() == "]":
            self.pos += 1
            return
        while True:
            yield self.value()
            ch = self._peek()
            if ch == "]":
                self.pos += 1
                break
            self.take(",")


def _insert_event(conn, ev):
    typ = ev["type"]
    cat = ev.get("classification") or ev.get("category")
    conn.execute("""INSERT INTO events
        (id,ts,type,sha,fp,fp_a,fp_b,category,source,result,patch_id,value)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""", (
        ev["id"], ev["ts"], typ, ev.get("sha"), ev.get("fp"),
        ev.get("fp_a"), ev.get("fp_b"), cat, ev.get("source"),
        ev.get("result"), ev.get("patch_id"), _js(ev)))


def _migrate_legacy(path):
    """Crash-safe migration. Never replace/remove legacy until new DB is ready."""
    path = Path(path)
    h = hashlib.sha256()
    with path.open("rb") as f:
        for buf in iter(lambda: f.read(4 << 20), b""):
            h.update(buf)
    legacy_hash = h.hexdigest()
    store = path.with_name(f"{path.stem}.{legacy_hash[:12]}.sqlite3")
    staged = Path(str(store) + ".migrating")
    backup = Path(str(path) + ".legacy-v1")

    if store.exists():  # completed DB, manifest swap interrupted
        verify = _connect(store)
        try:
            found = verify.execute("SELECT value FROM settings WHERE key='legacy_sha256'").fetchone()
            if not found or json.loads(found[0]) != legacy_hash:
                raise ValueError(f"Existing store conflicts with legacy KB: {store}")
            meta = {k: json.loads(v) for k, v in verify.execute("SELECT key,value FROM settings")}
        finally:
            verify.close()
    else:
        if staged.exists():
            staged.unlink()  # incomplete, unpublished migration can be rebuilt
        conn = _connect(staged)
        try:
            _init_db(conn)
            meta = {"schema": 2, "kb_version": 0, "created": now(), "updated": now()}
            s = _JSONStream(path)
            try:
                for key in s.pairs():
                    if key == "xbes":
                        for sha in s.pairs():
                            rec = s.value()
                            conn.execute("INSERT INTO xbes(sha,first30,value) VALUES (?,?,?)",
                                         (sha, rec.get("first30"), _js(rec)))
                    elif key == "fingerprints":
                        for exact in s.pairs():
                            entry = s.value()
                            conn.execute("INSERT INTO fingerprints VALUES (?,?,?,?,?)",
                                         (exact, _js(entry["sig"]), entry["n"], entry["bb"],
                                          entry.get("first_seen", now())))
                            conn.executemany("INSERT INTO fp_bands VALUES (?,?)",
                                             ((_band_key(b), exact) for b in band_keys(entry["sig"])))
                            for sha, vas in entry.get("games", {}).items():
                                conn.executemany("INSERT OR IGNORE INTO fp_games VALUES (?,?,?)",
                                                 ((exact, sha, int(va)) for va in vas))
                    elif key == "events":
                        for i, ev in enumerate(s.items(), 1):
                            ev["id"] = i  # original id == 1-based position
                            _insert_event(conn, ev)
                    else:
                        meta[key] = s.value()
            finally:
                s.close()
            meta["schema"] = 2
            meta["legacy_sha256"] = legacy_hash
            for k, v in meta.items():
                conn.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (k, _js(v)))
            conn.commit()
            check = conn.execute("PRAGMA integrity_check").fetchone()[0]
            if check != "ok":
                raise ValueError(f"Migration DB failed integrity check: {check}")
        except BaseException:
            conn.close()
            if staged.exists():
                staged.unlink()
            raise
        conn.close()
        os.replace(staged, store)

    # Do not let existing, different legacy backup be silently clobbered.
    if backup.exists():
        hb = hashlib.sha256()
        with backup.open("rb") as f:
            for buf in iter(lambda: f.read(4 << 20), b""):
                hb.update(buf)
        if hb.hexdigest() != legacy_hash:
            raise ValueError(f"Legacy backup exists with different contents: {backup}")
    else:
        shutil.copy2(path, backup)
    manifest = {k: meta[k] for k in ("schema", "kb_version", "created", "updated")}
    manifest.update({"store": store.name, "legacy_sha256": legacy_hash})
    _write_manifest(path, manifest)
    return manifest


class _EventView(Sequence):
    """Legacy-compatible lazy sequence; [-500:] reads only those rows."""
    def __init__(self, kb):
        self.kb = kb

    def __len__(self):
        return self.kb._n_events

    def __getitem__(self, index):
        n = len(self)
        if isinstance(index, slice):
            start, stop, step = index.indices(n)
            if step != 1:
                return [self[i] for i in range(start, stop, step)]
            if stop <= start:
                return []
            return [json.loads(r[0]) for r in self.kb.conn.execute(
                "SELECT value FROM events ORDER BY id LIMIT ? OFFSET ?", (stop - start, start))]
        if index < 0:
            index += n
        if not 0 <= index < n:
            raise IndexError(index)
        row = self.kb.conn.execute("SELECT value FROM events ORDER BY id LIMIT 1 OFFSET ?", (index,)).fetchone()
        return json.loads(row[0])

    def __iter__(self):
        for (payload,) in self.kb.conn.execute("SELECT value FROM events ORDER BY id"):
            yield json.loads(payload)

    def __reversed__(self):
        for (payload,) in self.kb.conn.execute("SELECT value FROM events ORDER BY id DESC"):
            yield json.loads(payload)


class _KnownRegistry(Mapping):
    """Legacy-compatible mapping of XBE records, backed by indexed lookups."""
    def __init__(self, kb):
        self.kb = kb

    def __len__(self):
        return self.kb._count("xbes")

    def __iter__(self):
        for (sha,) in self.kb.conn.execute("SELECT sha FROM xbes"):
            yield sha

    def __getitem__(self, sha):
        rec = self.kb.known_xbe(sha)
        if rec is None:
            raise KeyError(sha)
        return rec


class KnowledgeBase:
    def __init__(self, path: str = "xbetune-kb.json"):
        self.path = os.path.abspath(path)
        self.loaded_from_disk = os.path.exists(self.path)
        self.dirty = False
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        if self.loaded_from_disk:
            with open(self.path, encoding="utf-8") as f:
                meta = json.load(f)
            if meta.get("schema") == 1:
                meta = _migrate_legacy(self.path)
            if meta.get("schema") != 2 or not meta.get("store"):
                raise ValueError("Unsupported KB schema (expected 1 or 2)")
        else:
            store = Path(self.path).with_suffix(".sqlite3")
            if store.exists():
                # An orphaned database must not be overwritten by a new KB.
                raise ValueError(f"Existing KB store without manifest: {store}")
            meta = {"schema": 2, "kb_version": 0, "created": now(), "updated": now(), "store": store.name}
        self.meta = meta
        if Path(meta["store"]).name != meta["store"]:
            raise ValueError("KB store must be a filename in the same directory as its manifest")
        self.store_path = str(Path(self.path).parent / meta["store"])
        if self.loaded_from_disk and not os.path.isfile(self.store_path):
            raise FileNotFoundError(f"KB sidecar is missing (manifest preserved): {self.store_path}")
        self.conn = _connect(self.store_path)
        _init_db(self.conn)
        self.conn.commit()
        # Recover a completed transaction if the process crashed before updating the manifest.
        stored = self.conn.execute("SELECT value FROM settings WHERE key='kb_version'").fetchone()
        if stored is not None and json.loads(stored[0]) > self.meta["kb_version"]:
            self.meta["kb_version"] = json.loads(stored[0])
            updated = self.conn.execute("SELECT value FROM settings WHERE key='updated'").fetchone()
            if updated:
                self.meta["updated"] = json.loads(updated[0])
            _write_manifest(self.path, self.meta)
        if not self.loaded_from_disk:
            for k, v in self.meta.items():
                self.conn.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (k, _js(v)))
            self.conn.commit()
            _write_manifest(self.path, self.meta)
        self._n_events = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        self._last_id = self.conn.execute("SELECT COALESCE(MAX(id),0) FROM events").fetchone()[0]
        self.events = _EventView(self)
        self._known_cache = None
        self.known = _KnownRegistry(self)

    def close(self):
        if self.dirty:
            self.save()
        self.conn.close()

    def refresh(self):
        """Reload metadata/counters after a separate worker process/thread has saved.

        Never refresh over local unsaved changes: this protects in-progress
        editing sessions from adopting an unrelated writer's version.
        """
        if self.dirty:
            raise RuntimeError("Cannot refresh KB while local changes are unsaved")
        with open(self.path, encoding="utf-8") as f:
            meta = json.load(f)
        if meta.get("schema") != 2 or str(Path(self.path).parent / meta.get("store", "")) != self.store_path:
            raise RuntimeError("KB store changed; reopen the knowledge base")
        self.meta = meta
        self._n_events = self._count("events")
        self._last_id = self.conn.execute("SELECT COALESCE(MAX(id),0) FROM events").fetchone()[0]
        self._known_cache = None

    def _ensure_registry(self):
        """Optional full registry cache; ordinary scans use indexed SQL lookups."""
        if self._known_cache is None:
            self._known_cache = {sha: json.loads(v) for sha, v in self.conn.execute("SELECT sha,value FROM xbes")}
        return self._known_cache

    def _ensure_lsh_all(self):
        """LSH is stored/indexed on disk and needs no startup rebuild."""
        return None

    def save(self, force: bool = False):
        if not self.dirty and not force:
            return
        row = self.conn.execute("SELECT value FROM settings WHERE key='kb_version'").fetchone()
        stored_version = json.loads(row[0]) if row else 0
        if stored_version != self.meta["kb_version"]:
            # Another writer advanced the store after this instance opened.
            # Refuse a silent overwrite of the manifest/version history.
            self.conn.rollback()
            self.dirty = False
            raise RuntimeError("KB was updated by another instance; reopen it before writing")
        next_ver = self.meta["kb_version"] + 1
        updated = now()
        self.conn.execute("INSERT OR REPLACE INTO settings VALUES ('kb_version',?)", (_js(next_ver),))
        self.conn.execute("INSERT OR REPLACE INTO settings VALUES ('updated',?)", (_js(updated),))
        self.conn.commit()
        self.meta["kb_version"] = next_ver
        self.meta["updated"] = updated
        _write_manifest(self.path, self.meta)
        self.dirty = False

    @property
    def version(self):
        return self.meta["kb_version"]

    def add_event(self, type_: str, **payload) -> dict:
        self._last_id += 1
        ev = {"id": self._last_id, "ts": now(), "type": type_, **payload}
        _insert_event(self.conn, ev)
        self._n_events += 1
        self.dirty = True
        return ev

    def register_xbe(self, identity: dict) -> dict:
        sha = identity["sha256"]
        rec = self.known_xbe(sha)
        if rec is None:
            rec = {**identity, "first_seen": now(), "analyses": []}
            self.conn.execute("INSERT INTO xbes VALUES (?,?,?)", (sha, rec.get("first30"), _js(rec)))
            self.dirty = True
            if self._known_cache is not None:
                self._known_cache[sha] = rec
        return rec

    def known_xbe(self, sha: str) -> Optional[dict]:
        if self._known_cache is not None:
            return self._known_cache.get(sha)
        row = self.conn.execute("SELECT value FROM xbes WHERE sha=?", (sha,)).fetchone()
        return json.loads(row[0]) if row else None

    def find_by_prefix(self, first30: str) -> list:
        return [json.loads(r[0]) for r in self.conn.execute("SELECT value FROM xbes WHERE first30=?", (first30,))]

    def record_analysis(self, sha: str, n_findings: int):
        rec = self.known_xbe(sha)
        if rec is None:
            raise KeyError(f"XBE not registered: {sha}")
        ev = self.add_event("analysis", sha=sha, findings=n_findings, engine=ENGINE_VERSION)
        rec["analyses"].append({"ts": ev["ts"], "kb_version": self.version, "event_id": ev["id"],
                                "engine": ENGINE_VERSION, "findings": n_findings,
                                "fingerprints_known": self._count("fingerprints")})
        self.conn.execute("UPDATE xbes SET value=? WHERE sha=?", (_js(rec), sha))
        if self._known_cache is not None:
            self._known_cache[sha] = rec
        self.dirty = True

    def needs_reanalysis(self, sha: str, min_new_fingerprints: int = 25):
        rec = self.known_xbe(sha)
        if not rec or not rec.get("analyses"):
            return True, "never analysed"
        last = rec["analyses"][-1]
        if last.get("engine") != ENGINE_VERSION:
            return True, f"engine changed ({last.get('engine')} -> {ENGINE_VERSION})"
        relevant = self.conn.execute("""SELECT COUNT(*) FROM events WHERE id>? AND
              type IN ('label','outcome','corroborate','reference_patch_study') AND (sha IS NULL OR sha != ?)""",
              (last["event_id"], sha)).fetchone()[0]
        new_fp = self._count("fingerprints") - last.get("fingerprints_known", 0)
        if relevant:
            return True, f"{relevant} new label/outcome/corroboration events since last analysis"
        if new_fp >= min_new_fingerprints:
            return True, f"{new_fp} new fingerprints learned since last analysis"
        return False, "knowledge base has not grown meaningfully since last analysis"

    def register_function(self, fp: Fingerprint, sha: str, va: int):
        cur = self.conn.execute("INSERT OR IGNORE INTO fingerprints VALUES (?,?,?,?,?)",
                                (fp.exact, _js(fp.sig), fp.n, fp.bb, now()))
        if cur.rowcount:
            self.conn.executemany("INSERT OR IGNORE INTO fp_bands VALUES (?,?)",
                                  ((_band_key(b), fp.exact) for b in band_keys(fp.sig)))
            self.dirty = True
        cur = self.conn.execute("INSERT OR IGNORE INTO fp_games VALUES (?,?,?)", (fp.exact, sha, va))
        if cur.rowcount:
            self.dirty = True

    def _candidates(self, fp: Fingerprint):
        bands = [_band_key(b) for b in band_keys(fp.sig)]
        result = {r[0] for r in self.conn.execute(
            "SELECT DISTINCT exact FROM fp_bands WHERE band IN (" + ",".join("?" * len(bands)) + ")", bands)}
        if self.conn.execute("SELECT 1 FROM fingerprints WHERE exact=?", (fp.exact,)).fetchone():
            result.add(fp.exact)
        return result

    def external_match_candidates(self, fingerprints, source_sha: str) -> set[str]:
        """Cheap batched prefilter for cross-game matching.

        In a previously analysed game, the library may contain tens of thousands
        of functions that are *only* known from that same XBE. Querying similarity
        for every such function generates hundreds of thousands of SQLite lookups.
        One indexed, chunked join tells us which input fingerprints even have
        overlapping LSH bands with a DIFFERENT game. It is a conservative filter:
        no genuine LSH candidate is thrown away, and scoring still happens in
        match() exactly as before.
        """
        by_band: dict[str, set[str]] = {}
        for fp in fingerprints:
            if fp is None:
                continue
            for b in band_keys(fp.sig):
                by_band.setdefault(_band_key(b), set()).add(fp.exact)
        if not by_band:
            return set()
        keys = list(by_band)
        hits: set[str] = set()
        for begin in range(0, len(keys), 400):
            subset = keys[begin:begin + 400]
            marks = ",".join("?" for _ in subset)
            rows = self.conn.execute(
                "SELECT DISTINCT b.band FROM fp_bands AS b "
                "JOIN fp_games AS g ON b.exact=g.exact "
                f"WHERE b.band IN ({marks}) AND g.sha != ?",
                [*subset, source_sha],
            )
            for (band,) in rows:
                hits.update(by_band[band])
        return hits

    def similar(self, fp: Fingerprint, min_sim: float = 0.8):
        out = []
        for exact in self._candidates(fp):
            row = self.conn.execute("SELECT sig,n,bb FROM fingerprints WHERE exact=?", (exact,)).fetchone()
            if not row:
                continue
            s = similarity(fp, Fingerprint(exact, json.loads(row[0]), row[1], row[2]))
            if s >= min_sim:
                out.append((exact, s))
        return sorted(out, key=lambda t: -t[1])

    def _events_for(self, fp, cls):
        for (payload,) in self.conn.execute("""SELECT value FROM events WHERE category=? AND
                type IN ('label','finding','corroborate','outcome') AND
                (fp=? OR fp_a=? OR fp_b=?) ORDER BY id""", (cls, fp, fp, fp)):
            yield json.loads(payload)

    def confidence(self, fp_exact: str, classification: str) -> str:
        level = 0
        last_outcome = None
        for ev in self._events_for(fp_exact, classification):
            if ev["type"] == "label" and ev.get("source") in HUMAN_SOURCES:
                level = 1
            elif ev["type"] == "corroborate":
                level = max(level, 1)
            elif ev["type"] == "outcome" and ev.get("result") in ("works", "broken"):
                last_outcome = ev["result"]
        if last_outcome == "works":
            return "confirmed"
        if last_outcome == "broken":
            level = max(0, level - 1)
        return LEVELS[level]

    def match(self, fp: Fingerprint, sha: Optional[str] = None,
              min_sim: float = 0.8, include_low: bool = False):
        res = []
        for exact, s in self.similar(fp, min_sim):
            rows = self.conn.execute("SELECT DISTINCT sha FROM fp_games WHERE exact=? LIMIT 2", (exact,)).fetchall()
            if sha and len(rows) == 1 and rows[0][0] == sha:
                continue
            classes = {r[0] for r in self.conn.execute("""SELECT DISTINCT category FROM events WHERE
                        type IN ('label','finding','corroborate','outcome') AND category IS NOT NULL
                        AND (fp=? OR fp_a=? OR fp_b=?)""", (exact, exact, exact))}
            for cls in sorted(classes):
                conf = self.confidence(exact, cls)
                if conf == "speculative" and not include_low:
                    continue
                name = self.conn.execute("""SELECT value FROM events WHERE fp=? AND category=?
                    AND type='label' ORDER BY id DESC LIMIT 1""", (exact, cls)).fetchone()
                games = self.conn.execute("SELECT COUNT(DISTINCT sha) FROM fp_games WHERE exact=?", (exact,)).fetchone()[0]
                res.append({"fp": exact, "sim": round(s, 3), "classification": cls, "confidence": conf,
                            "name": json.loads(name[0])["name"] if name else None, "games": games})
        return res

    def label_function(self, sha, va, fp: Fingerprint, name, classification, source="user", notes=""):
        self.register_function(fp, sha, va)
        return self.add_event("label", sha=sha, va=va, fp=fp.exact, name=name,
                              classification=classification, source=source, notes=notes)

    def record_finding(self, sha, fp: Optional[Fingerprint], finding_id, category, va, title, confidence):
        if fp is None:
            return
        self.register_function(fp, sha, va)
        if self.conn.execute("""SELECT 1 FROM events WHERE type='finding' AND sha=? AND fp=?
            AND category=? LIMIT 1""", (sha, fp.exact, category)).fetchone():
            return
        self.add_event("finding", sha=sha, fp=fp.exact, finding_id=finding_id,
                       category=category, va=va, title=title, heuristic_confidence=confidence)
        for other, s in self.similar(fp, CORROBORATE_SIM):
            if other == fp.exact and not self.conn.execute(
                    "SELECT 1 FROM fp_games WHERE exact=? AND sha!=? LIMIT 1", (other, sha)).fetchone():
                continue
            found = self.conn.execute("""SELECT sha FROM events WHERE type='finding'
                     AND fp=? AND category=? AND sha!=? LIMIT 1""", (other, category, sha)).fetchone()
            if not found:
                continue
            pair = self.conn.execute("""SELECT 1 FROM events WHERE type='corroborate' AND category=?
                      AND ((fp_a=? AND fp_b=?) OR (fp_a=? AND fp_b=?)) LIMIT 1""",
                      (category, other, fp.exact, fp.exact, other)).fetchone()
            if not pair:
                self.add_event("corroborate", sha=sha, fp_a=other, fp_b=fp.exact,
                               sim=round(s, 3), category=category, other_sha=found[0])

    def record_patch_attempt(self, sha, patch_id, category, status, fp=None, detail=""):
        return self.add_event("patch_attempt", sha=sha, patch_id=patch_id, category=category,
                              status=status, fp=fp, detail=detail)

    def record_outcome(self, sha, patch_id, result, via="manual", category=None, fp=None):
        if result not in ("works", "broken", "untested"):
            raise ValueError(result)
        if category is None or fp is None:
            rec = self.conn.execute("""SELECT value FROM events WHERE sha=? AND patch_id=?
                AND type='patch_attempt' ORDER BY id DESC LIMIT 1""", (sha, patch_id)).fetchone()
            if rec:
                ev = json.loads(rec[0]); category = category or ev.get("category"); fp = fp or ev.get("fp")
        return self.add_event("outcome", sha=sha, patch_id=patch_id, result=result,
                              via=via, category=category, fp=fp)

    def history(self, sha: str):
        return [json.loads(r[0]) for r in self.conn.execute(
            "SELECT value FROM events WHERE sha=? ORDER BY id", (sha,))]

    def integrity(self) -> dict:
        """Check the entire SQLite structure and manifest/store agreement."""
        self.conn.commit() if not self.dirty else None
        check = self.conn.execute("PRAGMA integrity_check").fetchone()[0]
        row = self.conn.execute("SELECT value FROM settings WHERE key='kb_version'").fetchone()
        database_version = json.loads(row[0]) if row else None
        return {"ok": check == "ok" and database_version == self.version,
                "integrity_check": check, "manifest_version": self.version,
                "database_version": database_version, "store": self.store_path}

    def backup(self, target_manifest: str) -> str:
        """Create a portable, consistent manifest + SQLite snapshot in another path.

        Never overwrites an existing file, and never writes the destination
        manifest before its SQLite sidecar has been successfully copied.
        """
        target = Path(target_manifest).resolve()
        if target.suffix.lower() != ".json":
            raise ValueError("Backup manifest path must end in .json")
        target.parent.mkdir(parents=True, exist_ok=True)
        store = target.with_suffix(".sqlite3")
        stage = store.with_name(store.name + ".tmp")
        if target.exists() or store.exists() or stage.exists():
            raise FileExistsError(f"Backup destination already exists: {target} / {store}")
        self.save()
        if not self.integrity()["ok"]:
            raise RuntimeError("Knowledge base failed integrity check; backup refused")
        # sqlite3.backup() is a consistent snapshot, unlike copying an open DB.
        dest = _connect(stage)
        try:
            self.conn.backup(dest)
            dest.commit()
            result = dest.execute("PRAGMA integrity_check").fetchone()[0]
            if result != "ok":
                raise RuntimeError(f"Backup integrity check failed: {result}")
        except BaseException:
            dest.close()
            if stage.exists():
                stage.unlink()
            raise
        dest.close()
        os.replace(stage, store)
        manifest = dict(self.meta, store=store.name)
        _write_manifest(target, manifest)
        return str(target)

    def _count(self, table):
        if table not in ("xbes", "fingerprints", "events"):
            raise ValueError(table)
        return self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    def stats(self):
        counts = {k: v for k, v in self.conn.execute(
            "SELECT type,COUNT(*) FROM events GROUP BY type")}
        outcomes = {k: v for k, v in self.conn.execute(
            "SELECT result,COUNT(*) FROM events WHERE type='outcome' GROUP BY result")}
        return {"kb_version": self.version, "xbes": self._count("xbes"),
                "fingerprints": self._count("fingerprints"), "events": self._n_events,
                "labels": counts.get("label", 0), "outcomes_works": outcomes.get("works", 0),
                "outcomes_broken": outcomes.get("broken", 0)}
