"""Bulk scanning: many XBEs, process pool, one KB writer.
Workers analyse against a *read-only snapshot* of the KB (re-loaded per task, so earlier results are visible to later
tasks) and return plain data; the parent applies learning sequentially so the KB file never has two writers."""
from __future__ import annotations
import csv
import hashlib
import json
import os
import time
from dataclasses import asdict
from typing import Callable, Iterable, Optional

from .analysis import Analyzer, apply_learn
from .kb import KnowledgeBase
from .summary import verdict
from .xbe import Xbe


def find_xbes(paths: Iterable[str]) -> list[str]:
    out, seen = [], set()
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for fn in sorted(files):
                    if fn.lower().endswith(".xbe"):
                        q = os.path.join(root, fn)
                        if os.path.realpath(q) not in seen:
                            seen.add(os.path.realpath(q)); out.append(q)
        elif os.path.isfile(p) and os.path.realpath(p) not in seen:
            seen.add(os.path.realpath(p)); out.append(p)
    return sorted(out)


def analyse_path(path: str, kb_path: Optional[str], include_low: bool = False, use_symbols: bool = True) -> dict:
    t0 = time.time()
    kb = None
    try:
        xbe = Xbe.load(path)
        kb = KnowledgeBase(kb_path) if kb_path else None
        res = Analyzer(xbe, kb=kb, include_low=include_low, learn=False, symbols=None if use_symbols else False).run()
        findings = [asdict(f) for f in res.findings]
        v = verdict(findings)
        ident = xbe.identity()
        cats: dict = {}
        for f in findings:
            cats[f["category"]] = cats.get(f["category"], 0) + 1
        d3d = next((l for l in ident["libs"] if l.upper().startswith("D3D8")), "")
        return {"status": "ok", "path": path, "name": os.path.basename(path), "title": ident["title_name"],
                "title_id": ident["title_id"], "sha256": ident["sha256"], "build": ident["build_type"], "d3d": d3d,
                "libs": ident["libs"], "resolution": f"{v['res'][0]}x{v['res'][1]}" if v["res"] else "",
                "level": v["level"], "patchable": v["patchable"], "n_sites": v["n_sites"], "summary": v["lines"],
                "kind": v["kind"], "symbols": res.stats.get("symbols", 0), "n_funcs": len(res.funcs), "n_findings": len(findings),
                "counts": cats, "findings": findings, "identity": ident, "learn": res.learn_records,
                "reanalysis": res.reanalysis, "secs": round(time.time() - t0, 1)}
    except Exception as e:           # a broken XBE must not kill a 500-file run
        return {"status": "error", "path": path, "name": os.path.basename(path), "error": f"{type(e).__name__}: {e}",
                "secs": round(time.time() - t0, 1)}

    finally:
        if kb is not None:
            kb.close()

def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _child(conn, path, kb_path, include_low, use_symbols):
    try:
        rec = analyse_path(path, kb_path, include_low, use_symbols)
        conn.send(rec)
    except BaseException as e:                       # never leave the parent waiting on a silent child
        try:
            conn.send({"status": "error", "path": path, "name": os.path.basename(path), "error": f"{type(e).__name__}: {e}", "secs": 0})
        except Exception:
            pass
    finally:
        conn.close()


def _err(path, msg, secs=0.0):
    return {"status": "error", "path": path, "name": os.path.basename(path), "error": msg, "secs": round(secs, 1)}


DEFAULT_TIMEOUT = 900.0


def scan_many(paths: list[str], kb: Optional[KnowledgeBase], jobs: int = 0, include_low: bool = False,
              skip_known: bool = False, use_symbols: bool = True,
              progress: Optional[Callable[[int, int, dict], None]] = None,
              on_start: Optional[Callable[[str, int], None]] = None, timeout: float = DEFAULT_TIMEOUT,
              save_every: int = 10, cancelled: Optional[Callable[[], bool]] = None) -> list[dict]:
    """Scan every path. One *spawned* process per file (fork from a threaded GUI can deadlock; a stuck or crashing XBE
    is killed after `timeout` seconds and reported, the batch continues). Only this process writes the KB."""
    files = find_xbes(paths)
    cancelled = cancelled or (lambda: False)
    results: list[dict] = []
    todo = []
    for p in files:
        if skip_known and kb is not None:
            try:
                sha = _sha(p)
                if kb.known_xbe(sha) and not kb.needs_reanalysis(sha)[0]:
                    results.append({"status": "skipped", "path": p, "name": os.path.basename(p),
                                    "title": kb.known_xbe(sha).get("title_name") or "", "reason": "already analysed, KB unchanged"})
                    continue
            except OSError:
                pass
        todo.append(p)
    total = len(files)
    done = len(results)
    if progress:
        for r in results:
            progress(done, total, r)
    jobs = jobs or max(1, min((os.cpu_count() or 2) - 1, len(todo) or 1))
    kb_path = kb.path if kb is not None else None
    since_save = [0]

    def finish(rec):
        nonlocal done
        if kb is not None and rec["status"] == "ok":
            apply_learn(kb, rec["identity"], rec["learn"], rec["n_findings"], save=False)   # single writer
            since_save[0] += 1
            if since_save[0] >= save_every:
                kb.save(); since_save[0] = 0
        rec.pop("learn", None)
        results.append(rec); done += 1
        if progress:
            progress(done, total, rec)

    if kb is not None and kb.dirty:
        kb.save()                                   # children read the file: make it current first
    if jobs == 1 or len(todo) <= 1:
        for p in todo:
            if cancelled():
                break
            if on_start:
                on_start(p, 1)
            finish(analyse_path(p, kb_path, include_low, use_symbols))
    else:
        import multiprocessing as mp
        from multiprocessing.connection import wait
        ctx = mp.get_context("spawn")
        pending, active = list(todo), {}
        try:
            while pending or active:
                if cancelled():
                    break  # finally terminates active subprocesses, preserving completed results
                while pending and len(active) < jobs and not cancelled():
                    p = pending.pop(0)
                    r, w = ctx.Pipe(duplex=False)
                    proc = ctx.Process(target=_child, args=(w, p, kb_path, include_low, use_symbols), daemon=True)
                    proc.start(); w.close()
                    active[r] = (proc, p, time.time())
                    if on_start:
                        on_start(p, len(active))
                for r in wait(list(active), timeout=0.5):
                    proc, p, t0 = active.pop(r)
                    try:
                        rec = r.recv()
                    except (EOFError, OSError):
                        rec = _err(p, f"worker crashed (exit code {proc.exitcode})", time.time() - t0)
                    proc.join(5); r.close()
                    finish(rec)
                now = time.time()
                for r, (proc, p, t0) in list(active.items()):
                    if now - t0 > timeout:
                        proc.terminate(); proc.join(3); r.close(); active.pop(r)
                        finish(_err(p, f"timed out after {int(timeout)}s (killed)", now - t0))
                    elif not proc.is_alive() and not r.poll():
                        active.pop(r); r.close()
                        finish(_err(p, f"worker died (exit code {proc.exitcode})", now - t0))
        finally:
            for r, (proc, p, t0) in active.items():          # cancelled/errored: leave no orphans
                proc.terminate()
    if kb is not None:
        kb.save()
    results.sort(key=lambda r: r["path"])
    return results


CSV_COLS = ["name", "title", "status", "kind", "build", "d3d", "resolution", "level", "patchable", "n_sites", "symbols",
            "n_funcs", "n_findings", "secs", "sha256", "path", "error"]


def write_csv(results: list[dict], path: str):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_COLS, extrasaction="ignore")
        w.writeheader()
        for r in results:
            w.writerow(r)


def write_json(results: list[dict], path: str):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=1, default=str)
