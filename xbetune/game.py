"""Game-level view over several XBEs: which file launches which, what is missing, and which files need patching.
Works on plain scan records (bulk.analyse_path / bulk.record_from_result) so CLI, batch and GUI share it."""
from __future__ import annotations
import os
import re
from collections import defaultdict


def derive_title(rec: dict) -> str:
    """cert title name, else the project name from an embedded build path, else the title id."""
    t = (rec.get("title") or "").strip()
    if t:
        return t
    for f in rec.get("findings", []):
        bp = (f.get("data") or {}).get("build_path")
        if bp:
            m = re.search(r"(?:Projects|proj|src|Source)[\\/]+([^\\/]+)", bp, re.I)
            if m:
                return f"{m.group(1)} (from build path)"
    tid = rec.get("title_id")
    return f"title id {tid:08X}" if isinstance(tid, int) else "(untitled)"


def _launch_info(rec):
    for f in rec.get("findings", []):
        if f["category"] == "launcher":
            return f["data"]
    return None


def analyse_game(records: list) -> list:
    """-> one dict per folder that contains XBEs: members, roles, launch links, missing targets, files to patch, notes."""
    ok = [r for r in records if r.get("status") == "ok"]
    by_dir = defaultdict(list)
    for r in ok:
        by_dir[os.path.dirname(os.path.abspath(r["path"]))].append(r)
    # match launch targets against XBEs anywhere under the same *top* folder (launched files may live in subfolders)
    games = []
    for d, recs in sorted(by_dir.items()):
        pool = {}
        for r2 in ok:
            if os.path.abspath(r2["path"]).startswith(d + os.sep) or os.path.dirname(os.path.abspath(r2["path"])) == d:
                pool.setdefault(r2["name"].lower(), r2)
        links, launched_by = [], defaultdict(list)
        for r in recs:
            li = _launch_info(r)
            if not li:
                continue
            found = [n for n in li["targets"] if n.lower() in pool and pool[n.lower()] is not r]
            missing = [n for n in li["targets"] if n.lower() not in pool]
            for n in found:
                launched_by[n.lower()].append(r["name"])
            links.append({"launcher": r["name"], "role": li["role"], "targets": li["targets"], "found": found, "missing": missing,
                          "dispatch": [f"{s['guard'] or 'otherwise'} -> {s['name']}" for s in li["dispatch"]]})
        members = []
        for r in sorted(recs, key=lambda x: x["name"].lower()):
            kind = r.get("kind", "game")
            members.append({"name": r["name"], "path": r["path"], "kind": kind, "title": derive_title(r),
                            "resolution": r.get("resolution", ""), "level": r.get("level", "none"), "patchable": bool(r.get("patchable")),
                            "launched_by": launched_by.get(r["name"].lower(), []),
                            "has_video": kind in ("game", "menu") and (r.get("level", "none") != "none" or r.get("n_sites", 0) > 0)})
        patch = [m["name"] for m in members if m["kind"] in ("game", "menu")]
        skip = [m["name"] for m in members if m["kind"] in ("launcher", "no_d3d")]
        notes = []
        for l in links:
            who = "supplementary launcher" if l["role"] == "launcher" else "menu XBE that also launches"
            tl = ", ".join(l["targets"])
            s = f"{l['launcher']} is a {who} for {tl}."
            if l["found"]:
                s += f" Present in this folder: {', '.join(l['found'])}."
            if l["missing"]:
                s += f" NOT found here (add them to scan/patch): {', '.join(l['missing'])}."
            notes.append(s)
        if skip:
            notes.append(f"No video code to patch in: {', '.join(skip)}.")
        if patch:
            notes.append(f"Patch: {', '.join(patch)}.")
        titles = [m["title"] for m in members if not m["title"].startswith(("title id", "(untitled"))]
        games.append({"dir": d, "title": titles[0] if titles else os.path.basename(d), "members": members, "links": links,
                      "patch": patch, "skip": skip, "notes": notes,
                      "complete": not any(l["missing"] for l in links)})
    return games


def single_hint(rec: dict) -> str | None:
    """Shown when only one XBE was given: nudge to scan the folder."""
    li = _launch_info(rec)
    if not li:
        return None
    t = ", ".join(li["targets"])
    if li["role"] == "launcher":
        return (f"{rec['name']} is likely a supplementary launcher for {t}. "
                f"Batch-scan the game folder to patch {'that file' if len(li['targets']) == 1 else 'those files'}.")
    return f"{rec['name']} also launches {t}. Batch-scan the game folder to patch both."
