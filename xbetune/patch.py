"""Safe patching: recipes with expected-byte checks, dependency/conflict/overlap detection, instruction-boundary
validation, journalled rollback. 'Applied' is NOT 'works' - outcomes are recorded separately in the KB."""
from __future__ import annotations
import base64
import hashlib
import json
import os
import shutil
import struct
import zlib
from dataclasses import dataclass, field
from typing import Optional

from .xbe import Xbe


def _enc(b: bytes) -> str:
    return b.hex() if len(b) <= 64 else "z:" + base64.b64encode(zlib.compress(b)).decode()


def _dec(s: str) -> bytes:
    return zlib.decompress(base64.b64decode(s[2:])) if s.startswith("z:") else bytes.fromhex(s)


class PatchError(Exception):
    pass


@dataclass
class Recipe:
    id: str
    description: str
    va: int
    expected: bytes
    new: bytes
    category: str = "manual"
    depends_on: list = field(default_factory=list)      # all of these must be applied in the same plan (or already)
    conflicts_with: list = field(default_factory=list)
    group: Optional[str] = None
    rationale: str = ""
    confidence: str = "speculative"
    fp: Optional[str] = None

    def to_json(self):
        d = dict(self.__dict__)
        d["expected"], d["new"] = _enc(self.expected), _enc(self.new)
        return d

    @staticmethod
    def from_json(d):
        d = dict(d)
        d["expected"], d["new"] = _dec(d["expected"]), _dec(d["new"])
        return Recipe(**d)


def save_recipes(path, recipes):
    with open(path, "w") as f:
        json.dump({"xbetune_recipes": 1, "recipes": [r.to_json() for r in recipes]}, f, indent=1)


def load_recipes(path):
    with open(path) as f:
        return [Recipe.from_json(x) for x in json.load(f)["recipes"]]


class PatchSession:
    def __init__(self, xbe: Xbe, analysis=None):
        self.xbe = xbe
        self.analysis = analysis
        self.original = bytes(xbe.data)
        self.applied: dict[str, dict] = {}

    # ---------- mapping / validation ----------
    def offset_of(self, r: Recipe) -> int:
        n = len(r.new)
        if len(r.expected) != n:
            raise PatchError(f"{r.id}: expected/new length differ (length-changing patches are not supported)")
        off = self.xbe.va_to_off(r.va)
        if off is None or self.xbe.va_to_off(r.va + n - 1) != off + n - 1:
            raise PatchError(f"{r.id}: VA 0x{r.va:X}+{n} is not file-backed contiguous data")
        return off

    def state(self, r: Recipe) -> str:
        off = self.offset_of(r)
        cur = bytes(self.xbe.data[off:off + len(r.new)])
        if cur == r.expected:
            return "ready"
        if cur == r.new:
            return "already-applied"
        return "mismatch"

    def boundary_check(self, r: Recipe) -> Optional[str]:
        sec = self.xbe.section_of_va(r.va)
        if self.analysis is None or sec is None or not sec.executable:
            return None
        insns = self.analysis.disasm_function(r.va)
        if not insns:
            return "address is outside any discovered function - cannot verify instruction boundaries"
        end = r.va + len(r.new)
        for a, sz, mn, ops in insns:
            if a <= r.va < a + sz:
                if end <= a + sz:
                    return None if (r.va == a or mn != ".byte") else "patch inside undecodable bytes"
                nxt = {x[0] for x in insns}
                if r.va == a and end in nxt:
                    return None
                return f"patch spans instruction boundary (insn at 0x{a:X} len {sz})"
        return "patch address not within a decoded instruction"

    def validate(self, r: Recipe) -> list:
        issues = []
        try:
            st = self.state(r)
            if st == "mismatch":
                issues.append(("error", "current bytes differ from expected bytes (wrong game version or already modified)"))
        except PatchError as e:
            issues.append(("error", str(e)))
            return issues
        b = self.boundary_check(r)
        if b:
            issues.append(("warn", b))
        return issues

    # ---------- planning ----------
    def plan(self, recipes: list) -> list:
        ids = {r.id for r in recipes} | set(self.applied)
        problems = []
        if len({r.id for r in recipes})!=len(recipes):
            problems.append("duplicate patch IDs in selection")
        # Recipes in a named atomic group intentionally require each other.
        # Collapse those groups before detecting inter-group dependency cycles.
        # Missing individual members are still rejected by the checks below.
        by_id={r.id:r for r in recipes}
        def unit(r):
            return ("group",r.group) if r.group else ("recipe",r.id)
        graph={unit(r):set() for r in recipes}
        for r in recipes:
            for d in r.depends_on:
                if d in by_id and d not in self.applied:
                    target=by_id[d]
                    if unit(r)!=unit(target) or not r.group:
                        graph[unit(r)].add(unit(target))
        pending={k:set(deps) for k,deps in graph.items()}
        reverse={k:[] for k in pending}
        for k,deps in pending.items():
            for d in deps:reverse[d].append(k)
        ready=[k for k,d in pending.items() if not d]
        visited=0
        while ready:
            k=ready.pop();visited+=1
            for child in reverse[k]:
                pending[child].discard(k)
                if not pending[child]:ready.append(child)
        if visited!=len(graph):problems.append("cyclic patch dependencies")
        spans = []
        for r in recipes:
            for dep in r.depends_on:
                if dep not in ids:
                    problems.append(f"{r.id}: requires {dep} which is not selected/applied")
            for c in r.conflicts_with:
                if c in ids:
                    problems.append(f"{r.id}: conflicts with {c}")
            try:
                off = self.offset_of(r)
                spans.append((off, off + len(r.new), r.id))
            except PatchError as e:
                problems.append(str(e))
        spans += [(a["offset"], a["offset"] + len(a["new"]), i) for i, a in self.applied.items()]
        spans.sort()
        active=None
        for s,e,i in spans:
            if active and s<active[1] and i!=active[2]:
                problems.append(f"overlap: {active[2]} and {i} touch the same bytes")
            if active is None or e>active[1]:active=(s,e,i)
        return problems

    # ---------- apply / rollback ----------
    def apply(self, recipes: list, allow_warnings: bool = True) -> dict:
        problems = self.plan(recipes)
        for r in recipes:
            for sev, msg in self.validate(r):
                if sev == "error" and self.state(r) != "already-applied":
                    problems.append(f"{r.id}: {msg}")
                elif sev == "warn" and not allow_warnings:
                    problems.append(f"{r.id}: {msg}")
        if problems:
            raise PatchError("; ".join(problems))
        done = {}
        for r in recipes:
            off = self.offset_of(r)
            if self.state(r) == "already-applied":
                done[r.id] = "already-applied"
                continue
            self.xbe.data[off:off + len(r.new)] = r.new
            self.applied[r.id] = {"recipe": r, "offset": off, "original": r.expected, "new": r.new}
            done[r.id] = "applied"
        return done

    def rollback(self, patch_id: str):
        a = self.applied.get(patch_id)
        if not a:
            raise PatchError(f"{patch_id} is not applied")
        dependents = [i for i, x in self.applied.items() if patch_id in x["recipe"].depends_on and i != patch_id]
        if dependents:
            raise PatchError(f"{patch_id} is required by applied patches {dependents}; roll those back first (or use rollback_all)")
        off = a["offset"]
        cur = bytes(self.xbe.data[off:off + len(a["new"])])
        if cur != a["new"]:
            raise PatchError(f"{patch_id}: bytes changed since patch was applied; refusing blind rollback")
        self.xbe.data[off:off + len(a["new"])] = a["original"]
        del self.applied[patch_id]

    def rollback_all(self):
        self.xbe.data[:] = self.original
        self.applied.clear()

    # ---------- persistence ----------
    def journal(self) -> dict:
        return {"xbetune_journal": 1, "source_sha256": hashlib.sha256(self.original).hexdigest(),
                "patched_sha256": hashlib.sha256(self.xbe.data).hexdigest(),
                "applied": [{"id": i, "va": a["recipe"].va, "offset": a["offset"], "description": a["recipe"].description,
                             "original": _enc(a["original"]), "new": _enc(a["new"]), "category": a["recipe"].category,
                             "fp": a["recipe"].fp} for i, a in self.applied.items()]}

    def save(self, out_path: str, backup: bool = True) -> str:
        src = self.xbe.path
        if backup and src and os.path.abspath(src) == os.path.abspath(out_path) and not os.path.exists(out_path + ".orig"):
            shutil.copy2(src, out_path + ".orig")
        with open(out_path, "wb") as f:
            f.write(self.xbe.data)
        jp = out_path + ".xbetune-patch.json"
        with open(jp, "w") as f:
            json.dump(self.journal(), f, indent=1)
        return jp


def rollback_from_journal(patched_path: str, journal_path: Optional[str] = None, out_path: Optional[str] = None) -> str:
    jp = journal_path or patched_path + ".xbetune-patch.json"
    with open(jp) as f:
        j = json.load(f)
    data = bytearray(open(patched_path, "rb").read())
    if j.get("xbetune_journal")==4:
        from .xploder_adapter import restore
        restored=restore(data,j);out=out_path or patched_path+".restored"
        with open(out,"xb") as f:f.write(restored)
        return out
    if j.get("xbetune_journal")==3:
        from .overlay_sections import restore,SectionError
        try:restored=restore(data,j)
        except SectionError as e:raise PatchError(str(e)) from e
        out=out_path or patched_path+".restored"
        with open(out,"xb") as f:f.write(restored)
        return out
    if j.get("xbetune_journal")==2:
        from .storage_expansion import restore
        restored=restore(data,j)
        out=out_path or patched_path+".restored"
        # Structural rollback always writes a separate, previously unused file.
        with open(out,"xb") as f:f.write(restored)
        return out
    for a in reversed(j["applied"]):
        new, orig, off = _dec(a["new"]), _dec(a["original"]), a["offset"]
        if bytes(data[off:off + len(new)]) != new:
            raise PatchError(f"{a['id']}: bytes at 0x{off:X} no longer match the journal; refusing")
        data[off:off + len(orig)] = orig
    if hashlib.sha256(data).hexdigest() != j["source_sha256"]:
        raise PatchError("rolled-back file does not match the recorded original hash")
    out = out_path or patched_path + ".restored"
    open(out, "wb").write(data)
    return out


# ---------------------------------------------------------------- recipe generation from findings
def _imm_recipe(rid, desc, site, new_val, **kw):
    return Recipe(rid, desc, site["imm_va"], struct.pack("<I", site["imm"]), struct.pack("<I", new_val & 0xFFFFFFFF), **kw)


def recipes_from_findings(result, resolution=None, vsync=None, buffers=None, widescreen_aspect=False, widescreen_flag=False,
                          include_speculative=True, **extra):
    """Back-compat wrapper over plan.build_plan: length-preserving immediate/constant patches for the requested changes."""
    from .plan import PlanOptions, build_plan, plan_recipes
    opts = PlanOptions(backbuffer=resolution, vsync=vsync, buffers=buffers, wsflag=widescreen_flag,
                       aspect_to=(16 / 9 if widescreen_aspect else None), include_speculative=include_speculative, **extra)
    return plan_recipes(build_plan(result, opts))
