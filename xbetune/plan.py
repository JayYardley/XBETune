"""Patch plan: every patchable site found by the analysis becomes an editable row (current -> proposed).
Presets (resolution, FOV, ...) only fill in default proposals; the user can override any single row.
Rows in the same `group` are all-or-nothing (display-mode: present parameters + viewport must agree)."""
from __future__ import annotations
import math
import re
import struct
from dataclasses import dataclass, field
from typing import Callable, Optional

from .patch import Recipe, _imm_recipe
from .avmodes import branch_mode, MODE_LABELS

MSAA_CODES = {"none": 0x0011, "2x": 0x1021, "4x": 0x1022, "9x": 0x1233}     # values from the XDK-style header


def f2b(x: float) -> int:
    return struct.unpack("<I", struct.pack("<f", x))[0]


def b2f(b: int) -> float:
    return struct.unpack("<f", struct.pack("<I", b & 0xFFFFFFFF))[0]


@dataclass
class PlanOptions:
    backbuffer: Optional[tuple] = None      # present-parameters back buffer size
    viewport: Optional[tuple] = None        # default: same as backbuffer
    internal: Optional[tuple] = None        # render targets + screen-space constants; default: same as backbuffer
    vsync: Optional[str] = None             # on | off
    buffers: Optional[int] = None           # BackBufferCount
    msaa: Optional[str] = None              # none | 2x | 4x | 9x
    wsflag: bool = False
    aspect_to: Optional[float] = None       # rewrite 4:3 aspect constants/args to this
    fov_scale: Optional[float] = None
    fov_horplus: Optional[tuple] = None     # (old_aspect, new_aspect): keep vertical FOV, widen horizontal
    far_scale: Optional[float] = None
    near_scale: Optional[float] = None
    scale_screen_floats: bool = False
    scale_render_targets: bool = True
    projection_evidence_only: bool = False # automatic workflow: only decoded ratio dataflow
    include_speculative: bool = False
    scenario: str = "auto"                 # existing source-code branch: auto|any|sd4x3|sd_wide|480p|720p|1080i|pal


@dataclass
class PlanRow:
    id: str
    kind: str
    label: str
    current: str
    proposed: str
    include: bool
    confidence: str
    group: Optional[str]
    note: str
    va: int
    build: Callable[[str], list]            # proposed text -> [Recipe]
    editable: bool = True
    finding_id: Optional[str] = None

    def recipes(self) -> list:
        return self.build(self.proposed) if self.include else []


def _dims(txt: str):
    m = re.match(r"^\s*(\d+)\s*[xX*,]\s*(\d+)\s*$", txt)
    if not m:
        raise ValueError(f"expected WxH, got {txt!r}")
    return int(m.group(1)), int(m.group(2))


def base_resolution(findings):
    for pred in (lambda f: f.data.get("linked"), lambda f: f.confidence != "speculative", lambda f: True):
        for f in findings:
            if f.category == "resolution_setup" and pred(f):
                return f.data["width"], f.data["height"]
    for f in findings:
        if f.category == "resolution_pair":
            return f.data["width"], f.data["height"]
    return None


def _ok(f, opts, linked_ok=True):
    return f.confidence != "speculative" or opts.include_speculative or (linked_ok and bool(f.data.get("linked")))


def _wh_builder(f, base):
    sites = {s["role"]: s for s in f.data.get("sites", [])}

    def build(txt):
        w, h = _dims(txt)
        out = []
        if "width" in sites:
            out.append(_imm_recipe(f"{f.id}:width", f"{f.title}: width {sites['width']['imm']} -> {w}", sites["width"], w, **base))
        if "height" in sites:
            out.append(_imm_recipe(f"{f.id}:height", f"{f.title}: height {sites['height']['imm']} -> {h}", sites["height"], h, **base))
        return out
    return build


def _field_builder(f, role, label, base, value_fn):
    site = next((s for s in f.data.get("sites", []) if s["role"] == role), None)

    def build(txt):
        v = value_fn(txt)
        return [_imm_recipe(f"{f.id}:{label}", f"{f.title}: {role} {site['imm']:#x} -> {v:#x}", site, v, **base)]
    return build, site


def _const_recipe(rid, desc, va, old_bits, new_bits, **kw):
    return Recipe(rid, desc, va, struct.pack("<I", old_bits), struct.pack("<I", new_bits), **kw)


def _float_row(f, base, current_val, units, proposed_val, include, kind, label, note=""):
    """Row that rewrites a float constant in data (const) or a float immediate (sites)."""
    const = f.data.get("const")
    site = f.data.get("sites", [None])[0] if f.data.get("sites") else None
    fmt = (lambda v: f"{v:.9g}" if getattr(f,"category",None)=="projection_ratio_flow" else f"{v:.5g}")

    def build(txt):
        v = float(txt)
        nb = f2b(v)
        if const:
            return [_const_recipe(f"{f.id}:{kind}", f"{f.title}: {fmt(current_val)} -> {fmt(v)}", const["va"], const["bits"], nb,
                                  rationale=("SHARED constant - every referencing site changes" if f.data.get("shared") else ""), **base)]
        return [_imm_recipe(f"{f.id}:{kind}", f"{f.title}: {fmt(current_val)} -> {fmt(v)}", site, nb, **base)]
    return PlanRow(f"{f.id}:{kind}", kind, label, fmt(current_val) + (" deg" if units == "deg" else " rad" if units == "rad" else ""),
                   fmt(proposed_val), include, f.confidence, None,
                   note + ("; SHARED constant" if f.data.get("shared") else ""), f.va, build, True, f.id)


def _hor_plus(v, units, old_a, new_a):
    r = math.radians(v) if units == "deg" else v
    n = 2 * math.atan(math.tan(r / 2) * new_a / old_a)
    return math.degrees(n) if units == "deg" else n


def auto_source_mode(findings, target: Optional[tuple]) -> Optional[str]:
    """Best *existing* mode branch to modify, never the desired output mode itself.

    This is a heuristic: real branches can be controlled by region, dashboard
    settings or title-specific logic. We never claim that the chosen branch ran.
    """
    modes = set()
    sizes_by_mode = {}
    for finding in findings:
        data = finding.data or {}
        if data.get("branch_group") is not None and data.get("mode_key"):
            key = data["mode_key"]
            modes.add(key)
            if "width" in data and "height" in data:
                sizes_by_mode.setdefault(key, set()).add((data["width"], data["height"]))
        if finding.category == "resolution_table":
            for entry in data.get("entries", ()):
                key = branch_mode(entry["w"], entry["h"])
                modes.add(key)
                sizes_by_mode.setdefault(key, set()).add((entry["w"], entry["h"]))
    if target == (720, 480):
        preference = ("sd_wide", "480p", "sd4x3", "pal")
    elif target == (1920, 1080):
        preference = ("1080i", "720p", "480p", "sd4x3")
    else:
        preference = ("720p", "480p", "sd4x3", "sd_wide", "pal")
    # An existing 720p branch may *already* contain 1280x720 while the game
    # still selects its SD path. Don't make its no-op rows hide the SD/480p
    # candidate that actually needs modification. Prefer real, different sizes.
    if target:
        for key in preference:
            if key in modes and sizes_by_mode.get(key) and any(size != target for size in sizes_by_mode[key]):
                return key
    return next((key for key in preference if key in modes), None)


def build_plan(res, opts: PlanOptions) -> list[PlanRow]:
    findings = res.findings
    ws_paths = [f for f in findings if f.category == "widescreen_path"]
    inset_ids={f.data.get("finding_id") for f in findings if f.category=="screen_framing"}
    verified_ratio=any(f.category=="projection_ratio_flow" and f.data.get("candidate_eligible") for f in findings)
    from .screen_space import automatic_ratio_blocker
    ratio_blocker=automatic_ratio_blocker(findings,opts.backbuffer,opts.viewport) if opts.projection_evidence_only else ""
    base0 = base_resolution(findings)
    bb = opts.backbuffer
    vp = opts.viewport or bb
    inner = opts.internal or bb
    rows: list[PlanRow] = []
    chosen_source = auto_source_mode(findings, bb) if opts.scenario == "auto" else opts.scenario

    for f in findings:
        base = dict(category=f.category, confidence=f.confidence, fp=f.fp_exact)
        cat = f.category
        sites = {s["role"]: s for s in f.data.get("sites", [])}
        # ---- present parameters / viewport / loose pairs
        if cat in ("resolution_setup", "viewport_setup", "resolution_pair") and "width" in sites and "height" in sites:
            linked = bool(f.data.get("linked"))
            guard = f.data.get("guard")
            branched = f.data.get("branch_group") is not None
            mk = f.data.get("mode_key")
            scen_ok = opts.scenario == "any" or not branched or (chosen_source is not None and mk == chosen_source)
            tgt = vp if cat == "viewport_setup" else bb
            kind = {"resolution_setup": "backbuffer", "viewport_setup": "viewport", "resolution_pair": "size-pair"}[cat]
            cur = f"{f.data['width']}x{f.data['height']}"
            if linked:
                lab = f"{'Back buffer (present parameters)' if cat == 'resolution_setup' else 'Viewport'} via {f.data['linked']} @0x{f.va:X}"
            else:
                lab = f"{'Back buffer-like struct' if cat == 'resolution_setup' else 'Width/height pair'} @0x{f.va:X} ({f.confidence})"
            if branched:
                lab += f" [{MODE_LABELS.get(mk, mk)} branch" + (f"; only when {guard['text']}" if guard else "") + "]"
            note = ("linked to a D3D call: changed all-or-nothing with the other display-mode rows" if linked and not branched else "")
            if branched:
                note = ("mode-specific: this size is used only when the console's video setup selects this branch (cable / region / dashboard). "
                        + ("All branches selected: verify each branch before applying. " if opts.scenario == "any" else
                           f"Auto-selected existing {chosen_source} source branch; verify at runtime. " if opts.scenario == "auto" and mk == chosen_source else ""))
            if f.data.get("video_aware") and not branched:
                note += "reads video settings: the size can vary with cable/region"
            rows.append(PlanRow(f"{f.id}:size", kind, lab, cur, f"{tgt[0]}x{tgt[1]}" if tgt else cur,
                                bool(tgt) and _ok(f, opts) and scen_ok and not (opts.projection_evidence_only and f.id in inset_ids), f.confidence,
                                "display-mode" if (linked and not branched) else f.id, note, f.va, _wh_builder(f, base), True, f.id))
        if cat == "resolution_setup" and f.data.get("fields") is not None:
            if "FullScreen_PresentationInterval" in sites:
                b, st = _field_builder(f, "FullScreen_PresentationInterval", "vsync", base, lambda t: 1 if t.strip().lower() in ("on", "1") else 0x80000000)
                rows.append(PlanRow(f"{f.id}:vsync", "vsync", f"V-sync (presentation interval) @0x{st['insn_va']:X}",
                                    "on(1)" if st["imm"] == 1 else f"{st['imm']:#x}", "on" if opts.vsync != "off" else "off",
                                    opts.vsync is not None and _ok(f, opts), f.confidence, None, "", st["insn_va"], b, True, f.id))
            if "BackBufferCount" in sites:
                b, st = _field_builder(f, "BackBufferCount", "buffers", base, lambda t: int(t))
                rows.append(PlanRow(f"{f.id}:buffers", "buffers", f"Back-buffer count @0x{st['insn_va']:X}", str(st["imm"]),
                                    str(opts.buffers if opts.buffers is not None else st["imm"]), opts.buffers is not None and _ok(f, opts),
                                    f.confidence, None, "more buffers = more RAM", st["insn_va"], b, True, f.id))
            if "MultiSampleType" in sites:
                cur = sites["MultiSampleType"]["imm"]
                names = {v: k for k, v in MSAA_CODES.items()}
                b, st = _field_builder(f, "MultiSampleType", "msaa", base,
                                       lambda t: MSAA_CODES[t.strip().lower()] if t.strip().lower() in MSAA_CODES else int(t, 0))
                rows.append(PlanRow(f"{f.id}:msaa", "msaa", f"Multisample type @0x{st['insn_va']:X}", names.get(cur, f"{cur:#x}"),
                                    opts.msaa or names.get(cur, f"{cur:#x}"), opts.msaa is not None and _ok(f, opts), f.confidence, None,
                                    "MSAA multiplies back-buffer + depth memory", st["insn_va"], b, True, f.id))
            if "Flags" in sites:
                cur = sites["Flags"]["imm"]
                b, st = _field_builder(f, "Flags", "wsflag", base, lambda t: int(t, 0))
                rows.append(PlanRow(f"{f.id}:wsflag", "flags", f"Present flags @0x{st['insn_va']:X} (0x10=WIDESCREEN, 0x20=INTERLACED, 0x40=PROGRESSIVE: verify)",
                                    f"{cur:#x}", f"{(cur | 0x10):#x}" if opts.wsflag else f"{cur:#x}", opts.wsflag and not (cur & 0x10) and _ok(f, opts),
                                    f.confidence, None, "does not fix projection/aspect by itself", st["insn_va"], b, True, f.id))
        # ---- render targets
        elif cat == "render_target" and "width" in sites and not f.data.get("square"):
            w, h = f.data["width"], f.data["height"]
            kind, prop = "rt-fixed", (w, h)
            if base0 and inner:
                w0, h0 = base0
                if (w, h) == (w0, h0):
                    kind, prop = "rt-full", inner
                else:
                    for fr in (0.5, 0.25, 0.125, 2.0):
                        if abs(w - w0 * fr) <= 1 and abs(h - h0 * fr) <= 1:
                            kind, prop = "rt-frac", (max(1, round(inner[0] * fr)), max(1, round(inner[1] * fr)))
                            break
            lab = {"rt-full": "screen-sized render target", "rt-frac": "fractional render target", "rt-fixed": "fixed-size surface/texture"}[kind]
            rows.append(PlanRow(f"{f.id}:size", kind, f"{lab} via {f.data['callee']} @0x{f.va:X}", f"{w}x{h}", f"{prop[0]}x{prop[1]}",
                                opts.scale_render_targets and bool(inner) and kind != "rt-fixed" and bool(sites), f.confidence, None,
                                "power-of-two non-screen sizes (shadow maps etc.) are left alone" if kind == "rt-fixed" else "",
                                f.va, _wh_builder(f, base), True, f.id))
        # ---- screen-space float constants
        elif cat == "screen_constant" and base0 and inner and f.data.get("const"):
            w0, h0 = base0
            match = None
            for e in f.data["screen"]:
                if (e["axis"] == "x" and e["dim"] == w0) or (e["axis"] == "y" and e["dim"] == h0):
                    match = e
                    break
            if match:
                old = f.data["value"]
                nd = inner[0] if match["axis"] == "x" else inner[1]
                od = w0 if match["axis"] == "x" else h0
                new = old * (nd / od) if match["power"] > 0 else old * (od / nd)
                rows.append(_float_row(f, base, old, None, new, opts.scale_screen_floats and not opts.projection_evidence_only and (opts.include_speculative or len(f.data["xrefs"]) <= 6),
                                       "screenfloat", f"Screen-space constant ({match['axis']}-axis, {match['frac']:g}x{'/' if match['power'] < 0 else ''}{match['dim']}) @0x{f.va:X}",
                                       "speculative: also used for non-screen maths in some games"))
        # ---- FOV / aspect / near / far
        elif cat == "projection_ratio_flow" and f.data.get("const"):
            v=f.data["value"]
            new=(1/opts.aspect_to if f.data["representation"]=="inverse_aspect" else opts.aspect_to) if opts.aspect_to else v
            rows.append(_float_row(f,base,v,None,new,bool(opts.aspect_to) and f.data.get("candidate_eligible") and not ws_paths and not ratio_blocker and abs(new-v)>1e-5,"aspect",f"Linked horizontal projection ratio @0x{f.va:X}",ratio_blocker or "Preserve vertical projection scale; verify camera modes and culling in game"))
        elif cat == "fov_constant" and (f.data.get("const") or f.data.get("sites")):
            v, u = f.data.get("value"), f.data.get("units", "rad")
            if v is None:
                v = b2f(f.data["sites"][0]["imm"])
            new, inc = v, False
            if opts.fov_horplus and not (opts.projection_evidence_only or verified_ratio):
                new, inc = _hor_plus(v, u, *opts.fov_horplus), True
            elif opts.fov_scale and not opts.projection_evidence_only:
                new, inc = v * opts.fov_scale, True
            rows.append(_float_row(f, base, v, u, new, inc and (f.confidence != "speculative" or opts.include_speculative or bool(f.data.get("matrix"))),
                                   "fov", f"FOV constant @0x{f.va:X}", "Advanced experiment: confirm FOV orientation; combining aspect and FOV can double-correct" if opts.aspect_to else ""))
        elif cat == "aspect_constant" and (f.data.get("const") or f.data.get("sites")):
            v = f.data.get("value") if f.data.get("value") is not None else b2f(f.data["sites"][0]["imm"])
            is43 = abs(v - 4 / 3) < 0.02 or abs(v - 0.75) < 0.01
            new = (opts.aspect_to if abs(v - 4 / 3) < 0.02 else 1 / opts.aspect_to) if (opts.aspect_to and is43) else v
            ws_note = ("game has its own 4:3/16:9 switching (see 'widescreen_path'): rewriting this forces 16:9 for every dashboard/cable setting "
                       "and may double-correct anamorphic output" if ws_paths else "")
            rows.append(_float_row(f, base, v, None, new, bool(opts.aspect_to) and is43 and not (opts.projection_evidence_only or verified_ratio), "aspect", f"Aspect-ratio constant @0x{f.va:X}", ws_note))
        elif cat in ("near_plane", "far_plane") and (f.data.get("const") or f.data.get("sites")):
            sc = opts.near_scale if cat == "near_plane" else opts.far_scale
            v = f.data.get("value")
            rows.append(_float_row(f, base, v, None, v * sc if sc else v, bool(sc) and (f.confidence != "speculative" or opts.include_speculative),
                                   "near" if cat == "near_plane" else "far",
                                   ("Near plane" if cat == "near_plane" else "Far plane / draw distance") + f" @0x{f.va:X}"))
        elif cat == "resolution_table":
            for k, e in enumerate(f.data["entries"]):
                mkey = branch_mode(e["w"], e["h"])
                tgt = bb
                # A size alone cannot identify a cable/region/refresh selector.
                # Keep table rows available for deliberate expert selection.
                inc = False
                def mk_build(e=e, f=f):
                    def build(txt):
                        nw, nh = _dims(txt)
                        return [_const_recipe(f"{f.id}:t{e['va']:x}w", f"{f.title}: entry {e['w']}x{e['h']} width -> {nw}", e["va"], e["w"], nw,
                                              category="resolution_table", confidence=f.confidence, fp=None),
                                _const_recipe(f"{f.id}:t{e['va']:x}h", f"{f.title}: entry {e['w']}x{e['h']} height -> {nh}", e["va"] + 4, e["h"], nh,
                                              category="resolution_table", confidence=f.confidence, fp=None)]
                    return build
                rows.append(PlanRow(f"{f.id}:t{e['va']:x}", "mode-table", f"Mode table entry #{k} @0x{e['va']:X} ({MODE_LABELS.get(mkey, mkey)} slot)",
                                    f"{e['w']}x{e['h']}", f"{tgt[0]}x{tgt[1]}" if tgt else f"{e['w']}x{e['h']}", inc, f.confidence, None,
                                    "original-game mode slot; auto selection is heuristic and not proof of execution", e["va"], mk_build(), True, f.id))
        elif cat == "projection_call":
            for s in f.data.get("sites", []):
                role = s["role"]
                v = b2f(s["imm"])
                new, inc = v, False
                if role == "fov" and (opts.fov_horplus or opts.fov_scale) and not (opts.projection_evidence_only or verified_ratio):
                    new, inc = (_hor_plus(v, "rad", *opts.fov_horplus) if opts.fov_horplus else v * opts.fov_scale), True
                elif role == "aspect" and opts.aspect_to and abs(v - 4 / 3) < 0.02 and not (opts.projection_evidence_only or verified_ratio):
                    new, inc = opts.aspect_to, True
                elif role == "far" and opts.far_scale:
                    new, inc = v * opts.far_scale, True
                elif role == "near" and opts.near_scale:
                    new, inc = v * opts.near_scale, True
                sub = type("F", (), {})()
                sub.id, sub.title, sub.va, sub.confidence, sub.data = f"{f.id}", f"Projection call arg {role} @0x{s['insn_va']:X}", s["insn_va"], f.confidence, {"sites": [s]}
                rows.append(_float_row(sub, base, v, "rad" if role == "fov" else None, new,
                                       inc and (f.confidence != "speculative" or opts.include_speculative), role + "-arg", sub.title,
                                       "pushed as a float immediate"))
                rows[-1].id = f"{f.id}:{role}"
    return rows


def plan_recipes(rows: list[PlanRow]) -> list[Recipe]:
    recs, seen = [], {}
    for r in rows:
        for rc in r.recipes():
            key = (rc.va, rc.new)
            if key in seen:                     # two findings describe the same bytes (e.g. float immediate + projection arg)
                continue
            seen[key] = rc.id
            recs.append(rc)
    groups: dict = {}
    kept = {rc.id for rc in recs}
    for r in rows:
        if r.include and r.group:
            for rc in r.recipes():
                if rc.id in kept:
                    groups.setdefault(r.group, []).append(rc.id)
    for rc in recs:
        for g, ids in groups.items():
            if rc.id in ids:
                rc.group = g
                rc.depends_on = [i for i in ids if i != rc.id]
    return recs


def plan_problems(rows: list[PlanRow]) -> list[str]:
    out = []
    by_group: dict = {}
    for r in rows:
        if r.group:
            by_group.setdefault(r.group, []).append(r)
    for g, rs in by_group.items():
        inc = [r for r in rs if r.include]
        if inc and len(inc) != len(rs):
            out.append(f"group '{g}': {len(rs) - len(inc)} of {len(rs)} linked rows are unchecked - they must change together")
    for r in rows:
        if r.include:
            try:
                r.build(r.proposed)
            except (ValueError, KeyError) as e:
                out.append(f"{r.label}: bad value {r.proposed!r} ({e})")
    return out


def ram_for_plan(res, rows, opts, image_size=0):
    """Theoretical RAM use of the original vs planned configuration (see budget.py for assumptions)."""
    from . import budget as B
    from . import textures as T
    setups = [f for f in res.findings if f.category == "resolution_setup"]
    f0 = next((f for f in setups if f.data.get("linked")), setups[0] if setups else None)
    fields = f0.data.get("fields", {}) if f0 else {}
    base0 = base_resolution(res.findings) or (640, 480)
    assumed = base_resolution(res.findings) is None
    bpp = 2 if fields.get("BackBufferFormat") in (0x05, 0x11) else 4
    depth_bpp = 2 if fields.get("AutoDepthStencilFormat") in (0x2C, 0x2D, 0x30, 0x31) else 4
    buf0 = max(1, fields.get("BackBufferCount", 1))
    ms0 = B.msaa_samples(fields.get("MultiSampleType", 0x11))
    # planned values from *included rows* (so per-row edits are reflected)
    dims, buf, ms = base0, buf0, ms0
    seen_bb = False
    rt_orig, rt_new = [], []
    for r in rows:
        if r.kind == "backbuffer" and r.include:
            try:
                d_ = _dims(r.proposed)
                if d_[0] * d_[1] >= dims[0] * dims[1] or not seen_bb:
                    dims = d_
                seen_bb = True
            except ValueError:
                pass
        elif r.kind == "buffers" and r.include:
            try:
                buf = max(1, int(r.proposed))
            except ValueError:
                pass
        elif r.kind == "msaa" and r.include:
            ms = B.msaa_samples(MSAA_CODES.get(r.proposed.strip().lower(), 0x11))
        elif r.kind.startswith("rt-"):
            f = next((x for x in res.findings if x.id == r.finding_id), None)
            cb = T.BPP.get(f.data.get("format"), 4) if f and isinstance(f.data.get("format"), int) else 4
            ow, oh = _dims(r.current)
            nw, nh = (_dims(r.proposed) if r.include else (ow, oh))
            rt_orig.append((ow, oh, cb, 0)); rt_new.append((nw, nh, cb, 0))
    if opts.msaa and not any(r.kind == "msaa" and r.include for r in rows):
        ms = B.msaa_samples(MSAA_CODES.get(opts.msaa, 0x11))
    if opts.buffers and not any(r.kind == "buffers" and r.include for r in rows):
        buf = opts.buffers
    original = dict(width=base0[0], height=base0[1], color_bpp=bpp, back_buffers=buf0, depth_bpp=depth_bpp, msaa=ms0, targets=rt_orig)
    new = dict(width=dims[0], height=dims[1], color_bpp=bpp, back_buffers=buf, depth_bpp=depth_bpp, msaa=ms, targets=rt_new)
    m = B.model(new, original, image_size)
    m["assumed_base"] = assumed
    m["config"] = {"original": original, "new": new}
    return m
