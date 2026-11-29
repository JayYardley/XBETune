"""Plain-English verdicts from findings (dicts or Finding objects) - shared by CLI, bulk table and GUI."""
from __future__ import annotations
from dataclasses import asdict, is_dataclass

LEVEL = {"speculative": 0, "probable": 1, "confirmed": 2}


def _d(f):
    return asdict(f) if is_dataclass(f) else f


def verdict(findings) -> dict:
    fs = [_d(f) for f in findings]
    by = lambda *cats: [f for f in fs if f["category"] in cats]
    lines, res, level = [], None, "none"
    kind = "game"
    ln = [f for f in fs if f["category"] == "launcher"]
    nd = [f for f in fs if f["category"] == "no_d3d"]
    if ln:
        kind = "launcher"
        t = ln[0]["data"]["targets"]
        lines.append("This XBE does not render (no Direct3D library linked): it is a LAUNCHER" + (f" for {', '.join(t)}" if t else "")
                     + ". Patch the XBE(s) it starts - scan the whole game folder.")
    elif nd:
        kind = "no_d3d"
        lines.append("No Direct3D library is linked: this XBE does not set up video itself (tool/dash/launcher, or video code lives in another XBE).")
    pp = [f for f in by("resolution_setup") if f["data"].get("linked")]
    vp = [f for f in by("viewport_setup")]
    unl = [f for f in by("resolution_setup") if not f["data"].get("linked")]
    pairs = by("resolution_pair")
    if pp:
        f = pp[0]; res = (f["data"]["width"], f["data"]["height"]); level = "good"
        lines.append(f"Display mode: {res[0]}x{res[1]} - confirmed as the structure passed to {f['data']['linked']} (0x{f['va']:X})")
        if vp:
            lines.append(f"Viewport: {len(vp)} viewport setup(s) tied to D3DDevice_SetViewport - will be patched together with the display mode")
    elif unl:
        f = unl[0]; res = (f["data"]["width"], f["data"]["height"])
        lvl = f["confidence"]; level = "good" if LEVEL[lvl] >= 1 else "weak"
        lines.append(f"Display mode: {res[0]}x{res[1]} found at 0x{f['va']:X} ({lvl}; fields match a present-parameters struct "
                     f"but it is not tied to a D3D call - check in Ghidra)")
    elif pairs:
        f = pairs[0]; res = (f["data"]["width"], f["data"]["height"]); level = "weak"
        lines.append(f"Possible resolution {res[0]}x{res[1]} near 0x{f['va']:X} (weak: two nearby immediates only)")
    else:
        lines.append("No resolution setup recognised automatically (the game may compute it or use code this tool can't recognise yet).")
    md = by("mode_dependent_resolution")
    if md:
        br = md[0]["data"]["branches"]
        lines.append(f"Mode-dependent: this game picks its size per video mode ({', '.join(sorted({str(b['w']) + 'x' + str(b['h']) for b in br}))}) "
                     "from cable / region / dashboard settings. XBETune distinguishes your desired output from "
                     "the existing source-code branch; automatic branch selection is only a heuristic.")
    tb = by("resolution_table")
    if tb:
        lines.append(f"Resolution table in data ({len(tb[0]['data']['entries'])} modes) - patch the slot your video setup uses")
    if by("widescreen_path"):
        lines.append("Widescreen: the game already switches 4:3/16:9 itself (anamorphic - usually 720x480 stretched by the display); prefer the dashboard setting over rewriting aspect constants")
    if any(f["data"].get("video_aware") for f in pp + unl + vp):
        lines.append("Resolution code sits next to video-setting queries (EEPROM/AV pack): behaviour differs between VGA / component / composite and regions")
    n_sites = sum(len(f["data"].get("sites", [])) for f in pp + vp + unl)
    if level == "good":
        lines.append(f"720p/custom-resolution patch: AVAILABLE ({n_sites} patch sites)")
    elif level == "weak":
        lines.append("Resolution patch: possible but low confidence (use --include-speculative / review manually)")
    else:
        lines.append("Resolution patch: not available")
    asp = by("aspect_constant")
    if asp:
        shared = any(f["data"].get("shared") for f in asp)
        lines.append(f"Aspect: {len(asp)} 4:3/16:9 float constant(s) referenced by code" + (" (shared - patch affects every user)" if shared else ""))
    if any("FullScreen_PresentationInterval" in f["data"].get("fields", {}) for f in pp + unl):
        lines.append("V-sync (presentation interval) is patchable")
    if any("BackBufferCount" in f["data"].get("fields", {}) for f in pp + unl):
        lines.append("Back-buffer count is patchable (check RAM budget)")
    pm = by("projection_matrix")
    if pm:
        f = pm[0]
        fov = [x for x in by("fov_constant") if x["data"].get("matrix")]
        far = by("far_plane"); near = by("near_plane")
        bits = [f"projection matrix built at 0x{f['va']:X}" + (" (confirmed via SetTransform)" if f["data"].get("linked") else f" ({f['confidence']})")]
        if fov:
            v = fov[0]["data"]["value"]; bits.append(f"FOV {v:.4g} {fov[0]['data']['units']}")
        if near:
            bits.append(f"near {near[0]['data']['value']:g}")
        if far:
            bits.append(f"far {far[0]['data']['value']:g}")
        lines.append("Projection: " + ", ".join(bits))
    elif by("projection_call"):
        lines.append(f"Projection: {len(by('projection_call'))} call(s) pass fov/aspect/near/far as float arguments (patchable)")
    else:
        lines.append("Projection: no perspective-matrix construction found (matrix may come from a library, be SSE-built, or use another layout)")
    rts = by("render_target")
    if rts:
        lines.append(f"{len(rts)} render-target/surface creation(s) with known size (screen-sized ones can be scaled with the display mode)")
    sc = by("screen_constant")
    if sc:
        lines.append(f"{len(sc)} screen-space float constant(s) (640.0, 1/480 ...) - optional, speculative")
    syms = by("d3d_symbol")
    if syms:
        lines.append(f"{len(syms)} D3D/XAPI function(s) identified by signature database")
    tex = by("texture")
    if tex:
        lines.append(f"{len(tex)} texture header(s) found")
    return {"lines": lines, "res": res, "level": level, "patchable": level == "good", "n_sites": n_sites, "kind": kind}
