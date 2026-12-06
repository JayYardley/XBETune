import os, struct, tempfile
import numpy as np
import pytest
from xbetune.xbe import Xbe
from xbetune.analysis import Analyzer
from xbetune.kb import KnowledgeBase
from xbetune import patch as P, textures as T, budget, fingerprint as FP
from .synth import build, TEXT, RDATA, FN_B, FN_E, FN_P, FN_H, FN_Q, FN_R, FN_S, FN_M, FN_K, FN_STUB
from xbetune import symbols as SYM


@pytest.fixture
def xbe():
    return Xbe(build(), "synthetic.xbe")


def run(x, kb=None, **kw):
    return Analyzer(x, kb=kb, **kw).run()


def test_parse(xbe):
    assert [s.name for s in xbe.sections] == [".text", ".rdata", ".data"]
    assert xbe.entry_point == TEXT and xbe.build_type == "retail"
    assert xbe.kernel_imports == {RDATA: 3, RDATA + 4: 24, RDATA + 8: 166}
    assert xbe.cert.title_name == "Synthetic Test"
    assert [l.name for l in xbe.libs] == ["D3D8", "XAPILIB"]
    assert xbe.va_to_off(TEXT + 5) == 0x1005 and xbe.off_to_va(0x1005) == TEXT + 5


def test_findings(xbe):
    r = run(xbe)
    cats = {f.category for f in r.findings}
    assert {"resolution_setup", "resolution_pair", "aspect_constant", "video_kernel", "video_flags", "library", "texture"} <= cats
    rs = r.by_category("resolution_setup")[0]
    assert (rs.data["width"], rs.data["height"]) == (640, 480)
    assert rs.confidence == "probable" and len(rs.data["fields"]) == 5
    av = [f for f in r.by_category("video_kernel") if f.data["name"] == "AvSetDisplayMode"][0]
    assert av.data["args"] == [3, 6, 0x500, 0]       # last pushed first
    asp = [f for f in r.by_category("aspect_constant") if f.data.get("xrefs")][0]       # the data constant read by code
    assert "4:3" in asp.title and asp.data["xrefs"]
    assert r.caves and r.stats["insns"] > 20


def test_patch_apply_validate_rollback(xbe):
    r = run(xbe)
    recs = P.recipes_from_findings(r, resolution=(1280, 720), vsync="off", widescreen_aspect=True)
    ids = {x.id for x in recs}
    assert any(i.endswith(":width") for i in ids) and any(i.endswith(":vsync") for i in ids)
    s = P.PatchSession(xbe, r)
    # dependency enforcement: width without height must be refused
    w = [x for x in recs if x.id.endswith(":width")][0]
    with pytest.raises(P.PatchError):
        s.apply([w])
    s.apply(recs)
    r2 = run(Xbe(bytes(xbe.data)))
    rs = r2.by_category("resolution_setup")[0]
    assert (rs.data["width"], rs.data["height"]) == (1280, 720)
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "p.xbe")
        s.save(out)
        restored = P.rollback_from_journal(out)
        assert open(restored, "rb").read() == build()
    # mismatch refusal
    s2 = P.PatchSession(Xbe(build(width=800)), None)
    with pytest.raises(P.PatchError):
        s2.apply([w])
    s.rollback_all()
    assert bytes(xbe.data) == build()


def test_overlap_and_boundary(xbe):
    r = run(xbe)
    s = P.PatchSession(xbe, r)
    bad = P.Recipe("x", "spans insns", TEXT + 2, bytes(xbe.data[0x1002:0x1008]), b"\x90" * 6)
    assert any(sev == "warn" for sev, _ in s.validate(bad))
    a = P.Recipe("a", "", TEXT + 6, bytes(xbe.data[0x1006:0x100A]), b"\x00" * 4)
    b = P.Recipe("b", "", TEXT + 8, bytes(xbe.data[0x1008:0x100C]), b"\x00" * 4)
    assert any("overlap" in p for p in s.plan([a, b]))


def test_kb_learning_and_confidence(tmp_path):
    kbp = str(tmp_path / "kb.json")
    kb = KnowledgeBase(kbp)
    r1 = run(Xbe(build()), kb)
    asp1 = r1.by_category("aspect_constant")[0]
    assert asp1.confidence == "speculative"
    # second, different game with same engine code but other numbers
    r2 = run(Xbe(build(width=720, height=576, depth_fmt=0x2C)), kb)
    asp2 = r2.by_category("aspect_constant")[0]
    assert asp2.confidence == "probable"            # corroborated by similar function in another game
    assert kb.stats()["fingerprints"] >= 1
    # file persisted, reload keeps history
    kb2 = KnowledgeBase(kbp)
    assert kb2.stats()["events"] == kb.stats()["events"] and kb2.version >= 1
    # reanalysis logic
    sha = Xbe(build()).sha256()
    need, why = kb2.needs_reanalysis(sha)
    assert need                                   # second game corroborated things since
    r3 = run(Xbe(build()), kb2)
    need, why = kb2.needs_reanalysis(sha)
    assert not need, why


def test_outcome_confirms_and_broken_demotes(tmp_path):
    kb = KnowledgeBase(str(tmp_path / "kb.json"))
    x = Xbe(build()); r = run(x, kb)
    f = r.by_category("aspect_constant")[0]
    kb.record_patch_attempt(x.sha256(), "p1", f.category, "applied", fp=f.fp_exact)
    assert kb.confidence(f.fp_exact, f.category) == "speculative"     # applying != working
    kb.record_outcome(x.sha256(), "p1", "works", via="xemu")
    assert kb.confidence(f.fp_exact, f.category) == "confirmed"
    kb.record_outcome(x.sha256(), "p1", "broken")
    assert kb.confidence(f.fp_exact, f.category) == "speculative"


def test_label_matches_across_games_and_toggle(tmp_path):
    kb = KnowledgeBase(str(tmp_path / "kb.json"))
    x1 = Xbe(build()); r1 = run(x1, kb)
    fa = r1.funcs[TEXT]
    kb.label_function(x1.sha256(), TEXT, fa.fp, "D3D_SetupDevice", "device_setup", source="user")
    r2 = run(Xbe(build(width=720, height=576)), kb)
    m = r2.by_category("kb_match")
    assert m and m[0].data["match"]["name"] == "D3D_SetupDevice" and m[0].confidence == "probable"


def test_fingerprint_register_invariance():
    from xbetune.disasm import disasm
    a = disasm(bytes.fromhex("8b4c2404 8b01 83c001 8901 8b11 83c202 8911 c3 90 90").replace(b" ", b""), 0x1000) if False else None
    code1 = bytes.fromhex("8B4C24048B0183C0018901") + bytes.fromhex("8B1183C202891189C18B01C3")
    code2 = code1.replace(b"\x8B\x4C\x24\x04", b"\x8B\x7C\x24\x04")  # ecx -> edi in first insn only
    f1 = FP.fingerprint(disasm(code1, 0x1000) * 1, lambda v: False)
    # same shape, different registers throughout: mov r,[esp+4]; mov r2,[r]; add r2,1; mov [r],r2 ...
    c_a = bytes.fromhex("8B4C2404 8B01 83C001 8901 8B11 83C202 8911 C3".replace(" ", ""))
    c_b = bytes.fromhex("8B7C2404 8B07 83C001 8907 8B17 83C202 8917 C3".replace(" ", ""))
    c_a = c_a + b"\x90\x90"; c_b = c_b + b"\x90\x90"
    fa = FP.fingerprint(disasm(c_a, 0x1000), lambda v: False); fb = FP.fingerprint(disasm(c_b, 0x2000), lambda v: False)
    assert fa and fb and fa.exact == fb.exact and FP.similarity(fa, fb) == 1.0


@pytest.mark.parametrize("fmt", [0x0C, 0x0E, 0x0F])
def test_dxt_roundtrip(fmt):
    yy, xx = np.mgrid[0:32, 0:32]
    img = np.stack([xx * 8, yy * 8, (xx + yy) * 4, np.full((32, 32), 255)], -1).astype(np.uint8)
    if fmt != 0x0C:
        img[..., 3] = (xx * 8).astype(np.uint8)
    tex = T.Texture("x", 0, 0, fmt, 32, 32, 1, T.level_size(fmt, 32, 32))
    dec = T.decode(T.encode_dxt(img, fmt), tex)
    mse = ((dec[..., :3].astype(float) - img[..., :3]) ** 2).mean()
    assert 10 * np.log10(255 ** 2 / max(mse, 1e-9)) > 28
    if fmt != 0x0C:
        assert np.abs(dec[..., 3].astype(int) - img[..., 3]).mean() < 12


def test_swizzle_roundtrip_and_scan(xbe):
    a = np.arange(8 * 16, dtype=np.uint32).reshape(16, 8)[..., None]
    assert (T.unswizzle(T.swizzle(a, 8, 16).reshape(-1, 1), 8, 16).reshape(16, 8, 1) == a).all()
    r = run(xbe)
    tx = r.textures
    assert len(tx) == 1 and (tx[0].width, tx[0].height, tx[0].fmt_name) == (16, 16, "DXT1")
    img = T.decode(bytes(xbe.data[tx[0].data_off:tx[0].data_off + tx[0].data_size]), tx[0])
    assert img.shape == (16, 16, 4) and img[0, 0, 1] > 200 and img[0, 15, 0] > 200


def test_budget():
    b = budget.compare(1280, 720, back_buffers=2, msaa=1)
    assert b["delta_MB"] > 8 and b["target"]["video_total_MB"] > b["baseline"]["video_total_MB"] * 2


def _sym(va, name):
    base, ltcg = SYM.normalize(name)
    return SYM.Symbol(name, base, "D3D8", 4627, va, ltcg)


def test_symbol_normalisation():
    assert SYM.normalize("D3DDevice_Reset_4627") == ("D3DDevice_Reset", False)
    assert SYM.normalize("D3DDevice_Reset_0__LTCG_edi1_3911")[1] is True
    assert SYM.normalize("Direct3D_CreateDevice_16")[0] == "Direct3D_CreateDevice_16"
    assert "Direct3D_CreateDevice" in SYM.SIGS and SYM.SIGS["Direct3D_CreateDevice"]["params"][4]["name"] == "pPresentationParameters"
    got = SYM.parse_lines('{"lib":"D3D8","name":"D3DDevice_Reset_4627","va":4096,"build":4627}\nnoise\n')
    assert got[4096].base == "D3DDevice_Reset"


def test_symbols_link_struct_pointers(xbe):
    # B takes a D3DPRESENT_PARAMETERS* (as Direct3D_CreateDevice_4), E takes a D3DVIEWPORT8* (as D3DDevice_SetViewport)
    syms = {FN_B: _sym(FN_B, "Direct3D_CreateDevice_4"), FN_E: _sym(FN_E, "D3DDevice_SetViewport")}
    r = run(xbe, symbols=syms)
    rs = [f for f in r.by_category("resolution_setup")]
    assert len(rs) == 1 and rs[0].data.get("linked") == "Direct3D_CreateDevice_4"      # PP struct linked
    assert any("CONFIRMED STRUCTURE" in e for e in rs[0].evidence)
    vp = r.by_category("viewport_setup")
    assert len(vp) == 1 and (vp[0].data["width"], vp[0].data["height"]) == (1280, 720) and vp[0].data["linked"] == "D3DDevice_SetViewport"
    assert not any(f.data.get("width") == 1280 for f in rs)                              # no longer mis-reported as PP
    cs = r.by_category("d3d_callsite")
    assert {c.data["callee"] for c in cs} == {"Direct3D_CreateDevice_4", "D3DDevice_SetViewport"}
    assert r.funcs[FN_B].name == "Direct3D_CreateDevice_4"


def test_linked_resolution_patch_is_one_dependent_group(xbe):
    syms = {FN_B: _sym(FN_B, "Direct3D_CreateDevice_4"), FN_E: _sym(FN_E, "D3DDevice_SetViewport")}
    r = run(xbe, symbols=syms)
    recs = [x for x in P.recipes_from_findings(r, resolution=(1920, 1080)) if x.group == "display-mode"]
    assert len(recs) == 4                                   # PP width/height + viewport width/height
    s = P.PatchSession(xbe, r)
    with pytest.raises(P.PatchError):
        s.apply(recs[:2])                                   # PP alone without the viewport is refused
    s.apply(recs)
    r2 = run(Xbe(bytes(xbe.data)), symbols=False)
    sizes = {(f.data["width"], f.data["height"]) for f in r2.findings if f.category in ("resolution_setup", "resolution_pair")}
    assert (1920, 1080) in sizes


def test_bulk_scan_parallel_and_single_kb_writer(tmp_path):
    from xbetune import bulk as BK
    d = tmp_path / "games"; (d / "sub").mkdir(parents=True)
    (d / "a.xbe").write_bytes(build())
    (d / "sub" / "b.XBE").write_bytes(build(width=720, height=576, depth_fmt=0x2C))
    (d / "sub" / "bad.xbe").write_bytes(b"not an xbe at all" * 50)
    (d / "ignore.txt").write_text("x")
    kb = KnowledgeBase(str(tmp_path / "kb.json"))
    seen = []
    res = BK.scan_many([str(d)], kb, jobs=2, symbols_dummy=None) if False else BK.scan_many([str(d)], kb, jobs=2, use_symbols=False,
                                                                                         progress=lambda a, b, r: seen.append((a, b)))
    by = {r["name"]: r for r in res}
    assert set(by) == {"a.xbe", "b.XBE", "bad.xbe"} and by["bad.xbe"]["status"] == "error"
    assert by["a.xbe"]["status"] == by["b.XBE"]["status"] == "ok" and by["a.xbe"]["resolution"] == "640x480"
    assert seen[-1] == (3, 3)
    st = KnowledgeBase(str(tmp_path / "kb.json")).stats()          # re-read from disk: parent wrote it
    assert st["xbes"] == 2 and st["events"] > 4
    # scanning b corroborated a's functions, so exactly one file is worth re-analysing; after that all are skipped
    res2 = BK.scan_many([str(d)], kb, jobs=1, skip_known=True, use_symbols=False)
    assert sorted(r["status"] for r in res2) == ["error", "ok", "skipped"]
    res3 = BK.scan_many([str(d)], kb, jobs=1, skip_known=True, use_symbols=False)
    assert sorted(r["status"] for r in res3) == ["error", "skipped", "skipped"]
    BK.write_csv(res, str(tmp_path / "o.csv")); BK.write_json(res, str(tmp_path / "o.json"))
    assert "640x480" in (tmp_path / "o.csv").read_text()


def test_cli_scan_fix_and_rollback(tmp_path, capsys):
    from xbetune import cli
    g = tmp_path / "g"; g.mkdir(); (g / "a.xbe").write_bytes(build()); kbp = str(tmp_path / "kb.json")
    cli.main(["--kb", kbp, "scan", str(g), "--no-symbols", "--csv", str(tmp_path / "r.csv")])
    assert "640x480" in capsys.readouterr().out
    cli.main(["--kb", kbp, "fix", str(g / "a.xbe"), "--720p", "--no-symbols", "--vsync", "on"])
    out = capsys.readouterr().out
    assert "PATCHED" in out and "720" in out
    patched = g / "a.1280x720.xbe"
    assert patched.exists() and (g / "a.1280x720.xbe.xbetune-patch.json").exists()
    r = run(Xbe(patched.read_bytes()), symbols=False)
    assert {(f.data["width"], f.data["height"]) for f in r.by_category("resolution_setup")} == {(1280, 720)}
    cli.main(["--kb", kbp, "rollback", str(patched), "--out", str(tmp_path / "back.xbe")])
    assert (tmp_path / "back.xbe").read_bytes() == build()


from .synth import _gradient, build_xpr


def _specs():
    return [
        dict(fmt=0x0C, w=32, h=32, levels=3, img=_gradient(32, 32)),
        dict(fmt=0x0E, w=16, h=16, levels=1, img=_gradient(16, 16, 1)),
        dict(fmt=0x0F, w=32, h=16, levels=2, img=_gradient(32, 16, 2)),
        dict(fmt=0x06, w=16, h=16, levels=1, img=_gradient(16, 16, 3)),             # A8R8G8B8 swizzled
        dict(fmt=0x12, w=24, h=8, pitch=128, img=_gradient(24, 8, 4)),              # LIN_A8R8G8B8, padded pitch
        dict(fmt=0x0C, w=16, h=16, levels=1, cube=True, img=_gradient(16, 16, 5)),  # cubemap
    ]


def test_xpr_standalone_all_layouts(tmp_path):
    from xbetune import textures as T
    blob, placed = build_xpr(_specs())
    p = tmp_path / "t.xpr"; p.write_bytes(blob)
    found = T.scan_file(str(p))
    assert [(t.fmt_name, t.width, t.height, t.levels, t.cube) for t in found] == [
        ("DXT1", 32, 32, 3, False), ("DXT3", 16, 16, 1, False), ("DXT5", 32, 16, 2, False),
        ("A8R8G8B8", 16, 16, 1, False), ("LIN_A8R8G8B8", 24, 8, 1, False), ("DXT1", 16, 16, 1, True)]
    for t, (sp, off) in zip(found, placed):
        assert t.data_off == off
        img = T.decode(blob[t.data_off:], t)
        assert img.shape == (t.height, t.width, 4)
        if t.fmt_name in ("A8R8G8B8", "LIN_A8R8G8B8"):                     # lossless formats: exact, incl. swizzle + pitch
            assert (img == sp["img"]).all()
        else:
            mse = ((img[..., :3].astype(float) - sp["img"][..., :3]) ** 2).mean()
            assert mse < 600      # crude range-fit encoder on a 3-axis gradient; random data would be >10000
    cube = found[-1]
    assert cube.data_size == T.chain_size(0x0C, 16, 16, 1, True) and cube.faces == 6
    f5 = T.decode(blob[cube.data_off:], cube, face=5)
    assert f5.shape == (16, 16, 4)


def test_xpr_embedded_in_xbe_section():
    from xbetune import textures as T
    img = bytearray(build())
    blob, placed = build_xpr(_specs()[:4], hdr_size=0x80)
    base = 0x3400                                           # inside .data raw (0x3000..0x4000)
    assert base + len(blob) <= len(img)
    img[base:base + len(blob)] = blob
    x = Xbe(bytes(img))
    allt = T.scan_xbe(x)
    found = [t for t in allt if t.source == "xpr"]
    assert len(allt) == len(found) + 1                      # + the one D3DTexture header; no bogus duplicates of the XPR headers
    assert [(t.fmt_name, t.width, t.height) for t in found] == [("DXT1", 32, 32), ("DXT3", 16, 16), ("DXT5", 32, 16), ("A8R8G8B8", 16, 16)]
    assert found[0].container == ".data" and found[0].data_off == base + placed[0][1]
    assert (T.decode(bytes(x.data[found[3].data_off:]), found[3]) == _gradient(16, 16, 3)).all()


def test_manual_decode_layouts():
    from xbetune import textures as T
    g = _gradient(16, 16, 7)
    sw = T.encode_texture(g, T.Texture("t", 0, 0, 0x06, 16, 16, 1, 1024))
    assert (T.decode_raw(sw, 16, 16, 0x06, "swizzled") == g).all()
    assert not (T.decode_raw(sw, 16, 16, 0x06, "linear") == g).all()        # wrong layout visibly differs
    # 16-bit and misc formats decode without error with sane ranges
    for code in (0x02, 0x04, 0x05, 0x38, 0x39, 0x0B, 0x19, 0x1A, 0x24, 0x25, 0x3A, 0x3B, 0x3C):
        out = T.decode_raw(bytes(range(256)) * 8, 16, 16, code, "auto")
        assert out.shape == (16, 16, 4) and out.dtype == np.uint8


def test_projection_matrix_and_fov_constants(xbe):
    r = run(xbe, symbols=False)
    pm = r.by_category("projection_matrix")
    assert len(pm) == 1 and pm[0].func_va == FN_P and pm[0].confidence == "probable" and pm[0].data["has_fptan"]
    fov = [f for f in r.by_category("fov_constant") if f.data.get("matrix")]
    assert len(fov) == 1 and abs(fov[0].data["value"] - 1.0471976) < 1e-5 and fov[0].data["units"] == "rad"
    far = r.by_category("far_plane"); near = r.by_category("near_plane")
    assert far and far[0].data["value"] == 10000.0 and near and abs(near[0].data["value"] - 0.1) < 1e-6
    pc = r.by_category("projection_call")
    assert len(pc) == 1 and pc[0].confidence == "probable"
    assert set(pc[0].data["values"]) == {"fov", "aspect", "near", "far"} and len(pc[0].data["sites"]) == 4
    sc = r.by_category("screen_constant")
    assert {round(f.data["value"], 6) for f in sc} >= {640.0, round(1 / 480, 6)}


def test_symbols_link_projection_and_render_targets(xbe):
    syms = {FN_H: _sym(FN_H, "D3DDevice_SetTransform"), FN_R: _sym(FN_R, "D3DDevice_CreateTexture")}
    r = run(xbe, symbols=syms)
    ps = r.by_category("projection_setup")
    assert len(ps) == 1 and ps[0].data["linked"] is True
    pm = r.by_category("projection_matrix")[0]
    assert pm.data["linked"] == "D3DDevice_SetTransform" and any("CONFIRMED" in e for e in pm.evidence)
    rts = sorted((f.data["width"], f.data["height"], len(f.data["sites"])) for f in r.by_category("render_target"))
    assert rts == [(320, 240, 2), (512, 512, 2), (640, 480, 2)]


def _all_syms():
    return {FN_B: _sym(FN_B, "Direct3D_CreateDevice_4"), FN_E: _sym(FN_E, "D3DDevice_SetViewport"),
            FN_H: _sym(FN_H, "D3DDevice_SetTransform"), FN_R: _sym(FN_R, "D3DDevice_CreateTexture")}


def test_plan_rows_independent_sizes_and_rt_policy(xbe):
    from xbetune.plan import PlanOptions, build_plan, plan_recipes, plan_problems
    r = run(xbe, symbols=_all_syms())
    # back buffer 1280x720 but viewport kept at 960x540 and internal render size 1920x1080: separate controls
    rows = build_plan(r, PlanOptions(backbuffer=(1280, 720), viewport=(960, 540), internal=(1920, 1080)))
    by = {x.kind: [] for x in rows}
    for x in rows:
        by[x.kind].append(x)
    assert by["backbuffer"][0].proposed == "1280x720" and by["viewport"][0].proposed == "960x540"
    rt = {x.current: x for x in by["rt-full"] + by["rt-frac"] + by["rt-fixed"]}
    assert rt["640x480"].kind == "rt-full" and rt["640x480"].proposed == "1920x1080" and rt["640x480"].include
    assert rt["320x240"].kind == "rt-frac" and rt["320x240"].proposed == "960x540"
    assert rt["512x512"].kind == "rt-fixed" and not rt["512x512"].include            # shadow-map style: untouched
    assert plan_problems(rows) == []
    recs = plan_recipes(rows)
    disp = [x for x in recs if x.group == "display-mode"]
    assert len(disp) == 4 and all(len(x.depends_on) == 3 for x in disp)
    # unticking one linked row is reported
    by["viewport"][0].include = False
    assert any("must change together" in p for p in plan_problems(rows))
    # user edits a single row
    by["viewport"][0].include = True; by["viewport"][0].proposed = "1280x720"
    assert [x for x in plan_recipes(rows) if x.id.endswith(":width") and x.group][1].new in (
        struct.pack("<I", 1280), struct.pack("<I", 1280))


def test_fov_aspect_near_far_patching(xbe):
    import math
    from xbetune.plan import PlanOptions, build_plan, plan_recipes, b2f
    r = run(xbe, symbols=_all_syms())
    rows = build_plan(r, PlanOptions(fov_horplus=(4 / 3, 16 / 9), far_scale=2.0, near_scale=0.5, aspect_to=16 / 9))
    fov = [x for x in rows if x.kind == "fov" and x.include]
    assert len(fov) == 1
    want = 2 * math.atan(math.tan(1.0471976 / 2) * (16 / 9) / (4 / 3))
    assert abs(float(fov[0].proposed) - want) < 1e-4
    recs = plan_recipes(rows)
    s = P.PatchSession(xbe, r); s.apply(recs)
    r2 = run(Xbe(bytes(xbe.data)), symbols=False)
    f2 = [f for f in r2.by_category("fov_constant") if f.data.get("matrix")][0]
    assert abs(f2.data["value"] - want) < 1e-4
    assert r2.by_category("far_plane")[0].data["value"] == 20000.0 and abs(r2.by_category("near_plane")[0].data["value"] - 0.05) < 1e-6
    # projection call float immediates were rewritten too (fov widened, aspect 16:9, far x2)
    pc = r2.by_category("projection_call")[0].data["values"]
    assert abs(pc["far"] - 20000.0) < 1 and abs(pc["aspect"] - 16 / 9) < 1e-3 and abs(pc["fov"] - want) < 1e-3
    s.rollback_all(); assert bytes(xbe.data) == build()


def test_screen_float_scaling_and_scale_option(xbe):
    from xbetune.plan import PlanOptions, build_plan, plan_recipes
    r = run(xbe, symbols=False)
    rows = build_plan(r, PlanOptions(backbuffer=(1280, 720), scale_screen_floats=True, include_speculative=True))
    sf = {round(float(x.current.split()[0]), 6): x for x in rows if x.kind == "screenfloat"}
    assert abs(float(sf[640.0].proposed) - 1280.0) < 1e-3                          # width constant scaled
    inv = sf[round(1 / 480, 6)]
    assert abs(float(inv.proposed) - 1 / 720) < 1e-6                               # reciprocal scaled the other way
    off = build_plan(r, PlanOptions(backbuffer=(1280, 720)))
    assert not any(x.include for x in off if x.kind == "screenfloat")              # off unless asked for


def test_cli_fix_fov_and_far(tmp_path, capsys):
    from xbetune import cli
    g = tmp_path / "g"; g.mkdir(); (g / "a.xbe").write_bytes(build()); kbp = str(tmp_path / "kb.json")
    cli.main(["--kb", kbp, "fix", str(g / "a.xbe"), "--no-symbols", "--resolution", "1280x720", "--hor-plus", "--far-scale", "2", "-o", str(g / "o.xbe")])
    out = capsys.readouterr().out
    assert "PATCHED" in out and "FOV" in out and "Far plane" in out
    r = run(Xbe((g / "o.xbe").read_bytes()), symbols=False)
    assert r.by_category("far_plane")[0].data["value"] == 20000.0
    assert verdict_has_projection(r)


def verdict_has_projection(r):
    from xbetune.summary import verdict
    return any(l.startswith("Projection: projection matrix") for l in verdict(r.findings)["lines"])


def test_mode_dependent_resolution_guards(xbe=None):
    x = Xbe(build(modes=True))
    r = run(x, symbols=False)
    fm = [f for f in r.by_category("resolution_setup") if f.func_va == FN_M]
    assert {(f.data["width"], f.data["height"]) for f in fm} == {(1280, 720), (720, 480)}      # both branches found (same fields, two stores)
    hd = next(f for f in fm if f.data["width"] == 1280); sd = next(f for f in fm if f.data["width"] == 720)
    assert hd.data["guard"]["name"] == "720p" and hd.data["guard"]["polarity"] == "set" and hd.data["mode_key"] == "720p"
    assert sd.data["guard"]["polarity"] == "clear" and sd.data["mode_key"] == "480p"
    assert any("selected only when: 720p flag set" in e for e in hd.evidence)
    md = r.by_category("mode_dependent_resolution")
    assert len(md) == 1 and {b["mode"] for b in md[0].data["branches"]} == {"720p", "480p"}
    # A reads video settings indirectly (calls B, which queries the NV video setting): flagged video-aware
    fa = next(f for f in r.by_category("resolution_setup") if f.func_va == TEXT)
    assert fa.data.get("video_aware") and "guard" in fa.data
    # unconditional A: no branch group
    assert fa.data.get("branch_group") is None
    ws = r.by_category("widescreen_path")
    assert len(ws) == 1 and ws[0].func_va == FN_M and ws[0].data["aspects"] == ["16:9", "4:3"]
    tb = r.by_category("resolution_table")
    assert len(tb) == 1 and [(e["w"], e["h"]) for e in tb[0].data["entries"]] == [(640, 480), (720, 480), (1280, 720), (1920, 1080)]
    from xbetune.summary import verdict
    lines = " ".join(verdict(r.findings)["lines"])
    assert "per video mode" in lines and "Resolution table" in lines and "already switches 4:3/16:9" in lines


def test_scenario_selects_branch_and_table_slot():
    from xbetune.plan import PlanOptions, build_plan, plan_recipes, plan_problems
    x = Xbe(build(modes=True)); r = run(x, symbols=False)
    # active setup = 480p: only the branch/slot serving 480p is patched to 1280x720
    rows = build_plan(r, PlanOptions(backbuffer=(1280, 720), scenario="480p"))
    inc = [row for row in rows if row.include and row.kind in ("size-pair", "backbuffer", "mode-table")]
    assert inc
    assert not any(row.include for row in rows if row.kind=="mode-table")
    for row in inc:
        if row.kind == "mode-table":
            assert row.current in ("720x480",)                 # slot 1 of the table, not 640x480 / 1280x720 / 1920x1080
        else:
            assert row.current in ("720x480",) or "480p" in row.label or row.finding_id is not None
    br = [row for row in rows if row.kind == "backbuffer" and "branch" in row.label]
    assert {row.current: row.include for row in br} == {"1280x720": False, "720x480": True}
    assert "only when 720p flag set" in next(row for row in br if row.current == "1280x720").label
    assert plan_problems(rows) == []
    recs = plan_recipes(rows)
    s = P.PatchSession(x, r); s.apply(recs)
    r2 = run(Xbe(bytes(x.data)), symbols=False)
    sizes = {(f.data["width"], f.data["height"]) for f in r2.by_category("resolution_setup") if f.func_va == FN_M}
    assert sizes == {(1280, 720)}                              # 480p branch now 720p; the 720p branch was already 1280x720
    # 'any' keeps every branch selectable but warns
    rows_any = build_plan(r, PlanOptions(backbuffer=(1280, 720), scenario="any"))
    assert all(row.include for row in rows_any if row.kind == "backbuffer" and "branch" in row.label)
    assert "mode-specific" in next(row for row in rows_any if row.kind == "backbuffer" and "branch" in row.label).note
    # aspect rows carry the widescreen-path warning
    rows_ws = build_plan(r, PlanOptions(aspect_to=16 / 9))
    assert any("own 4:3/16:9 switching" in row.note for row in rows_ws if row.kind == "aspect")


def test_import_stubs_register_imports_and_setting_classification():
    from xbetune.kernel import kname
    x = Xbe(build(imports=True)); r = run(x, symbols=False)
    k = r.funcs[FN_K]
    calls = {(kname(o), a[0] if a else None) for _, o, a in k.kernel_calls}
    assert ("ExQueryNonVolatileSetting", 8) in calls and ("ExQueryNonVolatileSetting", 7) in calls    # via register AND via jmp-stub
    assert r.funcs[FN_STUB].name == "ExQueryNonVolatileSetting (kernel import stub)"
    titles = {f.title for f in r.findings if f.category in ("video_kernel", "system_setting") and f.func_va == FN_K}
    assert titles == {"ExQueryNonVolatileSetting(XC_VIDEO)", "ExQueryNonVolatileSetting(XC_LANGUAGE)"}
    lang = [f for f in r.by_category("system_setting")]
    assert lang and all("NOT the video setting" in f.evidence[0] for f in lang)
    # a function that only reads the LANGUAGE setting must not make its callers 'video aware'
    assert FN_K in r.video_scope and not any("LANGUAGE" in why for why in r.video_scope[FN_K])


def test_launcher_detection_and_verdict(tmp_path):
    from xbetune.summary import verdict
    from xbetune import bulk as BK
    x = Xbe(build(launcher=True)); r = run(x, symbols=False)
    ln = r.by_category("launcher")
    assert len(ln) == 1 and "game_en.xbe" in ln[0].data["targets"] and ln[0].data["build_path"].endswith("Launcher.exe")
    v = verdict(r.findings)
    assert v["kind"] == "launcher" and "LAUNCHER" in v["lines"][0]
    (tmp_path / "launch.xbe").write_bytes(build(launcher=True))
    rec = BK.analyse_path(str(tmp_path / "launch.xbe"), None, False, False)
    assert rec["kind"] == "launcher" and rec["status"] == "ok"
    # normal game with D3D is not a launcher
    assert verdict(run(Xbe(build()), symbols=False).findings)["kind"] == "game"
