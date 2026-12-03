"""Test Lab: synthetic Xbox files only; no game binaries, xemu or internet required."""
from pathlib import Path
from types import SimpleNamespace
import json

import pytest

from tests.synth import build, RDATA
from xbetune.xbe import Xbe
from xbetune.patch import Recipe, PatchError, rollback_from_journal
from xbetune.plan import PlanRow
from xbetune import test_lab as lab


def fake_analysis(linked=True, widescreen=False):
    findings = [SimpleNamespace(category="resolution_setup", data={"linked": "IDirect3D8_CreateDevice" if linked else None})]
    if linked:
        findings.extend([
            SimpleNamespace(category="viewport_setup", data={"linked": "SetViewport"}),
            SimpleNamespace(category="render_target", data={"width": 640, "height": 480}),
            SimpleNamespace(category="projection_matrix", data={"linked": True}),
        ])
    if widescreen:
        findings.append(SimpleNamespace(category="widescreen_path", data={}))
    return SimpleNamespace(findings=findings)


def fake_rows(xbe):
    out = []
    for i, (kind, group) in enumerate((("backbuffer", "display-mode"), ("viewport", "display-mode"),
                                       ("rt-full", None), ("fov", None), ("aspect", None))):
        va = RDATA + 0x200 + i * 4
        old = xbe.read_va(va, 4)
        new = bytes([i + 17]) * 4
        def build_fn(txt, va=va, old=old, new=new, kind=kind):
            return [Recipe(f"lab:{kind}", f"Test synthetic {kind}", va, old, new, category=kind, confidence="probable")]
        out.append(PlanRow(f"fake:{kind}", kind, kind, "640x480", "1280x720", True,
                           "probable", group, "synthetic", va, build_fn))
    return out


@pytest.fixture
def src(tmp_path):
    path = tmp_path / "default.xbe"
    path.write_bytes(build())
    return Xbe.load(str(path))


def test_stages_are_cumulative_and_do_not_claim_native(monkeypatch, src):
    monkeypatch.setattr(lab, "build_plan", lambda res, opts: fake_rows(src))
    variants = lab.experiments(fake_analysis(), ram_mb=128)
    assert [v.key for v in variants] == ["display", "surfaces", "projection"]
    assert [len(v.recipes) for v in variants] == [2, 3, 5]
    assert all(v.ready for v in variants)
    assert not lab.render_evidence(fake_analysis())["native_render_measured"]
    assert any("NOT evidence" in warning for warning in variants[0].warnings)
    assert "fov" in variants[2].touched
    assert any("Stock 64 MB" in w for w in lab.experiments(fake_analysis(), ram_mb=64)[0].warnings)


def test_no_linked_backbuffer_no_automatic_patch(monkeypatch, src):
    monkeypatch.setattr(lab, "build_plan", lambda res, opts: fake_rows(src))
    variants = lab.experiments(fake_analysis(linked=False))
    assert all(not v.ready and not v.recipes for v in variants)
    assert "No backbuffer" in variants[0].evidence[0]


def test_widescreen_logic_keeps_aspect_untouched(monkeypatch, src):
    monkeypatch.setattr(lab, "build_plan", lambda res, opts: fake_rows(src))
    variants = lab.experiments(fake_analysis(widescreen=True), ram_mb=128)
    assert "aspect" not in variants[-1].touched
    assert "fov" in variants[-1].touched


def test_create_test_copy_and_rollback(monkeypatch, src, tmp_path):
    monkeypatch.setattr(lab, "build_plan", lambda res, opts: fake_rows(src))
    res = fake_analysis()
    variant = lab.experiments(res, ram_mb=128)[1]
    original = bytes(src.data)
    target = tmp_path / "stage2.xbe"
    result = lab.save_experiment(src, res, variant, target, ram_mb=128, active_mode="480p")
    assert src.path and Path(src.path).read_bytes() == original
    assert target.exists()
    assert target.read_bytes() != original
    manifest = json.loads(Path(result["manifest"]).read_text())
    assert manifest["quality"] == "UNVERIFIED"
    assert manifest["stage"] == "surfaces"
    assert manifest["target_resolution"] == [1280, 720]
    assert len(manifest["patch_ids"]) == 3
    recovered = tmp_path / "recovered.xbe"
    rollback_from_journal(str(target), out_path=str(recovered))
    assert recovered.read_bytes() == original
    with pytest.raises(PatchError, match="already exists"):
        lab.save_experiment(src, res, variant, target, ram_mb=128, active_mode="480p")
    with pytest.raises(PatchError, match="Original XBE"):
        lab.save_experiment(src, res, variant, src.path, ram_mb=128, active_mode="480p")


def test_mismatch_never_writes(monkeypatch, src, tmp_path):
    monkeypatch.setattr(lab, "build_plan", lambda res, opts: fake_rows(src))
    res = fake_analysis()
    variant = lab.experiments(res)[0]
    recipe = variant.recipes[0]
    recipe.expected = b"\xff" * len(recipe.expected)
    dest = tmp_path / "bad.xbe"
    errors, _ = lab.preflight(src, res, variant)
    assert errors
    with pytest.raises(PatchError):
        lab.save_experiment(src, res, variant, dest, ram_mb=64, active_mode="480p")
    assert not dest.exists()


def test_results_append_self_reported_only(monkeypatch, src, tmp_path):
    monkeypatch.setattr(lab, "build_plan", lambda res, opts: fake_rows(src))
    res = fake_analysis()
    target = tmp_path / "out.xbe"
    info = lab.save_experiment(src, res, lab.experiments(res)[0], target,
                               ram_mb=64, active_mode="480p")
    p = Path(info["manifest"])
    lab.record_test(p, environment="xemu", boots=False, displayed=False,
                    perspective_ok=False, hud_ok=False, notes="black screen")
    lab.record_test(p, environment="original_xbox", boots=True, displayed=True,
                    perspective_ok=True, hud_ok=True, internal_render_measured=True, notes="verified with separate trace")
    data = json.loads(p.read_text())
    assert len(data["tests"]) == 2
    assert all(t["evidence_status"] == "user_reported_unverified" for t in data["tests"])
    assert data["quality"] == "UNVERIFIED"
    with pytest.raises(ValueError, match="Test environment"):
        lab.record_test(p, environment="no_testing", boots=True, displayed=True, perspective_ok=True, hud_ok=True)


def test_bad_configuration_and_catalog_provenance(src):
    for ram in (32, 256):
        with pytest.raises(ValueError):
            lab.experiments(fake_analysis(), ram_mb=ram)
    with pytest.raises(ValueError):
        lab.experiments(fake_analysis(), target=(1920, 1080))
    evidence = lab.render_evidence(fake_analysis())
    assert evidence["linked_backbuffer"] and evidence["internal_render_targets"]
    assert evidence["working_on_hardware"] is False
    definitions = [{"path":"p.jmp", "name":"Synthetic", "title_id":"4D530001", "crc32_expected": "00000000",
                    "assessment":"upscale_claim_or_warning", "author":"Test Author"}]
    clues = lab.community_clues(definitions, src)
    assert clues and "wrong revision" in clues[0]
    assert "MAY ONLY SCALE" in clues[0]


def test_measured_render_resolution_separates_native_claim_from_scaled(monkeypatch, src, tmp_path):
    monkeypatch.setattr(lab, "build_plan", lambda res, opts: fake_rows(src))
    out = lab.save_experiment(src, fake_analysis(), lab.experiments(fake_analysis())[0],
                              tmp_path / "rendered.xbe", ram_mb=64, active_mode="480p")
    manifest = out["manifest"]
    low = lab.record_test(manifest, environment="xemu", boots=True, displayed=True,
                          perspective_ok=True, hud_ok=True, internal_render_measured=True,
                          internal_size=(640, 480), measurement_method="debugger frame trace")
    assert low["rendering_evidence"] == "user_reported_subtarget_render_size"
    high = lab.record_test(manifest, environment="xemu", boots=True, displayed=True,
                           perspective_ok=True, hud_ok=True, internal_render_measured=True,
                           internal_size=(1280, 720), measurement_method="GPU buffer capture")
    assert high["rendering_evidence"] == "user_reported_internal_target_match"
    assert high["evidence_status"] == "user_reported_unverified"
    assert json.loads(Path(manifest).read_text())["quality"] == "UNVERIFIED"
    with pytest.raises(ValueError, match="Describe how"):
        lab.record_test(manifest, environment="xemu", boots=True, displayed=True,
                        perspective_ok=True, hud_ok=True, internal_render_measured=True,
                        internal_size=(1280, 720), measurement_method="")
    with pytest.raises(ValueError, match="positive pixel"):
        lab.record_test(manifest, environment="xemu", boots=True, displayed=True,
                        perspective_ok=True, hud_ok=True, internal_render_measured=True,
                        internal_size=(0, 720), measurement_method="GPU trace")


def test_manual_telemetry_is_optional_and_identifies_source(tmp_path):
    import json,hashlib
    from xbetune.test_lab import record_test
    from tests.synth import build
    xbe=tmp_path/"sample.xbe";xbe.write_bytes(build())
    manifest=tmp_path/"sample.xbe.xbetune-lab.json"
    manifest.write_text(json.dumps({"schema":"xbetune-lab-v1","output_filename":xbe.name,"patched_sha256":hashlib.sha256(xbe.read_bytes()).hexdigest(),"target_resolution":[1280,720]}))
    fields=dict(environment="original_xbox",boots=True,displayed=True,perspective_ok=True,hud_ok=True)
    with pytest.raises(ValueError,match="Specify the tool"):record_test(manifest,**fields,fps=60)
    result=record_test(manifest,**fields,fps=29.9,ram_free_mib=3.25,telemetry_source="Cerbios debug")
    assert result["fps"]==29.9 and result["ram_free_mib"]==3.25
    assert result["telemetry_source"]=="Cerbios debug"
