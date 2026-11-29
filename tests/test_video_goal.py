"""Regression tests: cable capability vs desired output vs source XBE mode."""
import ast
from pathlib import Path
from types import SimpleNamespace
import pytest
from xbetune.video_goal import available_targets, validate_target, advice, HD_720, HD_1080I, SD_WIDE
from xbetune.plan import PlanOptions, auto_source_mode, build_plan
from xbetune import test_lab


def finding(mode):
    return SimpleNamespace(
        category="resolution_setup", confidence="probable", id=mode, title="Existing display mode",
        fp_exact=None, va=0x1000,
        data={"linked": "CreateDevice", "branch_group": "switch", "mode_key": mode,
              "width": 640, "height": 480,
              "sites": [{"role": "width", "imm": 640, "insn_va": 0x2000, "off": 4, "len": 4},
                        {"role": "height", "imm": 480, "insn_va": 0x2010, "off": 4, "len": 4}]})


def test_component_720p_uses_existing_480p_code_when_no_720p_branch():
    assert HD_720 in dict((size, label) for label, size in available_targets("component"))
    fs = [finding("480p")]
    assert auto_source_mode(fs, HD_720) == "480p"
    rows = [r for r in build_plan(SimpleNamespace(findings=fs),
                                  PlanOptions(backbuffer=HD_720, scenario="auto")) if r.kind == "backbuffer"]
    assert len(rows) == 1
    assert rows[0].include and rows[0].proposed == "1280x720"
    assert "existing 480p" in rows[0].note.lower()


def test_existing_720p_is_preferred_when_present():
    fs = [finding("480p"), finding("720p")]
    assert auto_source_mode(fs, HD_720) == "720p"
    rows = build_plan(SimpleNamespace(findings=fs),
                      PlanOptions(backbuffer=HD_720, scenario="auto"))
    assert {r.id: r.include for r in rows if r.kind == "backbuffer"} == {
        "480p:size": False, "720p:size": True}


def test_composite_and_svideo_are_sd_interlaced_but_allow_widescreen():
    for cable in ("composite", "s_video"):
        assert [size for _, size in available_targets(cable)] == [SD_WIDE]
        assert "interlaced" in advice(cable, SD_WIDE)
        validate_target(cable, SD_WIDE)
        for target in (HD_720, HD_1080I):
            with pytest.raises(ValueError, match="interlaced"):
                validate_target(cable, target)


def test_sd_uses_existing_game_branch_not_hd_target():
    assert auto_source_mode([finding("sd4x3")], SD_WIDE) == "sd4x3"
    assert auto_source_mode([finding("480p")], SD_WIDE) == "480p"
    assert auto_source_mode([finding("sd_wide"), finding("480p")], SD_WIDE) == "sd_wide"
    with pytest.raises(ValueError, match="interlaced"):
        test_lab.experiments(SimpleNamespace(findings=[]), target=HD_720, cable="composite")


def test_qt_widget_labels_escape_literal_ampersand():
    """Qt interprets raw & as a mnemonic and shows Review_save; use &&."""
    root = Path(__file__).resolve().parents[1] / "xbetune"
    for file in root.glob("*.py"):
        tree = ast.parse(file.read_text(encoding="utf8"), filename=str(file))
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute):
                continue
            if call.func.attr not in ("QPushButton", "QGroupBox", "QCheckBox", "QAction"):
                continue
            if not call.args or not isinstance(call.args[0], ast.Constant) or not isinstance(call.args[0].value, str):
                continue
            assert "&" not in call.args[0].value.replace("&&", ""), (file.name, call.lineno)

def test_auto_does_not_hide_sd_branch_when_720p_branch_already_at_target():
    sd = finding("480p")
    hd = finding("720p")
    hd.data.update(width=1280, height=720)
    assert auto_source_mode([sd, hd], HD_720) == "480p"
    rows = build_plan(SimpleNamespace(findings=[sd, hd]), PlanOptions(backbuffer=HD_720, scenario="auto"))
    selected = [r for r in rows if r.include and r.kind == "backbuffer"]
    assert len(selected) == 1 and selected[0].id == "480p:size"
