"""Beginner-facing wording must not promise successful runtime patches."""
from types import SimpleNamespace
from xbetune.presentation import explain_analysis, useful_findings, patch_review_lines


def test_structural_candidate_never_claims_working_game():
    r = explain_analysis({"level": "good", "kind": "game"}, 64)
    assert r.status == "candidate"
    assert "not proof" in r.explanation.lower()
    assert "64 MB" in " ".join(r.warnings)


def test_weak_and_unsupported_do_not_offer_automatic_patch():
    a = explain_analysis({"level": "weak", "kind": "game"})
    b = explain_analysis({"level": "none", "kind": "game"})
    assert a.status == "review"
    assert b.status == "unavailable"
    assert "review" in a.next_step.lower()


def test_launcher_guides_to_relevant_xbe():
    r = explain_analysis({"kind": "launcher", "level": "good"})
    assert "folder" in r.next_step


def test_top_findings_are_ranked_without_texture_noise():
    fs = [SimpleNamespace(category="texture", title="DXT", confidence="confirmed", va=1),
          SimpleNamespace(category="resolution_setup", title="Maybe", confidence="speculative", va=2),
          SimpleNamespace(category="viewport_setup", title="Likely", confidence="probable", va=3)]
    assert [f.title for f in useful_findings(fs)] == ["Likely", "Maybe"]


def test_patch_review_marks_source_overwrite_and_runtime_uncertainty():
    r = SimpleNamespace(description="Change width", confidence="probable", va=0x1000)
    lines = "\n".join(patch_review_lines([r], 64, "game.xbe", "game.xbe"))
    assert "WARNING" in lines
    assert "not been tested" in lines
    assert "0x1000" in lines


def test_progress_stages_monotonic_without_external_disassembler(monkeypatch):
    """Check the UX progress contract even when Capstone is unavailable."""
    from xbetune.analysis import Analyzer
    from xbetune import analysis
    progress = []
    a = Analyzer(SimpleNamespace(kernel_imports={}), progress=lambda stage, percent: progress.append((stage, percent)))
    for stage in ("discover", "sweep", "find_libs", "find_resolution", "find_projection",
                  "apply_symbols", "find_floats", "find_kernel", "find_video_flags",
                  "find_caves", "analyze_modes", "analyze_role", "find_media_dependencies"):
        monkeypatch.setattr(a, stage, lambda: None)
    monkeypatch.setattr(analysis.texmod, "scan_xbe", lambda xbe: [])
    result = a.run()
    percentages = [v for _, v in progress]
    assert percentages == sorted(percentages)
    assert percentages[-1] == 1.0
    assert all(v < 1.0 for v in percentages[:-1])
    assert "graphics_analysis" in result.stats["timings_seconds"]
