"""Analysis cancellation and bulk-progress regression tests."""
from types import SimpleNamespace
import pytest

from xbetune.analysis import Analyzer, ScanCancelled
from xbetune import bulk


def test_cancel_before_analysis_is_non_destructive():
    xbe = SimpleNamespace(kernel_imports={})
    a = Analyzer(xbe, cancel=lambda: True)
    with pytest.raises(ScanCancelled):
        a.run()
    assert a.res.findings == []


def test_batch_cancel_before_first_file(monkeypatch):
    monkeypatch.setattr(bulk, "find_xbes", lambda paths: ["one.xbe", "two.xbe"])
    # No XBE is actually loaded; cancellation is checked before analysis.
    monkeypatch.setattr(bulk, "analyse_path", lambda *args: pytest.fail("scan should not have started"))
    assert bulk.scan_many(["anyfolder"], kb=None, jobs=1, cancelled=lambda: True) == []


def test_readonly_worker_never_advances_kb_version(tmp_path):
    """A scan worker must return evidence rather than writing it to SQLite."""
    pytest.importorskip("capstone")
    from xbetune.kb import KnowledgeBase
    from .synth import build
    path = tmp_path / "sample.xbe"
    path.write_bytes(build())
    kb = KnowledgeBase(str(tmp_path / "kb.json"))
    initial = kb.version
    result = bulk.analyse_path(str(path), kb.path, use_symbols=False)
    assert result["status"] == "ok"
    kb.refresh()
    assert kb.version == initial
    assert kb.known_xbe(result["sha256"]) is None
    kb.close()
