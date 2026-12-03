"""Storage and compatibility tests: no XBE sample or GUI required."""
import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from xbetune.kb import KnowledgeBase
from xbetune.fingerprint import Fingerprint


def _fp(i=0):
    return Fingerprint(f"{i:016x}", [i + n for n in range(32)], 18, 2)


def _identity(sha="game1", first30="582d4245"):
    return {"sha256": sha, "first30": first30, "title_name": sha, "size": 123456}


def _legacy_sample(count=50):
    fps = {_fp(i).exact: {"sig": _fp(i).sig, "n": 18, "bb": 2,
                              "first_seen": "2026-01-01", "games": {"game1": [0x1000+i]}}
           for i in range(count)}
    events = [{"id": i+1, "type": "finding", "ts": "2026-01-02", "sha": "game1",
               "fp": _fp(i % count).exact, "category": "aspect_constant", "va": 0x1000+i,
               "finding_id": str(i)} for i in range(count * 3)]
    rec = dict(_identity(), first_seen="2026-01-01", analyses=[{"engine": 1,
                  "event_id": 1, "kb_version": 2, "fingerprints_known": count}])
    return {"schema": 1, "kb_version": 31, "created": "2026-01-01", "updated": "2026-01-02",
            "xbes": {"game1": rec}, "fingerprints": fps, "events": events}


def test_new_manifest_indexed_persistence(tmp_path):
    p = tmp_path / "xbetune-kb.json"
    kb = KnowledgeBase(str(p))
    assert json.loads(p.read_text())["schema"] == 2
    assert kb.store_path.endswith(".sqlite3")
    assert kb.stats()["events"] == 0
    kb.register_xbe(_identity())
    kb.register_function(_fp(), "game1", 0x1000)
    kb.record_finding("game1", _fp(), "finding1", "aspect_constant", 0x1000,
                      "4:3 aspect", "speculative")
    kb.record_analysis("game1", 1)
    kb.save()
    assert kb.version == 1
    assert not kb.needs_reanalysis("game1")[0]
    kb.close()
    kb = KnowledgeBase(str(p))
    assert kb.loaded_from_disk
    assert kb.stats()["fingerprints"] == 1
    assert kb.similar(_fp())[0] == (_fp().exact, 1.0)
    assert kb.events[-1]["type"] == "analysis"
    assert [ev["id"] for ev in kb.events[-2:]] == [1, 2]
    assert len(kb.history("game1")) == 2
    assert kb.integrity()["ok"]
    kb.close()


def test_migration_keeps_every_event_and_exact_original(tmp_path):
    p = tmp_path / "xbetune-kb.json"
    old = _legacy_sample(300)
    p.write_text(json.dumps(old, separators=(",", ":")), encoding="utf-8")
    original = p.read_bytes()
    kb = KnowledgeBase(str(p))
    assert kb.version == 31
    assert kb.stats()["fingerprints"] == 300
    assert kb.stats()["events"] == 900
    assert len(kb.events[-500:]) == 500
    assert kb.known_xbe("game1")["title_name"] == "game1"
    assert kb.similar(_fp(12))[0] == (_fp(12).exact, 1.0)
    assert Path(str(p) + ".legacy-v1").read_bytes() == original
    assert p.stat().st_size < 500
    kb.save()
    assert kb.version == 31  # no phantom version bump
    kb.close()
    kb = KnowledgeBase(str(p))
    assert kb.stats()["events"] == 900
    assert len(kb.history("game1")) == 900
    assert kb.events[-1]["id"] == 900
    kb.close()


def test_recovery_after_db_written_but_manifest_not_swapped(tmp_path):
    p = tmp_path / "kb.json"
    old = _legacy_sample(5)
    p.write_text(json.dumps(old))
    kb = KnowledgeBase(str(p))
    original = Path(str(p) + ".legacy-v1").read_bytes()
    old_store = kb.store_path
    kb.close()
    # Simulate a crash between publishing the SQLite DB and the manifest.
    p.write_bytes(original)
    kb = KnowledgeBase(str(p))
    assert kb.store_path == old_store
    assert kb.stats()["events"] == 15
    assert kb.integrity()["ok"]
    kb.close()


def test_history_is_append_only_and_confidence_is_outcome_based(tmp_path):
    p = tmp_path / "kb.json"
    kb = KnowledgeBase(str(p))
    kb.register_xbe(_identity())
    kb.register_xbe(_identity("game2"))
    kb.record_finding("game1", _fp(), "f", "aspect_constant", 0x1000, "Aspect", "speculative")
    assert kb.confidence(_fp().exact, "aspect_constant") == "speculative"
    kb.record_finding("game2", _fp(), "f2", "aspect_constant", 0x2000, "Aspect", "probable")
    assert kb.confidence(_fp().exact, "aspect_constant") == "probable"
    matches = kb.match(_fp(), sha="new-game")
    assert matches and matches[0]["games"] == 2
    kb.record_patch_attempt("game1", "patch-A", "aspect_constant", "applied", fp=_fp().exact)
    assert kb.confidence(_fp().exact, "aspect_constant") == "probable"
    kb.record_outcome("game1", "patch-A", "works", via="hardware")
    assert kb.confidence(_fp().exact, "aspect_constant") == "confirmed"
    kb.record_outcome("game1", "patch-A", "broken")
    assert kb.confidence(_fp().exact, "aspect_constant") == "speculative"
    kb.save()
    ids_before = [r["id"] for r in kb.events]
    kb.close()
    kb = KnowledgeBase(str(p))
    assert [r["id"] for r in kb.events] == ids_before
    assert kb.confidence(_fp().exact, "aspect_constant") == "speculative"
    kb.close()


def test_reanalysis_requires_new_knowledge_not_just_more_events(tmp_path):
    kb = KnowledgeBase(str(tmp_path / "kb.json"))
    kb.register_xbe(_identity())
    kb.register_function(_fp(), "game1", 0x1000)
    kb.record_analysis("game1", 0)
    assert not kb.needs_reanalysis("game1")[0]
    kb.record_patch_attempt("game1", "a", "x", "applied")
    assert not kb.needs_reanalysis("game1")[0]
    kb.label_function("game2", 0x2000, _fp(), "render", "x")
    assert kb.needs_reanalysis("game1")[0]
    kb.record_analysis("game1", 0)
    assert not kb.needs_reanalysis("game1")[0]
    kb.close()


def test_portable_backup_and_missing_store_detection(tmp_path):
    p = tmp_path / "kb.json"
    kb = KnowledgeBase(str(p))
    kb.register_xbe(_identity())
    kb.add_event("finding", sha="game1", fp=_fp().exact, category="test")
    backup = tmp_path / "snapshots" / "run1.json"
    assert kb.backup(str(backup)) == str(backup)
    assert backup.is_file() and backup.with_suffix(".sqlite3").is_file()
    with pytest.raises(FileExistsError):
        kb.backup(str(backup))
    kb.close()
    copy = KnowledgeBase(str(backup))
    assert copy.stats()["events"] == 1
    assert copy.integrity()["ok"]
    copy.close()
    backup.with_suffix(".sqlite3").unlink()
    with pytest.raises(FileNotFoundError, match="sidecar is missing"):
        KnowledgeBase(str(backup))


def test_concurrent_readers_share_saved_snapshot(tmp_path):
    p = tmp_path / "kb.json"
    parent = KnowledgeBase(str(p))
    parent.register_xbe(_identity())
    parent.save()
    worker = KnowledgeBase(str(p))
    assert worker.known_xbe("game1")
    parent.register_xbe(_identity("game2"))
    parent.save()
    assert worker.known_xbe("game2")
    worker.close()
    parent.close()


def test_invalid_legacy_does_not_replace_original(tmp_path):
    p = tmp_path / "kb.json"
    p.write_text('{"schema":1,"xbes":{"sha":{},"other":')
    original = p.read_bytes()
    with pytest.raises((ValueError, json.JSONDecodeError)):
        KnowledgeBase(str(p))
    assert p.read_bytes() == original
    assert not Path(str(p) + ".legacy-v1").exists()


def test_worker_thread_opens_own_connection_and_main_refreshes(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    p = tmp_path / "kb.json"
    main = KnowledgeBase(str(p))
    main.register_xbe(_identity())
    main.save()

    def worker():
        kb = KnowledgeBase(str(p))
        kb.register_function(_fp(), "game1", 0x1000)
        kb.add_event("finding", sha="game1", fp=_fp().exact, category="video")
        kb.save()
        kb.close()

    with ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(worker).result()
    # Before refresh, main's version and event cache reflect its prior view.
    assert main.version == 1
    main.refresh()
    assert main.version == 2
    assert main.stats()["events"] == 1
    assert main.similar(_fp())[0][1] == 1.0
    main.close()


def test_prevents_stale_manifest_overwrite_from_second_instance(tmp_path):
    p = tmp_path / "kb.json"
    a = KnowledgeBase(str(p))
    b = KnowledgeBase(str(p))
    a.register_xbe(_identity())
    a.save()
    b.register_xbe(_identity("other"))
    with pytest.raises(RuntimeError, match="updated by another instance"):
        b.save()
    b.close()
    a.close()
    k = KnowledgeBase(str(p))
    assert k.known_xbe("game1") is not None
    assert k.known_xbe("other") is None
    k.close()


def test_external_lsh_prefilter_preserves_cross_game_matches(tmp_path):
    """Repeat scans should not query similarity for same-game-only functions."""
    kb = KnowledgeBase(str(tmp_path / "index.json"))
    candidates = [_fp(i) for i in range(120)]
    for i, fp in enumerate(candidates):
        kb.register_function(fp, "game1", 0x1000 + i)
    # All candidates are indexed, but there is no evidence from another XBE.
    assert kb.external_match_candidates(candidates, "game1") == set()
    # A different XBE can potentially match the first fingerprint, and the
    # prefilter must never discard that legitimate candidate.
    kb.register_function(candidates[0], "game2", 0x2000)
    assert candidates[0].exact in kb.external_match_candidates(candidates, "game1")
    assert kb.external_match_candidates([], "game1") == set()
    kb.close()


def test_analysis_reports_stage_timings_even_without_disassembler(monkeypatch):
    """The timing instrumentation is independent of the native Capstone wheel."""
    from xbetune import analysis
    from types import SimpleNamespace
    analyzer = analysis.Analyzer(SimpleNamespace(kernel_imports={}), kb=None)
    for stage in ("discover", "sweep", "find_libs", "find_resolution", "find_projection",
                  "apply_symbols", "find_floats", "find_kernel", "find_video_flags",
                  "find_caves", "analyze_modes", "analyze_role", "find_media_dependencies"):
        monkeypatch.setattr(analyzer, stage, lambda: None)
    monkeypatch.setattr(analysis.texmod, "scan_xbe", lambda _: [])
    result = analyzer.run()
    timings = result.stats["timings_seconds"]
    assert all(name in timings for name in ("function_discovery", "disassembly_and_fingerprinting",
                                            "graphics_analysis", "texture_scan", "total"))
    assert all(value >= 0 for value in timings.values())


def test_wal_allows_ongoing_reader_during_single_writer_save(tmp_path):
    """Analysis workers may hold a read cursor while parent commits new findings."""
    from xbetune.kb import KnowledgeBase
    path = str(tmp_path / "kb.json")
    writer = KnowledgeBase(path)
    writer.add_event("analysis", sha="source", findings=1)
    writer.save()
    reader = KnowledgeBase(path)
    assert reader.conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    cursor = reader.conn.execute("SELECT value FROM events")
    assert cursor.fetchone()
    writer.add_event("analysis", sha="next", findings=2)
    writer.save()
    cursor.close()
    reader.close()
    writer.close()
