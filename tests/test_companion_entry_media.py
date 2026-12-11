"""End-to-end complete game media assembly for the entry-control test."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_xploder_adapter import real_fixture, fake
from xbetune import companion_entry_qualification as Q
from xbetune import companion_entry_media as M
from xbetune import companion_boot_identity as I
from xbetune import auto_pipeline as A
from xbetune.xbe import Xbe
from xbetune.overlay_companion import CompanionError

XBE=real_fixture()
TITLE=Xbe(XBE).cert.title_id


def prepared(tmp_path,monkeypatch,paths=("default.xbe","levels/engine.xbe")):
    root=tmp_path/"suite";root.mkdir()
    current=root/"test-multi-original"/"game";current.mkdir(parents=True)
    for rel in paths:
        p=current/rel;p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(XBE)
    (current/"art"/"fonts").mkdir(parents=True)
    (current/"levels"/"assets").mkdir(parents=True,exist_ok=True)
    (current/"levels"/"assets"/"map.bin").write_bytes(bytes(range(256))*10)
    (current/"art"/"fonts"/"font.xpr").write_bytes(b"fixture texture"*17)
    (current/"xbetune.ini").write_text("[xbt]\noverlay_enabled=1\n")
    session={"id":"f"*32,"phase":"test","current":{
        "key":"multi:"+"d"*64,"sha256":"d"*64,
        "directory":"test-multi-original","game_folder":"game"}}
    rows=tuple(I.PreparedTarget(rel,TITLE,hashlib.sha256(XBE).hexdigest(),
                                None,"unchanged") for rel in paths)
    monkeypatch.setattr(Q,"current_prepared_targets",lambda *a:rows)
    monkeypatch.setattr(A,"current_manifest",lambda *a:(current/paths[0],{}))
    helper=tmp_path/"trusted-allocator.exe";helper.write_bytes(b"fake")
    return root,current,session,rows,helper


def run(root,s,helper,**kw):
    return Q.prepare(root,s,helper=helper,runner=fake,**kw)


def test_all_game_assets_copy_and_exact_replacements(tmp_path,monkeypatch):
    root,current,session,targets,helper=prepared(tmp_path,monkeypatch)
    result=run(root,session,helper)
    report=result["game_copy"]
    assert report["status"]=="copied_complete_selected_game"
    assert report["all_files_verified"] is True
    assert report["file_count"]==5
    assert report["candidate_replacements"]==2
    assert not report["gameplay_verified"] and not report["xiso_built"]
    dest=Path(result["folder"])/"game"
    assert dest.is_dir()
    assert (dest/"levels"/"assets"/"map.bin").read_bytes()==(
        current/"levels"/"assets"/"map.bin").read_bytes()
    assert (dest/"art"/"fonts"/"font.xpr").read_bytes()==(
        current/"art"/"fonts"/"font.xpr").read_bytes()
    assert (dest/"xbetune.ini").read_bytes()==(
        current/"xbetune.ini").read_bytes()
    for t in targets:
        compiled=dest/t.relative
        separate=Path(result["folder"])/"candidates"/t.relative
        assert compiled.read_bytes()==separate.read_bytes()
        assert compiled.read_bytes()!=XBE
        assert (current/t.relative).read_bytes()==XBE
    assert not (dest/"entry-qualification.json").exists()
    assert not (dest/"proof").exists()
    assert not (dest/"boot-expectations").exists()
    reused=run(root,session,helper)
    assert reused["reused_existing"]
    assert reused["game_copy"]==report


def test_saved_game_asset_tamper_is_rejected_even_when_all_xbes_match(tmp_path,monkeypatch):
    root,current,session,targets,helper=prepared(tmp_path,monkeypatch)
    result=run(root,session,helper)
    path=Path(result["folder"])/"game"/"levels"/"assets"/"map.bin"
    contents=bytearray(path.read_bytes());contents[-1]^=1;path.write_bytes(contents)
    with pytest.raises(CompanionError,match="changed"):
        run(root,session,helper)
    assert (current/"levels"/"assets"/"map.bin").read_bytes()!=contents


def test_selected_source_asset_mutation_prevents_reusing_old_bundle(tmp_path,monkeypatch):
    root,current,session,targets,helper=prepared(tmp_path,monkeypatch)
    run(root,session,helper)
    asset=current/"art"/"fonts"/"font.xpr"
    asset.write_bytes(b"changed in place")
    with pytest.raises(CompanionError,match="changed"):
        run(root,session,helper)


def test_unavailable_or_incremental_media_keeps_sparse_entry_candidates(tmp_path,monkeypatch):
    root,current,session,targets,helper=prepared(tmp_path,monkeypatch)
    session["current"]["incremental"]={"kind":"changed_files"}
    result=run(root,session,helper)
    assert result["generated"]==2
    assert result["game_copy"]["status"]=="unavailable"
    assert not (Path(result["folder"])/"game").exists()
    for t in targets:
        assert (Path(result["folder"])/"candidates"/t.relative).is_file()
    assert (current/"default.xbe").read_bytes()==XBE


def test_game_media_with_symlink_not_labelled_full_copy(tmp_path,monkeypatch):
    root,current,session,targets,helper=prepared(tmp_path,monkeypatch)
    try:
        (current/"levels"/"assets"/"shortcut").symlink_to(
            current/"art"/"fonts"/"font.xpr")
    except (OSError,NotImplementedError):
        pytest.skip("This test host disallows creating symlinks")
    result=run(root,session,helper)
    assert result["generated"]==2
    assert result["game_copy"]["status"]=="unavailable"
    assert not (Path(result["folder"])/"game").exists()


def test_low_disk_prevents_extra_asset_copy_but_retains_candidate(tmp_path,monkeypatch):
    root,current,session,targets,helper=prepared(tmp_path,monkeypatch)
    monkeypatch.setattr(M.shutil,"disk_usage",
                        lambda _:SimpleNamespace(free=100))
    result=run(root,session,helper)
    assert result["generated"]==2
    assert result["game_copy"]["status"]=="unavailable"
    assert "disk" in result["game_copy"]["reason"]
    assert not (Path(result["folder"])/"game").exists()


def test_all_blocked_does_not_copy_entire_game_without_any_entry_candidate(
        tmp_path,monkeypatch):
    root,current,session,targets,helper=prepared(tmp_path,monkeypatch)
    helper.unlink()
    result=run(root,session,helper)
    assert result["generated"]==0 and result["blocked"]==2
    assert result["game_copy"]["status"]=="unavailable"
    assert not (Path(result["folder"])/"game").exists()
    assert (current/"art"/"fonts"/"font.xpr").is_file()


def test_forged_full_game_directory_in_unavailable_package_fails_reuse(
        tmp_path,monkeypatch):
    root,current,session,targets,helper=prepared(tmp_path,monkeypatch)
    session["current"]["incremental"]={"only_changes":True}
    result=run(root,session,helper)
    forged=Path(result["folder"])/"game"
    forged.mkdir()
    (forged/"default.xbe").write_bytes(b"not the original")
    with pytest.raises(CompanionError,match="unavailable"):
        run(root,session,helper)


def test_cancel_during_asset_copy_cleans_stage_and_keeps_current_game(tmp_path,monkeypatch):
    root,current,session,targets,helper=prepared(tmp_path,monkeypatch)
    flag=[False]
    def progress(message):
        if "Copying complete game files" in message:
            flag[0]=True
    with pytest.raises(CompanionError,match="cancelled"):
        run(root,session,helper,progress=progress,
            stopped=lambda:flag[0])
    assert not list(root.glob("companion-entry-*"))
    assert not list(root.glob(".companion-entry-*"))
    assert (current/"default.xbe").read_bytes()==XBE
    assert (current/"levels"/"assets"/"map.bin").is_file()
