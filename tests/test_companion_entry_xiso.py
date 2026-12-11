"""Asset-complete private XISO package + independent readback qualification."""
from pathlib import Path
import json
import shutil
from types import SimpleNamespace

import pytest

from tests.test_companion_entry_media import prepared
from tests.test_xploder_adapter import fake as fake_allocator
from xbetune import companion_entry_qualification as Q
from xbetune.overlay_companion import CompanionError


def tool(tmp):
    p=tmp/"xdvdfs.exe"
    p.write_bytes(b"mocked-local-tool")
    return p


class FakeXiso:
    def __init__(self, *, corrupt=False, fail=False, after=None):
        self.calls=[]
        self.corrupt=corrupt
        self.fail=fail
        self.after=after

    def __call__(self, argv):
        self.calls.append(tuple(map(str,argv)))
        if self.fail:
            return SimpleNamespace(returncode=1)
        assert len(argv)==4
        op=argv[1]
        if op=="pack":
            folder=Path(argv[2])
            assert folder.name=="game" and folder.is_dir()
            assert (folder/"art"/"fonts"/"font.xpr").is_file()
            assert (folder/"levels"/"assets"/"map.bin").is_file()
            Path(argv[3]).write_bytes(b"TEST-XISO:"+bytes(4096))
        elif op=="unpack":
            iso=Path(argv[2])
            assert iso.name=="entry-research.iso" and iso.read_bytes().startswith(b"TEST-XISO:")
            source=iso.parent/"game"
            dest=Path(argv[3])
            shutil.copytree(source,dest)
            if self.corrupt:
                (dest/"levels"/"assets"/"map.bin").write_bytes(b"tampered after packaging")
        else:
            raise AssertionError("Unexpected packer argument")
        if self.after:
            self.after(op)
        return SimpleNamespace(returncode=0)


def run(root,session,helper,packer,faker,**kwargs):
    return Q.prepare(root,session,helper=helper,
                     runner=fake_allocator,
                     packer=packer,xiso_runner=faker,**kwargs)


def test_entire_game_packed_and_every_file_read_back(tmp_path,monkeypatch):
    root,game,s,targets,helper=prepared(tmp_path,monkeypatch)
    packer=tool(tmp_path)
    faker=FakeXiso()
    out=run(root,s,helper,packer,faker)
    assert out["generated"]==2
    assert out["game_copy"]["status"]=="copied_complete_selected_game"
    assert out["xiso"]["status"]=="complete_iso_full_readback_verified"
    assert out["xiso"]["readback_assets_verified"] is True
    assert out["xiso"]["file_count"]==5
    assert out["xiso"]["boot_verified"] is False
    assert out["xiso"]["hardware_verified"] is False
    assert [v[1] for v in faker.calls]==["pack","unpack"]
    assert Path(faker.calls[0][2]).name=="game"
    folder=Path(out["folder"])
    assert (folder/"entry-research.iso").is_file()
    assert not any(folder.glob(".xiso-verify-*"))
    assert (game/"art"/"fonts"/"font.xpr").is_file()
    second=run(root,s,helper,packer,faker)
    assert second["reused_existing"] and second["xiso"]==out["xiso"]
    assert len(faker.calls)==2  # verified cached image, never silently rebuilt


def test_packed_image_tamper_refused_on_resume(tmp_path,monkeypatch):
    root,game,s,targets,helper=prepared(tmp_path,monkeypatch)
    packer=tool(tmp_path)
    out=run(root,s,helper,packer,FakeXiso())
    iso=Path(out["folder"])/"entry-research.iso"
    raw=bytearray(iso.read_bytes());raw[-1]^=1;iso.write_bytes(raw)
    with pytest.raises(CompanionError,match="XISO contents changed"):
        run(root,s,helper,packer,FakeXiso())
    assert (game/"default.xbe").is_file()


def test_incomplete_xiso_readback_falls_back_to_full_game_only(tmp_path,monkeypatch):
    root,game,s,targets,helper=prepared(tmp_path,monkeypatch)
    out=run(root,s,helper,tool(tmp_path),FakeXiso(corrupt=True))
    assert out["generated"]==2
    assert out["game_copy"]["status"]=="copied_complete_selected_game"
    assert out["xiso"]["status"]=="unavailable"
    assert not (Path(out["folder"])/"entry-research.iso").exists()
    assert (Path(out["folder"])/"game"/"levels"/"assets"/"map.bin").is_file()
    assert run(root,s,helper,tool(tmp_path),FakeXiso(corrupt=True))["reused_existing"]


def test_failed_packer_keeps_asset_complete_research_folder(tmp_path,monkeypatch):
    root,game,s,targets,helper=prepared(tmp_path,monkeypatch)
    out=run(root,s,helper,tool(tmp_path),FakeXiso(fail=True))
    assert out["game_copy"]["status"]=="copied_complete_selected_game"
    assert out["xiso"]["status"]=="unavailable"
    assert not (Path(out["folder"])/"entry-research.iso").exists()


def test_iso_changed_during_unpack_is_not_reported_verified(tmp_path,monkeypatch):
    root,game,s,targets,helper=prepared(tmp_path,monkeypatch)
    runner=FakeXiso()
    def mutate(op):
        if op=="unpack":
            iso=Path(runner.calls[-1][2])
            bits=bytearray(iso.read_bytes());bits[-1]^=1
            iso.write_bytes(bits)
    runner.after=mutate
    out=run(root,s,helper,tool(tmp_path),runner)
    assert [v[1] for v in runner.calls]==["pack","unpack"]
    assert out["game_copy"]["status"]=="copied_complete_selected_game"
    assert out["xiso"]["status"]=="unavailable"
    assert "changed during" in out["xiso"]["reason"]
    assert not (Path(out["folder"])/"entry-research.iso").exists()


def test_modified_research_copy_before_atomic_publish_aborts_everything(
        tmp_path,monkeypatch):
    root,game,s,targets,helper=prepared(tmp_path,monkeypatch)
    runner=FakeXiso()
    def mutate(op):
        if op=="unpack":
            stage=Path(runner.calls[-1][2]).parent
            damaged=stage/"game"/"art"/"fonts"/"font.xpr"
            damaged.write_bytes(b"changed while verifying the ISO")
    runner.after=mutate
    with pytest.raises(CompanionError,match="Saved game copy"):
        run(root,s,helper,tool(tmp_path),runner)
    assert not list(root.glob("companion-entry-*"))
    assert not list(root.glob(".companion-entry-*"))
    assert (game/"art"/"fonts"/"font.xpr").read_bytes()!=(
        b"changed while verifying the ISO")


def test_incremental_never_packs_or_claims_complete_disc(tmp_path,monkeypatch):
    root,game,s,targets,helper=prepared(tmp_path,monkeypatch)
    s["current"]["incremental"]={"only_changes":True}
    faker=FakeXiso()
    out=run(root,s,helper,tool(tmp_path),faker)
    assert out["generated"]==2
    assert out["game_copy"]["status"]=="unavailable"
    assert out["xiso"]["status"]=="unavailable"
    assert faker.calls==[]
    assert not (Path(out["folder"])/"entry-research.iso").exists()


def test_cancel_after_pack_terminates_full_transaction(tmp_path,monkeypatch):
    root,game,s,targets,helper=prepared(tmp_path,monkeypatch)
    stopped=[False]
    def notify(op):
        if op=="pack":
            stopped[0]=True
    with pytest.raises(CompanionError,match="cancelled"):
        run(root,s,helper,tool(tmp_path),FakeXiso(after=notify),
            stopped=lambda:stopped[0])
    assert not list(root.glob("companion-entry-*"))
    assert not list(root.glob(".companion-entry-*"))
    assert (game/"default.xbe").is_file()


def test_complete_game_iso_with_actual_pinned_xdvdfs_when_available(
        tmp_path,monkeypatch):
    """Run real pack + unpack in Windows CI after managed pinned download.

    This verifies a tool-produced complete media archive, not emulated
    Xbox boot or user-game compatibility; never upload the test ISO.
    """
    import os
    packer=os.environ.get("XBETUNE_TEST_XDVDFS")
    if not packer:
        pytest.skip("The official xdvdfs binary is staged in packaging CI")
    assert Path(packer).is_file()
    root,game,s,targets,helper=prepared(tmp_path,monkeypatch)
    result=Q.prepare(root,s,helper=helper,runner=fake_allocator,packer=packer)
    assert result["generated"]==2
    assert result["game_copy"]["all_files_verified"]
    assert result["xiso"]["status"]=="complete_iso_full_readback_verified"
    assert result["xiso"]["file_count"]==5
    assert result["xiso"]["readback_assets_verified"]
    assert not result["xiso"]["boot_verified"]
    dest=Path(result["folder"])
    assert (dest/"entry-research.iso").is_file()
    assert (dest/"game"/"levels"/"assets"/"map.bin").read_bytes()==(
        game/"levels"/"assets"/"map.bin").read_bytes()
    assert (game/"default.xbe").is_file()


def test_wrong_tool_path_does_not_execute_or_create_disc(tmp_path,monkeypatch):
    root,game,s,targets,helper=prepared(tmp_path,monkeypatch)
    bad=tmp_path/"untrusted-runner.exe";bad.write_bytes(b"not xdvdfs")
    faker=FakeXiso()
    out=run(root,s,helper,bad,faker)
    assert faker.calls==[]
    assert out["game_copy"]["status"]=="copied_complete_selected_game"
    assert out["xiso"]["status"]=="unavailable"
    assert not (Path(out["folder"])/"entry-research.iso").exists()
