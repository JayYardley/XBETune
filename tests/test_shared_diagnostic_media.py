import copy,hashlib,json
from contextlib import contextmanager
from pathlib import Path
import pytest
from xbetune import shared_diagnostic_media as M
from xbetune.patch import PatchError

def fixture(tmp,monkeypatch,*,loose=False):
    folder=tmp/"session";folder.mkdir()
    original=tmp/"original";original.mkdir()
    src=original/"default.xbe";src.write_bytes(b"original")
    (original/"texture.bin").write_bytes(b"texture")
    (original/"xbetune.ini").write_bytes(b"original game ini")
    parent=folder/"default.xbe";parent.write_bytes(b"clean")
    root=folder/"diagnostic-controls-fixture";root.mkdir()
    e={"schema":"xbetune-reviewed-composition-v1","mapped_bytes":32768}
    for i,(name,key) in enumerate(zip(M.CONTROLS,M.HASH_KEYS)):
        d=root/name;d.mkdir();exe=d/"default.xbe";exe.write_bytes(b"clean" if i==0 else name.encode())
        e[key]=M.A.digest(exe)
        if i>=2:(d/"xbetune-1.ini").write_bytes(name.encode())
    (root/"composition.json").write_text(json.dumps(e))
    s={"source":str(src if loose else original),"source_sha256":M.A.digest(src),
       "current":{"configuration_path":"default.xbe"},"hardware":{"environment":"original_xbox"}}
    meta={"target_resolution":[1280,720]}
    monkeypatch.setattr(M,"eligible",lambda s:True)
    monkeypatch.setattr(M.A,"current_manifest",lambda *a:(parent,meta))
    monkeypatch.setattr(M.A,"validate_test_media",lambda *a:None)
    @contextmanager
    def source(*a):yield None,None if loose else original
    monkeypatch.setattr(M.A,"source_game",source);monkeypatch.setattr(M.A,"checked_source",lambda *a:None)
    def load(path):
        d=Path(path).parent
        return {"source_sha256":e["source_sha256"],"patched_sha256":M.A.digest(d/"default.xbe"),
                "configuration":{"path":"default.xbe","ini_name":"xbetune-1.ini"},
                "ini_sha256":M.A.digest(d/"xbetune-1.ini")},[],48
    monkeypatch.setattr(M,"load",load)
    def prepare(media,exe,dest,meta,*args,configuration=None,**kw):
        import shutil
        assert M.A.digest(media/"default.xbe")==meta["source_sha256"]
        shutil.copytree(media,dest);shutil.copyfile(exe,dest/"default.xbe")
        if configuration:M.C.copy(exe.parent,dest,configuration)
    monkeypatch.setattr(M.A,"prepare_game_copy",prepare)
    return folder,root,original,s

def test_complete_controls_preserve_original_and_session(tmp_path,monkeypatch):
    folder,root,original,s=fixture(tmp_path,monkeypatch);before=copy.deepcopy(s)
    result=M.assemble(folder,s,root)
    assert result["ready"]==4 and result["status"]=="ready" and not result["guest_verified"]
    assert s==before and (original/"default.xbe").read_bytes()==b"original"
    for name in M.CONTROLS:
        d=root/name
        assert (d/"game/default.xbe").read_bytes()==(d/"default.xbe").read_bytes()
        assert (d/"game/texture.bin").read_bytes()==b"texture"
        assert (d/"game/xbetune.ini").read_bytes()==b"original game ini"
        if name in ("runtime-only","combined"):
            assert (d/"game/xbetune-1.ini").read_bytes()==(d/"xbetune-1.ini").read_bytes()

def test_loose_input_never_copies_adjacent_files(tmp_path,monkeypatch):
    folder,root,original,s=fixture(tmp_path,monkeypatch,loose=True)
    assert M.assemble(folder,s,root)["status"]=="executables_only"
    assert not (root/"clean/game").exists()

def test_bad_control_refused_before_copy(tmp_path,monkeypatch):
    folder,root,original,s=fixture(tmp_path,monkeypatch)
    (root/"combined/default.xbe").write_bytes(b"changed")
    with pytest.raises(PatchError,match="identity"):M.assemble(folder,s,root)
    assert not (root/"clean/game").exists()

def test_cancelled_controls_not_ready(tmp_path,monkeypatch):
    folder,root,original,s=fixture(tmp_path,monkeypatch)
    v=M.assemble(folder,s,root,stopped=lambda:True)
    assert v["ready"]==0 and all(r["status"]=="cancelled" for r in v["controls"])
