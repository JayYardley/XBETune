import pytest
from xbetune import incremental_output as I,patch_config as C,auto_pipeline as A
from xbetune.patch import PatchError

def test_static_pair_is_small_versioned_and_verified(tmp_path):
    x=tmp_path/"default.xbe";x.write_bytes(b"patched")
    meta={"source_sha256":"a"*64,"patched_sha256":A.digest(x),"stage":"trial","patch_ids":["test"]}
    cfg=C.write(tmp_path,[C.single_row("default.xbe",meta)])
    c={"configuration":cfg,"configuration_path":"default.xbe"}
    info=I.single(tmp_path,c,meta);c["incremental"]=info
    root=I.verify_single(tmp_path,c,meta)
    assert set(p.name for p in root.iterdir())=={info["launch"],info["files"][0]["path"]}
    assert (root/info["launch"]).read_bytes()==x.read_bytes()
    assert I.single(tmp_path,c,meta)==info
    (root/info["launch"]).write_bytes(b"wrong")
    with pytest.raises(PatchError):I.verify_single(tmp_path,c,meta)

def test_multi_only_changed_relative_paths(tmp_path):
    game=tmp_path/"game";game.mkdir();(game/"sub").mkdir()
    (game/"default.xbe").write_bytes(b"unchanged");(game/"sub"/"engine.xbe").write_bytes(b"patch")
    a=A.digest(game/"default.xbe");b=A.digest(game/"sub"/"engine.xbe")
    rows=[{"path":"default.xbe","source_sha256":a,"patched_sha256":a,"status":"unchanged"},
          C.single_row("sub/engine.xbe",{"source_sha256":"a"*64,"patched_sha256":b,"stage":"test","patch_ids":["test"]})]
    cfg=C.write(tmp_path,rows);info=I.multi(tmp_path,rows,cfg)
    root=I.verify_multi(tmp_path,rows,cfg,info)
    assert not (root/"default.xbe").exists()
    assert (root/"sub"/"engine.xbe").read_bytes()==b"patch" and (root/cfg["name"]).is_file()
    assert {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}=={"sub/engine.xbe",cfg["name"]}
