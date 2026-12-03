from pathlib import Path
import pytest
from tests.synth import build
from xbetune.media_dependencies import check,require,DependencyError,classify
from xbetune.bridge_xemu import build_test_xiso,DiscBuildError

def sample(*strings):
    raw=bytearray(build())
    for i,s in enumerate(strings):
        at=0x2240+i*100;data=s+b"\0";raw[at:at+len(data)]=data
    return raw

def test_standalone_and_required_assets(tmp_path):
    (tmp_path/"default.xbe").write_bytes(build())
    assert check(tmp_path)["ready"]
    (tmp_path/"default.xbe").write_bytes(sample(b"D:\\Maps\\start.map",b"D:\\Movies\\",b"E:\\UDATA\\save.dat"))
    report=check(tmp_path)
    assert not report["ready"] and len(report["missing"])==2
    (tmp_path/"maps").mkdir();(tmp_path/"maps"/"START.MAP").write_bytes(b"map")
    (tmp_path/"movies").mkdir()
    assert require(tmp_path)["ready"]
    assert classify(r"E:\UDATA\save.dat")[1]=="system_or_external"

def test_wrong_directory_does_not_satisfy_dependency(tmp_path):
    (tmp_path/"default.xbe").write_bytes(sample(b"D:\\maps\\start.map"))
    (tmp_path/"start.map").write_bytes(b"wrong location")
    with pytest.raises(DependencyError,match="start.map"):require(tmp_path)

def test_transitive_xbe_dependencies(tmp_path):
    (tmp_path/"default.xbe").write_bytes(sample(b"menus\\credits.xbe"))
    (tmp_path/"menus").mkdir()
    (tmp_path/"menus"/"credits.xbe").write_bytes(sample(b"D:\\movies\\credits.xmv"))
    assert not check(tmp_path)["ready"]
    (tmp_path/"movies").mkdir();(tmp_path/"movies"/"credits.xmv").write_bytes(b"movie")
    assert require(tmp_path)["ready"]


def test_utf16_and_wildcard_directory(tmp_path):
    raw=bytearray(build())
    text="D:\\movies\\intro.xmv".encode("utf-16le")+b"\0\0"
    raw[0x2240:0x2240+len(text)]=text
    (tmp_path/"default.xbe").write_bytes(raw)
    assert not check(tmp_path)["ready"]
    (tmp_path/"movies").mkdir()
    (tmp_path/"movies"/"intro.xmv").write_bytes(b"video")
    assert check(tmp_path)["ready"]

def test_pack_refuses_missing_asset_before_packer_runs(tmp_path,monkeypatch):
    import sys
    from xbetune import bridge_xemu
    root=tmp_path/"game";root.mkdir()
    raw=sample(b"D:\\maps\\start.map")
    (root/"default.xbe").write_bytes(raw)
    patched=tmp_path/"patch.xbe";patched.write_bytes(raw)
    monkeypatch.setattr(bridge_xemu.subprocess,"run",lambda *a,**k:pytest.fail("Packer must not run"))
    with pytest.raises(DiscBuildError,match="Missing or unresolved game dependencies"):
        build_test_xiso(root,patched,tmp_path/"test.iso",sys.executable,backend="xdvdfs")
    assert not (tmp_path/"test.iso").exists()


def test_analysis_records_dependencies_and_file_call(tmp_path):
    from xbetune.xbe import Xbe
    from xbetune.analysis import Analyzer
    from types import SimpleNamespace
    a=Analyzer(Xbe(sample(b"D:\\maps\\start.map")),kb=None)
    va=a.xbe.entry_point
    a.res.funcs[va]=SimpleNamespace(va=va,fp=None,kernel_calls=[(va,202,[])])
    a.find_media_dependencies()
    assert any(f.category=="external_asset" and "start.map" in f.title for f in a.res.findings)
    assert any(f.category=="file_io" and f.title=="NtOpenFile" for f in a.res.findings)
    assert a.res.stats["media_dependencies"]["references"]

def test_extensionless_media_directory(tmp_path):
    (tmp_path/"default.xbe").write_bytes(sample(b"D:\\Media"))
    assert not check(tmp_path)["ready"]
    (tmp_path/"media").mkdir()
    assert check(tmp_path)["ready"]
