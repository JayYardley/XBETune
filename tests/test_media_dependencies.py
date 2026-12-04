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


@pytest.mark.parametrize("value",["!/","#\\","$/","$C\\*","'/","(/","+\\","-\\","0#/","0C/","0\\","0u/","1\\","2/","6/","7\\","8/",":/"])
def test_machine_code_fragments_are_not_required_paths(value):
    c=classify(value)
    assert c is None or not c[2]

def test_phantom_crash_style_fragments_do_not_block_game_copy(tmp_path):
    # Regression fixture reproduces the reported false directory strings.
    fragments=[b"!/",b"#\\",b"$/",b"$C\\*",b"'/",b"(/",b"+\\",b"-\\",b"0#/",b"0C/",b"0\\",b"0u/",b"1\\",b"2/",b"6/",b"7\\",b"8/",b":/"]
    raw=bytearray(build())
    payload=b"\0".join(fragments+[b"optional/subfolder/",b"unused/%s.dat"])+b"\0"
    raw[0x2240:0x2240+len(payload)]=payload
    (tmp_path/"default.xbe").write_bytes(raw)
    (tmp_path/"asset.dat").write_bytes(b"asset")
    assert require(tmp_path)["ready"]

def test_relative_directory_is_advisory_but_explicit_directory_still_required(tmp_path):
    (tmp_path/"default.xbe").write_bytes(sample(b"optional\\folder\\",b"D:\\Maps\\",b"D:\\Movies\\%s.xmv"))
    report=check(tmp_path)
    assert len(report["missing"])==2
    assert all("optional" not in v for v in report["missing"])
    (tmp_path/"Maps").mkdir();(tmp_path/"Movies").mkdir()
    assert require(tmp_path)["ready"]

def test_optional_paths_cannot_exhaust_required_path_budget():
    from xbetune.xbe import Xbe
    from xbetune.media_dependencies import scan
    raw=bytearray(build())
    data=b"\0".join([f"optional{i}/".encode() for i in range(40)]+[b"D:\\required\\start.map"])+b"\0"
    raw[0x2240:0x2240+len(data)]=data
    report=scan(Xbe(raw),limit=8)
    assert not report["truncated"] and report["advisory_truncated"]
    assert any(v["required"] and v["path"]=="required/start.map" for v in report["references"])


def test_optional_budget_preserves_explicit_dynamic_disc_paths():
    from xbetune.xbe import Xbe
    from xbetune.media_dependencies import scan
    raw=bytearray(build())
    data=b"\0".join([f"optional{i}/".encode() for i in range(40)]+[b"D:\\Movies\\%s.xmv"])+b"\0"
    raw[0x2240:0x2240+len(data)]=data
    result=scan(Xbe(raw),limit=8)
    assert not result["truncated"] and result["advisory_truncated"]
    assert any(v["scope"]=="dynamic_media" and v["path"]=="Movies/%s.xmv" for v in result["references"])


def test_working_copy_tolerates_only_existing_unresolved_paths(tmp_path):
    import shutil
    from xbetune.media_dependencies import require_copy
    original=tmp_path/"original";original.mkdir()
    strings=[b"systemdata\\bump_light.tga",b"systemdata\\muteki01.tga",b"systemdata\\wave02.bmp",b"systemdata\\yurayuraTest.bmp"]
    (original/"default.xbe").write_bytes(sample(*strings))
    (original/"asset.dat").write_bytes(b"asset")
    (original/"empty").mkdir()
    copy=tmp_path/"copy";shutil.copytree(original,copy)
    with pytest.raises(DependencyError):require(copy)
    result=require_copy(copy,original)
    assert result["ready"] and len(result["preexisting_unresolved_paths"])==4
    (copy/"default.xbe").write_bytes(sample(*strings,b"D:\\new\\missing.map"))
    with pytest.raises(DependencyError,match="missing.map"):require_copy(copy,original)
    (copy/"default.xbe").write_bytes(sample(*strings))
    (copy/"asset.dat").unlink()
    with pytest.raises(DependencyError,match="inventory"):require_copy(copy,original)

def test_copy_never_waives_missing_assets_from_lone_xbe(tmp_path):
    import shutil
    from xbetune.media_dependencies import require_copy
    original=tmp_path/"original";original.mkdir()
    (original/"default.xbe").write_bytes(sample(b"D:\\maps\\start.map"))
    copy=tmp_path/"copy";shutil.copytree(original,copy)
    with pytest.raises(DependencyError,match="start.map"):require_copy(copy,original)
