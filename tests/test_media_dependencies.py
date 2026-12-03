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
