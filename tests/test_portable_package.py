import importlib.util
from pathlib import Path
import zipfile

import pytest

spec = importlib.util.spec_from_file_location("package_portable", Path(__file__).resolve().parents[1] / "scripts/package_portable.py")
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)

def populate(dist):
    for name in P.REQUIRED - {"START-HERE.txt"}:
        f = dist / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(b"fixture")
    for app in P.APPS:
        f = dist / app / "_internal" / "python.dll"
        f.parent.mkdir(parents=True)
        f.write_bytes(app.encode())

def test_all_three_portable_apps_preserve_private_runtimes(tmp_path):
    populate(tmp_path)
    (tmp_path / "old.zip").write_bytes(b"ignored")
    path = P.package(tmp_path)
    assert path.name == P.ARCHIVE
    with zipfile.ZipFile(path) as z:
        assert "old.zip" not in z.namelist()
        assert P.REQUIRED <= set(z.namelist())
        for app in P.APPS:
            assert z.read(app + "/_internal/python.dll") == app.encode()
    assert P.verify(path) == path

def test_missing_exe_refuses_incomplete_archive(tmp_path):
    populate(tmp_path)
    (tmp_path / "xbetune-ini-editor/xbetune-ini-editor.exe").unlink()
    with pytest.raises(ValueError, match="Missing or empty"):
        P.package(tmp_path)
    assert not (tmp_path / P.ARCHIVE).exists()

def test_missing_private_runtime_refuses_archive(tmp_path):
    populate(tmp_path)
    (tmp_path / "diag-overlay-patcher/_internal/python.dll").unlink()
    with pytest.raises(ValueError, match="Missing private runtime"):
        P.package(tmp_path)

def test_archive_traversal_refused(tmp_path):
    path = tmp_path / "bad.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("../escape.exe", b"bad")
    with pytest.raises(ValueError, match="Unsafe"):
        P.verify(path)


def test_split_packages_and_release_index(tmp_path):
    from xbetune import app_updates as U
    import json
    populate(tmp_path)
    identity={"schema":"xbetune-build-identity-v1","development_revision":98,"commit":"a"*40,"build_origin":"ci_checkout"}
    (tmp_path/"XBETune-Debug/BUILD-IDENTITY.json").write_text(json.dumps(identity))
    paths=P.split_package(tmp_path)
    assert len(paths)==3
    for app,path in zip(U.APPS,paths):
        with zipfile.ZipFile(path) as z:
            assert all(name.startswith(app+"/") for name in z.namelist())
            assert json.loads(z.read(app+"/BUILD-IDENTITY.json"))["application"]==app
    idx=P.release_index(tmp_path,"v0.6.2-debug.123","a"*40)
    assert set(json.loads(idx.read_text())["applications"])==set(U.APPS)
