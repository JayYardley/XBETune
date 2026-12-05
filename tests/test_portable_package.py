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
