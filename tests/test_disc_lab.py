"""Synthetic disc images and an emulated xdvdfs CLI; no copyrighted game data."""
from hashlib import sha256
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import pytest
from tests.synth import build
from xbetune import disc_lab
from xbetune.bridge_xemu import DiscBuildError


def inputs(tmp_path):
    source = tmp_path / "original.iso"
    source.write_bytes(b"DISC" + b"\0" * 8192)
    original = build()
    patched_bytes = bytearray(original)
    patched_bytes[-6:] = b"TESTED"
    patched = tmp_path / "test.xbe"
    patched.write_bytes(patched_bytes)
    manifest = tmp_path / (patched.name + ".xbetune-lab.json")
    manifest.write_text(json.dumps({
        "schema": "xbetune-lab-v1", "output_filename": patched.name,
        "source_sha256": sha256(original).hexdigest(),
        "patched_sha256": sha256(patched_bytes).hexdigest(),
    }))
    return source, original, patched, manifest


def simulate(monkeypatch, original, *, bad_readback=False, fail=None):
    calls = []
    def fake_run(argv, **kw):
        assert kw["shell"] is False
        assert kw["timeout"] == 3600
        assert Path(argv[0]) == Path(sys.executable)
        op = argv[1]
        calls.append(op)
        if op == fail:
            return SimpleNamespace(returncode=9, stderr="simulated error", stdout="")
        if op == "unpack":
            folder = Path(argv[3])
            folder.mkdir()
            (folder / "default.xbe").write_bytes(original)
            (folder / "scene.map").write_bytes(b"MAP")
        elif op == "pack":
            folder = Path(argv[2])
            assert (folder / "scene.map").read_bytes() == b"MAP"
            assert (folder / "default.xbe").read_bytes() != original
            (Path(argv[3]).parent / "source_xbe").write_bytes(
                (folder / "default.xbe").read_bytes())
            Path(argv[3]).write_bytes(b"PACK" + b"\0" * 4096)
        elif op == "copy-out":
            assert argv[3] == "default.xbe"
            result = (Path(argv[2]).parent / "source_xbe").read_bytes()
            Path(argv[4]).write_bytes(original if bad_readback else result)
        else:
            raise AssertionError("Unexpected xdvdfs operation: " + op)
        return SimpleNamespace(returncode=0, stderr="", stdout="")
    monkeypatch.setattr(disc_lab.subprocess, "run", fake_run)
    monkeypatch.setattr(disc_lab, "_packer",
                        lambda tool, backend: (Path(sys.executable), "xdvdfs"))
    return calls


def test_import_pack_and_verify(tmp_path, monkeypatch):
    source, original, patched, manifest = inputs(tmp_path)
    calls = simulate(monkeypatch, original)
    output = tmp_path / "result.iso"
    result = disc_lab.build_test_xiso_from_image(source, patched, output,
                                                  sys.executable, manifest_path=manifest)
    assert calls == ["unpack", "pack", "copy-out"]
    assert result["xbe_readback_verified"] is True
    report = json.loads((tmp_path / "result.iso.xbetune-xiso.json").read_text())
    assert report["native_720p_verified"] is False
    assert report["validation"] == "packed_xbe_readback_sha256_verified"
    assert source.read_bytes().startswith(b"DISC")
    assert not list(tmp_path.glob("xbetune-image-*"))


def test_wrong_original_revision_refused(tmp_path, monkeypatch):
    source, original, patched, manifest = inputs(tmp_path)
    calls = simulate(monkeypatch, original + b"WRONG")
    with pytest.raises(DiscBuildError, match="different default.xbe revision"):
        disc_lab.build_test_xiso_from_image(source, patched, tmp_path / "new.iso",
                                            sys.executable, manifest_path=manifest)
    assert calls == ["unpack"] and not (tmp_path / "new.iso").exists()


def test_modified_test_xbe_refused(tmp_path, monkeypatch):
    source, original, patched, manifest = inputs(tmp_path)
    calls = simulate(monkeypatch, original)
    patched.write_bytes(patched.read_bytes() + b"changed")
    with pytest.raises(DiscBuildError, match="does not match its Test Lab manifest"):
        disc_lab.build_test_xiso_from_image(source, patched, tmp_path / "new.iso",
                                            sys.executable, manifest_path=manifest)
    assert calls == ["unpack"]


def test_readback_mismatch_refuses_output(tmp_path, monkeypatch):
    source, original, patched, manifest = inputs(tmp_path)
    calls = simulate(monkeypatch, original, bad_readback=True)
    with pytest.raises(DiscBuildError, match="does not contain the expected patched XBE"):
        disc_lab.build_test_xiso_from_image(source, patched, tmp_path / "new.iso",
                                            sys.executable, manifest_path=manifest)
    assert calls == ["unpack", "pack", "copy-out"]
    assert not (tmp_path / "new.iso").exists()
    assert not list(tmp_path.glob("xbetune-image-*"))


def test_packing_failure_keeps_original(tmp_path, monkeypatch):
    source, original, patched, manifest = inputs(tmp_path)
    simulate(monkeypatch, original, fail="pack")
    with pytest.raises(DiscBuildError, match="simulated error"):
        disc_lab.build_test_xiso_from_image(source, patched, tmp_path / "new.iso",
                                            sys.executable, manifest_path=manifest)
    assert not (tmp_path / "new.iso").exists()
    assert source.read_bytes().startswith(b"DISC")


def test_existing_destination_never_overwritten(tmp_path, monkeypatch):
    source, original, patched, manifest = inputs(tmp_path)
    simulate(monkeypatch, original)
    dest = tmp_path / "existing.iso"
    dest.write_bytes(b"KEEP")
    with pytest.raises(DiscBuildError, match="already exists"):
        disc_lab.build_test_xiso_from_image(source, patched, dest,
                                            sys.executable, manifest_path=manifest)
    assert dest.read_bytes() == b"KEEP"
