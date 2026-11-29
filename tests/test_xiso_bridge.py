"""Safe one-click XISO handoff; no copyrighted assets or external executables."""
from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import numpy as np
from PIL import Image
import pytest

from tests.synth import build
from xbetune import bridge_xemu as xemu


def _game(tmp_path):
    game = tmp_path / "game"
    game.mkdir()
    original = build()
    (game / "default.xbe").write_bytes(original)
    (game / "scene.map").write_bytes(b"map" * 1500)
    (game / "file.xbetune-patch.json").write_text("private patch info")
    patched = tmp_path / "stage-2.xbe"
    patched_bytes = bytearray(original)
    patched_bytes[-4:] = b"TEST"
    patched.write_bytes(patched_bytes)
    manifest = tmp_path / (patched.name + ".xbetune-lab.json")
    manifest.write_text(json.dumps({"schema": "xbetune-lab-v1", "output_filename": patched.name,
                                   "source_sha256": sha256(original).hexdigest(),
                                   "patched_sha256": sha256(patched_bytes).hexdigest()}))
    return game, patched, manifest


def _run_fake(monkeypatch, expect="xdvdfs", fail=False):
    calls = []
    def fake_run(argv, **kwargs):
        assert kwargs.get("shell") is False
        if argv[1] == "copy-out":
            assert len(argv) == 5 and expect == "xdvdfs"
            Path(argv[4]).write_bytes(calls[0][2])
            return SimpleNamespace(returncode=0, stderr="", stdout="")
        assert len(argv) == 4
        assert argv[1] == ("pack" if expect == "xdvdfs" else "-c")
        staged = Path(argv[2])
        assert staged.joinpath("default.xbe").is_file()
        assert staged.joinpath("scene.map").read_bytes() == b"map" * 1500
        assert not staged.joinpath("file.xbetune-patch.json").exists()
        calls.append((argv, kwargs, staged.joinpath("default.xbe").read_bytes()))
        if fail:
            return SimpleNamespace(returncode=1, stderr="simulated error", stdout="")
        Path(argv[3]).write_bytes(b"ISOFAKE!" + b"\x00" * 4096)
        return SimpleNamespace(returncode=0, stderr="", stdout="")
    monkeypatch.setattr(xemu.subprocess, "run", fake_run)
    return calls


def test_packer_creates_isolated_output_and_report(tmp_path, monkeypatch):
    game, patched, manifest = _game(tmp_path)
    calls = _run_fake(monkeypatch)
    status = []
    output = tmp_path / "new-test.iso"
    src_before = (game / "default.xbe").read_bytes()
    result = xemu.build_test_xiso(game, patched, output, sys.executable, backend="xdvdfs",
                                  manifest_path=manifest,
                                  progress=lambda name, current, total: status.append((name,current,total)))
    assert output.exists() and output.stat().st_size > 2048
    assert calls and calls[0][2] == patched.read_bytes()
    assert (game / "default.xbe").read_bytes() == src_before
    assert result["quality"] == "UNVERIFIED"
    assert status[-1][0].startswith("Disc image ready")
    report = json.loads(Path(result["report"]).read_text())
    assert report["schema"] == "xbetune-xiso-v1"
    assert report["native_720p_verified"] is False
    assert report["xbe_readback_verified"] is True
    assert result["xbe_readback_verified"] is True
    assert report["validation"] == "packed_xbe_readback_sha256_verified"
    assert report["test_xbe_sha256"] == sha256(patched.read_bytes()).hexdigest()
    with pytest.raises(xemu.DiscBuildError, match="already exists"):
        xemu.build_test_xiso(game, patched, output, sys.executable, backend="xdvdfs", manifest_path=manifest)


def test_wrong_game_version_refused_before_tool_runs(tmp_path, monkeypatch):
    game, patched, manifest = _game(tmp_path)
    calls = _run_fake(monkeypatch)
    (game / "default.xbe").write_bytes(build() + b"not-original")
    output = tmp_path / "test.iso"
    with pytest.raises(xemu.DiscBuildError, match="different default.xbe revision"):
        xemu.build_test_xiso(game, patched, output, sys.executable, backend="xdvdfs", manifest_path=manifest)
    assert not output.exists() and not calls


def test_wrong_test_xbe_refused_before_tool_runs(tmp_path, monkeypatch):
    game, patched, manifest = _game(tmp_path)
    calls = _run_fake(monkeypatch)
    patched.write_bytes(patched.read_bytes() + b"tampered")
    with pytest.raises(xemu.DiscBuildError, match="does not match its Test Lab manifest"):
        xemu.build_test_xiso(game, patched, tmp_path / "test.iso", sys.executable, backend="xdvdfs", manifest_path=manifest)
    assert not calls


def test_source_folder_outfile_and_symlinks_are_refused(tmp_path, monkeypatch):
    game, patched, manifest = _game(tmp_path)
    calls = _run_fake(monkeypatch)
    with pytest.raises(xemu.DiscBuildError, match="outside the original game folder"):
        xemu.build_test_xiso(game, patched, game / "bad.iso", sys.executable, backend="xdvdfs", manifest_path=manifest)
    ext = tmp_path / "outside.bin"
    ext.write_bytes(b"secret")
    try:
        (game / "external.map").symlink_to(ext)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation requires OS privileges")
    with pytest.raises(xemu.DiscBuildError, match="linked or special file"):
        xemu.build_test_xiso(game, patched, tmp_path / "bad.iso", sys.executable, backend="xdvdfs", manifest_path=manifest)
    assert not calls


def test_packaging_failure_cleans_output(tmp_path, monkeypatch):
    game, patched, manifest = _game(tmp_path)
    _run_fake(monkeypatch, fail=True)
    output = tmp_path / "test.iso"
    with pytest.raises(xemu.DiscBuildError, match="simulated error"):
        xemu.build_test_xiso(game, patched, output, sys.executable, backend="xdvdfs", manifest_path=manifest)
    assert not output.exists() and not Path(str(output) + ".xbetune-xiso.json").exists()
    assert not list(tmp_path.glob("xbetune-xiso-*"))


def test_no_shell_command_templates(tmp_path):
    game, patched, _ = _game(tmp_path)
    with pytest.raises(xemu.DiscBuildError, match="Use 'xdvdfs"):
        xemu.build_iso(str(game), str(patched), "xdvdfs pack {dir} {iso}; echo BAD", str(tmp_path / "test.iso"))
    with pytest.raises(xemu.DiscBuildError, match="Unsupported XISO command"):
        xemu.build_iso(str(game), str(patched), "echo pack {dir} {iso}", str(tmp_path / "test.iso"))


def test_mismatched_screenshot_sizes_cannot_fake_pixel_comparison(tmp_path):
    a = tmp_path / "before.png"
    b = tmp_path / "after.png"
    Image.fromarray(np.zeros((480,640,3), dtype=np.uint8)).save(a)
    Image.fromarray(np.zeros((720,1280,3), dtype=np.uint8)).save(b)
    with pytest.raises(ValueError, match="Capture sizes differ"):
        xemu.diff_images(str(a), str(b))
    assert not (tmp_path / "diff.png").exists()


def test_equal_screenshot_comparison_is_marked_not_native_proof(tmp_path):
    a = tmp_path / "a.png"
    b = tmp_path / "b.png"
    Image.new("RGB", (64, 64), (10, 20, 30)).save(a)
    Image.new("RGB", (64, 64), (10, 20, 30)).save(b)
    evidence = xemu.diff_images(str(a), str(b))
    assert evidence["identical"] and evidence["pct_pixels_changed"] == 0
    assert evidence["dimensions"] == [64, 64]
    assert evidence["native_720p_proven"] is False


def test_missing_test_xbe_cannot_receive_false_positive_outcome(tmp_path):
    from xbetune.test_lab import record_test
    game, patched, manifest = _game(tmp_path)
    patched.unlink()
    with pytest.raises(ValueError, match="Test XBE is missing"):
        record_test(manifest, environment="xemu", boots=True, displayed=True,
                    perspective_ok=True, hud_ok=True)
