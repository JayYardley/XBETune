"""Safe, opt-in xemu/XISO test workflow.

XBETune only repacks an extracted game directory the user supplies. The original
folder and XBE remain unmodified; every output is a new file. Successful
packing or launching is not proof of native 720p rendering. No shell commands
are executed from a user-supplied template.
"""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from .process_utils import quiet_process_kwargs
import tempfile
import time
from typing import Callable, Optional

import numpy as np
from PIL import Image


class DiscBuildError(ValueError):
    """An XISO cannot be built safely from the selected files."""


def _file_hash(path: Path) -> str:
    h = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def discover_packers() -> list[tuple[str, str]]:
    """Discover known XDVDFS/XISO packers on PATH without running them."""
    available = []
    for name, backend in (("xdvdfs", "xdvdfs"), ("xdvdfs-cli", "xdvdfs"),
                          ("extract-xiso", "extract-xiso")):
        candidate = shutil.which(name)
        if candidate and candidate not in {v for v, _ in available}:
            available.append((candidate, backend))
    return available


def _packer(tool: str, backend: Optional[str]) -> tuple[Path, str]:
    if not tool:
        raise DiscBuildError("Select xdvdfs.exe or extract-xiso.exe to create a disc image")
    located = shutil.which(str(tool)) or str(tool)
    path = Path(located).expanduser().absolute()
    if not path.is_file():
        raise DiscBuildError("XISO packer not found: " + str(tool))
    name = path.stem.lower()
    inferred = ("xdvdfs" if name in ("xdvdfs", "xdvdfs-cli") else
                "extract-xiso" if name == "extract-xiso" else None)
    if backend is None and inferred is None:
        raise DiscBuildError("Unknown packing tool. Choose xdvdfs or extract-xiso, or specify its backend explicitly")
    selected = backend or inferred
    if selected not in ("xdvdfs", "extract-xiso"):
        raise DiscBuildError("Unsupported packing backend: " + str(selected))
    return path, selected


def _inside(path: Path, parent: Path) -> bool:
    return path == parent or parent in path.parents


def _read_manifest(path: Path, patched: Path, root_exe: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        raise DiscBuildError("Cannot read the Test Lab manifest: " + str(exc)) from exc
    if data.get("schema") != "xbetune-lab-v1":
        raise DiscBuildError("Not a supported Test Lab manifest")
    declared_name = data.get("output_filename", "")
    if (not isinstance(declared_name, str) or not declared_name or
            Path(declared_name).name != declared_name or declared_name != patched.name):
        raise DiscBuildError("Manifest identifies a different test XBE")
    if not re.fullmatch(r"[0-9a-f]{64}", str(data.get("patched_sha256", "")), flags=re.I):
        raise DiscBuildError("Manifest has no valid patched-XBE hash")
    if _file_hash(patched) != data["patched_sha256"].lower():
        raise DiscBuildError("Patched XBE does not match its Test Lab manifest")
    if _file_hash(root_exe) != str(data.get("source_sha256", "")).lower():
        raise DiscBuildError("Game folder contains a different default.xbe revision. Select the folder for the original analyzed game")
    return data


def build_test_xiso(game_dir: str | Path, patched_xbe: str | Path, out_iso: str | Path, tool: str,
                    *, manifest_path: str | Path | None = None, backend: Optional[str] = None,
                    progress: Optional[Callable[[str, int, int], None]] = None, baseline_confirmed: bool = False, configuration: dict | None = None) -> dict:
    """Repack an extracted folder with the Test Lab's patched default.xbe.

    Every file is staged by copying (rather than hardlinking) to preserve the
    original game's bytes even if a third-party packer misbehaves. A temporary
    output is published exclusively, without overwriting existing files.
    When a Test Lab manifest is provided, both input XBE hashes are checked.
    """
    status = progress or (lambda stage, current, total: None)
    root_input = Path(game_dir).expanduser()
    patched_input = Path(patched_xbe).expanduser()
    chosen_output = Path(out_iso).expanduser().absolute()
    output = chosen_output.parent.resolve() / chosen_output.name
    if root_input.is_symlink() or patched_input.is_symlink():
        raise DiscBuildError("Symbolic-link game folders or test XBEs are not supported")
    root = root_input.resolve(strict=True)
    patched = patched_input.resolve(strict=True)
    if not root.is_dir():
        raise DiscBuildError("Select an extracted Xbox game folder, not an ISO file")
    if not patched.is_file() or patched.suffix.lower() != ".xbe":
        raise DiscBuildError("Select a patched .xbe produced by the Test Lab")
    with patched.open("rb") as fp:
        if fp.read(4) != b"XBEH":
            raise DiscBuildError("Patched file does not have an Original Xbox XBE header")
    candidates = [p for p in root.iterdir() if p.name.lower() == "default.xbe"]
    if len(candidates) != 1 or not candidates[0].is_file() or candidates[0].is_symlink():
        raise DiscBuildError("The extracted game folder must contain exactly one unmodified default.xbe")
    original = candidates[0]
    if _inside(output, root):
        raise DiscBuildError("Place the new XISO outside the original game folder")
    if _inside(output, patched):
        raise DiscBuildError("Cannot use the patched XBE as the disc output")
    if not output.parent.is_dir():
        raise DiscBuildError("The output folder does not exist")
    sidecar = Path(str(output) + ".xbetune-xiso.json")
    if output.exists() or sidecar.exists():
        raise DiscBuildError("The XISO or its report already exists. Choose a new filename")
    if manifest_path is not None:
        manifest = _read_manifest(Path(manifest_path), patched, original)
    else:
        manifest = None
        status("No test manifest selected: game revision is not independently verified", 0, 1)
    packer, kind = _packer(tool, backend)

    # Snapshot relative file paths before copying to reject links and special
    # files; a symlink could otherwise escape the selected game folder.
    entries: list[tuple[Path, Path]] = []
    directories: list[Path] = []
    total_bytes = 0
    for base, dirs, files in os.walk(root, followlinks=False):
        base_path = Path(base)
        for name in dirs:
            if (base_path / name).is_symlink():
                raise DiscBuildError("Game folder contains a symbolic-link directory: " + name)
            directories.append((base_path/name).relative_to(root))
        for name in files:
            source = base_path / name
            if source.is_symlink() or not source.is_file():
                raise DiscBuildError("Game folder contains a linked or special file: " + str(source))
            if source == original:
                continue  # always use the separately verified test XBE
            # Don't accidentally include local experiment journals in a disc.
            if name.lower().endswith((".xbetune-patch.json", ".xbetune-lab.json", ".xbetune-xiso.json")):
                continue
            entries.append((source, source.relative_to(root)))
            total_bytes += source.stat().st_size
    total_bytes += patched.stat().st_size
    # Staging copies the extracted game then the packer writes another similar-
    # sized image. It is not useful to start a multi-GB operation that cannot
    # fit on the selected destination volume.
    free = shutil.disk_usage(output.parent).free
    required = 2 * total_bytes + 128 * 1024 * 1024
    if free < required:
        raise DiscBuildError(f"Not enough free space for temporary game copies and the XISO: "
                             f"roughly {required / (1024**3):.1f} GiB required, "
                             f"{free / (1024**3):.1f} GiB available. Choose a drive with more free space")
    completed = 0
    made = []
    try:
        with tempfile.TemporaryDirectory(prefix="xbetune-xiso-", dir=output.parent) as temp:
            tmp = Path(temp)
            staging = tmp / "game"
            staging.mkdir()
            for rel in directories:(staging/rel).mkdir(parents=True,exist_ok=True)
            status("Preparing extracted game files", 0, total_bytes)
            for source, rel in entries:
                dest = staging / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, dest)
                completed += source.stat().st_size
                status("Preparing extracted game files", completed, total_bytes)
            shutil.copy2(patched, staging / "default.xbe")
            completed += patched.stat().st_size
            status("Preparing extracted game files", completed, total_bytes)
            if manifest and _file_hash(staging / "default.xbe") != manifest["patched_sha256"].lower():
                raise DiscBuildError("Staged test XBE failed its hash check; input changed during copying")
            from .media_dependencies import require,require_copy, DependencyError
            status("Checking external game dependencies",0,1)
            if baseline_confirmed and (not manifest or _file_hash(original)!=manifest["source_sha256"].lower()):
                raise DiscBuildError("Confirmed baseline requires an exact original manifest")
            try: dependency_report=require_copy(staging,root) if baseline_confirmed else require(staging)
            except DependencyError as exc:raise DiscBuildError(str(exc)) from exc
            if configuration:
                from . import patch_config as C
                C.copy(patched.parent,staging,configuration)
                if kind != "xdvdfs":raise DiscBuildError("xdvdfs is required to verify patch configuration")
            tmp_iso = tmp / "test.iso"
            if kind == "xdvdfs":
                argv = [str(packer), "pack", str(staging), str(tmp_iso)]
                expected_output = tmp_iso
            else:
                # extract-xiso's positional output argument is a *filename*.
                argv = [str(packer), "-c", str(staging), str(tmp_iso)]
                expected_output = tmp_iso
            status("Creating XISO (this can take time for large games)", 0, 1)
            try:
                completed_proc = subprocess.run(argv, **quiet_process_kwargs(), cwd=str(tmp), shell=False, check=False,
                                                capture_output=True, text=True, timeout=3600)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise DiscBuildError("XISO packing tool failed to start/finish: " + str(exc)) from exc
            if completed_proc.returncode:
                details = (completed_proc.stderr or completed_proc.stdout or "no details")[-1500:]
                raise DiscBuildError(f"XISO packer exited with code {completed_proc.returncode}: {details}")
            if not expected_output.is_file() or expected_output.stat().st_size < 2048:
                raise DiscBuildError("XISO tool returned success but did not create a valid-sized output file")
            # Independently retrieve the default.xbe from a newly packed xdvdfs
            # image; never mistake packer success for verified disc contents.
            readback_verified = False
            if kind == "xdvdfs":
                roundtrip = tmp / "roundtrip-default.xbe"
                status("Verifying the finished disc contains your test XBE", 0, 1)
                argv = [str(packer), "copy-out", str(expected_output), "default.xbe", str(roundtrip)]
                try:
                    checked = subprocess.run(argv, **quiet_process_kwargs(), cwd=str(tmp), shell=False, check=False,
                                             capture_output=True, text=True, timeout=3600)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    raise DiscBuildError("Could not independently verify the XBE inside the new disc: " + str(exc)) from exc
                if checked.returncode or not roundtrip.is_file() or _file_hash(roundtrip) != _file_hash(patched):
                    raise DiscBuildError("Packed image does not contain the expected test XBE; refusing to publish")
                if configuration:
                    roundtrip_config = tmp / "roundtrip-config.ini"
                    checked = subprocess.run([str(packer), "copy-out", str(expected_output), configuration["name"], str(roundtrip_config)], **quiet_process_kwargs(), cwd=str(tmp), shell=False, check=False, capture_output=True, text=True, timeout=3600)
                    if checked.returncode or not roundtrip_config.is_file() or roundtrip_config.read_bytes() != C.verify(patched.parent,configuration):
                        raise DiscBuildError("Packed image does not contain expected patch configuration")
                readback_verified = True
            # Atomic exclusive publish: never replace another user's file.
            try:
                os.link(expected_output, output)
                made.append(output)
            except FileExistsError as exc:
                raise DiscBuildError("Another file was created at the output path during packing") from exc
            except OSError:
                with output.open("xb") as target, expected_output.open("rb") as source:
                    made.append(output)
                    shutil.copyfileobj(source, target, length=4 * 1024 * 1024)
            report = {
                "schema": "xbetune-xiso-v1",
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "source_folder": str(root), "test_xbe": str(patched),
                "test_manifest": str(Path(manifest_path).resolve()) if manifest_path else None,
                "original_xbe_sha256": _file_hash(original),
                "test_xbe_sha256": _file_hash(patched),
                "expected_test_sha256": manifest["patched_sha256"] if manifest else None,
                "output_filename": output.name, "iso_bytes": output.stat().st_size,
                "packer": kind,
                "dependency_preflight":dependency_report,
                "validation": ("packed_xbe_readback_sha256_verified" if readback_verified else
                               "packer_completed; disc_contents_not_independently_verified"),
                "native_720p_verified": False,
                "xbe_readback_verified": readback_verified,
            }
            with sidecar.open("x", encoding="utf-8") as stream:
                made.append(sidecar)
                json.dump(report, stream, indent=2)
            status("Disc image ready for xemu (rendering remains unverified)", 1, 1)
            return {"iso": str(output), "report": str(sidecar), "bytes": report["iso_bytes"],
                    "packer": kind, "quality": "UNVERIFIED",
                    "xbe_readback_verified": readback_verified,
                    "preexisting_unresolved_count":len(dependency_report.get("preexisting_unresolved_paths",[]))}
    except Exception:
        for p in reversed(made):
            p.unlink(missing_ok=True)
        raise


def build_iso(game_dir: str, patched_xbe: str, xiso_cmd: str, out_iso: str):
    """Backward-compatible CLI wrapper; only documented packers, never shell.

    Old free-form command templates are deliberately rejected because invoking
    them with shell=True can execute arbitrary additional commands.
    """
    import shlex
    try:
        tokens = shlex.split(xiso_cmd)
    except ValueError as exc:
        raise DiscBuildError("Invalid XISO command: " + str(exc)) from exc
    if len(tokens) != 4 or tokens[2:] != ["{dir}", "{iso}"]:
        raise DiscBuildError("Use 'xdvdfs pack {dir} {iso}' or 'extract-xiso -c {dir} {iso}'")
    backend = {"pack": "xdvdfs", "-c": "extract-xiso"}.get(tokens[1])
    if backend is None:
        raise DiscBuildError("Unsupported XISO command mode; use xdvdfs pack or extract-xiso -c")
    name = Path(tokens[0]).stem.lower()
    if name not in (("xdvdfs", "xdvdfs-cli") if backend == "xdvdfs" else ("extract-xiso",)):
        raise DiscBuildError("Unsupported XISO command executable; only xdvdfs or extract-xiso is allowed")
    return build_test_xiso(game_dir, patched_xbe, out_iso, tokens[0], backend=backend)["iso"]


def run_and_capture(xemu_path: str, iso: str, seconds: float, shot_path: str, extra_args=()):
    """Experimental timed capture of the primary screen, not a GPU-buffer proof."""
    import mss  # lazy optional dependency
    proc = subprocess.Popen([xemu_path, "-dvd_path", iso, *extra_args], **quiet_process_kwargs())
    try:
        time.sleep(seconds)
        with mss.mss() as sct:
            shot = sct.grab(sct.monitors[1])
            Image.frombytes("RGB", shot.size, shot.rgb).save(shot_path)
    finally:
        proc.terminate()
    return shot_path


def diff_images(a_path: str, b_path: str, diff_out: str | None = None) -> dict:
    """Pixel difference only for equal-size captures; never silently upscale."""
    first = Image.open(a_path).convert("RGB")
    second = Image.open(b_path).convert("RGB")
    if first.size != second.size:
        raise ValueError(f"Capture sizes differ: baseline {first.width}×{first.height} versus test "
                         f"{second.width}×{second.height}. No pixel score calculated; "
                         "capture both with identical output sizes or compare them visually.")
    a = np.asarray(first).astype(np.int16)
    b = np.asarray(second).astype(np.int16)
    d = np.abs(a - b)
    if diff_out:
        Image.fromarray(np.clip(d * 4, 0, 255).astype(np.uint8)).save(diff_out)
    return {"mean_abs_diff": float(d.mean()), "pct_pixels_changed": float((d.max(2) > 16).mean() * 100),
            "identical": bool((d == 0).all()), "dimensions": [first.width, first.height],
            "native_720p_proven": False}
