"""Verify-and-repack an existing XISO using a Test Lab experiment.

The supplied disc image is read only. The original and patched default.xbe are
validated against the experiment manifest; extraction and packing happen in a
private temporary folder on the destination volume. After packing, xdvdfs must
read back the test XBE from the new XISO and confirm its SHA-256 before the
image is published. This proves which XBE is inside the image, *not* whether
it boots or internally renders at the requested resolution.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Callable, Optional

from .process_utils import quiet_process_kwargs
from .bridge_xemu import DiscBuildError, _file_hash, _packer, _read_manifest


def _run(argv: list[str], cwd: Path, action: str, timeout: int = 3600) -> None:
    """Use a fixed, documented tool interface; never execute shell templates."""
    try:
        result = subprocess.run(argv, **quiet_process_kwargs(), cwd=str(cwd), shell=False,
                                capture_output=True, text=True, timeout=timeout,
                                check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DiscBuildError(f"{action} failed: {exc}") from exc
    if result.returncode:
        msg = (result.stderr or result.stdout or 'no details')[-1200:]
        raise DiscBuildError(f"{action} failed (exit {result.returncode}): {msg}")


def _validate_extract(root: Path) -> Path:
    """Reject links and unsupported files, including inside nested directories."""
    if not root.is_dir() or root.is_symlink():
        raise DiscBuildError("The XISO extractor did not create a game folder")
    for parent, dirs, files in os.walk(root, followlinks=False):
        for name in (*dirs, *files):
            item = Path(parent) / name
            if item.is_symlink() or not (item.is_file() or item.is_dir()):
                raise DiscBuildError("Extracted image contains a link or special file: " + name)
    candidates = [p for p in root.iterdir() if p.name.lower() == 'default.xbe']
    if len(candidates) != 1 or not candidates[0].is_file():
        raise DiscBuildError("The XISO must contain exactly one default.xbe at its root")
    if candidates[0].read_bytes()[:4] != b'XBEH':
        raise DiscBuildError("Extracted default.xbe has an invalid Xbox executable header")
    return candidates[0]


def _publish_exclusively(source: Path, target: Path) -> None:
    """Fail closed on late destination conflicts; do not overwrite a file."""
    try:
        os.link(source, target)
    except FileExistsError as exc:
        raise DiscBuildError("A file was created at the output path during packing") from exc
    except OSError:
        try:
            with target.open('xb') as output, source.open('rb') as data:
                shutil.copyfileobj(data, output, length=4 * 1024 * 1024)
        except FileExistsError as exc:
            raise DiscBuildError("A file was created at the output path during packing") from exc
        except Exception:
            target.unlink(missing_ok=True)
            raise


def build_test_xiso_from_image(source_iso: str | Path, patched_xbe: str | Path,
                               out_iso: str | Path, tool: str, *,
                               manifest_path: str | Path,
                               progress: Optional[Callable[[str, int, int], None]] = None) -> dict:
    """Create a *new* XISO from a selected original image and test XBE.

    Only xdvdfs/xdvdfs-cli is supported for direct image input because its
    unpack, pack and copy-out interfaces are documented and can be checked in a
    round trip. A failed round-trip or missing manifest prevents publication.
    """
    status = progress or (lambda _stage, _done, _total: None)
    raw_iso = Path(source_iso).expanduser()
    raw_xbe = Path(patched_xbe).expanduser()
    raw_dest = Path(out_iso).expanduser()
    if raw_iso.is_symlink() or raw_xbe.is_symlink() or raw_dest.is_symlink():
        raise DiscBuildError("Linked source images, test files and output paths are not supported")
    try:
        iso = raw_iso.resolve(strict=True)
        test_xbe = raw_xbe.resolve(strict=True)
    except OSError as exc:
        raise DiscBuildError("Source XISO or patched XBE is missing") from exc
    dest = raw_dest.absolute()
    if not dest.parent.is_dir():
        raise DiscBuildError("Choose an existing output folder")
    dest = dest.parent.resolve() / dest.name
    report_path = Path(str(dest) + '.xbetune-xiso.json')
    if not iso.is_file() or iso.suffix.lower() not in ('.iso', '.xiso') or iso.stat().st_size <= 2048:
        raise DiscBuildError("Select an existing Original Xbox ISO/XISO image")
    if not test_xbe.is_file() or test_xbe.suffix.lower() != '.xbe':
        raise DiscBuildError("Select a Test Lab .xbe file")
    if not Path(manifest_path).is_file():
        raise DiscBuildError("Choose the Test Lab manifest for this test XBE")
    if dest in (iso, test_xbe) or dest.exists() or report_path.exists():
        raise DiscBuildError("The new XISO/report already exists or would replace an input")
    executable, backend = _packer(tool, None)
    if backend != 'xdvdfs':
        raise DiscBuildError("Direct XISO input requires xdvdfs or xdvdfs-cli (not extract-xiso)")
    source_stat = iso.stat()
    # Conservative check for an extracted copy and a new image; the temporary
    # extracted files are modified in place rather than copied a second time.
    required = 2 * source_stat.st_size + 128 * 1024 * 1024
    free = shutil.disk_usage(dest.parent).free
    if free < required:
        raise DiscBuildError(f"Not enough free space: roughly {required / 1024**3:.1f} GiB "
                             f"required and {free / 1024**3:.1f} GiB available")
    published = []
    try:
        with tempfile.TemporaryDirectory(prefix='xbetune-image-', dir=dest.parent) as staging:
            tmp = Path(staging)
            unpacked = tmp / 'game'
            status('Extracting original XISO to temporary storage', 0, 1)
            _run([str(executable), 'unpack', str(iso), str(unpacked)], tmp, 'XISO extraction')
            original_xbe = _validate_extract(unpacked)
            original_hash = _file_hash(original_xbe)
            manifest = _read_manifest(Path(manifest_path), test_xbe, original_xbe)
            expected_hash = str(manifest['patched_sha256']).lower()
            status('Verifying original game and prepared test XBE', 1, 1)
            # The archive is already staged in temporary storage. Replacing
            # default.xbe here never touches the original ISO or source XBE.
            shutil.copyfile(test_xbe, original_xbe)
            if _file_hash(original_xbe) != expected_hash:
                raise DiscBuildError('Test XBE changed while staging it')
            if iso.stat().st_size != source_stat.st_size or iso.stat().st_mtime_ns != source_stat.st_mtime_ns:
                raise DiscBuildError('Source ISO changed during extraction; refusing the result')
            from .media_dependencies import require, DependencyError
            status('Checking external game dependencies',0,1)
            try: dependency_report=require(unpacked)
            except DependencyError as exc:raise DiscBuildError(str(exc)) from exc
            image = tmp / 'prepared.iso'
            status('Repacking your test disc', 0, 1)
            _run([str(executable), 'pack', str(unpacked), str(image)], tmp, 'XISO packing')
            if not image.is_file() or image.stat().st_size <= 2048:
                raise DiscBuildError('Packer did not create a valid-sized disc image')
            # Critically, do not rely on the packer exit code. Read back the
            # executable from the newly created disc and verify the bytes.
            extracted = tmp / 'roundtrip-default.xbe'
            status('Checking the XBE inside the finished disc', 0, 1)
            _run([str(executable), 'copy-out', str(image), 'default.xbe', str(extracted)],
                 tmp, 'XISO executable verification')
            if not extracted.is_file() or _file_hash(extracted) != expected_hash:
                raise DiscBuildError('New disc does not contain the expected patched XBE')
            if dest.exists() or report_path.exists():
                raise DiscBuildError('Output was created while processing; refusing overwrite')
            _publish_exclusively(image, dest)
            published.append(dest)
            report = {
                'schema': 'xbetune-xiso-v1',
                'created_utc': datetime.now(timezone.utc).isoformat(),
                'source_iso': str(iso), 'source_iso_bytes': source_stat.st_size,
                'test_xbe': str(test_xbe),
                'test_manifest': str(Path(manifest_path).resolve()),
                'original_xbe_sha256': original_hash,
                'test_xbe_sha256': expected_hash,
                'expected_test_sha256': expected_hash,
                'output_filename': dest.name, 'iso_bytes': dest.stat().st_size,
                'packer': backend,
                'dependency_preflight':dependency_report,
                'validation': 'packed_xbe_readback_sha256_verified',
                'native_720p_verified': False,
            }
            with report_path.open('x', encoding='utf-8') as stream:
                published.append(report_path)
                json.dump(report, stream, indent=2)
            status('XISO contains the verified test XBE (rendering unverified)', 1, 1)
            return {'iso': str(dest), 'report': str(report_path),
                    'bytes': report['iso_bytes'], 'packer': backend,
                    'quality': 'UNVERIFIED', 'xbe_readback_verified': True}
    except Exception:
        for path in reversed(published):
            path.unlink(missing_ok=True)
        raise
