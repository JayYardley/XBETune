"""Attempt *each* XBE from complete game media in isolated, time-limited xemu runs.

For non-default XBEs a disposable copy is substituted as root default.xbe,
while every other game asset remains alongside it. This is a *smoke attempt*,
not an authentic launch-chain reproduction; launch parameters and save context
may differ. Never classify missing assets/entry points as broken video output.
"""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import json
import os
import shutil
import subprocess
import tempfile
from typing import Callable

from .process_utils import quiet_process_kwargs
from .game_coverage import GameCoverage, GameSourceError, scan_game_folder, staged_game, _safe_tree, _require_tool
from .xemu_telemetry import run_unattended_xemu


def _digest(path: Path) -> str:
    digest = sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _external(argv: list[str], label: str, timeout: int = 3600) -> None:
    try:
        p = subprocess.run(argv, **quiet_process_kwargs(), shell=False, capture_output=True, text=True,
                           timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GameSourceError(f'{label}: {exc}') from exc
    if p.returncode:
        raise GameSourceError(f'{label}: {(p.stderr or p.stdout or str(p.returncode))[-700:]}')


def run_game_suite(source: str | Path, *, xemu: str | Path, xdvdfs: str,
                   cci_converter: str | None = None, seconds: int = 20,
                   output_report: str | Path | None = None,
                   progress: Callable[[str,int,int],None] | None = None,
                   cancel: Callable[[],bool] | None = None,
                   headless: bool = True, firmware=None) -> dict:
    """Attempt all parseable XBEs sequentially with source media left untouched.

    ISO building, game boot and GPU tracing are separate: no successful exit,
    runtime interval or video-mode trace becomes native-720p verification.
    """
    notify = progress or (lambda _stage,_index,_count: None)
    interrupted = cancel or (lambda: False)
    packer = _require_tool(xdvdfs, ('xdvdfs','xdvdfs-cli'))
    report_path = Path(output_report).expanduser().absolute() if output_report else None
    if report_path and (report_path.exists() or not report_path.parent.is_dir()):
        raise GameSourceError('Choose a new report filename in an existing directory')
    with staged_game(source, xdvdfs=str(packer), cci_converter=cci_converter) as root:
        coverage = scan_game_folder(root, source_name=str(Path(source).resolve()),
                                    source_kind='folder' if Path(source).is_dir() else Path(source).suffix.lower().lstrip('.'))
        entries = coverage.executables
        tests = []
        valid = [exe for exe in entries if exe.valid]
        if not valid:
            return {'schema':'xbetune-game-suite-v1', 'coverage':coverage.to_json(),
                    'tests':[], 'note':'No parseable executable could be tested'}
        # Staging one complete game tree avoids an expensive copy *per* XBE.
        # Require a non-linked source and ensure chosen temp destination is not inside source.
        assets = _safe_tree(root)
        estimated_bytes = sum(p.stat().st_size for p in assets)
        # A copy plus packing plus temporary output must fit. Do not begin a
        # multi-GB run if the scratch drive clearly lacks space.
        free_space = shutil.disk_usage(tempfile.gettempdir()).free
        required = 2 * estimated_bytes + 128 * 1024 * 1024
        if free_space < required:
            raise GameSourceError(f'Insufficient temporary space for complete-game tests: '
                                  f'need about {required / 1024**3:.1f} GiB, '
                                  f'available {free_space / 1024**3:.1f} GiB')
        with tempfile.TemporaryDirectory(prefix='xbetune-game-suite-') as temp:
            workspace = Path(temp)
            staging = workspace/'game'
            notify('Copying complete game context',0,len(valid))
            shutil.copytree(root, staging, symlinks=False)
            boot = staging/'default.xbe'
            original_boot = workspace/'saved-default.xbe'
            if boot.exists():
                shutil.copyfile(boot, original_boot)
            for index, entry in enumerate(entries,1):
                if interrupted():
                    tests.append({'xbe':entry.path,'status':'cancelled','native_720p_verified':False})
                    break
                if not entry.valid:
                    tests.append({'xbe':entry.path,'status':'unparseable','reason':entry.warning,
                                  'native_720p_verified':False})
                    continue
                notify('Preparing '+entry.path,index,len(entries))
                test = {'xbe':entry.path,'sha256':entry.sha256,
                        'boot_context':('original_game_entry' if entry.path.casefold()=='default.xbe'
                                        else 'temporary_root_default_substitution'),
                        'context_matches_original_launcher':entry.path.casefold()=='default.xbe',
                        'native_720p_verified':False,'boot_verified':False}
                packed = None
                readback = None
                try:
                    entry_file = staging / entry.path
                    # Copying the alternate into default.xbe changes only the
                    # *temporary* folder, not the original image or game dir.
                    if entry.path.casefold() == 'default.xbe':
                        if original_boot.is_file():
                            shutil.copyfile(original_boot,boot)
                    else:
                        if not entry_file.is_file():
                            raise GameSourceError('XBE absent from staged game directory')
                        shutil.copyfile(entry_file,boot)
                    if _digest(boot) != entry.sha256:
                        raise GameSourceError('Boot candidate hash changed after staging')
                    from .media_dependencies import require
                    test['dependency_preflight']=require(staging)
                    packed = workspace/f'candidate-{index:04}.iso'
                    _external([str(packer),'pack',str(staging),str(packed)],'Packing candidate')
                    if not packed.exists() or packed.stat().st_size < 2048:
                        raise GameSourceError('XISO packer did not create a disc')
                    readback=workspace/f'verification-{index:04}.xbe'
                    _external([str(packer),'copy-out',str(packed),'default.xbe',str(readback)],'XISO readback')
                    if not readback.is_file() or _digest(readback) != entry.sha256:
                        raise GameSourceError('Packed XBE does not match the intended entry')
                    notify('Running xemu: '+entry.path,index,len(entries))
                    kwargs={"firmware":firmware} if firmware is not None else {}
                    telemetry = run_unattended_xemu(xemu, packed, seconds=seconds, headless=headless, xdvdfs=str(packer), **kwargs)
                    test.update({'status':'attempted','media_hash_verified':True,'telemetry':telemetry,
                                 'note':('Alternate XBE forced to disc root; may require '
                                         'original launcher to initialize assets and launch parameters.'
                                         if not test['context_matches_original_launcher'] else
                                         'Default XBE tested with the complete game context.')})
                except (GameSourceError, OSError, ValueError) as exc:
                    test.update({'status':'inconclusive_setup_error','reason':str(exc)})
                finally:
                    if packed is not None:
                        packed.unlink(missing_ok=True)
                    if readback is not None:
                        readback.unlink(missing_ok=True)
                    if original_boot.is_file():
                        shutil.copyfile(original_boot,boot)
                tests.append(test)
        result={'schema':'xbetune-game-suite-v1',
                'created_utc':datetime.now(timezone.utc).isoformat(),
                'source':str(Path(source).resolve()),'coverage':coverage.to_json(),
                'target':[1280,720], 'tests':tests,
                'tested_count':sum(x['status']=='attempted' for x in tests),
                'all_entries_accounted_for':len(tests)==len(entries),
                'native_720p_verified':False,
                'limitations':['No automatic login/menu navigation or controller input',
                               'Forced alternate boot path may not reproduce runtime launcher arguments',
                               'headless GPU tracing depends on installed xemu build and graphics backend',
                               'NV2A clip/texture dimensions do not prove native scene quality']}
    if report_path:
        with report_path.open('x',encoding='utf-8') as out:
            json.dump(result,out,indent=2)
        result['report_path']=str(report_path)
    return result
