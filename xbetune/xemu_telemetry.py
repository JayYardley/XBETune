"""Unattended xemu NV2A trace observations; never fabricates 'verified native 720p'.

Stock xemu has NV2A trace events, but display-less QEMU rendering and tracing
vary between builds and host graphics drivers. The strongest portable signal
is a *reported surface/clip dimension*, not evidence of actual 3D scene detail.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import json
import re
import subprocess
import tempfile
import time

_TARGET = re.compile(r'\bTarget:\s*\[\s*(?P<kind>[^\]@]+)\s*@[^\]]+\].*?'
                     r'clip:x=(?P<x>\d+),w=(?P<w>\d+),y=(?P<y>\d+),h=(?P<h>\d+)', re.I)
_TEXTURE = re.compile(r'\bRendering surface\b.*?to texture\s*\((?P<w>\d+)x(?P<h>\d+)\)', re.I)
_MAX_TRACE_READ = 16 * 1024 * 1024
from .surface_ownership import EVENTS as OWNERSHIP_EVENTS,summarize as summarize_ownership
_EVENTS = ('nv2a_pgraph_surface_target', 'nv2a_pgraph_surface_render_to_texture') + OWNERSHIP_EVENTS


class XemuTraceError(ValueError):
    pass


def interpret_trace(log: str, target: tuple[int,int] = (1280,720)) -> dict:
    """Summarize observations; a clip rectangle is not a proven render size."""
    clips = Counter()
    textures = Counter()
    for line in log.splitlines():
        match = _TARGET.search(line)
        if match:
            width, height = int(match['w']), int(match['h'])
            if 0 < width <= 8192 and 0 < height <= 8192:
                clips[(width,height,match['kind'].strip().lower())] += 1
        match = _TEXTURE.search(line)
        if match:
            width, height = int(match['w']), int(match['h'])
            if 0 < width <= 8192 and 0 < height <= 8192:
                textures[(width,height)] += 1
    sized = sorted([{'width': w, 'height': h, 'binding': binding, 'count': n}
                    for (w,h,binding),n in clips.items()],
                   key=lambda t: (-t['count'],t['width'],t['height']))
    rendered = sorted([{'width': w,'height': h,'count': n} for (w,h),n in textures.items()],
                      key=lambda t:(-t['count'],t['width']))
    # Surface clip is a viewport/target clue only; do not claim native pixels.
    tall = any(s['width'] >= target[0] and s['height'] >= target[1] for s in sized)
    tex_tall = any(s['width'] >= target[0] and s['height'] >= target[1] for s in rendered)
    if not sized and not rendered:
        state = 'no_nv2a_surface_events'
    elif tall or tex_tall:
        state = 'target_sized_surface_observed'
    else:
        state = 'only_smaller_surfaces_observed'
    return {'schema':'xbetune-nv2a-observation-v1', 'state':state, 'clip_targets':sized[:32],
            'render_to_texture':rendered[:32], 'target':list(target),
            'measure_kind':'emulated_nv2a_surface_events', 'native_720p_verified':False,
            'surface_address_observations':summarize_ownership(log),
            'warning':('Target-surface and clip sizes are not proof of higher-detail scene rendering; '
                       'GPU trace data may omit the gameplay pass, or headless mode may not produce it. '
                       'Compare a playable in-game scene and independently corroborate render-target allocation.')}


def run_unattended_xemu(executable: str | Path, image: str | Path, *, seconds: int = 25,
                        target: tuple[int,int] = (1280,720),
                        headless: bool = True,
                        output_dir: str | Path | None = None, xdvdfs: str | None = None,
                        firmware=None, ram_mb: int = 64) -> dict:
    """Run a bounded, independent xemu process with a read-only HDD snapshot.

    -display none is best-effort and can prevent host rendering. No run is a
    game-boot or native-resolution proof just because it stayed alive.
    """
    try:
        exe = Path(executable).expanduser().resolve(strict=True)
        disc = Path(image).expanduser().resolve(strict=True)
    except OSError as exc:
        raise XemuTraceError('Choose an existing xemu executable and ISO/XISO disc image') from exc
    if not exe.is_file() or not disc.is_file() or disc.suffix.lower() not in ('.iso','.xiso'):
        raise XemuTraceError('Select a valid xemu executable and bootable ISO/XISO')
    if not (1 <= seconds <= 300):
        raise XemuTraceError('Run duration must be between 1 and 300 seconds')
    if not all(1 <= n <= 8192 for n in target):
        raise XemuTraceError('Unreasonable target resolution')
    if output_dir is not None and not Path(output_dir).is_dir():
        raise XemuTraceError('Report folder does not exist')
    from .media_dependencies import require_image
    try:dependency_report=require_image(disc,xdvdfs)
    except (ValueError,OSError) as exc:raise XemuTraceError(str(exc)) from exc
    from contextlib import nullcontext
    from .xemu_firmware import private_config
    with tempfile.TemporaryDirectory(prefix='xbetune-xemu-') as work, (private_config(firmware, disc, ram_mb, executable=exe, hd_profile=target==(1280,720)) if firmware is not None else nullcontext()) as config:
        event_file=Path(work)/'gpu-events.txt'
        event_file.write_text('\n'.join(_EVENTS)+'\n',encoding='utf-8')
        log_file=Path(work)/'xemu.log'
        args=[str(exe), '-dvd_path',str(disc), '-snapshot',
              '-trace', f'events={event_file}']
        if config is not None:
            args.extend(['-config_path',str(config),'-nic','none'])
        if headless:
            from .process_utils import unattended_display_args
            args.extend(unattended_display_args())
        started=time.monotonic()
        with log_file.open('wb') as stream:
            if headless:
                from .process_utils import background_process_kwargs,background_windows
                proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT,**background_process_kwargs())
                background_windows(proc)
            else:proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT)
            timed_out=False
            try:
                proc.wait(timeout=seconds)
            except subprocess.TimeoutExpired:
                timed_out=True
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        elapsed=round(time.monotonic()-started,2)
        with log_file.open("rb") as f:
            f.seek(max(0,log_file.stat().st_size-_MAX_TRACE_READ));raw=f.read(_MAX_TRACE_READ)
        result=interpret_trace(raw.decode('utf-8','replace'),target)
        result.update({'dependency_preflight':dependency_report,'created_utc':datetime.now(timezone.utc).isoformat(),
                       'image':str(disc), 'run_seconds':elapsed, 'headless':headless,
                       'firmware_profile':firmware.evidence() if firmware is not None else {'kind':'unspecified','retail_kernel_equivalent':False},
                       'exited_before_timeout':not timed_out,'exit_code':proc.returncode,
                       'launch_succeeded':timed_out or proc.returncode == 0,
                       'boot_verified':False,'scene_rendering_verified':False,
                       'log_truncated':log_file.stat().st_size > _MAX_TRACE_READ})
        if not timed_out:
            result['state']='emulator_exited_before_sampling_window'
        if output_dir is not None:
            dest=Path(output_dir).resolve()
            report=dest/(f'xemu-{int(time.time())}.json')
            with report.open('x',encoding='utf-8') as writer:
                json.dump(result,writer,indent=2)
            result['report_path']=str(report)
        return result
