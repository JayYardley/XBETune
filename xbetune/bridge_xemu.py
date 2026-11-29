"""xemu test bench. diff_images() is tested; launching/capturing is EXPERIMENTAL and platform dependent:
xemu boots disc images (XISO), so a patched default.xbe must be packed into an ISO with an external tool
(extract-xiso / xdvdfs; give the command template with {dir} and {iso}). Screenshot capture uses `mss` on the
primary monitor after a delay - it is semi-automated evidence, not a pass/fail oracle."""
from __future__ import annotations
import os
import shutil
import subprocess
import tempfile
import time

import numpy as np
from PIL import Image


def build_iso(game_dir: str, patched_xbe: str, xiso_cmd: str, out_iso: str):
    with tempfile.TemporaryDirectory() as tmp:
        d = os.path.join(tmp, "game")
        shutil.copytree(game_dir, d)
        shutil.copy2(patched_xbe, os.path.join(d, "default.xbe"))
        subprocess.run(xiso_cmd.format(dir=d, iso=out_iso), shell=True, check=True)
    return out_iso


def run_and_capture(xemu_path: str, iso: str, seconds: float, shot_path: str, extra_args=()):
    import mss  # lazy: optional dependency
    proc = subprocess.Popen([xemu_path, "-dvd_path", iso, *extra_args])
    try:
        time.sleep(seconds)
        with mss.mss() as sct:
            shot = sct.grab(sct.monitors[1])
            Image.frombytes("RGB", shot.size, shot.rgb).save(shot_path)
    finally:
        proc.terminate()
    return shot_path


def diff_images(a_path: str, b_path: str, diff_out: str | None = None) -> dict:
    a = np.asarray(Image.open(a_path).convert("RGB")).astype(np.int16)
    b = Image.open(b_path).convert("RGB")
    if b.size != (a.shape[1], a.shape[0]):
        b = b.resize((a.shape[1], a.shape[0]))
    b = np.asarray(b).astype(np.int16)
    d = np.abs(a - b)
    if diff_out:
        Image.fromarray(np.clip(d * 4, 0, 255).astype(np.uint8)).save(diff_out)
    return {"mean_abs_diff": float(d.mean()), "pct_pixels_changed": float((d.max(2) > 16).mean() * 100),
            "identical": bool((d == 0).all())}
