"""XbSymbolDatabase integration (pinned MIT-licensed upstream) via the small `xbsym` helper binary (tools/xbsym.c).
Runs as a separate process, so xbetune itself does not link the library. If the helper is missing, analysis
simply proceeds without symbol names. NOTE: plumbing is tested; detection quality is the library's and has not been
validated here against retail XBEs."""
from __future__ import annotations
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from typing import Optional

_HERE = os.path.dirname(__file__)
SIGS: dict = {}
try:
    with open(os.path.join(_HERE, "d3d_sigs.json")) as _f:
        SIGS = json.load(_f)
except OSError:
    pass

# symbols whose presence/call sites matter for video work
RELEVANT_PREFIXES = ("Direct3D_CreateDevice", "D3DDevice_Reset", "D3DDevice_SetViewport", "D3DDevice_SetRenderTarget",
                     "D3DDevice_SetTransform", "D3DDevice_SetFlickerFilter", "D3DDevice_SetSoftDisplayFilter",
                     "D3DDevice_SetScreenSpaceOffset", "D3DDevice_SetRenderState_MultiSample",
                     "D3DDevice_SetRenderState_Stencil", "D3DDevice_SetRenderState_SampleAlpha",
                     "D3DDevice_SetRenderState_LogicOp", "D3DDevice_SetRenderState_SrcBlend",
                     "D3DDevice_SetRenderState_DestBlend", "D3DDevice_Clear", "D3DDevice_GetDepthStencilSurface",
                     "D3DDevice_GetPersistedSurface", "D3DSurface_LockRect",
                     "D3DDevice_SetTile", "D3DDevice_SetRenderTargetScale", "D3DDevice_SetBackBufferScale", "D3DDevice_DrawVerticesUP", "D3DDevice_SetRenderState_Z",
                     "D3DDevice_CreateTexture", "D3DDevice_CreateImageSurface", "D3DDevice_CreateCubeTexture",
                     "D3DDevice_CreateRenderTarget", "D3DDevice_CreateDepthStencilSurface", "D3DDevice_GetBackBuffer", "D3DDevice_CopyRects", "D3DDevice_Present", "D3DDevice_Swap", "XGetVideoFlags", "XGetAVPack")
_BUILD_SUFFIX = re.compile(r"_(\d{4})$")


@dataclass
class Symbol:
    name: str
    base: str            # normalised: build suffix / LTCG tail removed
    lib: str
    build: int
    va: int
    ltcg: bool

    @property
    def sig(self) -> Optional[dict]:
        return SIGS.get(self.base)

    @property
    def relevant(self) -> bool:
        return self.base=="D3DDevice_SetTexture" or self.base.startswith(RELEVANT_PREFIXES)


def normalize(name: str):
    ltcg = "__LTCG" in name
    base = name.split("__LTCG")[0]
    base = _BUILD_SUFFIX.sub("", base) if not ltcg else base
    return base, ltcg


def helper_path() -> Optional[str]:
    for p in (os.environ.get("XBSYM"), os.path.join(_HERE, "bin", "xbsym"), os.path.join(_HERE, "bin", "xbsym.exe"),
              shutil.which("xbsym")):
        if p and os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def available() -> bool:
    return helper_path() is not None


def parse_lines(text: str) -> dict:
    out: dict[int, Symbol] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        base, ltcg = normalize(d["name"])
        s = Symbol(d["name"], base, d.get("lib", ""), int(d.get("build", 0)), int(d["va"]), ltcg)
        old = out.get(s.va)
        if old is None or (old.ltcg and not s.ltcg):
            out[s.va] = s
    return out


def scan(xbe_path: str, timeout: float = 180.0) -> dict:
    h = helper_path()
    if not h:
        return {}
    try:
        r = subprocess.run([h, xbe_path], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    return parse_lines(r.stdout or "") if r.returncode==0 else {}
