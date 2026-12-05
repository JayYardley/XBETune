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
import tempfile
import hashlib
from pathlib import Path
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
RELEVANT_PREFIXES = ("D3DDevice_SetVertexShaderConstant", "D3DDevice_SetShaderConstantMode", "D3DDevice_BeginPushBuffer", "D3DDevice_EndPushBuffer", "D3DDevice_RunPushBuffer", "D3DPushBuffer_", "D3DFixup_", "D3DDevice_SetCopyRectsState", "D3DDevice_BeginStateBlock", "D3DDevice_EndStateBlock", "D3DDevice_PersistDisplay", "D3DDevice_BeginVisibilityTest", "D3DDevice_EndVisibilityTest", "D3DDevice_GetVisibilityTestResult", "D3DResource_AddRef", "D3DResource_IsBusy", "D3DResource_BlockUntilNotBusy", "D3DDevice_InsertFence", "D3DDevice_BlockOnFence", "D3DDevice_BlockUntilIdle","D3DDevice_Release", "D3DDevice_SetRenderStateNotInline", "D3DDevice_SetTextureStageStateNotInline", "D3DDevice_SetRenderState_CullMode", "D3DDevice_SetRenderState_FillMode", "D3DDevice_SetRenderState_Deferred", "D3DDevice_SetTextureState_Deferred", "D3D_KickOffAndWaitForIdle", "D3DDevice_IsBusy", "D3DDevice_GetRenderTarget",
                     "D3DDevice_GetViewport", "D3DDevice_CreateStateBlock", "D3DDevice_CaptureStateBlock",
                     "D3DDevice_ApplyStateBlock", "D3DDevice_DeleteStateBlock", "D3DDevice_GetTexture",
                     "D3DDevice_GetVertexShader", "D3DDevice_SetVertexShader", "D3DDevice_GetStreamSource",
                     "D3DDevice_GetPixelShader", "D3DTexture_GetSurfaceLevel2", "D3DResource_Release", "Direct3D_CreateDevice", "D3DDevice_Reset", "D3DDevice_SetViewport", "D3DDevice_SetRenderTarget",
                     "D3DDevice_SetTransform", "D3DDevice_SetFlickerFilter", "D3DDevice_SetSoftDisplayFilter",
                     "D3DDevice_SetScreenSpaceOffset", "D3DDevice_SetRenderState_MultiSample",
                     "D3DDevice_SetRenderState_Stencil", "D3DDevice_SetRenderState_SampleAlpha",
                     "D3DDevice_SetRenderState_LogicOp", "D3DDevice_SetRenderState_SrcBlend",
                     "D3DDevice_SetRenderState_DestBlend", "D3DDevice_Clear", "D3DDevice_GetDepthStencilSurface",
                     "D3DDevice_GetPersistedSurface", "D3DSurface_GetDesc", "D3DSurface_LockRect",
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
    bundled=Path(sys.executable).resolve().parent/"tools"/"XbSymbolDatabase" if getattr(sys,"frozen",False) else Path(_HERE)/"bin"
    names=("xbsym.exe","xbsym") if os.name=="nt" else ("xbsym","xbsym.exe")
    paths=[str(bundled/n) for n in names]
    # Packaged releases prioritize the shipped helper. Developer overrides
    # remain available for source runs, not packaged user sessions.
    if not getattr(sys,"frozen",False):paths=[os.environ.get("XBSYM")]+paths+[shutil.which("xbsym")]
    for p in paths:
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
        try:
            if not isinstance(d,dict) or not isinstance(d.get("name"),str) or not 0<len(d["name"])<=512:continue
            base, ltcg = normalize(d["name"])
            s = Symbol(d["name"], base, str(d.get("lib", ""))[:32], int(d.get("build", 0)), int(d["va"]), ltcg)
            if not 0<s.va<=0xffffffff:continue
        except (ValueError,TypeError,KeyError):continue
        old = out.get(s.va)
        if old is None or (old.ltcg and not s.ltcg):
            out[s.va] = s
    return out


REVISION="20eced544726f5558c5a408458f38a086cc4e543"
SOURCE="https://github.com/Cxbx-Reloaded/XbSymbolDatabase"

def scan_checkpoint(xbe,timeout=180.0):
    """Scan the exact bytes analysed, not a possibly changed original path.

    A missing/failed scanner is explicit degraded evidence, not a negative
    symbol result. The native process receives only a private temporary XBE.
    """
    meta={"backend":"XbSymbolDatabase","source":SOURCE,"revision":REVISION,
          "source_sha256":xbe.sha256(),"status":"unavailable","symbols":0}
    h=helper_path()
    if not h:return {},meta
    if len(xbe.data)>64*1024*1024:
        meta["status"]="size_limit";return {},meta
    try:
        with tempfile.TemporaryDirectory(prefix="xbetune-symbols-") as tmp:
            path=Path(tmp)/"scan.xbe";path.write_bytes(xbe.data)
            r=subprocess.run([h,str(path)],capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=timeout,
                             creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
        if r.returncode!=0:meta["status"]="failed";return {},meta
        result={va:s for va,s in parse_lines(r.stdout or "").items() if xbe.va_to_off(va) is not None}
        meta.update(status="complete",symbols=len(result))
        return result,meta
    except subprocess.TimeoutExpired:meta["status"]="timeout"
    except OSError:meta["status"]="failed"
    return {},meta

def scan(xbe_path: str, timeout: float = 180.0) -> dict:
    from .xbe import Xbe
    return scan_checkpoint(Xbe.load(xbe_path),timeout)[0]

def verify_packaged_helper():
    h=helper_path()
    if not h:raise RuntimeError("Required packaged XbSymbolDatabase helper is missing")
    r=subprocess.run([h,"--version"],capture_output=True,text=True,timeout=15,creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    if r.returncode or REVISION not in r.stdout:raise RuntimeError("Packaged XbSymbolDatabase revision check failed")
    return r.stdout.strip()
