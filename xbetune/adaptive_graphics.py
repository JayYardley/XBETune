"""Independent experimental graphics research helpers. No game offsets or third-party patch payloads."""
from __future__ import annotations

import struct
from .budget import model
from .patch import Recipe, PatchSession, PatchError
from .kernel import kname

MODES = ((1920, 1080), (1280, 720), (640, 480))
TOPICS = {
    "Display and render scaling": ("createdevice", "present", "viewport", "rendertarget", "projection", "resolution", "aspect", "screen"),
    "Memory and allocators": ("alloc", "memory", "heap", "pool", "texture", "pushbuffer"),
    "Frame pacing and CPU timing": ("swap", "present", "interval", "vsync", "counter", "frequency", "delayexecution", "timing"),
    "FMV and streaming": ("bink", "movie", "video decoder", "stream", "readfile"),
    "GPU surfaces and compression": ("tile", "compression", "zbuffer", "depth", "multisample", "stencil", "surface"),
}

def fallback_matrix(ram, image_size, heap_mib, enabled_modes, color_bpp=4, depth_bpp=4, msaa=1, prefer_triple=True):
    """Rank feasible *planning* options. Never implies that a game supports a format or mode."""
    if ram not in (64, 128, 256) or heap_mib < 0 or image_size < 0:
        raise ValueError("Invalid hardware or reservation")
    if color_bpp not in (2, 4) or depth_bpp not in (0, 2, 4) or msaa not in (1, 2, 4, 9):
        raise ValueError("Unsupported surface configuration")
    allowed = set(tuple(m) for m in enabled_modes)
    baseline = dict(width=640, height=480, color_bpp=color_bpp, depth_bpp=depth_bpp, back_buffers=1, msaa=1)
    rows = []
    for w, h in MODES:
        if (w, h) not in allowed:
            continue
        for count in ((2, 1) if prefer_triple else (1,)):
            for samples in dict.fromkeys((msaa, 1)):
                config = dict(width=w, height=h, color_bpp=color_bpp, depth_bpp=depth_bpp, back_buffers=count, msaa=samples)
                report = model(config, baseline, image_size=image_size, ram_sizes=(ram,))
                remaining = report["systems"][ram]["free_for_assets_MB"] - heap_mib
                rows.append(dict(config, total_buffers=count+1, video_mib=report["new_video_MB"],
                                 remaining_mib=remaining, fits=remaining >= 0))
    return rows

def evidence(result):
    """Return actual scan evidence, not inferred function identities."""
    buckets = {key: [] for key in TOPICS}
    if result is None:
        return buckets
    def add(label, va, detail, confidence):
        compact = label.lower().replace("_", "").replace(" ", "")
        for key, tokens in TOPICS.items():
            if any(t.replace(" ", "") in compact for t in tokens):
                buckets[key].append((va, label, confidence, detail))
    for f in result.findings:
        add(f.category + ": " + f.title, f.va, "; ".join(map(str, f.evidence)), f.confidence)
    for f in result.funcs.values():
        if f.name:
            add(f.name, f.va, "Discovered function symbol", "symbol")
        for va, ordinal, args in f.kernel_calls:
            add(kname(ordinal), va, "Kernel import; arguments: " + str(args), "import")
    return buckets

def exact_fingerprint_matches(source, target):
    """Use the existing relocation-normalized fingerprints; report ambiguities explicitly."""
    index = {}
    for f in target.funcs.values():
        if f.fp:
            index.setdefault(f.fp.exact, []).append(f.va)
    return [(f.va, tuple(index[f.fp.exact])) for f in source.funcs.values()
            if f.fp and f.fp.exact in index]

def timing_sample(previous_count, current_count, elapsed_seconds, measured_hz=None, nominal_hz=733_000_000):
    if elapsed_seconds <= 0 or nominal_hz <= 0 or (measured_hz is not None and measured_hz <= 0):
        raise ValueError("Time and frequency must be positive")
    if not all(0 <= n <= 0xffffffff for n in (previous_count, current_count)):
        raise ValueError("Counters must be unsigned 32-bit values")
    return {"calls_per_second": ((current_count-previous_count) & 0xffffffff) / elapsed_seconds,
            "clock_ratio": measured_hz / nominal_hz if measured_hz is not None else None}

def _rel32(src, dest):
    return struct.pack("<i", dest-src-5)

def _space(xbe, va, size, executable=False, writable=False):
    sec = xbe.section_of_va(va)
    old = xbe.read_va(va, size)
    if (sec is None or old is None or len(old) != size or xbe.section_of_va(va+size-1) is not sec
            or (executable and not sec.executable) or (writable and not sec.writable)):
        raise PatchError("Selected span is not file-backed with required section permissions")
    return old

def counter_recipes(xbe, analysis, call_va, cave_va, counter_va):
    """Instrument one verified direct CALL via a tail-jump trampoline.

    Caller must explicitly establish that both padding spans are unused at runtime.
    The counter counts calls, not necessarily frames. No kernel imports or ABI changes.
    """
    old = _space(xbe, call_va, 5, executable=True)
    if old[0] != 0xe8 or not any(call_va == a for a, sz, mn, ops in analysis.disasm_function(call_va)
                                 if sz == 5 and mn == "call"):
        raise PatchError("Select a decoded five-byte direct CALL")
    target = call_va + 5 + struct.unpack_from("<i", old, 1)[0]
    _space(xbe, target, 1, executable=True)
    if counter_va % 4:
        raise PatchError("Counter must be four-byte aligned")
    # pushfd; lock inc dword [absolute counter]; popfd; jmp original callee.
    stub = b"\x9c\xf0\xff\x05" + struct.pack("<I", counter_va) + b"\x9d"
    stub += b"\xe9" + _rel32(cave_va+len(stub), target)
    cave = _space(xbe, cave_va, len(stub), executable=True)
    data = _space(xbe, counter_va, 4, writable=True)
    if not (all(b == cave[0] for b in cave) and cave[0] in (0, 0x90, 0xcc)) or data != bytes(4):
        raise PatchError("Requires uniform executable padding and a zero-initialized writable counter")
    # Reject overlap with discovered functions or references, including the callee.
    for va, size in ((cave_va, len(stub)), (counter_va, 4)):
        if any(va < f.va + f.size and f.va < va + size for f in analysis.funcs.values()):
            raise PatchError("Storage intersects a discovered function")
        if (any(va <= ref < va+size for ref in analysis.xrefs) or any(va<=ref<va+size for ref in getattr(analysis,"branch_destinations",()))
                or any(va<slot+4 and slot<va+size for slot in xbe.kernel_imports) or va<=xbe.entry_point<va+size):
            raise PatchError("Storage overlaps known branch, cross-reference, import or entry point")
    if target in range(cave_va, cave_va+len(stub)):
        raise PatchError("Storage overlaps original callee")
    prefix = f"counter-{call_va:x}"
    r1 = Recipe(prefix+"-stub", "Call counter trampoline", cave_va, cave, stub, category="diagnostics")
    r2 = Recipe(prefix+"-hook", "Redirect selected call", call_va, old,
                b"\xe8"+_rel32(call_va, cave_va), category="diagnostics", depends_on=[r1.id])
    # Counter storage stays zero in the file. No synthetic signature or name is written.
    if cave_va < counter_va+4 and counter_va < cave_va+len(stub):
        raise PatchError("Counter and trampoline overlap")
    if call_va < counter_va+4 and counter_va < call_va+5:
        raise PatchError("Counter and call overlap")
    if PatchSession(xbe).plan([r1, r2]):
        raise PatchError("Conflicting trampoline spans")
    return [r1, r2]


def fingerprint_manifest(result):
    return {"schema": 1, "sha256": result.xbe.sha256(),
            "functions": [{"va": f.va, "hash": f.fp.exact, "name": f.name}
                          for f in result.funcs.values() if f.fp]}

def compare_manifest(manifest, result):
    if manifest.get("schema") != 1 or not isinstance(manifest.get("functions"), list):
        raise ValueError("Not an XBETune function fingerprint manifest")
    index = {}
    for f in result.funcs.values():
        if f.fp:
            index.setdefault(f.fp.exact, []).append(f.va)
    rows = []
    for f in manifest["functions"]:
        matches = index.get(f["hash"], [])
        rows.append((f["va"], f.get("name") or "", matches))
    return rows

def memory_watermarks(samples):
    """Minimum free MiB by pool, excluding missing values. Imported external measurements only."""
    import math
    result = {}
    for sample in samples:
        for key in ("system_free_mib", "graphics_free_mib", "general_free_mib"):
            value = sample.get(key)
            if value in ("", None):
                continue
            value = float(value)
            if not math.isfinite(value) or value < 0:
                raise ValueError("Memory samples must be finite and nonnegative")
            result[key] = min(value, result.get(key, value))
    return result

def static_mode_recipes(result, row):
    """Generate existing analyzer-backed static recipes for a selected candidate.
    Does not alter pixel formats or claim dynamic mode selection.
    """
    from .patch import recipes_from_findings
    if not row["fits"]:
        raise PatchError("Mode exceeds the entered memory budget")
    recs = recipes_from_findings(result, resolution=(row["width"], row["height"]),
                                 buffers=row["back_buffers"],
                                 msaa={1:"none",2:"2x",4:"4x",9:"9x"}[row["msaa"]],
                                 include_speculative=False)
    if not recs:
        raise PatchError("No analyzer-backed patch recipes found")
    return recs


def suggest_stage_probes(result,limit=20,return_status=False):
    """Find decoded call sites and candidate padding; no automatic runtime safety claim."""
    from .engine_discovery import PlacementIndex
    index=PlacementIndex(result);out=[]
    for f in result.funcs.values():
        for call,target in f.calls:
            callee=result.funcs.get(target)
            name=(callee.name or "") if callee else ""
            n=name.lower().replace("_","")
            stage=("device initialization" if "createdevice" in n else "frame presentation" if "d3d" in n and any(x in n for x in ("present","swap")) else "surface allocation" if any(x in n for x in ("createrendertarget","createdepthstencilsurface")) else None)
            if not stage:continue
            avoid=[(call,call+5),(target,target+1)]
            from . import stage_probe
            if return_status and stage=="frame presentation":continue
            size=len(stage_probe.return_blob(call,target,call)) if return_status else 14
            caves=index.find(size,executable=True,exclude=avoid,limit=3)
            for cave in caves:
                data=index.find(12 if return_status else 4,writable=True,exclude=avoid+[(cave,cave+size)],limit=1)
                if not data:continue
                try:
                    if return_status:stage_probe.return_recipes(result.xbe,result,call,cave,data[0])
                    else:counter_recipes(result.xbe,result,call,cave,data[0])
                except (ValueError,PatchError):continue
                out.append((stage,name,call,cave,data[0]));break
            if len(out)>=limit:return out
    return out
