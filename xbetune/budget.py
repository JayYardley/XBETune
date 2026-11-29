"""Theoretical Xbox RAM model for a video configuration, with 64 MB (stock) and 128 MB (upgraded) verdicts.

What is *known* (computed): colour/depth/MSAA surfaces, extra render targets, the XBE image, reserved kernel/GPU memory.
What is *unknown* (cannot be computed from the XBE): the game's own heap (textures, meshes, audio). So the verdict is a
risk grade, not a guarantee: how much of the machine the fixed parts already consume, and how much *more* than the
original build the new configuration needs. Assumptions are listed in `ASSUMPTIONS` and shown in the GUI.
"""
MB = 1024 * 1024
SAMPLES = {0x11: 1, 0x21: 2, 0x12: 2, 0x22: 4, 0x33: 9}      # low byte of D3DMULTISAMPLE_TYPE (x*y samples)
ASSUMPTIONS = [
    "Pitch aligned to 64 B; every surface rounded up to 16 KB (tiled-memory region granularity), plus 3% allocator overhead.",
    "Front buffer is never multisampled. Back buffers and depth/stencil are multiplied by the MSAA sample count.",
    "Kernel + GPU instance memory + push buffer reserved: ~4 MB (stock) - varies by title.",
    "Game heap (textures, meshes, audio) is unknown; verdict compares fixed memory against total RAM and against the original build.",
    "Grade: GREEN fixed use <= 45% of RAM, YELLOW <= 70%, RED above; also YELLOW if the config adds >= 8 MB over the original, RED if >= 16 MB (stock) / 32 MB (128 MB).",
]
KERNEL_RESERVED = 4 * MB
OVERHEAD = 1.03


def align(v, a):
    return (v + a - 1) // a * a


def surface(w, h, bpp):
    return align(align(w * bpp, 64) * h, 0x4000)


def msaa_samples(code):
    return SAMPLES.get(code & 0xFF, 1) if code else 1


def video_bytes(width, height, color_bpp=4, back_buffers=1, depth_bpp=4, msaa=1, targets=()):
    """targets: iterable of (w, h, color_bpp, depth_bpp) extra render targets (depth_bpp 0 = none)."""
    front = surface(width, height, color_bpp)
    back = surface(width, height, color_bpp) * msaa * back_buffers
    depth = surface(width, height, depth_bpp) * msaa if depth_bpp else 0
    extra = sum(surface(w, h, c) + (surface(w, h, d) if d else 0) for w, h, c, d in targets)
    parts = {"front": front, "back": back, "depth": depth, "render_targets": extra}
    return {k: v * OVERHEAD for k, v in parts.items()}


def grade(fixed, total, delta_over_original):
    frac = fixed / total
    lvl = 0 if frac <= 0.45 else 1 if frac <= 0.70 else 2
    big = 16 * MB if total <= 64 * MB else 32 * MB
    small = 8 * MB if total <= 64 * MB else 16 * MB
    if delta_over_original >= big:
        lvl = max(lvl, 2)
    elif delta_over_original >= small:
        lvl = max(lvl, 1)
    return ("green", "yellow", "red")[lvl]


def model(new: dict, original: dict, image_size: int = 0, ram_sizes=(64, 128)) -> dict:
    """new/original: kwargs for video_bytes. Returns per-RAM verdicts and a component table."""
    nv, ov = video_bytes(**new), video_bytes(**original)
    nt, ot = sum(nv.values()), sum(ov.values())
    out = {"new": {k: v / MB for k, v in nv.items()}, "original": {k: v / MB for k, v in ov.items()},
           "new_video_MB": nt / MB, "original_video_MB": ot / MB, "delta_MB": (nt - ot) / MB,
           "image_MB": image_size / MB, "kernel_MB": KERNEL_RESERVED / MB, "systems": {}}
    for ram in ram_sizes:
        total = ram * MB
        fixed = KERNEL_RESERVED + image_size + nt
        free = total - fixed
        out["systems"][ram] = {"fixed_MB": fixed / MB, "free_for_assets_MB": free / MB, "percent_fixed": 100 * fixed / total,
                               "grade": grade(fixed, total, nt - ot)}
    return out


# ---- compatibility helpers used by earlier CLI/GUI code
def estimate(width, height, color_bpp=4, back_buffers=1, depth_bpp=4, msaa=1, image_size=0, extra_targets=0):
    v = video_bytes(width, height, color_bpp, back_buffers, depth_bpp, msaa)
    tot = sum(v.values()) + surface(width, height, color_bpp) * extra_targets
    return {"width": width, "height": height, "front_MB": v["front"] / MB, "back_MB": v["back"] / MB, "depth_MB": v["depth"] / MB,
            "extra_MB": surface(width, height, color_bpp) * extra_targets / MB, "video_total_MB": tot / MB,
            "image_MB": image_size / MB, "approx_free_MB": (64 * MB - KERNEL_RESERVED - image_size - tot) / MB}


def compare(width, height, baseline=(640, 480), **kw):
    a = estimate(*baseline, **kw)
    b = estimate(width, height, **kw)
    return {"baseline": a, "target": b, "delta_MB": b["video_total_MB"] - a["video_total_MB"]}
