"""Xbox AV mode catalogue, rebuilt from the AV_MODE_* list supplied (kernel AV mode table; duplicates collapsed).
Each entry: pixel size, output type, region table, 16:9 flag, FPAR (full-pixel-aspect-ratio / square-pixel) flag."""
from __future__ import annotations
from dataclasses import dataclass


@dataclass(frozen=True)
class AvMode:
    w: int
    h: int
    output: str        # VGA | 480p | 720p | 1080i | YPrPb | RGB | YC
    region: str        # NTSC-M | NTSC-J | PAL-I | PAL-60 | any
    wide: bool         # 16x9 variant
    fpar: bool

    @property
    def name(self):
        return f"{self.w}x{self.h}{'_FPAR' if self.fpar else ''} -> {self.output}{' 16:9' if self.wide else ''} ({self.region})"


def _build():
    m = []
    add = lambda w, h, out, reg, wide=False, fpar=False: m.append(AvMode(w, h, out, reg, wide, fpar))
    for reg in ("NTSC-M", "NTSC-J", "PAL-I"):
        for w, h in ((640, 480), (720, 480), (1280, 720), (1920, 1080)):
            add(w, h, "VGA", "any")
    for w, h, f in ((640, 480, False), (720, 480, False), (640, 480, True)):
        add(w, h, "480p", "any", False, f)
    add(1280, 720, "720p", "any"); add(1920, 1080, "1080i", "any")
    ntsc = ((640, 480, False), (720, 480, False), (640, 480, True))
    for reg in ("NTSC-M", "NTSC-J"):
        for out in ("YPrPb", "RGB", "YC"):
            if reg == "NTSC-J" and out == "YPrPb":
                continue
            for w, h, f in ntsc:
                for wide in (False, True):
                    add(w, h, out, reg, wide, f)
    for out in ("YPrPb", "RGB", "YC"):
        for w, h, f in ((640, 480, False), (720, 480, False), (640, 576, False), (720, 576, False), (640, 480, True), (640, 576, True)):
            for wide in (False, True):
                add(w, h, out, "PAL-I", wide, f)
        for w, h, f in ((640, 480, False), (720, 480, False), (640, 480, True)):
            for wide in (False, True):
                add(w, h, out, "PAL-60", wide, f)
    return tuple(dict.fromkeys(m))


MODES = _build()
# Raw high-word dashboard video flags, checked against nxdk lib/hal/video.h.
# These are not packed AV mode identifiers or shifted XAPI results.
VIDEO_FLAGS = {"widescreen": 0x00010000, "480p": 0x00080000, "720p": 0x00020000, "1080i": 0x00040000, "letterbox": 0x00100000, "pal60": 0x00400000}


def resolutions():
    """unique (w,h) sorted, with the set of outputs that can carry them"""
    d = {}
    for m in MODES:
        d.setdefault((m.w, m.h), set()).add(m.output)
    return {k: sorted(v) for k, v in sorted(d.items())}


def describe(w, h) -> str:
    r = resolutions().get((w, h))
    if not r:
        return (f"{w}x{h} is not a native Xbox output mode (no AV mode entry). It only works as a back-buffer size that the "
                "video scaler maps onto a native mode, or not at all - test carefully.")
    hd = {"VGA": "VGA", "480p": "480p component", "720p": "720p component", "1080i": "1080i component"}
    outs = [hd.get(o, o) for o in r]
    need = []
    if (w, h) == (1280, 720):
        need.append("dashboard 720p must be enabled")
    if (w, h) == (1920, 1080):
        need.append("dashboard 1080i must be enabled")
    if h == 576:
        need.append("PAL consoles only")
    return f"{w}x{h}: " + ", ".join(outs) + (" - " + "; ".join(need) if need else "")


def label(w, h) -> str:
    return {(640, 480): "SD 4:3", (720, 480): "480p/NTSC SD", (640, 576): "PAL SD", (720, 576): "PAL SD wide pixels",
            (1280, 720): "720p HD", (1920, 1080): "1080i HD"}.get((w, h), "custom")


# ---- which video setup a code branch / table entry serves (heuristic, derived from size + guard flags)
SCENARIOS = [("any", "Any / all branches"), ("sd4x3", "SD 4:3 (composite / S-Video, 640x480)"),
             ("sd_wide", "SD widescreen (anamorphic 720x480)"), ("480p", "480p component / VGA"),
             ("720p", "720p component / VGA"), ("1080i", "1080i component"), ("pal", "PAL SD (576 lines)")]
MODE_LABELS = dict(SCENARIOS)


def branch_mode(w, h, guard_names=()):
    g = set(guard_names or ())
    if (w, h) == (1280, 720):
        return "720p"
    if (w, h) == (1920, 1080):
        return "1080i"
    if h == 576:
        return "pal"
    if (w, h) == (720, 480):
        return "sd_wide" if "WIDESCREEN" in g else "480p"
    if (w, h) == (640, 480):
        return "480p" if "480p" in g else "sd4x3"
    return "other"
