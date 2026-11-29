"""Xbox D3D texture detection / decoding / encoding.

Sources handled
  * XPR0 containers (standalone .xpr/.xbx files AND containers embedded in XBE sections - title/save images etc.)
  * D3DTexture headers embedded in XBE data sections (Data = pointer into the image, or section-relative offset)
  * manual decode of arbitrary bytes (offset / size / format / layout) for anything undetected
Layouts: Morton-swizzled (power-of-two, incl. non-square), linear/pitched (LIN_* formats), DXT block-raster,
cubemaps (6 faces, 128-byte face alignment). Format table verified against the XDK-style header (xbox.h).
Header Format dword: bit2 cubemap, bits4-7 dimension, 8-15 format, 16-19 mip levels, 20-23 log2(u), 24-27 log2(v).
"""
from __future__ import annotations
import re
import struct
from dataclasses import dataclass
from typing import Optional

import numpy as np

# code -> (name, bytes per pixel (0 = block compressed), linear?)
FORMATS = {
    0x00: ("L8", 1, False), 0x01: ("AL8", 1, False), 0x02: ("A1R5G5B5", 2, False), 0x03: ("X1R5G5B5", 2, False),
    0x04: ("A4R4G4B4", 2, False), 0x05: ("R5G6B5", 2, False), 0x06: ("A8R8G8B8", 4, False), 0x07: ("X8R8G8B8", 4, False),
    0x0B: ("P8", 1, False), 0x0C: ("DXT1", 0, False), 0x0E: ("DXT3", 0, False), 0x0F: ("DXT5", 0, False),
    0x10: ("LIN_A1R5G5B5", 2, True), 0x11: ("LIN_R5G6B5", 2, True), 0x12: ("LIN_A8R8G8B8", 4, True), 0x13: ("LIN_L8", 1, True),
    0x16: ("LIN_R8B8", 2, True), 0x17: ("LIN_G8B8", 2, True), 0x19: ("A8", 1, False), 0x1A: ("A8L8", 2, False),
    0x1B: ("LIN_AL8", 1, True), 0x1C: ("LIN_X1R5G5B5", 2, True), 0x1D: ("LIN_A4R4G4B4", 2, True), 0x1E: ("LIN_X8R8G8B8", 4, True),
    0x1F: ("LIN_A8", 1, True), 0x20: ("LIN_A8L8", 2, True), 0x24: ("YUY2", 2, True), 0x25: ("UYVY", 2, True),
    0x27: ("R6G5B5", 2, False), 0x28: ("G8B8", 2, False), 0x29: ("R8B8", 2, False), 0x32: ("L16", 2, False),
    0x33: ("V16U16", 4, False), 0x35: ("LIN_L16", 2, True), 0x36: ("LIN_V16U16", 4, True), 0x37: ("LIN_R6G5B5", 2, True),
    0x38: ("R5G5B5A1", 2, False), 0x39: ("R4G4B4A4", 2, False), 0x3A: ("A8B8G8R8", 4, False), 0x3B: ("B8G8R8A8", 4, False),
    0x3C: ("R8G8B8A8", 4, False), 0x3D: ("LIN_R5G5B5A1", 2, True), 0x3E: ("LIN_R4G4B4A4", 2, True),
}
FMT = {k: v[0] for k, v in FORMATS.items()}                    # back-compat name map
LINEAR = {k for k, v in FORMATS.items() if v[2]}
DXT = {0x0C: 8, 0x0E: 16, 0x0F: 16}
BPP = {k: v[1] for k, v in FORMATS.items() if v[1]}
COMMON_TYPE_TEXTURE, COMMON_TYPE_SURFACE = 0x00040000, 0x00050000
LAYOUTS = ("auto", "swizzled", "linear")


@dataclass
class Texture:
    source: str                 # 'xpr' | 'xbe-header' | 'guess' | 'manual'
    header_off: int             # absolute offset of the header in the container (or of the guess)
    data_off: Optional[int]     # absolute offset of pixel data in the container
    fmt: int
    width: int
    height: int
    levels: int
    data_size: int              # whole chain, all faces
    confidence: str = "probable"
    cube: bool = False
    pitch: Optional[int] = None
    container: str = ""         # section / file label
    layout: str = "auto"
    note: str = ""

    @property
    def fmt_name(self):
        return FMT.get(self.fmt, f"0x{self.fmt:02X}")

    @property
    def is_dxt(self):
        return self.fmt in DXT

    @property
    def swizzled(self):
        return self.fmt not in LINEAR and self.fmt not in DXT and _pow2(self.width) and _pow2(self.height)

    @property
    def faces(self):
        return 6 if self.cube else 1

    def label(self):
        sw = "" if self.is_dxt else (" swizzled" if self.swizzled else " linear")
        return f"{self.width}x{self.height} {self.fmt_name}{sw} mips={self.levels}{' cube' if self.cube else ''} @0x{(self.data_off or 0):X}"


def _pow2(v):
    return v > 0 and (v & (v - 1)) == 0


def level_size(fmt, w, h, pitch=None):
    if fmt in LINEAR and pitch:
        return pitch * h
    if fmt in DXT:
        return max(1, (w + 3) // 4) * max(1, (h + 3) // 4) * DXT[fmt]
    return w * h * BPP.get(fmt, 4)


def chain_size(fmt, w, h, levels, cube=False, pitch=None):
    one = sum(level_size(fmt, max(1, w >> i), max(1, h >> i), pitch if i == 0 else None) for i in range(levels))
    if cube:
        return ((one + 127) // 128 * 128) * 6
    return one


def face_stride(tex: Texture):
    one = sum(level_size(tex.fmt, max(1, tex.width >> i), max(1, tex.height >> i), tex.pitch if i == 0 else None) for i in range(tex.levels))
    return (one + 127) // 128 * 128 if tex.cube else one


def _parse_header(common, data, lock, fmt_dw, size):
    """-> dict(fmt,w,h,levels,cube,pitch) or None"""
    typ = common & 0x00070000
    if typ not in (COMMON_TYPE_TEXTURE, COMMON_TYPE_SURFACE) or lock != 0 or (common & 0xFFFF) > 0xFFFF:
        return None
    dim = (fmt_dw >> 4) & 0xF
    code = (fmt_dw >> 8) & 0xFF
    levels = (fmt_dw >> 16) & 0xF
    cube = bool(fmt_dw & 0x4)
    if dim != 2 or code not in FORMATS or code == 0x0B and False:
        return None
    pitch = None
    if code in LINEAR:
        w = (size & 0xFFF) + 1
        h = ((size >> 12) & 0xFFF) + 1
        pitch = (((size >> 24) & 0xFF) + 1) * 64
        levels = 1
        if pitch < w * (BPP.get(code, 4)):
            return None
    else:
        if not (1 <= levels <= 13):
            return None
        u, v = (fmt_dw >> 20) & 0xF, (fmt_dw >> 24) & 0xF
        if not (0 <= u <= 11 and 0 <= v <= 11):
            return None
        w, h = 1 << u, 1 << v
        if levels > max(u, v) + 1:
            return None
    if w > 4096 or h > 4096:
        return None
    return {"fmt": code, "w": w, "h": h, "levels": levels, "cube": cube, "pitch": pitch}


# ---------------------------------------------------------------- scanners
def scan_xpr_blob(blob: bytes, base: int = 0, container: str = "") -> list[Texture]:
    """Find every XPR0 container in `blob`; textures carry absolute offsets (base + local)."""
    out = []
    for m in re.finditer(b"XPR0", blob):
        pos = m.start()
        if pos + 12 > len(blob):
            continue
        total, hdr = struct.unpack_from("<II", blob, pos + 4)
        if not (0x10 <= hdr <= total <= len(blob) - pos + 0x20 and hdr <= 0x200000):
            continue
        end = min(total, len(blob) - pos)
        taken = 0
        o = pos + 12
        while o + 20 <= pos + hdr and o + 20 <= len(blob):
            if o < taken:
                o += 4
                continue
            common, data, lock, fmt_dw, size = struct.unpack_from("<5I", blob, o)
            if common == 0xFFFFFFFF:
                break
            r = _parse_header(common, data, lock, fmt_dw, size)
            if r:
                nbytes = chain_size(r["fmt"], r["w"], r["h"], r["levels"], r["cube"], r["pitch"])
                doff = pos + hdr + data
                if data + nbytes <= end - hdr + 0x40 and doff + nbytes <= len(blob):
                    out.append(Texture("xpr", base + o, base + doff, r["fmt"], r["w"], r["h"], r["levels"], nbytes, "probable",
                                       r["cube"], r["pitch"], container or "XPR0"))
                    taken = o + 20
                    o += 20
                    continue
            o += 4
    return out


_TITLE_SECS = ("$$XTIMAGE", "$$XSIMAGE")


def scan_xbe(xbe) -> list[Texture]:
    out: list[Texture] = []
    # 1) XPR0 containers anywhere in the file (sections, headers)
    for s in xbe.sections:
        blob = xbe.section_bytes(s)
        got = scan_xpr_blob(blob, s.raw_addr, s.name)
        out += got
        if not got and s.name in _TITLE_SECS:             # title/save image sections: raw guess if no XPR0 header parsed
            for code, w, h in ((0x0C, 128, 128), (0x06, 128, 128)):
                n = chain_size(code, w, h, 1)
                if n <= s.raw_size and s.raw_size - n < 0x1000:
                    out.append(Texture("guess", s.raw_addr, s.raw_addr + (s.raw_size - n), code, w, h, 1, n, "speculative",
                                       container=s.name, note="title/save image guess from section size - verify visually"))
    # 2) D3DTexture-style headers inside data sections (Data = image VA, or section-relative offset).
    #    Headers that belong to an XPR0 container found above are already accounted for - skip them (their Data fields
    #    are container-relative, so re-reading them as section-relative would yield bogus duplicates).
    claimed = {t.header_off for t in out}
    for s in xbe.sections:
        blob = xbe.section_bytes(s)
        n = len(blob) // 4
        if n < 6:
            continue
        a = np.frombuffer(blob[: n * 4], dtype="<u4")
        cand = np.nonzero((((a[:-4] & 0x00070000) == COMMON_TYPE_TEXTURE) | ((a[:-4] & 0x00070000) == COMMON_TYPE_SURFACE))
                          & (a[2:-2] == 0) & (((a[3:-1] >> 4) & 0xF) == 2))[0]
        for i in cand[:20000]:
            if s.raw_addr + int(i) * 4 in claimed:
                continue
            r = _parse_header(*(int(x) for x in a[i:i + 5]))
            if not r:
                continue
            nbytes = chain_size(r["fmt"], r["w"], r["h"], r["levels"], r["cube"], r["pitch"])
            dptr = int(a[i + 1])
            doff, conf = None, "probable"
            if xbe.in_image(dptr):
                doff = xbe.va_to_off(dptr)
            elif 0 < dptr < s.raw_size:
                doff, conf = s.raw_addr + dptr, "speculative"
            if doff is None or doff + nbytes > len(xbe.data):
                continue
            if any(t.data_off == doff for t in out):
                continue
            out.append(Texture("xbe-header", s.raw_addr + int(i) * 4, doff, r["fmt"], r["w"], r["h"], r["levels"], nbytes, conf,
                               r["cube"], r["pitch"], s.name))
    return out


def scan_file(path: str) -> list[Texture]:
    """Standalone container: .xpr/.xbx/anything containing XPR0, or an XBE."""
    blob = open(path, "rb").read()
    if blob[:4] == b"XBEH":
        from .xbe import Xbe
        return scan_xbe(Xbe(blob, path))
    return scan_xpr_blob(blob, 0, path.replace("\\", "/").split("/")[-1])


scan_xpr = scan_xpr_blob      # back-compat


# ---------------------------------------------------------------- swizzle
def _morton_index(w, h):
    lw, lh = w.bit_length() - 1, h.bit_length() - 1
    n = min(lw, lh)
    y, x = np.mgrid[0:h, 0:w].astype(np.uint32)
    idx = np.zeros((h, w), dtype=np.uint32)
    for b in range(n):
        idx |= ((x >> b) & 1) << (2 * b)
        idx |= ((y >> b) & 1) << (2 * b + 1)
    idx |= ((x >> n) << (2 * n)) if lw > lh else ((y >> n) << (2 * n))
    return idx


def unswizzle(raw, w, h):
    return raw[_morton_index(w, h)]


def swizzle(img, w, h):
    out = np.empty((w * h,) + img.shape[2:], dtype=img.dtype)
    out[_morton_index(w, h)] = img
    return out


# ---------------------------------------------------------------- DXT decode
def _c565(c):
    r = (c >> 11) & 31; g = (c >> 5) & 63; b = c & 31
    return np.stack([(r << 3) | (r >> 2), (g << 2) | (g >> 4), (b << 3) | (b >> 2)], -1).astype(np.int32)


def _color_block(blk, four_color_only):
    n = blk.shape[0]
    c0 = blk[:, 0].astype(np.uint16) | (blk[:, 1].astype(np.uint16) << 8)
    c1 = blk[:, 2].astype(np.uint16) | (blk[:, 3].astype(np.uint16) << 8)
    p0, p1 = _c565(c0), _c565(c1)
    four = (c0 > c1) | four_color_only
    pal = np.zeros((n, 4, 4), dtype=np.int32)
    pal[:, 0, :3], pal[:, 1, :3] = p0, p1
    pal[:, :, 3] = 255
    f4 = four[:, None]
    pal[:, 2, :3] = np.where(f4, (2 * p0 + p1) // 3, (p0 + p1) // 2)
    pal[:, 3, :3] = np.where(f4, (p0 + 2 * p1) // 3, 0)
    pal[:, 3, 3] = np.where(four, 255, 0)
    bits = blk[:, 4].astype(np.uint32) | (blk[:, 5].astype(np.uint32) << 8) | \
        (blk[:, 6].astype(np.uint32) << 16) | (blk[:, 7].astype(np.uint32) << 24)
    idx = (bits[:, None] >> (2 * np.arange(16))[None, :]) & 3
    return np.take_along_axis(pal, idx[:, :, None].astype(np.intp), axis=1)


def decode_dxt(data: bytes, w, h, fmt) -> np.ndarray:
    bw, bh = max(1, (w + 3) // 4), max(1, (h + 3) // 4)
    bsz = DXT[fmt]
    need = bw * bh * bsz
    data = data[:need].ljust(need, b"\0")
    blk = np.frombuffer(data, dtype=np.uint8).reshape(-1, bsz)
    if fmt == 0x0C:
        px = _color_block(blk, False)
    else:
        px = _color_block(blk[:, 8:], True)
        if fmt == 0x0E:
            al = blk[:, :8].astype(np.uint32)
            nib = np.stack([al[:, i // 2] >> (4 * (i % 2)) & 15 for i in range(16)], 1)
            px[:, :, 3] = nib * 17
        else:
            a0, a1 = blk[:, 0].astype(np.int32), blk[:, 1].astype(np.int32)
            bits = np.zeros(blk.shape[0], dtype=np.uint64)
            for i in range(6):
                bits |= blk[:, 2 + i].astype(np.uint64) << np.uint64(8 * i)
            idx = ((bits[:, None] >> (3 * np.arange(16, dtype=np.uint64))[None, :]) & np.uint64(7)).astype(np.intp)
            pal = np.zeros((blk.shape[0], 8), dtype=np.int32)
            pal[:, 0], pal[:, 1] = a0, a1
            big = (a0 > a1)
            for k in range(1, 7):
                pal[:, k + 1] = np.where(big, ((7 - k) * a0 + k * a1) // 7,
                                         np.where(k <= 4, ((5 - k) * a0 + k * a1) // 5, 0))
            pal[:, 6] = np.where(big, pal[:, 6], 0)
            pal[:, 7] = np.where(big, pal[:, 7], 255)
            px[:, :, 3] = np.take_along_axis(pal, idx, axis=1)
    img = px.reshape(bh, bw, 4, 4, 4).transpose(0, 2, 1, 3, 4).reshape(bh * 4, bw * 4, 4)
    return img[:h, :w].astype(np.uint8)


# ---------------------------------------------------------------- uncompressed decode
def _expand(v, bits):
    v = v.astype(np.uint32)
    if bits == 1:
        return (v * 255).astype(np.uint8)
    return ((v * 255 + ((1 << bits) - 1) // 2) // ((1 << bits) - 1)).astype(np.uint8)


def _unpack16(v, spec):
    """spec: {'r':(shift,bits), ...} -> rgba"""
    out = np.zeros(v.shape + (4,), dtype=np.uint8)
    out[..., 3] = 255
    for ch, i in (("r", 0), ("g", 1), ("b", 2), ("a", 3)):
        if ch in spec:
            sh, bits = spec[ch]
            out[..., i] = _expand((v >> sh) & ((1 << bits) - 1), bits)
    return out


_SPEC16 = {
    "A1R5G5B5": {"a": (15, 1), "r": (10, 5), "g": (5, 5), "b": (0, 5)}, "X1R5G5B5": {"r": (10, 5), "g": (5, 5), "b": (0, 5)},
    "A4R4G4B4": {"a": (12, 4), "r": (8, 4), "g": (4, 4), "b": (0, 4)}, "R5G6B5": {"r": (11, 5), "g": (5, 6), "b": (0, 5)},
    "R6G5B5": {"r": (10, 6), "g": (5, 5), "b": (0, 5)}, "R5G5B5A1": {"r": (11, 5), "g": (6, 5), "b": (1, 5), "a": (0, 1)},
    "R4G4B4A4": {"r": (12, 4), "g": (8, 4), "b": (4, 4), "a": (0, 4)},
}


def _yuv(y, u, v):
    y = y.astype(np.float32); u = u.astype(np.float32) - 128; v = v.astype(np.float32) - 128
    r = y + 1.402 * v; g = y - 0.344 * u - 0.714 * v; b = y + 1.772 * u
    return np.clip(np.stack([r, g, b], -1), 0, 255).astype(np.uint8)


def decode_raw(data: bytes, w: int, h: int, code: int, layout: str = "auto", pitch: Optional[int] = None,
               palette: Optional[bytes] = None) -> np.ndarray:
    """One mip level of arbitrary pixel data -> RGBA uint8 (h,w,4). layout: auto | swizzled | linear."""
    if code in DXT:
        return decode_dxt(data, w, h, code)
    name, bpp, lin_fmt = FORMATS.get(code, (None, 0, False))
    if name is None:
        raise ValueError(f"unsupported format 0x{code:02X}")
    base = name.replace("LIN_", "")
    use_linear = layout == "linear" or (layout == "auto" and (lin_fmt or not (_pow2(w) and _pow2(h))))
    if use_linear:
        pitch = pitch or w * bpp
        need = pitch * h
        buf = np.frombuffer(data[:need].ljust(need, b"\0"), dtype=np.uint8).reshape(h, pitch)[:, :w * bpp]
        px = buf.reshape(h, w, bpp)
    else:
        need = w * h * bpp
        raw = np.frombuffer(data[:need].ljust(need, b"\0"), dtype=np.uint8).reshape(-1, bpp)
        px = unswizzle(raw, w, h).reshape(h, w, bpp)
    out = np.zeros((h, w, 4), dtype=np.uint8); out[..., 3] = 255
    if base in ("A8R8G8B8", "X8R8G8B8"):
        out[..., 0], out[..., 1], out[..., 2] = px[..., 2], px[..., 1], px[..., 0]
        if base == "A8R8G8B8":
            out[..., 3] = px[..., 3]
    elif base == "A8B8G8R8":
        out[..., :4] = px[..., [0, 1, 2, 3]]
    elif base == "B8G8R8A8":            # value 0xBBGGRRAA -> bytes A,R,G,B
        out[..., 0], out[..., 1], out[..., 2], out[..., 3] = px[..., 1], px[..., 2], px[..., 3], px[..., 0]
    elif base == "R8G8B8A8":            # value 0xRRGGBBAA -> bytes A,B,G,R
        out[..., 0], out[..., 1], out[..., 2], out[..., 3] = px[..., 3], px[..., 2], px[..., 1], px[..., 0]
    elif base in _SPEC16:
        out = _unpack16(px[..., 0].astype(np.uint32) | (px[..., 1].astype(np.uint32) << 8), _SPEC16[base])
    elif base == "L8":
        out[..., :3] = px[..., 0:1]
    elif base == "AL8":
        out[..., :3] = px[..., 0:1]; out[..., 3] = px[..., 0]
    elif base == "A8":
        out[..., :3] = 255; out[..., 3] = px[..., 0]
    elif base == "A8L8":
        out[..., :3] = px[..., 0:1]; out[..., 3] = px[..., 1]
    elif base == "L16":
        out[..., :3] = px[..., 1:2]
    elif base == "P8":
        if palette:
            pal = np.frombuffer(palette.ljust(1024, b"\0")[:1024], dtype=np.uint8).reshape(256, 4)
            out[..., 0], out[..., 1], out[..., 2], out[..., 3] = pal[px[..., 0], 2], pal[px[..., 0], 1], pal[px[..., 0], 0], pal[px[..., 0], 3]
        else:
            out[..., :3] = px[..., 0:1]                      # no palette supplied: greyscale of the indices
    elif base in ("G8B8", "R8B8"):
        out[..., 1 if base == "G8B8" else 0] = px[..., 0]; out[..., 2] = px[..., 1]
    elif base in ("V16U16",):
        out[..., 0], out[..., 1] = px[..., 1], px[..., 3]
    elif base in ("YUY2", "UYVY"):
        pairs = px.reshape(h, w // 2, 4) if w % 2 == 0 else None
        if pairs is None:
            raise ValueError("odd width YUV")
        y0, u, y1, v = ((pairs[..., 0], pairs[..., 1], pairs[..., 2], pairs[..., 3]) if base == "YUY2"
                        else (pairs[..., 1], pairs[..., 0], pairs[..., 3], pairs[..., 2]))
        out[:, 0::2, :3] = _yuv(y0, u, v); out[:, 1::2, :3] = _yuv(y1, u, v)
    else:
        raise ValueError(f"decoding {name} not supported")
    return out


def decode(data: bytes, tex: Texture, level: int = 0, face: int = 0, palette: Optional[bytes] = None) -> np.ndarray:
    """`data` = bytes starting at tex.data_off (any length >= chain)."""
    off = face * face_stride(tex)
    for i in range(level):
        off += level_size(tex.fmt, max(1, tex.width >> i), max(1, tex.height >> i), tex.pitch if i == 0 else None)
    w, h = max(1, tex.width >> level), max(1, tex.height >> level)
    pitch = tex.pitch if (tex.pitch and level == 0) else None
    return decode_raw(data[off:], w, h, tex.fmt, tex.layout, pitch, palette)


def read_texture(blob, tex: Texture) -> bytes:
    return bytes(blob[tex.data_off:tex.data_off + tex.data_size])


# ---------------------------------------------------------------- DXT encode (range-fit; fine for replacement)
def _to565(c):
    c = c.astype(np.int32)
    return ((c[..., 0] >> 3) << 11) | ((c[..., 1] >> 2) << 5) | (c[..., 2] >> 3)


def _blocks(img):
    h, w = img.shape[:2]
    H, W = (h + 3) // 4 * 4, (w + 3) // 4 * 4
    if (H, W) != (h, w):
        img = np.pad(img, ((0, H - h), (0, W - w), (0, 0)), mode="edge")
    return img.reshape(H // 4, 4, W // 4, 4, -1).transpose(0, 2, 1, 3, 4).reshape(-1, 16, img.shape[2])


def _encode_color(px, allow_alpha):
    n = px.shape[0]
    rgb = px[:, :, :3].astype(np.int32)
    lo, hi = rgb.min(1), rgb.max(1)
    c_hi, c_lo = _to565(hi), _to565(lo)
    transparent = (px[:, :, 3] < 128) if allow_alpha else np.zeros((n, 16), bool)
    has_t = transparent.any(1)
    a, b = np.maximum(c_hi, c_lo), np.minimum(c_hi, c_lo)
    c0 = np.where(has_t, b, a).astype(np.uint16)
    c1 = np.where(has_t, a, b).astype(np.uint16)
    p0, p1 = _c565(c0), _c565(c1)
    pal = np.stack([p0, p1, np.where(has_t[:, None], (p0 + p1) // 2, (2 * p0 + p1) // 3),
                    np.where(has_t[:, None], 0, (p0 + 2 * p1) // 3)], 1)
    d = ((rgb[:, :, None, :] - pal[:, None, :, :]) ** 2).sum(-1)
    d[has_t, :, 3] = 1 << 30
    idx = d.argmin(2)
    idx = np.where(transparent, 3, idx).astype(np.uint32)
    bits = (idx << (2 * np.arange(16, dtype=np.uint32))[None, :]).sum(1).astype(np.uint32)
    out = np.zeros((n, 8), np.uint8)
    out[:, 0], out[:, 1] = c0 & 255, c0 >> 8
    out[:, 2], out[:, 3] = c1 & 255, c1 >> 8
    for i in range(4):
        out[:, 4 + i] = (bits >> (8 * i)) & 255
    return out


def encode_dxt(rgba: np.ndarray, fmt: int) -> bytes:
    px = _blocks(rgba.astype(np.uint8))
    n = px.shape[0]
    if fmt == 0x0C:
        return _encode_color(px, True).tobytes()
    col = _encode_color(px, False)
    out = np.zeros((n, 16), np.uint8)
    out[:, 8:] = col
    a = px[:, :, 3].astype(np.int32)
    if fmt == 0x0E:
        q = (a + 8) // 17
        for i in range(8):
            out[:, i] = (q[:, 2 * i] | (q[:, 2 * i + 1] << 4)).astype(np.uint8)
    else:
        hi, lo = a.max(1), a.min(1)
        a0 = np.where(hi == lo, np.minimum(hi + 1, 255), hi)
        a1 = lo
        pal = np.stack([a0, a1] + [((7 - k) * a0 + k * a1) // 7 for k in range(1, 7)], 1)
        idx = np.abs(a[:, :, None] - pal[:, None, :]).argmin(2).astype(np.uint64)
        bits = (idx << (3 * np.arange(16, dtype=np.uint64))[None, :]).sum(1).astype(np.uint64)
        out[:, 0], out[:, 1] = a0, a1
        for i in range(6):
            out[:, 2 + i] = ((bits >> np.uint64(8 * i)) & np.uint64(255)).astype(np.uint8)
    return out.tobytes()


def encode_texture(rgba: np.ndarray, tex: Texture) -> bytes:
    """Re-encode `rgba` (resized as needed) into exactly tex.data_size bytes in tex's format/layout/mip count/faces."""
    from PIL import Image
    def one_face(img_rgba):
        chunks = []
        for lv in range(tex.levels):
            w, h = max(1, tex.width >> lv), max(1, tex.height >> lv)
            img = np.asarray(Image.fromarray(img_rgba).resize((w, h), Image.LANCZOS)) if img_rgba.shape[:2] != (h, w) else img_rgba
            if tex.fmt in DXT:
                chunks.append(encode_dxt(img, tex.fmt))
            elif tex.fmt in (0x06, 0x07, 0x12, 0x1E):
                bgra = img[..., [2, 1, 0, 3]].reshape(-1, 4)
                if tex.fmt not in LINEAR and _pow2(w) and _pow2(h):
                    bgra = swizzle(bgra.reshape(h, w, 4), w, h)
                elif tex.fmt in LINEAR and tex.pitch and tex.pitch != w * 4:
                    pad = np.zeros((h, tex.pitch), np.uint8); pad[:, :w * 4] = bgra.reshape(h, w * 4); bgra = pad
                chunks.append(bgra.tobytes())
            else:
                raise ValueError(f"encoding to {tex.fmt_name} not supported")
        return b"".join(chunks)
    face = one_face(rgba)
    data = face if not tex.cube else b"".join(face.ljust(face_stride(tex), b"\0") for _ in range(6))
    if len(data) != tex.data_size:
        raise ValueError(f"encoded {len(data)} bytes but texture needs {tex.data_size}")
    return data
