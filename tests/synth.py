"""Builds a small but structurally valid synthetic XBE for testing (no game data needed)."""
import struct
import numpy as np
from xbetune import textures as T

BASE = 0x10000
TEXT, RDATA, DATA = 0x11000, 0x12000, 0x13000
FN_M = TEXT + 0xA00
FN_K, FN_STUB = TEXT + 0xB00, TEXT + 0xC00
FN_B, FN_E = TEXT + 0x100, TEXT + 0x400
FN_P, FN_H, FN_Q, FN_R, FN_S = TEXT + 0x500, TEXT + 0x600, TEXT + 0x700, TEXT + 0x800, TEXT + 0x900


def build(width=640, height=480, depth_fmt=0x2A, extra_pad=0, modes=False, imports=False, launcher=False):
    img = bytearray(0x4000)
    p = lambda o, fmt, *a: struct.pack_into(fmt, img, o, *a)
    img[0:4] = b"XBEH"
    p(0x104, "<I", BASE); p(0x108, "<I", 0x1000); p(0x10C, "<I", 0x4000); p(0x114, "<I", 0x5F000000)
    p(0x118, "<I", BASE + 0x178); p(0x11C, "<I", 3); p(0x120, "<I", BASE + 0x280)
    p(0x128, "<I", TEXT ^ 0xA8FC57AB)
    p(0x158, "<I", RDATA ^ 0x5B6D40B6)
    p(0x160, "<I", 2); p(0x164, "<I", BASE + 0x400)
    # certificate
    p(0x178, "<I", 0x1D0); p(0x178 + 8, "<I", 0x4D530001)
    name = "Synthetic Test".encode("utf-16le"); img[0x178 + 0xC:0x178 + 0xC + len(name)] = name
    # sections
    names = [b".text\0", b".rdata\0", b".data\0"]
    for i, (flags, va, vs, ra, nm) in enumerate([(6, TEXT, 0x1000, 0x1000, 0), (2, RDATA, 0x1000, 0x2000, 1), (3, DATA, 0x1800, 0x3000, 2)]):
        o = 0x280 + i * 56
        p(o, "<9I", flags, va, vs, ra, 0x1000, BASE + 0x340 + nm * 8, 1, 0, 0)
        img[0x340 + nm * 8:0x340 + nm * 8 + len(names[nm])] = names[nm]
    # library versions
    img[0x400:0x408] = b"D3D8\0\0\0\0"; p(0x408, "<4H", 1, 0, 5849, 0)
    img[0x410:0x418] = b"XAPILIB\0"; p(0x418, "<4H", 1, 0, 5849, 0)
    # ---- .rdata: kernel thunk table + float constants
    r = 0x2000
    for i, o in enumerate((3, 24, 166)):
        p(r + 4 * i, "<I", 0x80000000 | o)
    p(r + 0x100, "<f", 4 / 3); p(r + 0x104, "<f", 16 / 9)
    # ---- .text
    t = 0x1000
    def emit(off, code):
        img[off:off + len(code)] = code
        return off + len(code)
    # function A (entry): fills a D3DPRESENT_PARAMETERS-like struct at [esp+0x10]
    a = bytearray()
    a += b"\x55\x8B\xEC\x83\xEC\x60"
    def mov_esp(disp, val):
        return b"\xC7\x44\x24" + bytes([disp]) + struct.pack("<I", val)
    a += mov_esp(0x10, width) + mov_esp(0x14, height) + mov_esp(0x18, 6) + mov_esp(0x1C, 1)
    a += mov_esp(0x30, 1) + mov_esp(0x34, depth_fmt) + mov_esp(0x40, 1)
    a += b"\x8D\x44\x24\x10\x50"                       # lea eax,[esp+0x10]; push eax
    a += b"\xE8" + struct.pack("<i", (TEXT + 0x100) - (TEXT + len(a) + 5))   # call B
    a += b"\xD9\x05" + struct.pack("<I", RDATA + 0x100)  # fld dword [4/3]
    a += b"\x8B\xE5\x5D\xC3"
    off = emit(t, a)
    img[off:t + 0x100] = b"\xCC" * (t + 0x100 - off)
    # function B: kernel calls + video-flag test
    b = bytearray()
    b += b"\x55\x8B\xEC"
    b += b"\x6A\x00" + b"\x68\x00\x05\x00\x00" + b"\x6A\x06" + b"\x6A\x03"
    b += b"\xFF\x15" + struct.pack("<I", RDATA)         # call [AvSetDisplayMode]
    b += b"\x6A\x40\x6A\x08"
    b += b"\xFF\x15" + struct.pack("<I", RDATA + 4)     # call [ExQueryNonVolatileSetting]
    b += b"\xA9\x00\x00\x02\x00"                        # test eax,0x20000
    b += b"\x8B\x45\x08\x89\x45\xFC\x5D\xC2\x04\x00"
    off = emit(t + 0x100, b)
    img[off:t + 0x200] = b"\xCC" * (t + 0x200 - off)
    # function C: loose 640x480 pair as pushes
    c = bytearray(b"\x55\x8B\xEC")
    c += b"\x68" + struct.pack("<I", 480) + b"\x68" + struct.pack("<I", 640)
    c += b"\xE8" + struct.pack("<i", (TEXT + 0x100) - (TEXT + 0x200 + len(c) + 5))
    c += b"\x83\xC4\x08\x8B\x45\x08\x89\x45\xFC\x5D\xC3"
    off = emit(t + 0x200, c)
    img[off:t + 0x300] = b"\xCC" * (t + 0x300 - off)
    # function D: fills a D3DVIEWPORT8-like struct on the stack and passes it to E (stdcall, 1 arg)
    dd = bytearray(b"\x55\x8B\xEC\x83\xEC\x20")
    dd += mov_esp(0x08, 1280) + mov_esp(0x0C, 720)
    dd += b"\x8D\x04\x24\x50"                             # lea eax,[esp]; push eax
    dd += b"\xE8" + struct.pack("<i", (TEXT + 0x400) - (TEXT + 0x300 + len(dd) + 5))
    dd += b"\x83\xC4\x20\x8B\xE5\x5D\xC3"
    off = emit(t + 0x300, dd)
    img[off:t + 0x400] = b"\xCC" * (t + 0x400 - off)
    ee = b"\x55\x8B\xEC\x8B\x45\x08\x8B\x00\x89\x45\xFC\x8B\x4D\x08\x5D\xC2\x04\x00"
    off = emit(t + 0x400, ee)
    img[off:FN_P - TEXT + t] = b"\xCC" * (FN_P - TEXT + t - off)
    # ---- rdata: projection/screen constants
    p(r + 0x110, "<f", 1.0471976); p(r + 0x114, "<f", 0.5); p(r + 0x118, "<f", 10000.0); p(r + 0x11C, "<f", 0.1)
    p(r + 0x120, "<f", 640.0); p(r + 0x124, "<f", 1 / 480)
    fbits = lambda f: struct.pack("<f", f)
    # function P: builds a D3D left-handed perspective matrix at [ebp-0x40] with fptan, then SetTransform(PROJECTION, &m)
    pp = bytearray(b"\x55\x8B\xEC\x83\xEC\x48")
    pp += b"\xD9\x05" + struct.pack("<I", RDATA + 0x110) + b"\xD8\x0D" + struct.pack("<I", RDATA + 0x114)
    pp += b"\xD9\xF2\xDD\xD8"
    pp += b"\xD9\x05" + struct.pack("<I", RDATA + 0x118) + b"\xD9\x05" + struct.pack("<I", RDATA + 0x11C)
    pp += b"\xD9\x5D\xC0\xD9\x5D\xD4\xD9\x5D\xE8" + b"\xC7\x45\xEC" + struct.pack("<I", 0x3F800000) + b"\xD9\x5D\xF8"
    pp += b"\x8D\x45\xC0\x50\x6A\x01"
    pp += b"\xE8" + struct.pack("<i", FN_H - (FN_P + len(pp) + 5))
    pp += b"\x8B\xE5\x5D\xC3"
    off = emit(FN_P - TEXT + t, pp); img[off:FN_H - TEXT + t] = b"\xCC" * (FN_H - TEXT + t - off)
    hh = b"\x55\x8B\xEC\x8B\x45\x0C\x8B\x4D\x08\x89\x01\x5D\xC2\x08\x00"       # SetTransform(State, pMatrix)
    off = emit(FN_H - TEXT + t, hh); img[off:FN_Q - TEXT + t] = b"\xCC" * (FN_Q - TEXT + t - off)
    # function Q: three CreateTexture calls (640x480, 320x240, 512x512), a projection call with float immediates, screen constants
    qq = bytearray(b"\x55\x8B\xEC")
    def create(w, h):
        c = b"\x6A\x00\x6A\x00\x6A\x12\x6A\x01\x6A\x01" + b"\x68" + struct.pack("<I", h) + b"\x68" + struct.pack("<I", w)
        return c + b"\xE8" + struct.pack("<i", FN_R - (FN_Q + len(qq) + len(c) + 5))
    for w_, h_ in ((640, 480), (320, 240), (512, 512)):
        qq += create(w_, h_)
    for fl in (10000.0, 0.1, 4 / 3, 1.0471976):                      # far, near, aspect, fov (last pushed = first arg)
        qq += b"\x68" + fbits(fl)
    qq += b"\xE8" + struct.pack("<i", FN_S - (FN_Q + len(qq) + 5))
    qq += b"\xD9\x05" + struct.pack("<I", RDATA + 0x120) + b"\xD9\x05" + struct.pack("<I", RDATA + 0x124)
    qq += b"\x8B\xE5\x5D\xC3"
    off = emit(FN_Q - TEXT + t, qq); img[off:FN_R - TEXT + t] = b"\xCC" * (FN_R - TEXT + t - off)
    rr = b"\x55\x8B\xEC\x8B\x45\x08\x8B\x4D\x0C\x5D\xC2\x1C\x00"                  # CreateTexture(7 args)
    off = emit(FN_R - TEXT + t, rr); img[off:FN_S - TEXT + t] = b"\xCC" * (FN_S - TEXT + t - off)
    ss = b"\x55\x8B\xEC\x8B\x45\x08\x8B\x4D\x0C\x5D\xC2\x10\x00"
    off = emit(FN_S - TEXT + t, ss)
    if modes:
        # function M: picks 1280x720 when the 720p dashboard flag is set, else 720x480; reads both aspect constants
        img[off:FN_M - TEXT + t] = b"\xCC" * (FN_M - TEXT + t - off)
        mm = bytearray(b"\x55\x8B\xEC\x83\xEC\x60")
        mm += b"\xA9" + struct.pack("<I", 0x20000)          # test eax, 0x20000   (720p flag)
        mm += b"\x74\x12"                                   # jz L1
        mm += mov_esp(0x10, 1280) + mov_esp(0x14, 720)
        mm += b"\xEB\x10"                                   # jmp done
        mm += mov_esp(0x10, 720) + mov_esp(0x14, 480)        # L1:
        mm += b"\xD9\x05" + struct.pack("<I", RDATA + 0x100) + b"\xD9\x05" + struct.pack("<I", RDATA + 0x104)
        mm += b"\x8B\xE5\x5D\xC3"
        emit(FN_M - TEXT + t, mm)
        for i, v in enumerate((640, 480, 720, 480, 1280, 720, 1920, 1080)):      # resolution table in .rdata
            p(r + 0x140 + 4 * i, "<I", v)
    if imports:
        # K: imports reached through a register (mov esi,[slot]; call esi) and through a jmp-stub (call stub)
        kk = bytearray(b"\x55\x8B\xEC")
        kk += b"\x8B\x35" + struct.pack("<I", RDATA + 4)             # mov esi, [slot ExQueryNonVolatileSetting]
        kk += b"\x6A\x00\x6A\x08" + b"\xFF\xD6"                       # push 0; push 8 (index); call esi
        kk += b"\x6A\x00\x6A\x07"                                     # push 0; push 7 (index)
        kk += b"\xE8" + struct.pack("<i", FN_STUB - (FN_K + len(kk) + 5))
        kk += b"\x5D\xC3"
        end_prev = max(off, 0) if False else None
        # pad between whatever precedes (S or M) and K
        prev = FN_S - TEXT + t + len(ss) if not modes else FN_M - TEXT + t + len(mm)
        img[prev:FN_K - TEXT + t] = b"\xCC" * (FN_K - TEXT + t - prev)
        o2 = emit(FN_K - TEXT + t, kk); img[o2:FN_STUB - TEXT + t] = b"\xCC" * (FN_STUB - TEXT + t - o2)
        emit(FN_STUB - TEXT + t, b"\xFF\x25" + struct.pack("<I", RDATA + 4))
    if launcher:
        struct.pack_into("<I", img, 0x160, 1)                      # only XAPILIB in the library table
        img[0x400:0x408] = b"XAPILIB\0"
        img[0x3600:0x3600 + 16] = b"game_en.xbe\0game_fr.xbe\0"[:16]
        img[0x3700:0x3700 + 40] = b"C:\\proj\\Game\\Launcher\\Launcher.exe\0"[:40]
    # ---- .data: a DXT1 texture (16x16, 1 mip) behind a D3DTexture header
    d = 0x3000
    gradient = np.zeros((16, 16, 4), np.uint8); gradient[..., 3] = 255
    gradient[..., 0] = np.linspace(0, 255, 16)[None, :]; gradient[..., 1] = np.linspace(255, 0, 16)[:, None]
    fmt_dw = 1 | (2 << 4) | (0x0C << 8) | (1 << 16) | (4 << 20) | (4 << 24)
    p(d, "<5I", 0x00040001, DATA + 0x100, 0, fmt_dw, 0)
    blob = T.encode_dxt(gradient, 0x0C)
    img[d + 0x100:d + 0x100 + len(blob)] = blob
    return bytes(img)


def _gradient(w, h, seed=0):
    yy, xx = np.mgrid[0:h, 0:w]
    img = np.stack([(xx * 255 // max(1, w - 1)), (yy * 255 // max(1, h - 1)), ((xx + yy + seed * 40) * 255 // max(1, w + h - 2)),
                    np.full((h, w), 255)], -1).astype(np.uint8)
    return img


def d3d_header(fmt, w, h, levels=1, cube=False, pitch=None, data=0):
    common = 0x00040001
    if fmt in T.LINEAR:
        size = (w - 1) | ((h - 1) << 12) | (((pitch or w * T.BPP[fmt]) // 64 - 1) << 24)
        fdw = 1 | (2 << 4) | (fmt << 8) | (1 << 16)
    else:
        u, v = w.bit_length() - 1, h.bit_length() - 1
        size = 0
        fdw = 1 | (4 if cube else 0) | (2 << 4) | (fmt << 8) | (levels << 16) | (u << 20) | (v << 24)
    return struct.pack("<5I", common, data, 0, fdw, size)


def encode_for(fmt, img, w, h, levels, pitch=None):
    """Independent encoder used only to build test fixtures."""
    tex = T.Texture("t", 0, 0, fmt, w, h, levels, T.chain_size(fmt, w, h, levels, False, pitch), pitch=pitch)
    return T.encode_texture(img, tex)


def build_xpr(specs, hdr_size=0x200):
    """specs: list of dict(fmt,w,h,levels,cube,pitch,img). Returns (bytes, [(spec, data_off_in_file)])."""
    heads, blobs, off, placed = b"", [], 0, []
    for sp in specs:
        fmt, w, h, lv = sp["fmt"], sp["w"], sp["h"], sp.get("levels", 1)
        cube, pitch = sp.get("cube", False), sp.get("pitch")
        one = encode_for(fmt, sp["img"], w, h, lv, pitch)
        if cube:
            tex = T.Texture("t", 0, 0, fmt, w, h, lv, 0, cube=True)
            stride = T.face_stride(tex)
            data = b"".join(one.ljust(stride, b"\0") for _ in range(6))
        else:
            data = one
        data = data.ljust((len(data) + 127) // 128 * 128, b"\0")
        heads += d3d_header(fmt, w, h, lv, cube, pitch, off)
        blobs.append(data); placed.append((sp, hdr_size + off)); off += len(data)
    body = struct.pack("<4sII", b"XPR0", hdr_size + off, hdr_size) + heads + struct.pack("<I", 0xFFFFFFFF)
    body = body.ljust(hdr_size, b"\0") + b"".join(blobs)
    return body, placed
