"""XBE parsing: header, certificate, sections, library versions, kernel imports, VA<->file mapping."""
from __future__ import annotations
import hashlib
import struct
from dataclasses import dataclass, field
from typing import Optional

ENTRY_KEYS = {"retail": 0xA8FC57AB, "debug": 0x94859D4B, "chihiro": 0x40B5C16E}
THUNK_KEYS = {"retail": 0x5B6D40B6, "debug": 0xEFB1F152, "chihiro": 0x2290059D}

SEC_WRITABLE, SEC_PRELOAD, SEC_EXEC = 0x1, 0x2, 0x4


class XbeError(Exception):
    pass


@dataclass
class Section:
    index: int
    name: str
    flags: int
    vaddr: int
    vsize: int
    raw_addr: int
    raw_size: int
    header_off: int

    @property
    def executable(self) -> bool:
        return bool(self.flags & SEC_EXEC)

    @property
    def writable(self) -> bool:
        return bool(self.flags & SEC_WRITABLE)

    def contains_va(self, va: int) -> bool:
        return self.vaddr <= va < self.vaddr + self.vsize


@dataclass
class LibVersion:
    name: str
    major: int
    minor: int
    build: int
    flags: int

    @property
    def qfe(self) -> int:
        return self.flags & 0x1FFF

    @property
    def debug_build(self) -> bool:
        return bool(self.flags & 0x8000)

    @property
    def label(self) -> str:
        return f"{self.name} {self.major}.{self.minor}.{self.build}" + (" (debug)" if self.debug_build else "")


@dataclass
class Certificate:
    title_id: int
    title_name: str
    region: int
    ratings: int
    disk_number: int
    version: int
    allowed_media: int


class Xbe:
    def __init__(self, data, path: Optional[str] = None):
        self.data = bytearray(data)
        self.path = path
        d = self.data
        if len(d) < 0x178 or d[:4] != b"XBEH":
            raise XbeError("not an XBE (missing XBEH magic)")
        u32 = lambda o: struct.unpack_from("<I", d, o)[0]
        self.base = u32(0x104)
        self.size_of_headers = u32(0x108)
        self.size_of_image = u32(0x10C)
        self.timedate = u32(0x114)
        self.cert_addr = u32(0x118)
        self.num_sections = u32(0x11C)
        self.sections_addr = u32(0x120)
        self.init_flags = u32(0x124)
        raw_entry = u32(0x128)
        self.tls_addr = u32(0x12C)
        raw_thunk = u32(0x158)
        self.num_libs = u32(0x160)
        self.libs_addr = u32(0x164)
        table_end = (self.sections_addr - self.base) + self.num_sections * 56
        if (self.size_of_headers > len(d) or self.num_sections > 1024
                or (self.num_sections > 64 and not (0 < table_end <= self.size_of_headers))):
            raise XbeError("implausible header values")
        self.sections: list[Section] = []
        for i in range(self.num_sections):
            off = self.va_to_off(self.sections_addr)
            if off is None:
                raise XbeError("section table outside headers")
            off += i * 56
            flags, va, vs, ra, rs, name_va = struct.unpack_from("<6I", d, off)
            self.sections.append(Section(i, "", flags, va, vs, ra, rs, off))
        for s in self.sections:
            noff = struct.unpack_from("<I", d, s.header_off + 20)[0] - self.base
            s.name = self._cstr(noff) if 0 <= noff < len(d) else f"sec{s.index}"
        self.build_type, self.entry_point = self._decode(raw_entry, ENTRY_KEYS, self._plausible_entry)
        _, self.thunk_addr = self._decode(raw_thunk, THUNK_KEYS, lambda v: self.va_to_off(v) is not None, prefer=self.build_type)
        self.cert = self._parse_cert()
        self.libs = self._parse_libs()
        self.kernel_library = self._parse_library_record(u32(0x168), "XBOXKRNL")
        self.xapi_library = self._parse_library_record(u32(0x16c), "XAPI")
        self.kernel_imports: dict[int, int] = self._parse_thunks()  # slot_va -> ordinal

    # ---- helpers ----
    def _cstr(self, off: int) -> str:
        end = self.data.find(b"\0", off, off + 64)
        return self.data[off:end if end >= 0 else off + 64].decode("ascii", "replace")

    def _plausible_entry(self, v: int) -> bool:
        return any(s.contains_va(v) for s in self.sections)

    def _decode(self, raw, keys, ok, prefer=None):
        order = ([prefer] if prefer in keys else []) + [k for k in keys if k != prefer]
        for k in order:
            v = raw ^ keys[k]
            if ok(v):
                return k, v
        return "unknown", raw

    def _parse_cert(self) -> Optional[Certificate]:
        off = self.va_to_off(self.cert_addr)
        if off is None or off + 0xB0 > len(self.data):
            return None
        d = self.data
        title_id = struct.unpack_from("<I", d, off + 8)[0]
        name = bytes(d[off + 0xC: off + 0x5C]).decode("utf-16le", "replace").split("\0")[0]
        media, region, ratings, disk, version = struct.unpack_from("<5I", d, off + 0x9C)
        return Certificate(title_id, name, region, ratings, disk, version, media)

    def _parse_library_record(self,va,prefix):
        # Dedicated header pointers are independent of the library array.
        if not va or va<self.base or va+16>self.base+self.size_of_headers:return None
        raw=self.read_va(va,16)
        if raw is None or len(raw)!=16:return None
        name,major,minor,build,flags=struct.unpack("<8s4H",raw)
        name=name.split(b"\0",1)[0].decode("ascii","replace")
        if not name.upper().startswith(prefix) or not build:return None
        return LibVersion(name,major,minor,build,flags)

    def _parse_libs(self) -> list[LibVersion]:
        out = []
        off = self.va_to_off(self.libs_addr)
        if off is None:
            return out
        for i in range(min(self.num_libs, 64)):
            o = off + i * 16
            if o + 16 > len(self.data):
                break
            name = bytes(self.data[o:o + 8]).split(b"\0")[0].decode("ascii", "replace")
            major, minor, build, flags = struct.unpack_from("<4H", self.data, o + 8)
            out.append(LibVersion(name, major, minor, build, flags))
        return out

    def _parse_thunks(self) -> dict[int, int]:
        out = {}
        off = self.va_to_off(self.thunk_addr)
        if off is None:
            return out
        i = 0
        while off + 4 * i + 4 <= len(self.data) and i < 1024:
            v = struct.unpack_from("<I", self.data, off + 4 * i)[0]
            if v == 0:
                break
            if v & 0x80000000:
                out[self.thunk_addr + 4 * i] = v & 0x7FFFFFFF
            i += 1
        return out

    # ---- mapping ----
    def va_to_off(self, va: int) -> Optional[int]:
        if self.base <= va < self.base + self.size_of_headers:
            return va - self.base
        for s in self.sections:
            if s.vaddr <= va < s.vaddr + s.vsize:
                rel = va - s.vaddr
                return s.raw_addr + rel if rel < s.raw_size else None
        return None

    def off_to_va(self, off: int) -> Optional[int]:
        if 0 <= off < self.size_of_headers:
            return self.base + off
        for s in self.sections:
            if s.raw_addr <= off < s.raw_addr + s.raw_size:
                return s.vaddr + (off - s.raw_addr)
        return None

    def section_of_va(self, va: int) -> Optional[Section]:
        for s in self.sections:
            if s.contains_va(va):
                return s
        return None

    def read_va(self, va: int, n: int) -> Optional[bytes]:
        off = self.va_to_off(va)
        if off is None:
            return None
        sec = self.section_of_va(va)
        if sec is not None:
            if (va - sec.vaddr) + n > sec.raw_size:
                return None
        elif va + n > self.base + self.size_of_headers:
            return None
        return bytes(self.data[off:off + n])

    def section_bytes(self, s: Section) -> bytes:
        return bytes(self.data[s.raw_addr:s.raw_addr + s.raw_size])

    def in_image(self, va: int) -> bool:
        return any(s.contains_va(va) for s in self.sections)

    # ---- identification ----
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def identity(self) -> dict:
        c = self.cert
        return {
            "sha256": self.sha256(),
            "size": len(self.data),
            "first30": bytes(self.data[:30]).hex(),
            "base": self.base,
            "size_of_image": self.size_of_image,
            "timedate": self.timedate,
            "build_type": self.build_type,
            "entry_point": self.entry_point,
            "title_id": c.title_id if c else None,
            "title_name": c.title_name if c else None,
            "region": c.region if c else None,
            "sections": [{"name": s.name, "va": s.vaddr, "vsize": s.vsize, "raw": s.raw_addr,
                          "rawsize": s.raw_size, "flags": s.flags} for s in self.sections],
            "libs": [l.label for l in self.libs],
            "kernel_library":self.kernel_library.label if self.kernel_library else None,
            "xapi_library":self.xapi_library.label if self.xapi_library else None,
        }

    @classmethod
    def load(cls, path: str) -> "Xbe":
        with open(path, "rb") as f:
            return cls(f.read(), path)
