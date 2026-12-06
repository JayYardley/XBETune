"""Static analysis engine. One streaming sweep over every discovered function collects xrefs, immediate/store
patterns, kernel-call arguments and fingerprints; post-passes turn those into evidence-ranked findings."""
from __future__ import annotations
import bisect
import hashlib
import re
import struct
import time
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from typing import Callable, Optional

import numpy as np

from . import ENGINE_VERSION, textures as texmod
from .disasm import disasm, split_ops, parse_imm, parse_mem, branch_target
from .fingerprint import Fingerprint, fingerprint
from .kernel import kname, VIDEO_RELEVANT, MEMORY_RELEVANT, KERNEL_ARGS, setting_info
from . import symbols as symmod
from .avmodes import branch_mode, MODE_LABELS
from .xbe import Xbe

LEVELS = ["speculative", "probable", "confirmed"]
WIDTHS = {640, 704, 720, 768, 800, 848, 1024, 1280, 1920}
HEIGHTS = {480, 576, 720, 768, 1080, 600, 540}
VFLAG_MASKS = {0x10000: "WIDESCREEN", 0x80000: "480p", 0x20000: "720p", 0x40000: "1080i",
               0x100000: "LETTERBOX", 0x400000: "PAL60"}
# D3DPRESENT_PARAMETERS field offsets (Xbox D3D8) with plausibility predicates
BACKBUF_FMTS = {0x05, 0x06, 0x07, 0x11, 0x12, 0x1E}
PP_FIELDS = {
    0x08: ("BackBufferFormat", lambda v: v in BACKBUF_FMTS),
    0x0C: ("BackBufferCount", lambda v: 0 <= v <= 3),
    0x14: ("SwapEffect", lambda v: 1 <= v <= 4),
    0x20: ("EnableAutoDepthStencil", lambda v: v in (0, 1)),
    0x24: ("AutoDepthStencilFormat", lambda v: 0x2A <= v <= 0x31),
    0x28: ("Flags", lambda v: v <= 0x1FF),   # LOCKABLE=1, WIDESCREEN=0x10, INTERLACED=0x20, PROGRESSIVE=0x40 (verify per XDK)
    0x10: ("MultiSampleType", lambda v: (v & 0xFF) in (0x11, 0x21, 0x12, 0x22, 0x33)),
    0x2C: ("FullScreen_RefreshRateInHz", lambda v: v in (0, 50, 60)),
    0x30: ("FullScreen_PresentationInterval", lambda v: v in (0, 1, 2, 3, 0x80000000)),
}


def _f32(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]


FLOAT_TARGETS = {
    _f32(4 / 3): ("aspect", "4:3 aspect (1.3333)"), _f32(16 / 9): ("aspect", "16:9 aspect (1.7778)"),
    _f32(3 / 4): ("aspect", "3/4 inverse aspect (0.75)"), _f32(9 / 16): ("aspect", "9/16 inverse aspect (0.5625)"),
    _f32(3.14159265 / 4): ("fov", "FOV pi/4 (45 deg)"), _f32(3.14159265 / 3): ("fov", "FOV pi/3 (60 deg)"),
    _f32(3.14159265 / 2): ("fov", "FOV pi/2 (90 deg)"),
    _f32(45.0): ("fov", "FOV 45.0 (degrees?)"), _f32(60.0): ("fov", "FOV 60.0 (degrees?)"),
    _f32(90.0): ("fov", "FOV 90.0 (degrees?)"),
}
FLOAT_IMMS = set(FLOAT_TARGETS)
# screen-space float constants: bits -> [(axis, dim, frac, power)] ; value = frac*dim**power  (power -1: 1/dim, 2/dim)
SCREEN_FLOATS: dict = {}
for _axis, _dims in (("x", (640, 704, 720, 1280, 1920)), ("y", (480, 576, 720, 1080))):
    for _d in _dims:
        for _frac, _pow in ((1.0, 1), (0.5, 1), (1.0, -1), (2.0, -1)):
            _v = _frac * (_d if _pow > 0 else 1.0 / _d)
            SCREEN_FLOATS.setdefault(_f32(_v), []).append((_axis, _d, _frac, _pow))
FLD_OPS = {"fld", "fmul", "fadd", "fsub", "fsubr", "fdiv", "fdivr", "fcom", "fcomp", "movss", "mulss", "addss", "subss", "divss", "comiss", "ucomiss"}
ONE_BITS = 0x3F800000
SCREEN_CONST_MAX_XREFS = 40


def lvl(c):
    return LEVELS.index(c)


def fid(cat, va, title):
    return hashlib.sha1(f"{cat}|{va}|{title}".encode()).hexdigest()[:10]


@dataclass
class Finding:
    id: str
    category: str
    title: str
    va: int
    func_va: Optional[int]
    confidence: str                  # max(heuristic strength, KB-derived)
    evidence: list = field(default_factory=list)
    data: dict = field(default_factory=dict)
    patchable: bool = False
    fp_exact: Optional[str] = None
    heuristic_confidence: str = "speculative"


@dataclass
class FuncInfo:
    va: int
    size: int
    n_insn: int = 0
    fp: Optional[Fingerprint] = None
    calls: list = field(default_factory=list)          # (call_va, target_va)
    kernel_calls: list = field(default_factory=list)   # (call_va, ordinal, args)
    name: Optional[str] = None                         # from XbSymbolDatabase


@dataclass
class Cave:
    va: int
    offset: int
    size: int
    fill: int
    section: str
    exec_flag: bool
    writable: bool
    note: str = ""


class AnalysisResult:
    def __init__(self, xbe):
        self.xbe = xbe
        self.funcs: dict[int, FuncInfo] = {}
        self.starts: list[int] = []
        self.findings: list[Finding] = []
        self.caves: list[Cave] = []
        self.textures: list = []
        self.xrefs: dict[int, list[int]] = defaultdict(list)
        self.callers: dict[int, set] = defaultdict(set)
        self.branch_destinations: set[int] = set()
        self.reanalysis: Optional[tuple] = None
        self.stats: dict = {}
        self.kb_matches: list = []
        self.symbols: dict = {}
        self.video_scope: dict = {}
        self.learn_records: list = []
        from .frame_analysis import Inventory
        self.timing_inventory = Inventory()
        self.computed_dimensions: list = []
        self.surface_layouts: list = []
        from .nv2a_dependencies import Inventory as GPUInventory
        self.nv2a_inventory=GPUInventory()

    def func_at(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        if i < 0:
            return None
        f = self.funcs[self.starts[i]]
        return f if va < f.va + f.size else None

    def disasm_function(self, va):
        f = self.funcs.get(va) or self.func_at(va)
        if not f:
            return []
        code = self.xbe.read_va(f.va, f.size)
        return disasm(code, f.va) if code else []

    def by_category(self, cat):
        return [f for f in self.findings if f.category == cat]

    def to_json(self):
        return {
            "engine": ENGINE_VERSION, "identity": self.xbe.identity(), "stats": self.stats,
            "reanalysis": self.reanalysis,
            "findings": [asdict(f) for f in self.findings],
            "caves": [asdict(c) for c in self.caves[:64]],
            "textures": [asdict(t) | {"fmt_name": t.fmt_name} for t in self.textures],
            "kernel_imports": {hex(k): kname(v) for k, v in self.xbe.kernel_imports.items()},
        }


class ScanCancelled(Exception):
    """User-requested stop before committing analysis evidence."""


MAX_LEARN_PER_XBE = 60


def apply_learn(kb, identity, records, n_findings, save=True):
    """Feed one analysis into the KB (single writer: call from one process only)."""
    kb.register_xbe(identity)
    for r in records:
        kb.record_finding(identity["sha256"], Fingerprint.from_json(r["fp"]), r["finding_id"], r["category"],
                          r["va"], r["title"], r["conf"])
    kb.record_analysis(identity["sha256"], n_findings)
    if save:
        kb.save()


def compute_sp(insns):
    """Per-instruction (esp_delta_from_entry, epoch). Epoch bumps at every call/leave because callee-cleanup is
    unknown; stack-relative pointers are only comparable within an epoch."""
    sp = ep = 0
    out = []
    for addr, size, mn, ops in insns:
        out.append((sp, ep))
        if mn == "push" or mn == "pushfd":
            sp -= 4
        elif mn == "pop" or mn == "popfd":
            sp += 4
        elif mn == "pushad":
            sp -= 32
        elif mn == "popad":
            sp += 32
        elif mn in ("sub", "add"):
            parts = split_ops(ops)
            if len(parts) == 2 and parts[0] == "esp":
                v = parse_imm(parts[1])
                if v is not None:
                    v = v - (1 << 32) if v >= 0x80000000 else v
                    sp += -v if mn == "sub" else v
        elif mn in ("call", "leave"):
            ep += 1
    return out


class Analyzer:
    def __init__(self, xbe: Xbe, kb=None, include_low: bool = False,
                 progress: Optional[Callable[[str, float], None]] = None, learn: bool = True,
                 symbols=None, cancel: Optional[Callable[[], bool]] = None):
        self.xbe, self.kb, self.include_low, self.learn = xbe, kb, include_low, learn
        self.cancel = cancel or (lambda: False)
        self.symbols_arg = symbols      # None=auto (use xbsym helper if present), False=off, dict=injected
        self.progress = progress or (lambda s, f: None)
        self.res = AnalysisResult(xbe)
        self.kslots = dict(xbe.kernel_imports)       # slot va -> ordinal
        self.stubs: dict = {}
        self._hits = {}

    def _check_cancel(self):
        if self.cancel():
            raise ScanCancelled("Analysis stopped by user")

    # ------------------------------------------------------------------ discovery
    def discover(self):
        xbe = self.xbe
        starts = set()
        exec_secs = [s for s in xbe.sections if s.executable and s.raw_size]
        if any(s.contains_va(xbe.entry_point) for s in exec_secs):
            starts.add(xbe.entry_point)
        for s in exec_secs:
            blob = xbe.section_bytes(s)
            a = np.frombuffer(blob, dtype=np.uint8)
            starts.add(s.vaddr)
            idx = np.nonzero(a[:-4] == 0xE8)[0]
            if len(idx):
                rel = (a[idx + 1].astype(np.int64) | (a[idx + 2].astype(np.int64) << 8) |
                       (a[idx + 3].astype(np.int64) << 16) | (a[idx + 4].astype(np.int64) << 24))
                rel = (rel ^ 0x80000000) - 0x80000000
                tgt = idx + 5 + rel
                ok = (tgt >= 0) & (tgt < len(a))
                counts: dict[int, int] = defaultdict(int)
                for t in tgt[ok]:
                    counts[int(t)] += 1
                for t, c in counts.items():
                    prev = a[t - 1] if t > 0 else 0xCC
                    pro = bytes(a[t:t + 3]) == b"\x55\x8b\xec"
                    if c >= 2 or prev in (0xCC, 0xC3) or pro:
                        starts.add(s.vaddr + t)
            for m in re.finditer(rb"\xCC{2,}", blob):
                e = m.end()
                if e >= len(blob) or blob[e] in (0xCC, 0x00):
                    continue
                prev = blob[m.start() - 1] if m.start() else 0xC3
                # float immediates such as 0.1f (0x3DCCCCCD) contain CC CC: only accept padding that is plausibly *between*
                # functions - 16-byte aligned next start, long run, or directly after a ret / ret imm16 / jmp
                after_ret = prev == 0xC3 or (m.start() >= 3 and blob[m.start() - 3] == 0xC2 and prev == 0x00) or \
                    (m.start() >= 5 and blob[m.start() - 5] == 0xE9)
                if (s.vaddr + e) % 16 == 0 or (e - m.start()) >= 6 or after_ret:
                    starts.add(s.vaddr + e)
        starts = sorted(v for v in starts if any(s.contains_va(v) for s in exec_secs))
        res = self.res
        res.starts = starts
        for i, v in enumerate(starts):
            sec = xbe.section_of_va(v)
            end = starts[i + 1] if i + 1 < len(starts) else sec.vaddr + sec.raw_size
            end = min(end, sec.vaddr + sec.raw_size)
            res.funcs[v] = FuncInfo(v, end - v)

    def find_import_stubs(self):
        """Import-library stubs: `jmp dword ptr [slot]` (FF 25 slot). Games call the stub directly, so a direct call to one
        of these *is* a kernel call."""
        self.stubs = {}
        for s in self.xbe.sections:
            if not s.executable or not s.raw_size:
                continue
            blob = self.xbe.section_bytes(s)
            a = np.frombuffer(blob, dtype=np.uint8)
            for i in np.nonzero(a[:-5] == 0xFF)[0]:
                if a[i + 1] == 0x25:
                    slot = struct.unpack_from("<I", blob, int(i) + 2)[0]
                    if slot in self.kslots:
                        self.stubs[s.vaddr + int(i)] = self.kslots[slot]
        for va, o in self.stubs.items():
            if va in self.res.funcs:
                self.res.funcs[va].name = f"{kname(o)} (kernel import stub)"

    # ------------------------------------------------------------------ per-function sweep
    def sweep(self):
        res, xbe = self.res, self.xbe
        self.find_import_stubs()
        total = len(res.funcs)
        in_image = xbe.in_image
        stats = defaultdict(int)
        self.func_stores, self.res_hits, self.float_imm, self.vflag = {}, {}, [], []
        self.fn_float, self.proj_calls, self._seen_const = {}, [], set()
        for n, (va, fi) in enumerate(res.funcs.items()):
            if n % 250 == 0:
                self._check_cancel()
            if n % 500 == 0:
                # Sweep occupies about half the visible progress bar. Never report 100%
                # before graphics/texture/KB stages have run.
                self.progress("sweep", 0.12 + 0.50 * n / max(1, total))
            code = xbe.read_va(va, fi.size)
            if not code:
                continue
            insns = disasm(code, va)
            # The discovery pass uses adjacent starts as conservative bounds.
            # Trim only a long trailing INT3 run after a decoded terminal RET,
            # never zeros, mixed padding, or bytes in the middle of a function.
            # Placement/export still reject known xrefs, branches and thunks;
            # runtime verification of unused storage remains mandatory.
            if code.endswith(b"\xcc"*32):
                end=len(code.rstrip(b"\xcc"))
                cut=va+end
                if end and any(a+n==cut and m=="ret" for a,n,m,_ in insns):
                    fi.size=end
                    insns=[i for i in insns if i[0]<cut]
            fi.n_insn = len(insns)
            stats["insns"] += len(insns)
            self._process(fi, insns)
            self.res.timing_inventory.instructions(xbe,fi,insns)
            self.res.nv2a_inventory.instructions(insns)
            fi.fp = fingerprint(insns, in_image, self.kslots)
        res.stats.update(stats)

    def _process(self, fi: FuncInfo, insns):
        res, xbe = self.res, self.xbe
        stores, hits = [], []
        regimp: dict = {}                    # reg -> kernel ordinal (reg loaded from an import slot: mov esi,[slot])
        fst_, fptan, floads = [], [], []
        sps = compute_sp(insns)
        dimension_regs = {}
        gprs = {"eax","ebx","ecx","edx","esi","edi","ebp"}
        incoming = {v for _,_,m,o in insns if (v:=branch_target(m,o)) is not None}
        for i, (addr, size, mn, ops) in enumerate(insns):
            if addr in incoming or addr in res.branch_destinations:dimension_regs.clear()
            if mn == ".byte":
                dimension_regs.clear()
                continue
            cur_sp, cur_ep = sps[i]
            parts = split_ops(ops)
            # A bounded straight-line provenance pass. Unknown operations, calls and
            # branches kill state; partial registers and stack/base changes are not traced.
            dimension_regs = {k:v for k,v in dimension_regs.items() if i-v[3]<=12}
            if mn=="mov" and len(parts)==2:
                dst,src=parts
                if dst in gprs:
                    prior=dimension_regs.get(src)
                    value=parse_imm(src)
                    dimension_regs.pop(dst,None)
                    if value in WIDTHS or value in HEIGHTS:
                        if self._site("dimension",addr,size,value):dimension_regs[dst]=(addr,size,value,i)
                    elif prior:dimension_regs[dst]=prior
                    # Changing a frame pointer may invalidate the destination structure.
                    if dst=="ebp":dimension_regs.clear()
                elif "dword" in dst and "[" in dst:
                    mem=parse_mem(dst);prior=dimension_regs.get(src)
                    if prior and mem and mem[1] is None and mem[0]!=src:
                        pa,psz,value,_=prior
                        stores.append((pa,psz,mem[0] or "abs",mem[3],value,i,cur_sp,cur_ep))
                else:dimension_regs.clear()
            elif mn!="nop":dimension_regs.clear()
            if parts and parts[0] in ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp") and mn not in ("cmp", "test", "push", "call", "jmp"):
                regimp.pop(parts[0], None)                                    # overwritten
                if mn == "mov" and len(parts) == 2 and "[" in parts[1]:
                    mi = parse_mem(parts[1])
                    if mi and mi[0] is None and mi[1] is None and mi[3] in self.kslots:
                        regimp[parts[0]] = self.kslots[mi[3]]
            if mn in ("fstp", "fst", "movss") and parts and "[" in parts[0] and (mn == "movss" or "dword" in parts[0]):
                m0 = parse_mem(parts[0])
                if m0 and m0[1] is None:
                    fst_.append((addr, m0[0] or "abs", m0[3], cur_sp, cur_ep))
            elif mn == "fptan":
                fptan.append(addr)
            elif mn in FLD_OPS and parts and "[" in parts[-1] and ("dword" in parts[-1] or mn.endswith("ss")):
                m0 = parse_mem(parts[-1])
                if m0 and m0[0] is None and m0[1] is None and xbe.in_image(m0[3] & 0xFFFFFFFF):
                    floads.append((addr, mn, m0[3] & 0xFFFFFFFF))
            parts = split_ops(ops)
            if mn == "call" and parts:
                t = branch_target(mn, ops)
                if t is not None:
                    fi.calls.append((addr, t)); res.callers[t].add(fi.va)
                    if t in self.stubs:
                        fi.kernel_calls.append((addr, self.stubs[t], trace_args(insns, i)))
                    else:
                        self._probe_proj_call(insns, i, fi.va)
                elif parts[0] in regimp:
                    fi.kernel_calls.append((addr, regimp[parts[0]], trace_args(insns, i)))
                    for r_ in ("eax", "ecx", "edx"):
                        regimp.pop(r_, None)
                else:
                    mem = parse_mem(parts[0]) if "[" in parts[0] else None
                    if mem and mem[0] is None and mem[1] is None and mem[3] in self.kslots:
                        o = self.kslots[mem[3]]
                        fi.kernel_calls.append((addr, o, trace_args(insns, i)))
                for r_ in ("eax", "ecx", "edx"):
                    regimp.pop(r_, None)
                continue
            dest = branch_target(mn, ops)
            if dest is not None:
                res.branch_destinations.add(dest)
                continue
            imm = None
            for j, p in enumerate(parts):
                if "[" in p:
                    m = parse_mem(p)
                    if m:
                        base, idx, sc, disp = m
                        d = disp & 0xFFFFFFFF
                        if (base is None or idx is not None or base) and xbe.in_image(d):
                            res.xrefs[d].append(addr)
                else:
                    v = parse_imm(p)
                    if v is not None and j == len(parts) - 1:
                        imm = v
                        if xbe.in_image(v) and v > xbe.base + xbe.size_of_headers:
                            res.xrefs[v].append(addr)
            if imm is None:
                continue
            first = parts[0] if parts else ""
            if mn == "mov" and len(parts) == 2 and "[" in first:
                m = parse_mem(first)
                if m and m[1] is None:
                    stores.append((addr, size, m[0] or "abs", m[3], imm, i, cur_sp, cur_ep))
            if (imm in WIDTHS or imm in HEIGHTS) and first != "esp" and mn not in ("int", "ret", "enter", "sub", "add"):
                hits.append((addr, size, mn, imm, i))
            if imm in FLOAT_IMMS and mn in ("push", "mov"):
                self.float_imm.append((addr, size, mn, imm, fi.va))
            if mn in ("test", "and", "cmp") and imm in VFLAG_MASKS:
                self.vflag.append((addr, size, mn, imm, fi.va))
        if fptan or len(fst_) >= 4:
            self.fn_float[fi.va] = {"fptan": fptan, "fst": fst_, "floads": floads if fptan else []}
        if stores:
            self.func_stores[fi.va] = stores
        if hits:
            self.res_hits[fi.va] = hits
        from .computed_dimensions import pairs, MAX_LEADS
        if len(res.computed_dimensions)<MAX_LEADS:
            from itertools import islice
            res.computed_dimensions.extend((fi.va,w,h,end) for w,h,end in islice(pairs(insns),MAX_LEADS-len(res.computed_dimensions)))
        from .surface_layout import layouts, MAX_LEADS as MAX_LAYOUTS
        if len(res.surface_layouts)<MAX_LAYOUTS:
            from itertools import islice
            res.surface_layouts.extend((fi.va,stores,bpp,alignments,end) for stores,bpp,alignments,end in islice(layouts(insns),MAX_LAYOUTS-len(res.surface_layouts)))

    # ------------------------------------------------------------------ findings
    def add(self, cat, title, va, func_va, conf, evidence=None, data=None, patchable=False):
        fp = self.res.funcs[func_va].fp if func_va in self.res.funcs else None
        f = Finding(fid(cat, va, title), cat, title, va, func_va, conf, evidence or [], data or {}, patchable,
                    fp.exact if fp else None, conf)
        self.res.findings.append(f)
        return f

    def _site(self, role, addr, size, imm):
        data = self.xbe.read_va(addr, size)
        if data is None or size < 5:
            return None
        if struct.unpack("<I", data[-4:])[0] != imm:
            return None
        return {"role": role, "insn_va": addr, "insn_len": size, "imm": imm, "imm_va": addr + size - 4}

    def find_resolution(self):
        res = self.res
        covered = set()
        for fva, stores in self.func_stores.items():
            by_base = defaultdict(list)
            for addr, size, base, disp, imm, i, sp_, ep_ in stores:
                by_base[(base,ep_ if base=='esp' else None)].append((disp+sp_ if base=='esp' else disp, imm, addr, size, i, sp_, ep_))
            for (base,_epoch), lst in by_base.items():
                # several stores may target the same field in different branches (e.g. one pair per video mode):
                # keep them all, in code order, and pair each width with its *nearest* height / field stores
                at = defaultdict(list)
                for disp, imm, addr, size, i, sp_, ep_ in lst:
                    at[disp].append((imm, addr, size, i, sp_, ep_))

                def nearest(d, idx, pred=None):
                    c = [t for t in at.get(d, []) if pred is None or pred(t[0])]
                    return min(c, key=lambda t: abs(t[3] - idx), default=None)

                for d in sorted(at):
                    for (w, waddr, wsize, wi, wsp, wep) in at[d]:
                        if w not in WIDTHS:
                            continue
                        ht = nearest(d + 4, wi, lambda v: v in HEIGHTS)
                        if ht is None or abs(ht[3] - wi) > 40:
                            continue
                        h, haddr, hsize, hi = ht[:4]
                        sites = [s for s in (self._site("width", waddr, wsize, w), self._site("height", haddr, hsize, h)) if s]
                        fields, ev = {}, [f"width store {w} at 0x{waddr:X}, height store {h} at 0x{haddr:X} (base={base}, +4 apart)"]
                        support = 0
                        for off, (fname, ok) in PP_FIELDS.items():
                            t = nearest(d + off, wi, ok)
                            if t is not None and abs(t[3] - wi) <= 40:
                                v, a, sz = t[:3]
                                support += 1
                                fields[fname] = v
                                ev.append(f"+0x{off:02X} {fname} = {v:#x} (store at 0x{a:X})")
                                st_ = self._site(fname, a, sz, v)
                                if st_:
                                    sites.append(st_)
                        abs_g = base == "abs"
                        title = (f"Resolution variables {w}x{h} (global @0x{d:X})" if abs_g
                                 else f"D3DPRESENT_PARAMETERS-like fill {w}x{h}, {support}/{len(PP_FIELDS)} matching fields")
                        conf = "probable" if support >= 3 else "speculative"
                        f = self.add("resolution_setup", title, waddr, fva, conf, ev,
                                     {"width": w, "height": h, "fields": fields, "sites": sites, "base": str(base),
                                      "struct": {"base": str(base), "disp": d-wsp if base=="esp" else d, "sp": wsp, "ep": wep}}, patchable=bool(sites))
                        covered |= {waddr, haddr}
                        for s_ in sites:
                            covered.add(s_["insn_va"])
        # loose width/height pairs (not part of a struct fill)
        for fva, hits in self.res_hits.items():
            ws = [h for h in hits if h[3] in WIDTHS and h[0] not in covered][:150]
            hs = [h for h in hits if h[3] in HEIGHTS and h[0] not in covered][:150]
            emitted = 0
            for w in ws:
                if emitted >= 12:
                    break
                for h in hs:
                    if w[0] != h[0] and abs(w[4] - h[4]) <= 8:
                        emitted += 1
                        sites = [s for s in (self._site("width", w[0], w[1], w[3]), self._site("height", h[0], h[1], h[3])) if s]
                        self.add("resolution_pair", f"Width/height immediates {w[3]}x{h[3]} close together", w[0], fva,
                                 "speculative", [f"{w[2]} {w[3]} at 0x{w[0]:X}", f"{h[2]} {h[3]} at 0x{h[0]:X}"],
                                 {"width": w[3], "height": h[3], "sites": sites}, patchable=bool(sites))
                        break

    # ------------------------------------------------------------------ symbols + struct linking
    def load_symbols(self):
        a = self.symbols_arg
        if a is False:
            self.res.stats["symbol_checkpoint"]={"status":"disabled","symbols":0}
            return {}
        if isinstance(a, dict):
            self.res.stats["symbol_checkpoint"]={"status":"provided","symbols":len(a)}
            return a
        syms,checkpoint=symmod.scan_checkpoint(self.xbe)
        self.res.stats["symbol_checkpoint"]=checkpoint
        return syms

    @staticmethod
    def _struct_key(struct, delta=0):
        base, d = struct["base"], struct["disp"] + delta
        if base == "esp":
            return ("esp", struct["sp"] + d, struct["ep"])
        return (base, d)

    def apply_symbols(self):
        """Name functions via XbSymbolDatabase, label call-site args from xbox.h signatures, and link
        D3DPRESENT_PARAMETERS / D3DVIEWPORT8 pointers passed to those calls back to the stores that filled them."""
        res = self.res
        syms = self.load_symbols()
        res.symbols = syms
        res.stats["symbols"] = len(syms)
        if not syms:
            return
        for va, sy in syms.items():
            if va in res.funcs:
                res.funcs[va].name = sy.base
        cands = [f for f in res.findings if f.category == "resolution_setup" and f.data.get("struct")]
        drop = set()
        for va, sy in sorted(syms.items()):
            if not sy.relevant:
                continue
            self.add("d3d_symbol", f"{sy.base} identified (library {sy.lib}, build {sy.build})", va,
                     va if va in res.funcs else None, "probable",
                     ["matched by XbSymbolDatabase signature (OOVPA) scan" + ("; LTCG register convention: stack-arg tracing skipped" if sy.ltcg else "")],
                     {"name": sy.base, "lib": sy.lib, "build": sy.build, "ltcg": sy.ltcg})
            sig = sy.sig
            if not sig or sy.ltcg or sig["conv"] != "stdcall":
                continue
            params = sig["params"]
            for caller in sorted(res.callers.get(va, ())):
                insns = res.disasm_function(caller)
                sps = compute_sp(insns)
                for idx, (a, sz, mn, ops) in enumerate(insns):
                    if mn != "call" or branch_target(mn, ops) != va:
                        continue
                    args = trace_args(insns, idx, maxargs=max(1, len(params)))
                    lab = {params[k]["name"]: args[k] for k in range(min(len(args), len(params)))}
                    self.add("d3d_callsite", f"Call to {sy.base}", a, caller, "probable",
                             [f"args labelled from xbox.h: {lab}"],
                             {"callee": sy.base, "args": {k: (v if isinstance(v, int) else str(v)) for k, v in lab.items()}})
                    self._symbol_callsite_extras(sy, insns, sps, idx, caller, a, params, lab)
                    for k, p in enumerate(params):
                        kind = "pp" if "D3DPRESENT_PARAMETERS" in p["type"] else "vp" if "D3DVIEWPORT8" in p["type"] else None
                        if not kind:
                            continue
                        key = resolve_pointer(insns, sps, idx, k)
                        if key is None:
                            continue
                        for f in cands:
                            st = f.data["struct"]
                            same_fn = f.func_va == caller or st["base"] == "abs"
                            if not same_fn or self._struct_key(st, 0 if kind == "pp" else -8) != key:
                                continue
                            if kind == "pp":
                                # Preserve every recognized consumer instead of letting
                                # the last Reset overwrite the CreateDevice identity.
                                row={"api":sy.base,"call_va":a,"function_va":caller}
                                links=f.data.setdefault("presentation_calls",[])
                                if row not in links:links.append(row)
                                if f.data.get("linked")!="Direct3D_CreateDevice":f.data["linked"]=sy.base
                                f.evidence.append(f"CONFIRMED STRUCTURE: this buffer is passed as {p['name']} to {sy.base} at 0x{a:X}")
                                f.heuristic_confidence = "probable"
                                if lvl(f.confidence) < 1:
                                    f.confidence = "probable"
                                f.title = f.title.replace("D3DPRESENT_PARAMETERS-like fill", "Present-parameters fill")
                            else:
                                drop.add(f.id)
                                sites = [x for x in f.data["sites"] if x["role"] in ("width", "height")]
                                origin=None
                                # Trace only a nearby pair of immediate X/Y stores in
                                # the same pointer and stack epoch as the linked viewport.
                                width_site=next((s for s in sites if s["role"]=="width"),None)
                                if width_site:
                                    stores=self.func_stores.get(f.func_va,[])
                                    wi=next((v[5] for v in stores if v[0]==width_site["insn_va"]),None)
                                    if wi is not None:
                                        vals=[]
                                        for offset in (-8,-4):
                                            found=[v for v in stores if v[2]==st["base"] and v[3]==st["disp"]+offset and v[6]==st["sp"] and v[7]==st["ep"] and 0<wi-v[5]<=8 and 0<=v[4]<=8192]
                                            vals.append(found[0][4] if len(found)==1 else None)
                                        if all(v is not None for v in vals):origin=vals
                                self.add("viewport_setup", f"Viewport {f.data['width']}x{f.data['height']} set via {sy.base}",
                                         f.va, f.func_va, "probable",
                                         [f"width/height stores at +8/+0xC of the D3DVIEWPORT8 passed to {sy.base} at 0x{a:X}"] + f.evidence[:1],
                                         {"width": f.data["width"], "height": f.data["height"], "sites": sites, "linked": sy.base,"origin":origin,"call_va":a,"call_func_va":caller},
                                         patchable=bool(sites))
        if drop:
            res.findings = [f for f in res.findings if f.id not in drop]

    # ------------------------------------------------------------------ projection / frustum / FOV
    def _probe_proj_call(self, insns, i, fva):
        """A call preceded by push-imm32 floats that look like (fov, aspect, near, far) in any order."""
        vals, j, n = [], i - 1, 0
        while j >= 0 and n < 10:
            a, sz, mn, ops = insns[j]
            if mn in ("call", "ret", "jmp") or (mn.startswith("j") and mn != "jmp"):
                break
            if mn == "push" and sz == 5:
                v = parse_imm(ops.strip())
                if v is not None:
                    vals.append((a, sz, v))
            j -= 1; n += 1
        if len(vals) < 3:
            return
        roles = {}
        for a, sz, v in vals:
            f = struct.unpack("<f", struct.pack("<I", v))[0]
            if f != f or abs(f) > 1e7:
                continue
            if any(abs(f - t) < 0.02 for t in (4 / 3, 16 / 9, 1.6, 1.25, 1.5)):
                role = "aspect"
            elif 0.35 <= f <= 3.0:
                role = "fov"
            elif f >= 20:
                role = "far"
            elif 0.001 <= f < 20:
                role = "near"
            else:
                role = None
            if role and role not in roles:
                roles[role] = (a, sz, v, f)
        strong = "aspect" in roles and "fov" in roles and ("near" in roles or "far" in roles)
        weak = all(r in roles for r in ("fov", "near", "far"))
        if strong or weak:
            self.proj_calls.append((fva, insns[i][0], roles, strong))

    def find_projection(self):
        res, xbe = self.res, self.xbe
        # 1) projection matrix construction: m00,m11 (and m22/m32) float stores + m23 = 1.0 ; not m33 = 1.0
        for fva, info in self.fn_float.items():
            stores = self.func_stores.get(fva, [])
            cands = defaultdict(lambda: {"f": {}, "i": {}})
            for addr, base, disp, sp, ep in info["fst"]:
                cands[base]["f"].setdefault(disp, (addr, sp, ep))
            for addr, size, base, disp, imm, i, sp, ep in stores:
                cands[base]["i"].setdefault(disp, (addr, size, imm, sp, ep))
            best = None
            for base, c in cands.items():
                for d0, (a0, sp0, ep0) in sorted(c["f"].items()):
                    has = lambda off: (d0 + off) in c["f"] or (d0 + off) in c["i"]
                    im = c["i"].get(d0 + 0x2C)
                    m23 = (im is not None and im[2] == ONE_BITS) or (d0 + 0x2C) in c["f"]
                    bad = c["i"].get(d0 + 0x3C)
                    if bad and bad[2] == ONE_BITS:
                        continue
                    hit = [o for o in (0x14, 0x28, 0x38) if has(o)]
                    if 0x14 in hit and m23 and len(hit) >= 2:
                        score = 3 + len(hit)
                        if best is None or score > best[0]:
                            best = (score, base, d0, a0, sp0, ep0, hit, c)
            if not best:
                continue
            score, base, d0, a0, sp0, ep0, hit, c = best
            fp = bool(info["fptan"])
            conf = "probable" if (fp or len(hit) == 3) else "speculative"
            sites = []
            for off, role in ((0, "m00"), (0x14, "m11"), (0x28, "m22"), (0x38, "m32")):
                t = c["i"].get(d0 + off)
                if t:
                    st = self._site(role, t[0], t[1], t[2])
                    if st:
                        sites.append(st)
            ev = [f"float stores forming a perspective matrix at {base}+0x{d0:X}: m00 (0x00), "
                  + ", ".join({0x14: "m11 (0x14)", 0x28: "m22 (0x28)", 0x38: "m32 (0x38)"}[o] for o in hit) + ", m23 = 1.0 (0x2C), m33 not 1.0",
                  "layout = D3D left-handed projection (m22=Q, m32=-Q*near, m23=1)"]
            if fp:
                ev.append(f"function uses fptan (tan) at {', '.join('0x%X' % x for x in info['fptan'][:3])}: cot(fov/2) construction")
            f = self.add("projection_matrix", f"Projection matrix built here ({'fptan, ' if fp else ''}{len(hit) + 2}/5 elements)",
                         a0, fva, conf, ev, {"struct": {"base": str(base), "disp": d0, "sp": sp0, "ep": ep0}, "has_fptan": fp,
                                             "sites": sites}, patchable=bool(sites))
            # 2) constants feeding the maths (FOV / aspect / near / far)
            if fp:
                seen = set()
                has_deg2rad = False
                for _, _, va in info["floads"]:
                    b = xbe.read_va(va, 4)
                    if b and abs(struct.unpack("<f", b)[0] - 0.01745329) < 1e-5:
                        has_deg2rad = True
                for addr, mn, va in info["floads"]:
                    if va in seen:
                        continue
                    seen.add(va)
                    b = xbe.read_va(va, 4)
                    if not b:
                        continue
                    bits = struct.unpack("<I", b)[0]
                    v = struct.unpack("<f", b)[0]
                    if v != v or v in (0.0, 0.5, 1.0, 2.0) or abs(v) > 1e7:
                        continue
                    if any(abs(v - t) < 0.02 for t in (4 / 3, 16 / 9, 1.6, 1.25, 1.5)):
                        cat, units, name = "aspect_constant", "rad", f"Aspect ratio constant {v:.4f}"
                    elif 0.35 <= v <= 3.0:
                        cat, units, name = "fov_constant", "rad", f"FOV constant {v:.4f} rad ({v * 57.2958:.1f} deg)"
                    elif has_deg2rad and 20 <= v <= 179:
                        cat, units, name = "fov_constant", "deg", f"FOV constant {v:.1f} deg"
                    elif v >= 20:
                        cat, units, name = "far_plane", "units", f"Far plane / draw distance candidate {v:g}"
                    elif 0.001 <= v < 20:
                        cat, units, name = "near_plane", "units", f"Near plane candidate {v:g}"
                    else:
                        continue
                    if (cat, va) in self._seen_const:
                        continue
                    self._seen_const.add((cat, va))
                    xr = res.xrefs.get(va, [])
                    self.add(cat, name + " (read in projection setup)", va, fva, "probable", 
                             [f"loaded by {mn} at 0x{addr:X} inside the function that builds the projection matrix",
                              f"{len(xr)} code reference(s) in total" + ("; SHARED - patching changes every user" if len(xr) > 1 else "")],
                             {"const": {"va": va, "bits": bits}, "value": v, "units": units, "xrefs": xr,
                              "shared": len(xr) > 1, "matrix": f.id}, patchable=True)
        # 3) calls that pass (fov, aspect, near, far) as float immediates
        for fva, call_va, roles, strong in self.proj_calls:
            sites = [x for r, (a, sz, v, fl) in roles.items() for x in [self._site(r, a, sz, v)] if x]
            self.add("projection_call", "Call with projection-like float arguments: " +
                     ", ".join(f"{r}={roles[r][3]:.4g}" for r in ("fov", "aspect", "near", "far") if r in roles),
                     call_va, fva, "probable" if strong else "speculative",
                     [f"pushed float immediates at 0x{call_va:X}: " + ", ".join(f"{r}={roles[r][3]:.5g}" for r in roles),
                      "pattern: fov (rad) + aspect + near/far - typical of a projection-builder call (own or D3DX-style)"],
                     {"sites": sites, "values": {r: roles[r][3] for r in roles}}, patchable=bool(sites))

    RT_FUNCS = ("D3DDevice_CreateTexture", "D3DDevice_CreateImageSurface", "D3DDevice_CreateCubeTexture",
                "D3DDevice_CreateRenderTarget", "D3DDevice_CreateDepthStencilSurface")

    def _symbol_callsite_extras(self, sy, insns, sps, idx, caller, call_va, params, lab):
        res = self.res
        if sy.base.startswith(self.RT_FUNCS):
            wname = "Width" if "Width" in lab else "EdgeLength" if "EdgeLength" in lab else None
            hname = "Height" if "Height" in lab else wname
            w_, h_ = lab.get(wname), lab.get(hname)
            if wname and isinstance(w_, int) and isinstance(h_, int) and 8 <= w_ <= 4096 and 8 <= h_ <= 4096:
                ps = trace_push_sites(insns, idx, len(params))
                sites = []
                for k2, prm in enumerate(params):
                    if prm["name"] in (wname, hname) and k2 < len(ps) and ps[k2]:
                        a2, sz2, imm2 = ps[k2]
                        st = self._site("width" if prm["name"] == wname else "height", a2, sz2, imm2)
                        if st:
                            sites.append(st)
                self.add("render_target", f"Surface/texture created {w_}x{h_} via {sy.base}", call_va, caller, "probable",
                         [f"{sy.base} called with Width/Height = {w_}x{h_} at 0x{call_va:X}",
                          f"Format={lab.get('Format')} Usage={lab.get('Usage')}" + ("" if sites else " (size pushed as imm8/register: not patchable in place)")],
                         {"width": w_, "height": h_, "sites": sites, "callee": sy.base, "format": lab.get("Format"),
                          "usage": lab.get("Usage"), "square": hname == wname}, patchable=bool(sites))
        if sy.base.startswith("D3DDevice_SetTransform") and len(params) == 2 and lab.get("State") == 1:   # D3DTS_PROJECTION == 1
            key = resolve_pointer(insns, sps, idx, 1)
            linked = None
            for pf in res.by_category("projection_matrix"):
                st = pf.data["struct"]
                if key is not None and (pf.func_va == caller or st["base"] == "abs") and self._struct_key(st) == key:
                    linked = pf
            self.add("projection_setup", f"{sy.base}(D3DTS_PROJECTION, matrix) at 0x{call_va:X}" + (" - matrix built in same function" if linked else ""),
                     call_va, caller, "probable",
                     ["State argument is the immediate 1 = D3DTS_PROJECTION (per xbox.h)"] +
                     ([f"matrix pointer traced to the stores at 0x{linked.va:X}"] if linked else ["matrix is built elsewhere (pointer not traced to local stores)"]),
                     {"linked": bool(linked), "matrix": linked.id if linked else None})
            if linked:
                linked.data["linked"] = sy.base
                linked.evidence.append(f"CONFIRMED: this matrix is passed to {sy.base} as D3DTS_PROJECTION at 0x{call_va:X}")
                linked.heuristic_confidence = "probable"
                if lvl(linked.confidence) < 1:
                    linked.confidence = "probable"

    def find_widescreen_dataflow(self):
        from .widescreen import inspect,framing
        report=inspect(self.res)
        from .camera_flow import inspect as camera_inspect,coordinate_offsets
        report["computed_camera"]=camera_inspect(self.res)
        report["coordinate_offsets"]=coordinate_offsets(self.res)
        from .viewport_mapping import inspect as viewport_inspect
        report["viewport_layouts"]=viewport_inspect(self.res,report["computed_camera"]["guarded_ratios"])
        from .screen_space import inspect as screen_space_inspect
        report["screen_space"]=screen_space_inspect(self.res,report["viewport_layouts"]["layouts"])
        from .ui_layout_assets import inspect as ui_assets_inspect
        report["ui_layout_assets"]=ui_assets_inspect(self.xbe,self.res,cancel=self.cancel)
        from .float_layout_records import inspect as float_layout_inspect
        report["float_layout_records"]=float_layout_inspect(self.res,cancel=self.cancel)
        self._check_cancel()
        for table in report["float_layout_records"]["tables"]:
            self.add("float_layout_table",f"Possible screen-space float record table ({len(table['records'])} records)",table["start_va"],None,
                     "speculative",["Repeated four-float shapes with shared decoded scalar consumers; coordinate role, stride and active canvas are unresolved",
                                    "May describe menu, HUD, animation, texture or non-screen data. No automatic edits are authorized."],
                     table,patchable=False)
        for row in report["viewport_layouts"]["layouts"]:
            self.add("viewport_layout_table","Inset full-screen and multi-view viewport layout table",row["pointer_table_va"],row["function_va"],"probable",["Pointer-backed rectangular layout records feed computed camera dimensions; preserve per-mode origin and forward/inverse coordinate mapping"],row,patchable=False)
        for row in report["computed_camera"]["guarded_ratios"]:
            self.add("computed_camera_ratio","Computed perspective ratio with unsigned conversion guards",row["ratio_va"],row["function_va"],"probable",["Decoded integer ratio calculation feeds a recognized perspective matrix builder; preserve both conversion guards"],row,patchable=False)
        for row in report["coordinate_offsets"]["shared_add_subtract_constants"]:
            self.add("shared_coordinate_offset","Shared additive/subtractive float; coordinate role unresolved",row["constant_va"],None,"speculative",["Both addition and subtraction consume the same value; do not assume it is a cosmetic border"],row,patchable=False)
        self.res.stats["widescreen_analysis"]=report
        for row in report["ratio_flows"]:
            self.add("projection_ratio_flow","Horizontal projection ratio with preserved vertical scale",
                     row["ratio_va"],row["function_va"],"probable",
                     ["Decoded adjacent x87 stores to m00 and m11 of the linked projection matrix",
                      "Both use the same vertical scale; only m00 consumes the ratio",
                      "Static candidate only; computed aliases and active camera path remain unverified"],
                     {"const":{"va":row["ratio_va"],"bits":row["ratio_bits"]},"value":row["value"],
                      "representation":row["representation"],"shared":not row["exclusive_decoded_reference"],
                      "matrix":row["matrix_id"],"candidate_eligible":row["candidate_eligible"]},
                     patchable=row["candidate_eligible"])
        report["framing_leads"]=framing(self.res)
        for row in report["framing_leads"]:
            self.add("screen_framing","Inset viewport; investigate intentional framing and composition",
                     row["va"],None,"speculative",["Smaller linked viewport than a detected display canvas; intent unresolved"],
                     row,patchable=False)

    def find_floats(self):
        res, xbe = self.res, self.xbe
        targets = np.array(sorted(set(FLOAT_TARGETS) | set(SCREEN_FLOATS)), dtype=np.uint32)
        for s in xbe.sections:
            blob = xbe.section_bytes(s)
            n = len(blob) // 4
            if n == 0:
                continue
            a = np.frombuffer(blob[:n * 4], dtype="<u4")
            for pos in np.nonzero(np.isin(a, targets))[0]:
                v = int(a[pos]); va = s.vaddr + int(pos) * 4
                code_xr = list(res.xrefs.get(va, []))
                if not code_xr:
                    continue
                fns = sorted({(res.func_at(x).va if res.func_at(x) else 0) for x in code_xr})
                fval = struct.unpack("<f", struct.pack("<I", v))[0]
                common = {"value_bits": v, "xrefs": code_xr, "shared": len(code_xr) > 1, "file_off": s.raw_addr + int(pos) * 4,
                          "const": {"va": va, "bits": v}, "value": fval}
                ev = [f"constant {fval:.6g} at 0x{va:X} (file 0x{s.raw_addr + int(pos) * 4:X}) in {s.name}",
                      f"{len(code_xr)} code reference(s): " + ", ".join(f"0x{x:X}" for x in code_xr[:8])]
                if len(code_xr) > 1:
                    ev.append("SHARED constant: patching it changes every referencing site")
                if v in FLOAT_TARGETS:
                    kind, desc = FLOAT_TARGETS[v]
                    cat = {"aspect": "aspect_constant", "fov": "fov_constant"}[kind]
                    if (cat, va) in self._seen_const:
                        continue
                    self._seen_const.add((cat, va))
                    self.add(cat, desc, va, fns[0] if fns else None, "speculative", ev,
                             dict(common, units="deg" if "degrees" in desc else "rad"), patchable=True)
                if v in SCREEN_FLOATS and len(code_xr) <= SCREEN_CONST_MAX_XREFS and ("screen_constant", va) not in self._seen_const:
                    self._seen_const.add(("screen_constant", va))
                    fam = [f"{fr:g}*{ax}-dim {d}" if pw > 0 else f"{fr:g}/{ax}-dim {d}" for ax, d, fr, pw in SCREEN_FLOATS[v]]
                    self.add("screen_constant", f"Screen-space constant {fval:.6g} (= {'; '.join(fam[:2])})", va,
                             fns[0] if fns else None, "speculative", ev,
                             dict(common, screen=[{"axis": ax, "dim": d, "frac": fr, "power": pw} for ax, d, fr, pw in SCREEN_FLOATS[v]]),
                             patchable=True)
        for addr, size, mn, imm, fva in self.float_imm:
            kind, desc = FLOAT_TARGETS[imm]
            site = self._site("float", addr, size, imm)
            if site:
                self.add({"aspect": "aspect_constant", "fov": "fov_constant", "screen": "screen_constant"}[kind],
                         desc + " (immediate)", addr, fva, "speculative",
                         [f"{mn} with float immediate {imm:#x} at 0x{addr:X}"], {"sites": [site], "value_bits": imm}, patchable=True)

    def find_kernel(self):
        for fi in self.res.funcs.values():
            for call_va, o, args in fi.kernel_calls:
                name = kname(o)
                names = KERNEL_ARGS.get(name)
                lab = {names[i]: (args[i] if isinstance(args[i], int) else str(args[i])) for i in range(min(len(args), len(names)))} if names else None
                if name in ("ExQueryNonVolatileSetting", "ExSaveNonVolatileSetting"):
                    idx, sname, vid = setting_info(args)
                    if not vid:
                        self.add("system_setting", f"{name}({sname})", call_va, fi.va, "probable",
                                 [(f"ValueIndex = {idx:#x} -> {sname}: an EEPROM setting that is NOT the video setting") if idx is not None
                                  else f"{sname}: arguments are the function's own parameters, so this is a pass-through wrapper"],
                                 {"index": idx, "setting": sname, "args": [a if isinstance(a, int) else str(a) for a in args]})
                        continue
                    name_title = f"{name}({sname})" if sname else f"{name}(index unknown)"
                else:
                    name_title = f"Call to {name}"
                if name in VIDEO_RELEVANT:
                    self.add("video_kernel", name_title, call_va, fi.va, "probable",
                             [f"call via kernel import ordinal {o} ({name})", f"traced pushed args (last pushed first): {args}"]
                             + ([f"labelled from xbox.h: {lab}"] if lab else []),
                             {"ordinal": o, "name": name, "args": [a if isinstance(a, int) else str(a) for a in args], "labelled": lab})
                elif name in MEMORY_RELEVANT:
                    self.add("memory_alloc", f"Call to {name}", call_va, fi.va, "probable",
                             [f"call via kernel import ordinal {o}", f"traced pushed args: {args}"],
                             {"ordinal": o, "name": name, "args": [a if isinstance(a, int) else str(a) for a in args], "labelled": lab})

    def find_video_flags(self):
        res = self.res
        s0 = {f.va for f in res.funcs.values()
              if any(kname(o) == "ExQueryNonVolatileSetting" and setting_info(a)[2] for _, o, a in f.kernel_calls)}
        s1 = set()
        if 0 < len(s0) <= 6:
            for v in s0:
                s1 |= res.callers.get(v, set())
        scope = s0 | s1
        for addr, size, mn, imm, fva in self.vflag:
            if fva in scope:
                self.add("video_flags", f"Video-flag mask test {VFLAG_MASKS[imm]} ({imm:#x})", addr, fva, "speculative",
                         [f"{mn} with mask {imm:#x} in function {'querying' if fva in s0 else 'calling a function that queries'} the "
                          "non-volatile video setting (ExQueryNonVolatileSetting)",
                          "XC_VIDEO-style flags: gate widescreen/480p/720p/1080i availability; patch semantics depend on the branch that follows"],
                         {"mask": imm})

    def find_libs(self):
        from .sdk_profile import profile
        self.res.stats["sdk_profile"]=profile(self.xbe)
        for l in self.xbe.libs:
            if l.name.upper().startswith(("D3D", "XAPI", "XGRPH", "DSOUND", "XNET")):
                self.add("library", l.label, self.xbe.base, None, "confirmed",
                         ["read directly from the XBE library-version table",
                          "D3D8 build number identifies which D3D library internals the game was linked with"],
                         {"name": l.name, "build": l.build, "debug": l.debug_build})

    def find_caves(self):
        xbe = self.xbe
        caves = []
        regions = [("HEADERS", 0, xbe.size_of_headers, 0, 0, False, False)]
        regions += [(s.name, s.raw_addr, s.raw_size, s.vaddr, s.vsize, s.executable, s.writable) for s in xbe.sections]
        for name, off, size, vaddr, vsize, ex, wr in regions:
            blob = bytes(xbe.data[off:off + size])
            base_va = xbe.base if name == "HEADERS" else vaddr
            for m in re.finditer(rb"\x00{32,}|\xCC{16,}|\x90{16,}", blob):
                if name == "HEADERS" and m.start() < 0x178:
                    continue
                note = ("section padding (executable section)" if ex else
                        "data-section slack (Xbox has no NX, but verify the section is mapped/RWX in practice)")
                if name == "HEADERS":
                    note = "header slack: inside size_of_headers; mapped at load, not covered by section digests"
                caves.append(Cave(base_va + m.start(), off + m.start(), m.end() - m.start(), blob[m.start()], name, ex, wr, note))
        caves.sort(key=lambda c: -c.size)
        self.res.caves = caves
        for s in xbe.sections:
            if s.vsize > s.raw_size:
                self.res.stats.setdefault("bss_tails", []).append(
                    {"section": s.name, "va": s.vaddr + s.raw_size, "bytes": s.vsize - s.raw_size,
                     "note": "zero-initialised at load, NOT present in file; using it needs raw_size/header changes (unsupported)"})

    # ------------------------------------------------------------------ mode dependence (cable / region / dashboard / anamorphic)
    @staticmethod
    def _polarity(jcc, op, taken):
        zero_like, nz_like = jcc in ("je", "jz"), jcc in ("jne", "jnz")
        if op in ("test", "and"):
            if zero_like:
                return "clear" if taken else "set"
            if nz_like:
                return "set" if taken else "clear"
        else:
            if zero_like:
                return "equal" if taken else "not-equal"
            if nz_like:
                return "not-equal" if taken else "equal"
        return f"{jcc} {'taken' if taken else 'not taken'}"

    def _guard_for(self, insns, idx, index_of):
        """Which conditional decides whether the store at insns[idx] executes? (nearest enclosing test/cmp + jcc)"""
        store_addr = insns[idx][0]
        seen_jmp = False
        for j in range(idx - 1, max(-1, idx - 60), -1):
            a, sz, mn, ops = insns[j]
            if mn == "ret" or mn == "jmp":
                seen_jmp = True
                continue
            if not (mn.startswith("j") and mn != "jmp"):
                continue
            t = branch_target(mn, ops)
            if t is None:
                continue
            ok = False
            if t > store_addr and not seen_jmp:
                taken = False; ok = True                          # store is on the fall-through path of this jcc
            elif a < t <= store_addr and t in index_of:
                between = insns[index_of[t]:idx]                  # store is in the block entered by the taken jump
                if not any(x[2] in ("jmp", "ret") for x in between):
                    taken = True; ok = True
            if not ok:
                continue
            for k in range(j - 1, max(-1, j - 6), -1):
                a2, sz2, mn2, ops2 = insns[k]
                if mn2 in ("test", "cmp", "and"):
                    parts = split_ops(ops2)
                    imm = parse_imm(parts[-1]) if len(parts) == 2 else None
                    pol = self._polarity(mn, mn2, taken)
                    name = VFLAG_MASKS.get(imm) if imm is not None else None
                    return {"insn": a2, "op": mn2, "imm": imm, "operand": ops2, "jcc": mn, "jcc_at": a, "polarity": pol, "name": name,
                            "text": (f"{name} flag {pol}" if name and mn2 != "cmp" else f"{mn2} {ops2} -> {pol}")}
            return {"insn": None, "op": None, "imm": None, "jcc": mn, "jcc_at": a, "polarity": "?", "name": None,
                    "text": f"{mn} at 0x{a:X} (flag source not found)"}
        return None

    def analyze_modes(self):
        """Resolution code is rarely unconditional on the Xbox: sizes come from the video mode the encoder/AV pack/region/
        dashboard settings land on. Annotate each resolution finding with the condition guarding it, find mode tables in
        data, mark code that reads video settings, and find games that already switch 4:3/16:9 themselves."""
        res, xbe = self.res, self.xbe
        # ---- code that reads / sets video settings (one level of callers)
        direct: dict = {}
        for fi in res.funcs.values():
            for call_va, o, args in fi.kernel_calls:
                n = kname(o)
                if n == "ExQueryNonVolatileSetting":
                    idx, sname, vid = setting_info(args)
                    if vid:
                        direct.setdefault(fi.va, []).append(f"reads EEPROM {sname or 'setting (index unknown)'} at 0x{call_va:X}")
                elif n in ("AvSetDisplayMode", "AvSendTVEncoderOption", "AvGetSavedDataAddress"):
                    direct.setdefault(fi.va, []).append(f"calls {n} at 0x{call_va:X}")
        for va, sy in res.symbols.items():
            if sy.base.startswith(("XGetVideoFlags", "XGetAVPack")):
                for c in res.callers.get(va, ()):
                    direct.setdefault(c, []).append(f"calls {sy.base} (depends on cable / region / dashboard settings)")
        scope = {k: list(v) for k, v in direct.items()}
        for fva in list(direct):
            callers = sorted(res.callers.get(fva, ()))
            if len(callers) <= 12:
                for c in callers:
                    scope.setdefault(c, []).append(f"calls 0x{fva:X}, which reads/sets video settings")
        res.video_scope = scope
        # ---- guards on every resolution-ish finding
        rf = [f for f in res.findings if f.category in ("resolution_setup", "resolution_pair", "viewport_setup") and f.func_va]
        by_fn = defaultdict(list)
        for f in rf:
            by_fn[f.func_va].append(f)
        for fva, fs in by_fn.items():
            insns = res.disasm_function(fva)
            index_of = {x[0]: i for i, x in enumerate(insns)}
            for f in fs:
                idx = index_of.get(f.va)
                g = self._guard_for(insns, idx, index_of) if idx is not None else None
                names = [g["name"]] if g and g.get("name") and g["polarity"] == "set" else []
                mk = branch_mode(f.data["width"], f.data["height"], names)
                f.data["guard"], f.data["mode_key"] = g, mk
                if g and g.get("name") and f.confidence == "speculative":      # width/height stores under a named video-flag test
                    f.confidence = f.heuristic_confidence = "probable"
                    f.evidence.append(f"confidence raised: the stores sit directly under a {g['name']} video-flag test")
                f.evidence.append(f"selected only when: {g['text']} (at 0x{g['jcc_at']:X})" if g else "no enclosing test/cmp guard found nearby (unconditional, or guarded further away)")
                f.evidence.append(f"size serves the '{MODE_LABELS.get(mk, mk)}' video setup")
                if fva in scope:
                    f.data["video_aware"] = scope[fva]
                    f.evidence.append("this function reads video settings: " + "; ".join(scope[fva][:2]) + " - the size used at run time depends on cable, region and dashboard settings")
            sizes = {(f.data["width"], f.data["height"]) for f in fs}
            if len(sizes) >= 2 or any(f.data.get("guard") for f in fs):
                gid = f"{fva:x}"
                for f in fs:
                    f.data["branch_group"] = gid
                branches = [{"id": f.id, "w": f.data["width"], "h": f.data["height"], "mode": f.data["mode_key"],
                             "guard": (f.data["guard"] or {}).get("text")} for f in fs]
                fs0 = sorted(fs, key=lambda f: f.va)[0]
                self.add("mode_dependent_resolution", f"Resolution chosen per video mode: " + " | ".join(sorted({f"{b['w']}x{b['h']}" for b in branches})),
                         fs0.va, fva, "probable" if any(f.data.get("guard") for f in fs) else "speculative",
                         [f"{len(branches)} resolution branch(es) in one function: " + "; ".join(f"{b['w']}x{b['h']} when {b['guard'] or 'unknown'}" for b in branches),
                          "the video mode comes from the encoder / AV pack, region (EEPROM) and dashboard settings - a patch only takes effect on the branch your setup selects"],
                         {"branches": branches})
        # ---- resolution tables in data (e.g. {640,480, 720,480, 1280,720, 1920,1080})
        wset = np.array(sorted(WIDTHS), dtype=np.uint32); hset = np.array(sorted(HEIGHTS), dtype=np.uint32)
        for sec in xbe.sections:
            blob = xbe.section_bytes(sec)
            n = len(blob) // 4
            if n < 8:
                continue
            a = np.frombuffer(blob[:n * 4], dtype="<u4")
            pos = set(int(x) for x in np.nonzero(np.isin(a[:-1], wset) & np.isin(a[1:], hset))[0])
            used = set()
            for p0 in sorted(pos):
                if p0 in used:
                    continue
                for stride in range(2, 9):
                    if (p0 - stride) in pos:
                        continue
                    run, q = [p0], p0 + stride
                    while q in pos:
                        run.append(q); q += stride
                    pairs = [(int(a[x]), int(a[x + 1])) for x in run]
                    if len(run) >= 3 and len(set(pairs)) >= 3:
                        used |= set(run)
                        ents = [{"va": sec.vaddr + x * 4, "w": w_, "h": h_} for x, (w_, h_) in zip(run, pairs)]
                        xr = sorted(set(res.xrefs.get(ents[0]["va"], [])) | set(res.xrefs.get(ents[0]["va"] - 4, [])))
                        self.add("resolution_table", f"Resolution table: " + ", ".join(f"{e['w']}x{e['h']}" for e in ents[:6]), ents[0]["va"], None,
                                 "probable", [f"{len(ents)} width/height dword pairs, stride {stride * 4} bytes, in {sec.name}",
                                              "likely indexed by video mode: patch only the entry your setup selects"]
                                 + ([f"referenced by code at {', '.join('0x%X' % x for x in xr[:4])}"] if xr else []),
                                 {"entries": ents, "stride": stride * 4, "xrefs": xr}, patchable=True)
                        break
        # ---- games that already switch between 4:3 and 16:9 (anamorphic / widescreen dashboard setting)
        asp = defaultdict(set)
        for f in res.findings:
            if f.category == "aspect_constant" and f.data.get("value") is not None:
                v = f.data["value"]
                tag = "4:3" if abs(v - 4 / 3) < 0.02 else "16:9" if abs(v - 16 / 9) < 0.02 else None
                if tag:
                    fns = {res.func_at(x).va for x in f.data.get("xrefs", []) if res.func_at(x)} or ({f.func_va} if f.func_va else set())
                    for fv in fns:
                        asp[fv].add(tag)
        ws_flag_fns = {f.func_va for f in res.findings if f.category == "video_flags" and f.data.get("mask") == 0x10000}
        ws_pp_fns = {f.func_va for f in res.findings if f.category == "resolution_setup" and (f.data.get("fields", {}).get("Flags", 0) & 0x10)}
        for fv in set(asp) | ws_flag_fns | ws_pp_fns:
            both = asp.get(fv, set()) >= {"4:3", "16:9"}
            if both or (fv in ws_flag_fns and fv in asp) or fv in ws_pp_fns:
                why = ([f"function uses both 4:3 and 16:9 aspect constants"] if both else []) + \
                      (["function tests the widescreen video flag (0x10000)"] if fv in ws_flag_fns else []) + \
                      (["present-parameters Flags include WIDESCREEN (0x10)"] if fv in ws_pp_fns else [])
                self.add("widescreen_path", "Game already switches 4:3 / 16:9 itself", res.funcs[fv].va if fv in res.funcs else fv, fv, "probable",
                         why + ["Xbox widescreen is anamorphic: the console renders (typically) 720x480 and the display stretches it; the game picks its "
                                "aspect from the dashboard widescreen setting. Prefer enabling widescreen there; rewriting 4:3 constants makes every display setting 16:9."],
                         {"aspects": sorted(asp.get(fv, []))})

    # ------------------------------------------------------------------ what *is* this XBE?
    def analyze_role(self):
        xbe, res = self.xbe, self.res
        has_d3d = any(l.name.upper().startswith(("D3D", "XGRPH")) for l in xbe.libs)
        data = bytes(xbe.data)
        targets = sorted({m.group().decode("ascii", "replace") for m in re.finditer(rb"[A-Za-z0-9_\-]{1,40}\.xbe", data, re.I)
                          if m.group().lower() != b"default.xbe" or True})
        pdb = sorted({m.group().decode("ascii", "replace") for m in re.finditer(rb"[A-Za-z]:\\[ -~]{4,120}\.(?:exe|pdb)", data, re.I)})
        launches = any(sy.base.startswith("XLaunchNewImage") for sy in res.symbols.values())
        if not has_d3d and (targets or launches):
            self.add("launcher", "Launcher: no Direct3D linked, starts " + (", ".join(targets[:5]) if targets else "another XBE"), xbe.entry_point, None,
                     "probable",
                     ["No Direct3D library record; this alone does not rule out static or direct graphics code.",
                      "links: " + ", ".join(l.label for l in xbe.libs)]
                     + ([f"names other XBEs: {', '.join(targets)}"] if targets else [])
                     + (["XLaunchNewImage identified by the signature database"] if launches else [])
                     + ([f"embedded build path: {pdb[0]}"] if pdb else [])
                     + ["patch the XBE(s) it launches instead - scan the whole game folder"],
                     {"targets": targets, "build_path": pdb[0] if pdb else None, "size": len(xbe.data)})
        elif not has_d3d:
            self.add("no_d3d", "No Direct3D library linked", xbe.entry_point, None, "probable",
                     ["No D3D8 library record; graphics code may be static, inlined, or in another executable."], {})

    # ------------------------------------------------------------------ knowledge base
    def apply_kb(self):
        kb, res, xbe = self.kb, self.res, self.xbe
        ident = xbe.identity()
        known = kb.known_xbe(ident["sha256"])
        res.reanalysis = kb.needs_reanalysis(ident["sha256"]) if known else (True, "first analysis of this XBE")
        same_prefix = [r for r in kb.find_by_prefix(ident["first30"]) if r["sha256"] != ident["sha256"]]
        if same_prefix:
            res.stats["same_first30_other_files"] = [r.get("title_name") or r["sha256"][:12] for r in same_prefix]
        # Read-only analysis workers must not mutate shared KB evidence.
        # apply_learn() registers the game in the single writer after analysis.
        # 1) re-rank findings from KB-derived confidence
        for f in res.findings:
            if f.fp_exact:
                kc = kb.confidence(f.fp_exact, f.category)
                if lvl(kc) > lvl(f.confidence):
                    f.evidence.append(f"KB-derived confidence for this fingerprint/category: {kc}")
                    f.confidence = kc
        # 2) match every function against labelled/known knowledge
        if kb.events:
            self._check_cancel()
            eligible = kb.external_match_candidates((fi.fp for fi in res.funcs.values()), ident["sha256"])
            res.stats["kb_cross_game_candidate_functions"] = len(eligible)
            for fi in res.funcs.values():
                self._check_cancel()
                if not fi.fp or fi.fp.exact not in eligible:
                    continue
                for m in kb.match(fi.fp, ident["sha256"], include_low=self.include_low):
                    res.kb_matches.append((fi.va, m))
                    title = f"KB match: {m['name'] or m['classification']} (sim {m['sim']}, {m['games']} game(s))"
                    f = self.add("kb_match", title, fi.va, fi.va, m["confidence"],
                                 [f"similar to function(s) learned earlier; classification={m['classification']}; confidence={m['confidence']}"],
                                 {"match": m})
                    if m["name"]:
                        for caller in sorted(res.callers.get(fi.va, [])):
                            for call_va, t in res.funcs[caller].calls:
                                if t == fi.va:
                                    insns = res.disasm_function(caller)
                                    idx = next((k for k, x in enumerate(insns) if x[0] == call_va), None)
                                    if idx is not None:
                                        self.add("kb_callsite", f"Call to {m['name']}", call_va, caller, m["confidence"],
                                                 [f"call site of KB-identified function; traced args (last pushed first): {trace_args(insns, idx)}"],
                                                 {"target": fi.va, "args": [a if isinstance(a, int) else str(a) for a in trace_args(insns, idx)]})
        # 3) learn (records are collected; applied now, or by the caller in bulk mode)
        records, seen_rec = [], set()
        for f in res.findings:
            if f.category in ("library", "kb_match", "kb_callsite", "d3d_symbol", "d3d_callsite", "texture") or not f.func_va:
                continue
            if len(records) >= MAX_LEARN_PER_XBE or (f.fp_exact, f.category) in seen_rec:
                continue
            seen_rec.add((f.fp_exact, f.category))
            fp = res.funcs[f.func_va].fp if f.func_va in res.funcs else None
            if fp is not None:
                records.append({"fp": fp.to_json(), "finding_id": f.id, "category": f.category, "va": f.va,
                                "title": f.title, "conf": f.heuristic_confidence, "func_va": f.func_va})
        if self.learn:
            self._check_cancel()  # no partial knowledge is promoted after cancellation
            apply_learn(kb, ident, records, len(res.findings))
            for f in res.findings:
                if f.fp_exact:
                    kc = kb.confidence(f.fp_exact, f.category)
                    if lvl(kc) > lvl(f.confidence):
                        f.evidence.append(f"corroborated by a similar function in another game -> {kc}")
                        f.confidence = kc
        else:
            res.learn_records = records

    # ------------------------------------------------------------------ driver
    def find_media_dependencies(self):
        from .media_dependencies import scan, FILE_ORDINALS
        dependencies=scan(self.xbe,self.res)
        self.res.stats["media_dependencies"]=dependencies
        for ref in dependencies["references"]:
            if ref["va"] is not None:
                self.add("external_asset",ref["text"],ref["va"],None,"probable" if ref["required"] else "speculative",
                         [ref["scope"],ref["evidence"],"Static file reference, not proof of runtime access"],ref)
        for f in self.res.funcs.values():
            for va,ordinal,args in f.kernel_calls:
                if ordinal in FILE_ORDINALS:
                    self.add("file_io",FILE_ORDINALS[ordinal],va,f.va,"probable",
                             ["Decoded kernel file API call",f"Traced arguments: {args}"],
                             {"ordinal":ordinal,"args":[v if isinstance(v,int) else str(v) for v in args]})

    def run(self) -> AnalysisResult:
        """Run the full analysis and expose real timings for performance diagnosis."""
        timings = {}
        t0 = time.perf_counter()
        def stage(name, fn):
            self._check_cancel()
            t = time.perf_counter()
            fn()
            timings[name] = round(time.perf_counter() - t, 4)

        self.progress("discover", 0.02)
        stage("function_discovery", self.discover)
        self.progress("sweep", 0.12)
        stage("disassembly_and_fingerprinting", self.sweep)
        self.progress("findings", 0.66)
        def graphics():
            self.find_libs(); self.find_resolution(); self.find_projection()
            stage("symbol_analysis_checkpoint",self.apply_symbols)
            from .ltcg_display import discover as discover_ltcg
            stage("ltcg_display_reconstruction",lambda:discover_ltcg(self))
            from .optimized_abi import inventory as abi_inventory
            stage("optimized_abi_evidence",lambda:self.res.stats.update(optimized_abi=abi_inventory(self.res)))
            self.find_floats(); self.find_kernel()
            self.find_video_flags(); self.find_caves(); self.analyze_modes(); self.analyze_role()
            from .video_table import inventory
            self.res.stats["packed_video_tables"]=inventory(self.xbe,self.res,stopped=self._check_cancel)
            stage("widescreen_dataflow",self.find_widescreen_dataflow)
            self.find_media_dependencies()
            self.res.timing_inventory.finish(self.xbe,self.res)
            self.res.nv2a_inventory.finish(self.res.branch_destinations)
        stage("graphics_analysis", graphics)
        self.progress("textures", 0.84)
        def textures():
            self.res.textures = texmod.scan_xbe(self.xbe)
            for t in self.res.textures:
                self.add("texture", f"Texture {t.label()}", self.xbe.off_to_va(t.header_off) or 0,
                         None, t.confidence,
                         ["D3DTexture-style header found (type=texture, 2D, valid format/size, data pointer resolves)"],
                         {"fmt": t.fmt_name, "w": t.width, "h": t.height, "levels": t.levels,
                          "size": t.data_size, "data_off": t.data_off})
        stage("texture_scan", textures)
        self.progress("kb", 0.93)
        if self.kb is not None:
            stage("kb_matching_and_learning", self.apply_kb)
        self.res.findings.sort(key=lambda f: (-lvl(f.confidence), f.category, f.va))
        timings["total"] = round(time.perf_counter() - t0, 4)
        self.res.stats["timings_seconds"] = timings
        self.progress("done", 1.0)
        return self.res

# ---------------------------------------------------------------------- argument tracing
def _resolve_reg(insns, idx, reg, limit=24):
    for k in range(idx - 1, max(-1, idx - limit), -1):
        a, sz, mn, ops = insns[k]
        parts = split_ops(ops)
        if mn == "call" and reg in ("eax", "ecx", "edx"):
            return None
        if parts and parts[0] == reg:
            if mn == "mov" and len(parts) == 2:
                v = parse_imm(parts[1])
                return v if v is not None else f"{parts[1]}"
            if mn == "xor" and len(parts) == 2 and parts[1] == reg:
                return 0
            if mn in ("lea", "pop", "add", "sub", "inc", "dec", "imul", "shl", "shr", "and", "or", "movzx", "movsx"):
                return None
    return None


def trace_args(insns, call_idx, maxargs=8):
    """Best-effort stdcall/cdecl argument recovery: pushes immediately before a call (last pushed = arg0).
    Immediates and simple register constants are resolved; everything else is shown as text or '?'."""
    pushes = []
    j, steps = call_idx - 1, 0
    while j >= 0 and steps < 48 and len(pushes) < maxargs:
        a, sz, mn, ops = insns[j]
        if mn in ("call", "ret", "jmp") or (mn.startswith("j") and mn != "jmp"):
            break
        if mn == "mov" and ops.replace(" ", "") == "ebp,esp":   # frame setup: earlier pushes are prologue, not args
            break
        if mn == "push":
            pushes.append((j, ops.strip()))
        j -= 1; steps += 1
    out = []
    for j, op in pushes:
        v = parse_imm(op)
        if v is not None:
            out.append(v)
        elif op in ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp"):
            r = _resolve_reg(insns, j, op)
            out.append(r if r is not None else "?")
        else:
            out.append(op)
    return out


def resolve_pointer(insns, sps, call_idx, k):
    """Where does the k-th stack argument (0 = last pushed) of the call at call_idx point?
    -> ('esp', rel_addr, epoch) | (base_reg, disp) | ('abs', va) | None"""
    pushes, j, steps = [], call_idx - 1, 0
    while j >= 0 and steps < 64 and len(pushes) <= k:
        a, sz, mn, ops = insns[j]
        if mn in ("call", "ret", "jmp") or (mn.startswith("j") and mn != "jmp"):
            break
        if mn == "mov" and ops.replace(" ", "") == "ebp,esp":
            break
        if mn == "push":
            pushes.append((j, ops.strip()))
        j -= 1; steps += 1
    if k >= len(pushes):
        return None
    pj, op = pushes[k]
    v = parse_imm(op)
    if v is not None:
        return ("abs", v)
    for q in range(pj - 1, max(-1, pj - 24), -1):
        a, sz, mn, ops = insns[q]
        parts = split_ops(ops)
        if mn == "call" and op in ("eax", "ecx", "edx"):
            return None
        if parts and parts[0] == op:
            if mn == "lea" and len(parts) == 2:
                m = parse_mem(parts[1])
                if not m or m[1] is not None or m[0] is None:
                    return None
                base, _, _, disp = m
                if base == "esp":
                    return ("esp", sps[q][0] + disp, sps[q][1])
                return (base, disp)
            return None
    return None


def trace_push_sites(insns, call_idx, maxargs=8):
    """Per parameter (index 0 = last pushed): (insn_addr, insn_size, imm) when pushed as an immediate, else None."""
    pushes, j, steps = [], call_idx - 1, 0
    while j >= 0 and steps < 48 and len(pushes) < maxargs:
        a, sz, mn, ops = insns[j]
        if mn in ("call", "ret", "jmp") or (mn.startswith("j") and mn != "jmp"):
            break
        if mn == "mov" and ops.replace(" ", "") == "ebp,esp":
            break
        if mn == "push":
            v = parse_imm(ops.strip())
            pushes.append((a, sz, v) if v is not None else None)
        j -= 1; steps += 1
    return pushes
