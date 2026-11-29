"""Function fingerprinting: normalised instruction patterns, register-renaming invariant,
with an exact-normalised hash plus a MinHash sketch of coarse 3-grams for fuzzy matching."""
from __future__ import annotations
import hashlib
import random
import re
import zlib
from dataclasses import dataclass

from .disasm import REG_FAMILY, split_ops, parse_imm, parse_mem, branch_target

NUM_HASHES = 32
BANDS, ROWS = 8, 4
_P = (1 << 61) - 1
_rng = random.Random(0x58424554)
_COEF = [(_rng.randrange(1, _P), _rng.randrange(0, _P)) for _ in range(NUM_HASHES)]
_SIZES = ("byte", "word", "dword", "qword", "xmmword", "tbyte")
_SIZE_RE = re.compile(r"^(byte|word|dword|qword|xmmword|tbyte)\s+ptr\s+")


@dataclass
class Fingerprint:
    exact: str        # hash of fine-grained normalised tokens
    sig: list         # MinHash signature (NUM_HASHES ints)
    n: int            # instruction count (capped)
    bb: int           # branch-target count (cheap CFG shape proxy)

    def to_json(self):
        return {"exact": self.exact, "sig": self.sig, "n": self.n, "bb": self.bb}

    @staticmethod
    def from_json(d):
        return Fingerprint(d["exact"], d["sig"], d["n"], d["bb"])


def _imm_class(v, in_image) -> str:
    if v <= 0x1F:
        return f"i{v:x}"
    if in_image(v):
        return "PTR"
    return "I8" if v <= 0xFF else "I16" if v <= 0xFFFF else "I32"


def normalize(insns, in_image=lambda v: False, kernel_slots=None, limit=300):
    """-> (fine_tokens, coarse_tokens, branch_target_count)"""
    kernel_slots = kernel_slots or {}
    regmap: dict[str, str] = {}
    fine, coarse = [], []
    targets = set()
    for addr, size, mn, ops in insns[:limit]:
        if mn == ".byte":
            fine.append("db"); coarse.append("db")
            continue
        bt = branch_target(mn, ops)
        if bt is not None:
            if mn == "call":
                fine.append("call F"); coarse.append("call")
            else:
                d = "fwd" if bt > addr else "back"
                fine.append(f"{mn} {d}"); coarse.append(mn)
                targets.add(bt)
            continue
        ftoks, ctoks = [], []
        for op in split_ops(ops):
            size_tag = ""
            m = _SIZE_RE.match(op)
            if m:
                size_tag = m.group(1)[0]
                op = op[m.end():]
            mem = parse_mem(op) if "[" in op else None
            if mem:
                base, idx, sc, disp = mem
                if base is None and idx is None:
                    slot = kernel_slots.get(disp)
                    ftoks.append(f"K{slot}" if slot else "G")
                    ctoks.append("m")
                    continue
                def reg(r):
                    if r in ("esp", "ebp"):
                        return r
                    fam = REG_FAMILY.get(r, r)
                    return regmap.setdefault(fam, f"R{len(regmap)}")
                d = disp if disp < 0x80000000 else disp - (1 << 32)
                dtxt = f"{d:x}" if abs(d) <= 0x40 else ("D32" if in_image(disp & 0xFFFFFFFF) else "D8" if abs(d) < 0x1000 else "D16")
                ftoks.append(f"{size_tag}[{reg(base) if base else ''}{'+'+reg(idx)+'*'+str(sc) if idx else ''}{dtxt}]")
                ctoks.append("m")
                continue
            imm = parse_imm(op)
            if imm is not None:
                ftoks.append(_imm_class(imm, in_image)); ctoks.append("i")
                continue
            fam = REG_FAMILY.get(op)
            if fam:
                if op in ("esp", "ebp"):
                    ftoks.append(op)
                else:
                    ftoks.append(regmap.setdefault(fam, f"R{len(regmap)}"))
                ctoks.append("r")
            else:
                ftoks.append(op.split()[0] if op else "?"); ctoks.append("x")
        fine.append(mn + " " + ",".join(ftoks))
        coarse.append(mn + " " + ",".join(ctoks))
    return fine, coarse, len(targets)


def _h(s: str) -> int:
    return zlib.crc32(s.encode()) & 0xFFFFFFFF


def fingerprint(insns, in_image=lambda v: False, kernel_slots=None, limit=300):
    if len(insns) < 8:
        return None
    fine, coarse, bb = normalize(insns, in_image, kernel_slots, limit)
    exact = hashlib.sha1("\n".join(fine).encode()).hexdigest()[:16]
    grams = {_h(" | ".join(coarse[i:i + 3])) for i in range(max(1, len(coarse) - 2))}
    sig = [min(((a * g + b) % _P) for g in grams) & 0xFFFFFFFF for a, b in _COEF]
    return Fingerprint(exact, sig, min(len(insns), limit), bb)


def similarity(a: Fingerprint, b: Fingerprint) -> float:
    if a.exact == b.exact:
        return 1.0
    jac = sum(x == y for x, y in zip(a.sig, b.sig)) / NUM_HASHES
    ratio = min(a.n, b.n) / max(a.n, b.n)
    bbr = 1.0 if max(a.bb, b.bb) == 0 else min(a.bb, b.bb) / max(a.bb, b.bb)
    return jac * (0.5 + 0.5 * ratio) * (0.75 + 0.25 * bbr)


def band_keys(sig):
    return [(i, tuple(sig[i * ROWS:(i + 1) * ROWS])) for i in range(BANDS)]
