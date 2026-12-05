"""Thin capstone wrapper using disasm_lite + regex operand parsing (much faster than detail mode)."""
from __future__ import annotations
import re
import threading
try:
    import capstone
except ImportError:
    capstone = None  # structural tooling and KB work without the disassembler

_MD = threading.local()
REG_FAMILY = {}
for fam, names in {
    "a": "eax ax al ah", "c": "ecx cx cl ch", "d": "edx dx dl dh", "b": "ebx bx bl bh",
    "si": "esi si", "di": "edi di", "sp": "esp sp", "bp": "ebp bp",
}.items():
    for n in names.split():
        REG_FAMILY[n] = fam
REG32 = {"eax", "ecx", "edx", "ebx", "esi", "edi", "esp", "ebp"}
_NUM = re.compile(r"^-?(0x[0-9a-fA-F]+|\d+)$")
_MEM = re.compile(r"\[([^\]]*)\]")


def md():
    if capstone is None:
        raise ImportError("Disassembly requires capstone; install requirements.txt")
    if not hasattr(_MD,'engine'):
        _MD.engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        _MD.engine.skipdata = True
    return _MD.engine


def disasm(code: bytes, va: int):
    """list of (addr, size, mnemonic, op_str)"""
    return list(md().disasm_lite(code, va))


def split_ops(op_str: str) -> list[str]:
    return [p.strip() for p in op_str.split(",")] if op_str else []


def parse_imm(tok: str):
    tok = tok.strip()
    if _NUM.match(tok):
        return int(tok, 0) & 0xFFFFFFFF
    return None


def parse_mem(op: str):
    """-> (base, index, scale, disp) or None if not a memory operand."""
    m = _MEM.search(op)
    if not m:
        return None
    s = m.group(1).replace(" ", "")
    base = index = None
    scale, disp = 1, 0
    for t in re.findall(r"[+-]?[^+-]+", s):
        sign = -1 if t.startswith("-") else 1
        t = t.lstrip("+-")
        if "*" in t:
            r, sc = t.split("*")
            index, scale = r, int(sc, 0)
        elif _NUM.match(t):
            disp += sign * int(t, 0)
        elif t in REG_FAMILY:
            if base is None:
                base = t
            else:
                index = t
    return base, index, scale, disp & 0xFFFFFFFF if disp < 0 and base is None and index is None else disp


def branch_target(mn: str, op_str: str):
    if (mn == "call" or mn == "jmp" or (mn.startswith("j") and mn != "jmp")) and _NUM.match(op_str.strip()):
        return int(op_str.strip(), 0)
    return None
