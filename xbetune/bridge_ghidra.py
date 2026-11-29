"""Ghidra integration.
 - export_with_pyghidra(): headless export of function names/sizes (needs Ghidra + JDK + `pip install pyghidra`
   and the XBE loader extension from github.com/XboxDev/ghidra-xbe). *Not exercised in this repo's test-suite.*
 - import_ghidra_json(): tested. Turns functions you renamed in Ghidra into KB labels with fingerprints, so the
   next game that contains a similar function is annotated automatically."""
from __future__ import annotations
import json
import re

from .analysis import Analyzer
from .kb import KnowledgeBase
from .xbe import Xbe

DEFAULT_NAME = re.compile(r"^(FUN_|sub_|thunk_FUN_|LAB_|DAT_|entry$)", re.I)


def export_with_pyghidra(xbe_path: str, ghidra_install_dir: str, out_json: str):
    import pyghidra  # imported lazily: optional dependency
    pyghidra.start(install_dir=ghidra_install_dir)
    funcs = []
    with pyghidra.open_program(xbe_path, analyze=True) as api:
        prog = api.getCurrentProgram()
        for f in prog.getFunctionManager().getFunctions(True):
            sym = f.getSymbol()
            funcs.append({"va": int(f.getEntryPoint().getOffset()), "name": str(f.getName()),
                          "size": int(f.getBody().getNumAddresses()),
                          "user_defined": str(sym.getSource()) == "USER_DEFINED"})
    with open(out_json, "w") as fh:
        json.dump({"program": xbe_path, "functions": funcs}, fh, indent=1)
    return len(funcs)


def import_ghidra_json(kb: KnowledgeBase, xbe: Xbe, path: str, classification_map: dict | None = None):
    """classification_map: optional {name_regex: classification}. Default classification = 'user_named'."""
    with open(path) as fh:
        data = json.load(fh)
    res = Analyzer(xbe, kb=None, learn=False).run()
    kb.register_xbe(xbe.identity())
    n = 0
    for f in data["functions"]:
        name = f["name"]
        if DEFAULT_NAME.match(name) and not f.get("user_defined"):
            continue
        fi = res.funcs.get(f["va"]) or res.func_at(f["va"])
        if not fi or not fi.fp:
            continue
        cls = "user_named"
        for rx, c in (classification_map or {}).items():
            if re.search(rx, name):
                cls = c
        kb.label_function(xbe.sha256(), fi.va, fi.fp, name, cls, source="ghidra")
        n += 1
    kb.save()
    return n
