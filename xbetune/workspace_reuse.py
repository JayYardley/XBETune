"""Recognize reserved sections independently of legacy cave discovery.

Named sections are not proof of provenance. Only an exact reversible
allocator journal establishes the pre-expansion source identity. In all
cases the entire reservation must be empty and structurally valid.
"""
import json
from pathlib import Path
from .patch import PatchError
from .xbe import Xbe
from . import xploder_adapter as X

def reservation(x):
    names=(".xbtcod",".xbtdat")
    if not any(s.name in names for s in x.sections):return None
    X.validate(x)
    if len(x.sections)<2 or sum(s.name in names for s in x.sections)!=2:raise PatchError("Incomplete or ambiguous existing diagnostic workspace")
    a,b=x.sections[-2:]
    if (a.name,a.flags,b.name,b.flags)!=(".xbtcod",6,".xbtdat",3):raise PatchError("Existing workspace section permissions or order differ")
    total=a.raw_size+b.raw_size
    if total not in (8192,32768,65536) or any(s.vsize!=s.raw_size or s.raw_size<4096 or s.raw_size%4096 or s.vaddr%4096 or s.raw_addr%4096 for s in (a,b)):
        raise PatchError("Existing workspace extent differs")
    if b.raw_addr!=a.raw_addr+a.raw_size or b.raw_addr+b.raw_size!=len(x.data):raise PatchError("Existing workspace is not an appended reservation")
    if any(x.section_bytes(s)!=bytes(s.raw_size) for s in (a,b)):raise PatchError("Existing diagnostic workspace is occupied; do not overwrite an installed payload")
    return a,b

def verified_parent(path,x):
    pair=reservation(x)
    if pair is None:return None
    p=Path(path);candidates=[Path(str(p)+".xbetune-patch.json")]
    if p.name=="overlay-storage-only.xbe":candidates.append(p.parent/"overlay-storage-only.xbetune-workspace.json")
    for jp in candidates:
        if jp.is_symlink() or not jp.is_file() or jp.stat().st_size>256*1024:continue
        try:j=json.loads(jp.read_text(encoding="utf-8"))
        except (ValueError,OSError):continue
        if j.get("xbetune_journal")!=4:continue
        raw=X.restore(bytes(x.data),j);original=Xbe(raw)
        def mapping(s):return (s.name,s.flags,s.vaddr,s.vsize,s.raw_addr,s.raw_size)
        if (len(x.sections)!=len(original.sections)+2 or [mapping(s) for s in x.sections[:-2]]!=[mapping(s) for s in original.sections]
            or x.entry_point!=original.entry_point or x.kernel_imports!=original.kernel_imports or x.cert!=original.cert or x.libs!=original.libs
            or pair[0].raw_addr!=len(original.data)
            or any(x.section_bytes(s)!=original.section_bytes(t) for s,t in zip(x.sections,original.sections))):
            raise PatchError("Existing workspace journal changed original mappings or section data")
        return original,j
    raise PatchError("Existing workspace found but its exact allocator rollback journal is missing. Keep the original XBE and the storage-only sidecar together.")

def describe(x,pair):
    a,b=pair
    return {"workspace_bytes":a.raw_size+b.raw_size,"code_section":a.name,"code_va":a.vaddr,"code_capacity":a.raw_size,
            "data_section":b.name,"data_va":b.vaddr,"data_capacity":b.raw_size,"file_backed_empty_verified":True}

def subregion(pair,cave,state):
    """Internal composition only; starts must be aligned within empty RX/RW."""
    return bool(pair and cave%16==0 and state%16==0 and
                pair[0].vaddr<=cave<pair[0].vaddr+pair[0].raw_size and
                pair[1].vaddr<=state<pair[1].vaddr+pair[1].raw_size)

def fits(pair,cave,state,code_bytes,data_bytes):
    return subregion(pair,cave,state) and 0<code_bytes<=pair[0].vaddr+pair[0].raw_size-cave and 0<data_bytes<=pair[1].vaddr+pair[1].raw_size-state
