"""Exact reversible Xploder storage for isolated original-mode probes."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from .patch import PatchError
from .diagnostic_workspace import allocate,rebase_analysis
from .workspace_reuse import reservation,verified_parent
from .xbe import Xbe

def create(x,res,root,name,code_bytes,data_bytes,*,helper=None,runner=None,stopped=lambda:False):
    root=Path(root);path=root/(name+"-workspace.xbe");side=Path(str(path)+".xbetune-patch.json")
    if path.exists() or side.exists():raise PatchError("Probe workspace already exists")
    with TemporaryDirectory() as temp:
        src=Path(temp)/"source.xbe";src.write_bytes(x.data)
        parent,_,journal=allocate(src,x,[("probe-code","code",code_bytes),("probe-state","data",data_bytes)],helper,runner=runner,stopped=stopped)
    try:
        with path.open("xb") as stream:stream.write(parent.data)
        with side.open("x",encoding="utf-8") as stream:json.dump(journal,stream,indent=2)
        return load(x,res,root,name)
    except Exception:
        path.unlink(missing_ok=True);side.unlink(missing_ok=True);raise

def load(x,res,root,name):
    path=Path(root)/(name+"-workspace.xbe")
    if path.is_symlink() or not path.is_file() or path.stat().st_size!=len(x.data)+32768:raise PatchError("Missing exact expanded probe parent")
    parent=Xbe.load(str(path));original,_=verified_parent(path,parent)
    if bytes(original.data)!=bytes(x.data):raise PatchError("Probe workspace original identity differs")
    pair=reservation(parent)
    return parent,rebase_analysis(res,x,parent),pair[0].vaddr,pair[1].vaddr
