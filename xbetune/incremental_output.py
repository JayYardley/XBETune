"""Small hardware test exports; canonical manifests retain original names.

The renamed INI is static metadata, NOT a live runtime reader. Linked
executables retain their original paths; no guessed launcher edits.
"""
import hashlib,shutil,tempfile
from pathlib import Path
from . import patch_config as C
from .patch import PatchError

DIR="changes"
SCHEMA="xbetune-incremental-v1"

def digest(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def relative(name):
    if not isinstance(name,str) or "\\" in name or ":" in name or any(v in ("",".","..") for v in name.split("/")):
        raise PatchError("Invalid changed-file path")
    return Path(*name.split("/"))

def pair_names(sha,config_sha):
    C.hash_value(sha);C.hash_value(config_sha)
    stem="xbetune-"+sha[:12]+"-"+config_sha[:8]
    return stem+".xbe",stem+".ini"

def static_config(directory,cfg):
    raw=C.verify(directory,cfg)
    p=C.parser();p.read_string(raw.decode("ascii"))
    if p.get("xbetune","mode",fallback="")!="static" or p.get("xbetune","runtime_reader",fallback="")!="false":
        raise PatchError("Runtime-enabled INI cannot be renamed")
    if any(p.get(s,"enabled",fallback="0")!="0" for s in p.sections() if s.startswith("runtime:")):
        raise PatchError("Runtime-enabled INI cannot be renamed")
    return raw

def checked_file(path,sha):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or digest(path)!=C.hash_value(sha):
        raise PatchError("Changed-file identity differs: "+path.name)
    return path

def single_manifest(c,meta):
    cfg=c["configuration"];exe,ini=pair_names(meta["patched_sha256"],cfg["sha256"])
    source=relative(c["configuration_path"])
    if len(source.parts)!=1 or source.suffix.casefold()!=".xbe":raise PatchError("Iterative export needs one root executable")
    return {"schema":SCHEMA,"kind":"single","directory":DIR,"launch":exe,
            "source_entry":source.name,"source_sha256":meta["source_sha256"],
            "files":[{"path":ini,"sha256":cfg["sha256"]},{"path":exe,"sha256":meta["patched_sha256"]}]}

def single(directory,c,meta):
    directory=Path(directory);raw=static_config(directory,c["configuration"]);info=single_manifest(c,meta)
    x=checked_file(directory/"default.xbe",meta["patched_sha256"]);dest=directory/DIR
    if dest.exists():
        verify_tree(dest,info["files"]);return info
    tmp=Path(tempfile.mkdtemp(prefix=".changes-",dir=directory))
    try:
        (tmp/info["files"][0]["path"]).write_bytes(raw);shutil.copy2(x,tmp/info["launch"])
        verify_tree(tmp,info["files"]);tmp.rename(dest)
    finally:
        if tmp.exists():shutil.rmtree(tmp)
    return info

def verify_tree(root,rows):
    root=Path(root)
    if root.is_symlink() or not root.is_dir():raise PatchError("Changed-file folder missing")
    names={r["path"]:r["sha256"] for r in rows}
    if len(names)!=len(rows) or len({p.casefold() for p in names})!=len(names):raise PatchError("Changed-file collision")
    for name,sha in names.items():
        p=root/relative(name)
        if any(q.is_symlink() for q in p.parents if q!=root and root in q.parents):raise PatchError("Linked changed-file path")
        checked_file(p,sha)
    actual={p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() or p.is_symlink()}
    if actual!=set(names):raise PatchError("Changed-file inventory differs")
    return root

def verify_single(directory,c,meta):
    static_config(directory,c["configuration"]);want=single_manifest(c,meta)
    if c.get("incremental")!=want:raise PatchError("Incremental manifest differs")
    return verify_tree(Path(directory)/DIR,want["files"])

def multi_manifest(rows,cfg):
    files=[{"path":r["path"],"sha256":r["patched_sha256"]} for r in rows if r["status"]=="patched"]
    files.append({"path":cfg["name"],"sha256":cfg["sha256"]})
    return {"schema":SCHEMA,"kind":"linked","directory":DIR,"files":files}

def multi(directory,rows,cfg):
    directory=Path(directory);C.verify(directory,cfg,rows);info=multi_manifest(rows,cfg)
    root=directory/DIR;root.mkdir()
    try:
        for r in rows:
            if r["status"]!="patched":continue
            p=root/relative(r["path"]);p.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(checked_file(directory/"game"/relative(r["path"]),r["patched_sha256"]),p)
        C.copy(directory,root,cfg);verify_tree(root,info["files"])
    except BaseException:
        shutil.rmtree(root);raise
    return info

def verify_multi(directory,rows,cfg,info):
    if info!=multi_manifest(rows,cfg):raise PatchError("Linked change manifest differs")
    return verify_tree(Path(directory)/DIR,info["files"])


MANUAL_DIR="manual-transfer"

def replacement_payload(folder,s):
    """Create a verified, exact-name manual replacement payload.

    The old side-by-side export is retained as an internal compatibility
    artifact. Never modify a live game or the immutable test manifest here.
    Include original members required to undo previous multi-XBE trials.
    """
    from . import auto_pipeline as A
    from .multi_game import safe
    out,meta=A.current_manifest(folder,s)
    A.validate_test_media(folder,s)
    c=s["current"];directory=Path(folder)/c["directory"]
    info=c.get("incremental")
    if not info:raise PatchError("No incremental replacement payload")
    if info.get("kind")=="single":
        cfg=c["configuration"];name=relative(info["source_entry"])
        if len(name.parts)!=1 or name.suffix.casefold()!=".xbe":raise PatchError("Invalid original executable name")
        entries=[(name.as_posix(),out,meta["patched_sha256"])]
        launch=name.as_posix()
    elif info.get("kind")=="linked":
        cfg=meta["configuration"]
        entries=[(v["path"],safe(directory/"game",v["path"]),v["patched_sha256"]) for v in meta["members"]]
        launch=next(v[0] for v in entries if v[0].casefold()=="default.xbe")
    else:raise PatchError("Unsupported incremental replacement")
    static_config(directory,cfg)
    entries.append((cfg["name"],directory/cfg["name"],cfg["sha256"]))
    rows=[{"path":name,"sha256":sha} for name,_,sha in entries]
    if len({v["path"].casefold() for v in rows})!=len(rows):raise PatchError("Replacement filename collision")
    for name,src,sha in entries:
        relative(name);checked_file(src,sha)
    dest=directory/MANUAL_DIR
    if dest.exists() or dest.is_symlink():
        verify_tree(dest,rows)
        return dest,launch,cfg["name"]
    tmp=Path(tempfile.mkdtemp(prefix=".manual-transfer-",dir=directory))
    try:
        for name,src,sha in entries:
            dst=tmp/relative(name);dst.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(src,dst)
        verify_tree(tmp,rows);tmp.rename(dest)
    finally:
        if tmp.exists():shutil.rmtree(tmp)
    return dest,launch,cfg["name"]
