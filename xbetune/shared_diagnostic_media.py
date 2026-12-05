"""Assemble shared diagnostic controls into independently checked game media.

This never updates the active automatic-patch session. Loose XBE inputs do
not authorize copying adjacent files. Each finished control is independent;
a failed/cancelled control cannot be advertised as ready.
"""
import json,shutil
from pathlib import Path
from .patch import PatchError
from . import auto_pipeline as A,patch_config as C
from .runtime_readback import load
from .overlay_checkout import eligible

CONTROLS=("clean","storage-only","runtime-only","combined")
HASH_KEYS=("source_sha256","storage_sha256","runtime_only_sha256","patched_sha256")

def assemble(folder,session,bundle,packer="",converter="",*,progress=lambda t:None,stopped=lambda:False):
    if not eligible(session):raise PatchError("A clean prepared single-executable test is required")
    parent,meta=A.current_manifest(folder,session);A.validate_test_media(folder,session)
    root=Path(bundle).resolve()
    if root.parent!=Path(folder).resolve() or not root.name.startswith("diagnostic-controls-"):
        raise PatchError("Choose this session's isolated diagnostic controls")
    composition=root/"composition.json"
    if composition.is_symlink() or not composition.is_file() or composition.stat().st_size>256*1024:
        raise PatchError("Missing bounded diagnostic composition identity")
    e=json.loads(composition.read_text(encoding="utf-8"))
    if e.get("schema")!="xbetune-reviewed-composition-v1" or e.get("source_sha256")!=A.digest(parent) or e.get("mapped_bytes")!=32768:
        raise PatchError("Diagnostic composition differs from the clean test")
    paths={}
    for name,key in zip(CONTROLS,HASH_KEYS):
        exe=root/name/"default.xbe"
        if exe.parent.is_symlink() or exe.is_symlink() or not exe.is_file() or A.digest(exe)!=e.get(key):
            raise PatchError("Control executable identity differs")
        paths[name]=exe
    current=session["current"];clean_cfg=current.get("configuration")
    rows=[]
    with A.source_game(session["source"],packer,converter) as (original,media):
        A.checked_source(session,original)
        if media is None:
            return {"status":"executables_only","ready":0,"controls":[],"reason":"Complete original game not selected."}
        # All generated INIs must use an unused original-game filename.
        ini_name=C.choose_name(media)
        configs={}
        if clean_cfg:
            if clean_cfg["name"]!=ini_name:raise PatchError("Clean configuration filename differs")
            data=C.verify(parent.parent,clean_cfg)
            cfg=paths["clean"].parent/ini_name
            with cfg.open("xb") as f:f.write(data)
            configs["clean"]=clean_cfg
        for name in ("runtime-only","combined"):
            exe=paths[name];m,_,_=load(exe.parent/"runtime-probe.json")
            if (m["source_sha256"]!=e["source_sha256"] or m["patched_sha256"]!=A.digest(exe)
                or m["configuration"]["path"]!="default.xbe" or m["configuration"]["ini_name"]!=ini_name):
                raise PatchError("Runtime control identity or configuration differs")
            cfg={"name":ini_name,"sha256":m["ini_sha256"]}
            C.verify(exe.parent,cfg);configs[name]=cfg
        # Storage-only has no runtime consumer; create its own static
        # identity, rather than copying a stale clean executable binding.
        if clean_cfg:
            sm={**meta,"patched_sha256":e["storage_sha256"],"stage":"diagnostic-storage-only","patch_ids":[]}
            from .overlay_checkout import configuration_for
            cfg,_,data=configuration_for(parent.parent,current,meta,sm)
            if cfg["name"]!=ini_name:raise PatchError("Storage configuration filename differs")
            (paths["storage-only"].parent/ini_name).write_bytes(data)
            C.verify(paths["storage-only"].parent,cfg,[C.single_row("default.xbe",sm)])
            configs["storage-only"]=cfg
        emulator=session["hardware"].get("environment")=="xemu"
        for name in CONTROLS:
            exe=paths[name];cfg=configs.get(name)
            if stopped():
                rows.append({"control":name,"status":"cancelled"});continue
            m={"schema":"xbetune-lab-v1","source_sha256":session["source_sha256"],
               "patched_sha256":A.digest(exe),"output_filename":"default.xbe","stage":"diagnostic-"+name,
               "target_resolution":meta["target_resolution"],"quality":"UNVERIFIED"}
            try:
                progress("Preparing "+name+" diagnostic "+("disc" if emulator else "game folder")+"…")
                mp=exe.parent/"default.xbe.xbetune-lab.json"
                with mp.open("x",encoding="utf-8") as f:json.dump(m,f,indent=2)
                if emulator:
                    from .bridge_xemu import build_test_xiso
                    if not packer:raise PatchError("Verified xdvdfs packer required")
                    disc=exe.parent/"test.iso"
                    result=build_test_xiso(media,exe,disc,packer,manifest_path=mp,
                        progress=lambda stage,n,total:progress(name+": "+stage),
                        baseline_confirmed=True,configuration=cfg)
                    if not result.get("xbe_readback_verified"):raise PatchError("Disc readback not verified")
                    output="test.iso"
                else:
                    dest=exe.parent/"game"
                    A.prepare_game_copy(media,exe,dest,m,progress,stopped,baseline_confirmed=True,configuration=cfg)
                    if A.digest(dest/"default.xbe")!=m["patched_sha256"]:raise PatchError("Game copy checksum differs")
                    if cfg:C.verify(dest,cfg)
                    output="game"
                rows.append({"control":name,"status":"ready","output":output,"patched_sha256":m["patched_sha256"],
                             "ini_sha256":cfg["sha256"] if cfg else None})
            except Exception as exc:
                rows.append({"control":name,"status":"blocked","reason":str(exc)[:1000]})
    ready=sum(r["status"]=="ready" for r in rows)
    result={"schema":"xbetune-diagnostic-media-v1","status":"ready" if ready==4 else "partial",
            "ready":ready,"controls":rows,"guest_verified":False}
    with (root/"diagnostic-media.json").open("x",encoding="utf-8") as f:json.dump(result,f,indent=2)
    return result
