"""Isolated automatic storage-only control; never counts as an HD candidate."""
import json,tempfile,shutil
from pathlib import Path
from . import auto_pipeline as A,reports as R,storage_expansion as E
from .patch import PatchError

def eligible(s):
    return (s.get("phase") in ("blocked","exhausted") and s.get("current") is None and A.confirmed_baseline(s)
        and s.get("hardware",{}).get("ram_mb") in (64,128) and s.get("hardware",{}).get("environment") in ("original_xbox","xemu")
        and not s.get("storage_control_report"))

def prepare(folder,s,packer="",converter="",*,reviewed=False,progress=lambda t:None,stopped=lambda:False):
    if reviewed is not True or not eligible(s):raise PatchError("Requires a working original and an unfinished HD investigation")
    folder=Path(folder).resolve()
    with A.source_game(s["source"],packer,converter) as (x,media):
        A.checked_source(s,x)
        progress("Checking original executable storage layout…")
        E.plan(x)
        if stopped():raise PatchError("Cancelled")
        directory=Path(tempfile.mkdtemp(prefix="test-storage-",dir=folder));out=directory/"default.xbe"
        try:
            y,_,evidence,j=E.export(x,out)
            meta={"schema":"xbetune-lab-v1","stage":E.STAGE,"stage_title":"Storage-only compatibility test","source_sha256":x.sha256(),
                "patched_sha256":y.sha256(),"target_resolution":[],"output_filename":"default.xbe","quality":"UNVERIFIED","patch_ids":[],
                "ram_mb":s["hardware"]["ram_mb"],"av_cable":s["hardware"].get("cable"),"storage_expansion":evidence,"tests":[]}
            with Path(str(out)+".xbetune-lab.json").open("x",encoding="utf-8") as f:json.dump(meta,f,indent=2)
            E.verify_output(out,meta)
            if stopped():raise PatchError("Cancelled")
        except Exception:
            shutil.rmtree(directory);raise
        s["storage_control_previous_phase"]=s["phase"];s["storage_control_previous_message"]=s.get("message","")
        s["current"]={"directory":directory.name,"key":"storage:"+y.sha256(),"sha256":y.sha256(),"title":meta["stage_title"],"author":"XBETune",
                      "disc":"","media_pending":bool(media),"media_note":"Storage-only test; no resolution, speed or graphics changes. Expect the same behaviour as the original."}
        s["phase"]="test";A.save(folder,s)
        if media:A.prepare_media(folder,s,media,out,meta,packer,progress,stopped)
        return s,None

def record(folder,s,report_dir,m,outcome,obs):
    if m.get("stage")!=E.STAGE or s["current"]["key"]!="storage:"+m["patched_sha256"] or s.get("storage_control_previous_phase") not in ("blocked","exhausted") or s.get("storage_control_report"):raise PatchError("Invalid storage control session")
    r=R.manifest_report(m,obs,s["hardware"],{"title_id":s["title_id"]})
    r["report_id"]=R.sha256((s["id"]+":storage:"+m["patched_sha256"]).encode()).hexdigest()[:32]
    p=Path(report_dir)/(r["report_id"]+".json")
    if p.exists():
        if p.stat().st_size>65536:raise PatchError("Storage report too large")
        old=json.loads(p.read_text(encoding="utf-8"))
        if not R.valid(old) or any(old.get(k)!=r.get(k) for k in ("stage","source_sha256","patched_sha256","hardware","outcome","storage_expansion")):raise PatchError("Conflicting storage control result")
        r=old
    else:R.store(report_dir,r)
    if r["report_id"] not in s["reports"]:s["reports"].append(r["report_id"])
    s["storage_control_report"]={"report_id":r["report_id"],"sha256":m["patched_sha256"],"directory":s["current"]["directory"],"outcome":outcome}
    s["current"]=None;s["phase"]=s.pop("storage_control_previous_phase")
    previous=s.pop("storage_control_previous_message","")
    s["message"]=previous+"\n\n"+("Storage-only control passed the reported checkpoints. This is not an HD patch or proof that injected code is safe." if outcome=="works" else "Storage-only control failed. Retain the original; do not use expanded storage on this evidence.")
    A.save(folder,s);return r
