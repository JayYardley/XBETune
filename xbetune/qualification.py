"""Automatic clean -> empty exact workspace -> overlay qualification.

Only the clean patch contributes to the normal patch-search history. Diagnostic
controls are separately reported and never interpreted as HD successes.
"""
import copy, tempfile, shutil, json
from pathlib import Path
from .patch import PatchError

STAGE="diagnostic-overlay-storage-only"

def delivery_evidence(current,hardware):
    d=current.get("deployment") or {}
    if d.get("patched_sha256")==current.get("sha256") and type(d.get("files_verified")) is int and d["files_verified"]>0:
        return "ftp_readback"
    if hardware.get("environment")=="xemu" and current.get("disc") and current.get("disc_stamp"):
        return "disc_prepared"
    return "manual_unverified"

def queue(s,current,report):
    if not current or not str(current.get("key","")).startswith(("hd:","plan:")) or s.get("qualification_return"):return False
    if s.get("overlay_preference","none")=="none" and s.get("overlay_remote_when_hidden") is not True:return False
    if report.get("outcome")!="works" or report.get("patched_sha256")!=current.get("sha256"):return False
    s["qualification_return"]={"phase":s["phase"],"message":s.get("message",""),"sha256":current["sha256"],"report_id":report["report_id"]}
    s["current"]=copy.deepcopy(current);s["phase"]="test"
    return True

def waiting(s):
    q=s.get("qualification_return") or {};c=s.get("current") or {}
    return s.get("phase")=="test" and bool(q) and c.get("sha256")==q.get("sha256") and not s.get("overlay_parent")

def finish(folder,s,message):
    from . import auto_pipeline as A
    q=s.pop("qualification_return",None)
    if not q or q.get("phase") not in ("prepare","complete","exhausted","blocked"):raise PatchError("Missing clean result continuation")
    s.pop("qualification_overlay",None);s.pop("overlay_parent",None)
    s["current"]=None;s["phase"]=q["phase"];s["message"]=(q.get("message","")+"\n"+message).strip()
    A.save(folder,s)

def prepare(folder,s,packer="",converter="",*,helper=None,progress=lambda t:None,stopped=lambda:False):
    from . import auto_pipeline as A,overlay_status as S
    if not waiting(s):raise PatchError("Qualify the clean patch before preparing diagnostics")
    q=s["qualification_return"]
    if not any(h.get("sha256")==q["sha256"] and h.get("report_id")==q["report_id"] and h.get("outcome")=="works" for h in s["history"]):
        raise PatchError("Missing exact successful clean result")
    s,_=S.attempt(folder,s,packer,converter,s.get("overlay_preference","none"),s.get("overlay_heartbeat") is True,reviewed=True,helper=helper,progress=progress,stopped=stopped)
    if not s.get("overlay_parent"):
        if stopped():return s,None
        detail=(s.get("current") or {}).get("overlay_status",{}).get("reason","unavailable")
        finish(folder,s,"Optional diagnostics unavailable: "+detail+".");return s,None
    if stopped():return s,None
    path,meta=A.current_manifest(folder,s)
    if meta.get("expanded_parent_sha256"):
        prepare_storage(folder,s,path,meta,packer,converter,progress,stopped)
    return s,None

def prepare_storage(folder,s,path,meta,packer,converter,progress,stopped):
    from . import auto_pipeline as A,overlay_checkout as O,patch_config as C
    from .expanded_overlay import load_parent
    from .xbe import Xbe
    clean=s["overlay_parent"];overlay=copy.deepcopy(s["current"])
    parent,pm=A.current_manifest(folder,{**s,"current":clean})
    x=load_parent(path.parent,Xbe.load(str(parent)),meta["expanded_parent_sha256"])
    directory=Path(tempfile.mkdtemp(prefix="test-overlay-storage-",dir=folder));out=directory/"default.xbe"
    storage={"schema":"xbetune-lab-v1","stage":STAGE,"stage_title":"Diagnostic storage compatibility test","source_sha256":s["source_sha256"],"patched_sha256":x.sha256(),"target_resolution":pm["target_resolution"],"quality":"UNVERIFIED","output_filename":"default.xbe","patch_ids":[],"tests":[]}
    try:
        out.write_bytes(x.data)
        cfg,rel,data=O.configuration_for(parent.parent,clean,pm,storage)
        if cfg:(directory/cfg["name"]).write_bytes(data);C.verify(directory,cfg,[C.single_row(rel,storage)])
        A.atomic(Path(str(out)+".xbetune-lab.json"),storage)
        with A.source_game(s["source"],packer,converter) as (original,media):
            A.checked_source(s,original)
            if stopped():raise PatchError("Cancelled")
            c={"directory":directory.name,"key":"overlay-storage:"+x.sha256(),"sha256":x.sha256(),"title":storage["stage_title"],"author":"XBETune","disc":"","media_pending":bool(media),"media_note":"Empty diagnostic workspace only; no injected rendering."}
            if cfg:c.update(configuration=cfg,configuration_path=rel)
            s["qualification_overlay"]=overlay;s["current"]=c
            A.current_manifest(folder,s);A.save(folder,s)
            if media or s.get("incremental_output") is True and s["hardware"].get("environment")=="original_xbox":
                A.prepare_media(folder,s,media,out,storage,packer,progress,stopped)
    except Exception:
        # If committed, preserve the pending storage control for retry.
        saved=A.load(folder)
        if (saved.get("current") or {}).get("directory")!=directory.name:
            shutil.rmtree(directory,ignore_errors=True)
        raise

def verify_storage(folder,s,path,m):
    from . import auto_pipeline as A
    from .expanded_overlay import load_parent
    from .xbe import Xbe
    c=s["current"];overlay=s.get("qualification_overlay");clean=s.get("overlay_parent")
    if not s.get("qualification_return") or not overlay or not clean or m.get("stage")!=STAGE or c["key"]!="overlay-storage:"+m["patched_sha256"]:raise PatchError("Invalid diagnostic storage control")
    op,om=A.current_manifest(folder,{**s,"current":overlay})
    cp,cm=A.current_manifest(folder,{**s,"current":clean})
    x=load_parent(op.parent,Xbe.load(str(cp)),om.get("expanded_parent_sha256"))
    if x.sha256()!=m["patched_sha256"] or m.get("target_resolution")!=cm.get("target_resolution"):raise PatchError("Diagnostic storage differs from exact overlay parent")

def record_storage(folder,s,report_dir,m,outcome,obs):
    from . import auto_pipeline as A,reports as R
    r=R.manifest_report(m,obs,s["hardware"],{"title_id":s["title_id"]})
    c=s["current"]
    if c.get("configuration"):R.bind_configuration(r,c["configuration"],c["configuration_path"])
    r["report_id"]=R.sha256((s["id"]+":overlay-storage:"+m["patched_sha256"]).encode()).hexdigest()[:32]
    dest=Path(report_dir)/(r["report_id"]+".json")
    if dest.exists():
        old=json.loads(dest.read_text(encoding="utf-8"))
        if not R.valid(old) or any(old.get(k)!=r.get(k) for k in ("stage","source_sha256","patched_sha256","outcome","hardware","configuration_identity")):raise PatchError("Conflicting diagnostic storage result")
        r=old
    else:R.store(report_dir,r)
    if r["report_id"] not in s["reports"]:s["reports"].append(r["report_id"])
    s.setdefault("qualification_results",[]).append({"stage":STAGE,"sha256":m["patched_sha256"],"parent_sha256":s["qualification_return"]["sha256"],"outcome":outcome,"report_id":r["report_id"]})
    if outcome=="works":
        s["current"]=s.pop("qualification_overlay");A.save(folder,s)
    else:finish(folder,s,"Diagnostic storage failed. No overlay will be tested; keep the working clean patch.")
    return r
