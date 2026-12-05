"""Independent qualification of clean patch, exact workspace and each hook.

The active drawing candidate cannot be transferred or reported while pending.
Each control is reconstructed from the already verified final overlay, and
its XBE and INI are separately sealed. No drawing or allocation-hook edits
are present in a hook-only test. The final drawing test remains experimental.
"""
import copy, tempfile, shutil, json, struct
from pathlib import Path
from .patch import PatchError, Recipe

STAGE="diagnostic-overlay-storage-only"
HOOK_STAGE="diagnostic-overlay-hook-only"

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
    s.pop("qualification_ready",None)
    return True

def waiting(s):
    q=s.get("qualification_return") or {};c=s.get("current") or {}
    if s.get("phase")!="test" or not q:return False
    if c.get("sha256")==q.get("sha256") and not s.get("overlay_parent"):return True
    return str(c.get("key","")).startswith("overlay:") and s.get("qualification_ready")!=c.get("sha256")

def finish(folder,s,message):
    from . import auto_pipeline as A
    q=s.pop("qualification_return",None)
    if not q or q.get("phase") not in ("prepare","complete","exhausted","blocked"):raise PatchError("Missing clean result continuation")
    s.pop("qualification_overlay",None);s.pop("overlay_parent",None);s.pop("qualification_ready",None)
    s["current"]=None;s["phase"]=q["phase"];s["message"]=(q.get("message","")+"\n"+message).strip()
    s["last_qualification_note"]=message
    A.save(folder,s)

def clean_control(value):
    from .reports import hashval
    if not isinstance(value,dict) or not hashval(value.get("parent_sha256")) or not hashval(value.get("overlay_sha256")):return None
    k=value.get("kind");i=value.get("index")
    if k not in ("storage","hook") or type(i)!=int or (i!=0 if k=="storage" else not 1<=i<=16):return None
    return {key:value[key] for key in ("parent_sha256","overlay_sha256","kind","index")}

def controls(folder,s,path,meta):
    from . import auto_pipeline as A,compact_overlay as C
    from .expanded_overlay import load_parent
    from .xbe import Xbe
    from .runtime_graphics import checked_session
    clean=s["overlay_parent"]
    cp,cm=A.current_manifest(folder,{**s,"current":clean})
    base=Xbe.load(str(cp));info=meta["testing_overlay"]
    if meta.get("expanded_parent_sha256"):base=load_parent(path.parent,base,meta["expanded_parent_sha256"])
    def identity(kind,index):
        return {"parent_sha256":clean["sha256"],"overlay_sha256":meta["patched_sha256"],"kind":kind,"index":index}
    if meta.get("expanded_parent_sha256"):yield identity("storage",0),base
    # All candidate bytes were validated by current_manifest/overlay replay.
    # The command word is guest-visible mode None, not a timing or graphics claim.
    if info.get("mode")!="advanced" or "startup_mode" not in info:raise PatchError("No independently controllable presentation hook")
    dp=Path(str(path)+".xbetune-overlay.json")
    if dp.stat().st_size>131072:raise PatchError("Oversized overlay descriptor")
    rows=json.loads(dp.read_text(encoding="utf-8"))
    if len(rows)<3:raise PatchError("Missing overlay hooks")
    state,code=rows[:2]
    raw=bytearray.fromhex(state["new"])
    off=C.live_offset(16,16,2,"advanced",info.get("heartbeat") is True)
    if off+12!=len(raw) or raw[off:]!=struct.pack("<III",0xffffffff,0xffffffff,0):raise PatchError("Live command identity differs")
    raw[off:off+4]=bytes(4)
    def recipe(row,new=None):
        return Recipe(row["id"],"Independent diagnostic control",row["va"],bytes.fromhex(row["expected"]),bytes.fromhex(row["new"]) if new is None else new,category="diagnostics")
    hooks=[row for row in rows[2:] if row["id"].endswith("-hook") and not row["id"].endswith("-alloc-hook")]
    if len(hooks)!=info.get("presentation_hook_count",1):raise PatchError("Presentation hook count differs")
    for i,row in enumerate(hooks,1):
        trial=checked_session(base,[recipe(state,bytes(raw)),recipe(code),recipe(row)])
        yield identity("hook",i),trial.xbe

def prepare(folder,s,packer="",converter="",report_dir=None,*,helper=None,progress=lambda t:None,stopped=lambda:False):
    from . import auto_pipeline as A,overlay_status as S
    if not waiting(s):raise PatchError("Qualify the clean patch before preparing diagnostics")
    q=s["qualification_return"]
    if not any(h.get("sha256")==q["sha256"] and h.get("report_id")==q["report_id"] and h.get("outcome")=="works" for h in s["history"]):
        raise PatchError("Missing exact successful clean result")
    if not s.get("overlay_parent"):
        s,_=S.attempt(folder,s,packer,converter,s.get("overlay_preference","none"),s.get("overlay_heartbeat") is True,reviewed=True,helper=helper,progress=progress,stopped=stopped)
        if not s.get("overlay_parent"):
            if stopped():return s,None
            status=(s.get("current") or {}).get("overlay_status",{})
            detail=status.get("detail") or status.get("reason","unavailable")
            note="Optional drawing diagnostics unavailable: "+detail+"."
            if status.get("native_diagnostic"):note+=" Independent native tests saved in "+status["native_diagnostic"]["directory"]+"."
            finish(folder,s,note);return s,None
    if stopped():return s,None
    path,meta=A.current_manifest(folder,s)
    try:
        for control,x in controls(folder,s,path,meta):
            if stopped():return s,None
            # Only a result from this session and exact executable identity
            # can qualify a control; local prior failures can avoid a repeat.
            matches=[v for v in s.get("qualification_results",[]) if v.get("diagnostic_control")==control and v.get("sha256")==x.sha256()]
            if matches and matches[-1].get("outcome")=="works":continue
            if matches:finish(folder,s,"Diagnostic control failed. The clean patch remains available.");return s,None
            prepare_control(folder,s,control,x,packer,converter,progress,stopped,report_dir)
            return s,None
    except PatchError as exc:
        if stopped():return s,None
        # Do not turn a failed export into a successful gameplay result.
        saved=A.load(folder)
        if not waiting(saved):raise
        s.clear();s.update(saved);finish(folder,s,"Optional diagnostics could not be independently qualified: "+str(exc)[:200]);return s,None
    s["qualification_ready"]=meta["patched_sha256"];A.save(folder,s)
    return s,None

def prepare_control(folder,s,control,x,packer,converter,progress,stopped,report_dir=None):
    from . import auto_pipeline as A,overlay_checkout as O,patch_config as C,reports as R
    clean=s["overlay_parent"];overlay=copy.deepcopy(s["current"])
    parent,pm=A.current_manifest(folder,{**s,"current":clean})
    storage=control["kind"]=="storage";stage=STAGE if storage else HOOK_STAGE
    directory=Path(tempfile.mkdtemp(prefix="test-overlay-storage-" if storage else "test-overlay-hook-",dir=folder));out=directory/"default.xbe"
    m={"schema":"xbetune-lab-v1","stage":stage,"stage_title":"Diagnostic storage compatibility test" if storage else "Diagnostic presentation hook "+str(control["index"]),"source_sha256":s["source_sha256"],"patched_sha256":x.sha256(),"target_resolution":pm["target_resolution"],"quality":"UNVERIFIED","output_filename":"default.xbe","patch_ids":[],"tests":[],"diagnostic_control":control,"patch_groups":[{"category":"diagnostics"}]}
    try:
        out.write_bytes(x.data)
        cfg,rel,data=O.configuration_for(parent.parent,clean,pm,m)
        if cfg:(directory/cfg["name"]).write_bytes(data);C.verify(directory,cfg,[C.single_row(rel,m)])
        # Local failure knowledge is exact-source, exact-output, same hardware
        # and same INI bytes only. Manual/unverified delivery never blocks.
        if report_dir is not None:
            prior=[r for r in R.read_reports(report_dir) if r.get("source_sha256")==s["source_sha256"] and r.get("patched_sha256")==x.sha256() and r.get("diagnostic_control")==control and r.get("hardware")==s["hardware"] and (r.get("configuration_identity") or {}).get("ini_sha256")==((cfg or {}).get("sha256")) and r.get("test_delivery") in ("ftp_readback","disc_prepared")]
            # Report IDs are random, not time ordered. Do not reuse a confirmed
            # conflicting launch as evidence against this candidate.
            prior=sorted((r for r in prior if r.get("launch_identity") not in ("different_path","different_disk_bytes")),key=lambda r:r.get("utc",""))
            if prior and prior[-1].get("outcome") in ("black_screen","freeze","crash"):
                shutil.rmtree(directory);finish(folder,s,"An exact local diagnostic control previously failed; kept the clean patch.");return
        A.atomic(Path(str(out)+".xbetune-lab.json"),m)
        with A.source_game(s["source"],packer,converter) as (original,media):
            A.checked_source(s,original)
            if stopped():raise PatchError("Cancelled")
            c={"directory":directory.name,"key":("overlay-storage:" if storage else "overlay-hook:")+x.sha256(),"sha256":x.sha256(),"title":m["stage_title"],"author":"XBETune","disc":"","media_pending":bool(media),"media_note":"Empty diagnostic workspace only; no injected rendering." if storage else "One selected presentation hook; drawing disabled, no allocator hook."}
            if cfg:c.update(configuration=cfg,configuration_path=rel)
            s["qualification_overlay"]=overlay;s["current"]=c
            A.current_manifest(folder,s);A.save(folder,s)
            if media or s.get("incremental_output") is True and s["hardware"].get("environment")=="original_xbox":
                A.prepare_media(folder,s,media,out,m,packer,progress,stopped)
    except Exception:
        saved=A.load(folder)
        if (saved.get("current") or {}).get("directory")!=directory.name:shutil.rmtree(directory,ignore_errors=True)
        raise

def verify_control(folder,s,path,m):
    from . import auto_pipeline as A
    c=s["current"];overlay=s.get("qualification_overlay");clean=s.get("overlay_parent")
    if not s.get("qualification_return") or not overlay or not clean:raise PatchError("Invalid diagnostic control")
    op,om=A.current_manifest(folder,{**s,"current":overlay})
    # Revision 107 storage-only controls predate explicit control identities.
    control=clean_control(m.get("diagnostic_control"))
    if not control and m.get("stage")==STAGE and not m.get("diagnostic_control"):
        control={"parent_sha256":clean["sha256"],"overlay_sha256":overlay["sha256"],"kind":"storage","index":0}
    if not control:raise PatchError("Invalid diagnostic control identity")
    kind=control["kind"];stage=STAGE if kind=="storage" else HOOK_STAGE
    key=("overlay-storage:" if kind=="storage" else "overlay-hook:")+m["patched_sha256"]
    if c["key"]!=key or m.get("stage")!=stage or m.get("target_resolution")!=om.get("target_resolution"):raise PatchError("Invalid diagnostic control stage")
    for identity,x in controls(folder,s,op,om):
        if identity==control:
            if x.sha256()!=m["patched_sha256"]:raise PatchError("Diagnostic control bytes differ")
            return control
    raise PatchError("No corresponding diagnostic control")

def record_control(folder,s,report_dir,m,outcome,obs):
    from . import auto_pipeline as A,reports as R
    c=s["current"];path=Path(folder)/c["directory"]/"default.xbe"
    control=verify_control(folder,s,path,m)
    r=R.manifest_report({**m,"diagnostic_control":control},obs,s["hardware"],{"title_id":s["title_id"]})
    if c.get("configuration"):R.bind_configuration(r,c["configuration"],c["configuration_path"])
    r["report_id"]=R.sha256((s["id"]+":"+m["stage"]+":"+m["patched_sha256"]).encode()).hexdigest()[:32]
    dest=Path(report_dir)/(r["report_id"]+".json")
    if dest.exists():
        if dest.stat().st_size>65536:raise PatchError("Oversized diagnostic control report")
        old=json.loads(dest.read_text(encoding="utf-8"))
        if not R.valid(old) or any(old.get(k)!=r.get(k) for k in ("stage","source_sha256","patched_sha256","outcome","hardware","configuration_identity","diagnostic_control")):raise PatchError("Conflicting diagnostic control result")
        r=old
    else:R.store(report_dir,r)
    if r["report_id"] not in s["reports"]:s["reports"].append(r["report_id"])
    s.setdefault("qualification_results",[]).append({"stage":m["stage"],"sha256":m["patched_sha256"],"diagnostic_control":control,"outcome":outcome,"report_id":r["report_id"]})
    if outcome=="works":
        s["current"]=s.pop("qualification_overlay");s.pop("qualification_ready",None);A.save(folder,s)
    else:finish(folder,s,"Diagnostic "+control["kind"]+" failed. No drawing test will be offered; keep the working clean patch.")
    return r
