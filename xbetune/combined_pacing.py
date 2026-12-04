"""One isolated pacing extension of an already-tested generated HD parent.

All prior graphics edits must reproduce byte-for-byte from original media.
A matched local diagnostic comparison only permits another uninstrumented
test, never a compatibility claim or an automatic timing rewrite.
"""
import json,shutil,tempfile,math
from pathlib import Path
from . import auto_pipeline as A,reports as R,frame_experiment as F
from .diagnostic_retest import bounded_json,recover_parent
from .failure_diagnosis import matched
from .analysis import Analyzer
from .patch import Recipe,PatchError
from .runtime_graphics import checked_session
from .xbe import Xbe

STAGE="combined-pacing-720p"

def history_parent(s):
    return next((h for h in reversed(s.get("history",[])) if h.get("outcome")=="works" and str(h.get("key","")).startswith("plan:") and h.get("stage")!=STAGE),None)

def eligible(s):
    h=s.get("hardware",{});history=s.get("history",[])
    return (s.get("phase") in ("complete","exhausted") and s.get("current") is None
            and s.get("hardware_confirmed") is True and A.profile_ready(h)
            and h.get("environment")=="original_xbox" and h.get("ram_mb") in (64,128)
            and h.get("cable")=="component" and all(v not in (None,"unknown") for v in R.hardware_key({"hardware":h}))
            and any(v.get("key")=="baseline" and v.get("outcome")=="works" for v in history)
            and len([v for v in history if v.get("key")!="baseline"])<A.MAX_TESTS
            and len(s.get("reports",[]))<20 and history_parent(s) is not None
            and not any(v.get("stage")==STAGE for v in history))

def parent_info(folder,s,report_dir,x):
    if not eligible(s):raise PatchError("Requires a completed or exhausted session with a working generated HD test, confirmed physical hardware, and a remaining test slot")
    A.checked_source(s,x)
    h=history_parent(s);directory=h.get("directory","")
    if Path(directory).name!=directory or not directory.startswith("test-"):raise PatchError("Invalid parent directory")
    root=Path(folder).resolve();base=root/directory
    if base.is_symlink() or not base.is_dir():raise PatchError("Parent directory changed")
    path=base/"default.xbe"
    if path.is_symlink():raise PatchError("Parent executable must not be a link")
    parent=Xbe.load(str(path));m=bounded_json(str(path)+".xbetune-lab.json");j=bounded_json(str(path)+".xbetune-patch.json")
    if (m.get("schema")!="xbetune-lab-v1" or m.get("source_sha256")!=s["source_sha256"]
        or m.get("patched_sha256")!=h.get("sha256") or parent.sha256()!=h.get("sha256")
        or m.get("plan_sha256")!=h["key"][5:] or m.get("stage")!=h.get("stage")
        or m.get("target_resolution")!=[1280,720] or m.get("author","XBETune")!="XBETune"):
        raise PatchError("Working parent is not an exact generated 720p-target experiment")
    records=A.session_reports(s,report_dir)
    r=next((r for r in records if r.get("report_id")==h.get("report_id")),None)
    if r is None or r.get("issue") is not None or r.get("target")!=[1280,720] or r.get("stage")!=h.get("stage") or matched(r,h,s["source_sha256"],s["hardware"]) is None:
        raise PatchError("Missing exact local working-parent report")
    spans=recover_parent(x,parent,j,h["key"][5:])
    recs=tuple(Recipe("parent-"+str(i),"Reproduce tested graphics edit",va,x.read_va(va,len(raw)),raw,category="tested graphics parent") for i,(va,raw) in enumerate(spans))
    return parent,h,m,recs

def open_parent(folder,s,packer="",converter="",report_dir=None,*,progress=lambda t:None,stopped=lambda:False):
    progress("Verifying the last working graphics test…")
    with A.source_game(s["source"],packer,converter) as (x,_):
        parent,h,_,_=parent_info(folder,s,report_dir,x)
    if stopped():raise PatchError("Cancelled")
    progress("Analysing the working HD executable for frame pacing…")
    res=Analyzer(parent,learn=False,cancel=stopped).run()
    # Require the supported isolated edit before presenting this option.
    F.interval_recipe(parent,res)
    return parent,res

def promote(folder,s,packer="",converter="",report_dir=None,pair=None,comparison=None,*,progress=lambda t:None,stopped=lambda:False):
    """Queue one ordinary test after a fresh exact comparison. Never use
    the instrumented binaries as the source of the final output."""
    if not isinstance(pair,F.Pair) or not isinstance(comparison,dict) or not pair.simulation:
        raise PatchError("Combined test requires the matched dual-counter comparison")
    if comparison.get("status")!="review_uninstrumented_test":raise PatchError("Pacing comparison is not eligible for review")
    folder=Path(folder).resolve()
    with A.source_game(s["source"],packer,converter) as (x,media):
        parent,h,m,recs=parent_info(folder,s,report_dir,x)
        if pair.x.sha256()!=parent.sha256():raise PatchError("Pacing experiment used a different graphics parent")
        review=F.compare(pair,comparison.get("baseline"),comparison.get("modified"),same_scene=True,
                         game_speed=comparison.get("game_speed"),audio=comparison.get("audio"),physics=comparison.get("physics"))
        if review!=comparison or review["simulation_rate"]!="within_tolerance" or review["status"]!="review_uninstrumented_test":
            raise PatchError("Comparison did not establish the required review conditions")
        if A.digest(pair.root/"interval-one.xbe")!=pair.normal.xbe.sha256():raise PatchError("Reviewed uninstrumented candidate changed")
        for role,(path,expected) in pair.descriptors.items():
            from .stage_probe import validate_descriptor
            if validate_descriptor(path)[0]!=expected:raise PatchError("Reviewed diagnostic descriptor changed")
            if validate_descriptor(pair.sim_descriptors[role][0])[0]!=pair.sim_descriptors[role][1]:raise PatchError("Reviewed simulation descriptor changed")
        progress("Revalidating the isolated interval edit…")
        res=Analyzer(parent,learn=False,cancel=stopped).run()
        interval=F.interval_recipe(parent,res)
        if (interval.va,interval.expected,interval.new)!=(pair.interval.va,pair.interval.expected,pair.interval.new):raise PatchError("Interval recognition changed")
        if any(interval.va<v.va+len(v.new) and v.va<interval.va+4 for v in recs):raise PatchError("Timing edit overlaps tested graphics changes")
        all_recipes=(*recs,interval)
        trial=checked_session(x,list(all_recipes))
        sha=trial.xbe.sha256();key="plan:"+R.plan_hash(all_recipes)
        if sha!=pair.normal.xbe.sha256() or any(v.get("key")==key or v.get("sha256")==sha for v in s["history"]):
            raise PatchError("Combined candidate differs from review or duplicates an earlier test")
        if stopped():raise PatchError("Cancelled")
        meta={"schema":"xbetune-lab-v1","source_sha256":x.sha256(),"patched_sha256":sha,"plan_sha256":key[5:],
              "stage":STAGE,"stage_title":"Experimental HD and frame pacing","target_resolution":[1280,720],
              "output_filename":"default.xbe","ram_mb":s["hardware"]["ram_mb"],"av_cable":"component",
              "patch_ids":[v.id for v in all_recipes],"patch_groups":[{"id":v.id,"category":v.category} for v in all_recipes],
              "quality":"UNVERIFIED","warnings":["Reported working HD parent; resolution not independently verified. Selected call rates are not displayed FPS."],"tests":[],
              "combined_pacing_evidence":{"parent_sha256":parent.sha256(),"parent_plan_sha256":h["key"][5:],"parent_report_id":h["report_id"],
                 "baseline_diagnostic_sha256":review["baseline"]["patched_sha256"],"modified_diagnostic_sha256":review["modified"]["patched_sha256"],
                 "simulation_rate":"within_tolerance","game_speed":"same","audio":"same","physics":"same"}}
        directory=Path(tempfile.mkdtemp(prefix="test-",dir=folder));out=directory/"default.xbe"
        try:
            with out.open("xb") as f:f.write(trial.xbe.data)
            for suffix,data in ((".xbetune-patch.json",trial.journal()),(".xbetune-lab.json",meta),(".xbetune-pacing-comparison.json",review)):
                with Path(str(out)+suffix).open("x",encoding="utf-8") as f:json.dump(data,f,indent=2)
            if A.digest(out)!=sha or stopped():raise PatchError("Combined export changed or cancelled")
        except Exception:
            shutil.rmtree(directory);raise
        s["current"]={"directory":directory.name,"key":key,"sha256":sha,"title":meta["stage_title"],"author":"XBETune","disc":"",
                      "media_pending":bool(media),"media_note":"Uninstrumented combined test. Use an isolated game copy; check picture, game speed, audio and physics."}
        s["phase"]="test";s["message"]="";A.save(folder,s)
        if media:A.prepare_media(folder,s,media,out,meta,packer,progress,stopped)
        return s,None
