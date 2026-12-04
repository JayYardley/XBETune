"""Isolated measured repeat of a previously tested guarded ordering patch.

Reconstruct the original failed HD parent and evidence; regenerate both
normal and measured recipes. No diagnostic outcome is a compatibility result.
"""
import copy,json,tempfile,shutil
from pathlib import Path
from . import allocation_reorder as O,auto_pipeline as A,reports as R,stage_probe
from .diagnostic_retest import Retest,bounded_json,recover_parent,FAILURES
from .failure_diagnosis import matched
from .runtime_graphics import checked_session
from .patch import Recipe,PatchError
from .xbe import Xbe
from .reservation_probe import MODE,sample_bytes,clean

STAGE="allocation-order-diagnostic"
def eligible(s):
    history=s.get("history",[])
    return (s.get("phase") in ("complete","blocked","exhausted") and s.get("current") is None
            and s.get("hardware_confirmed") is True and s.get("hardware",{}).get("environment")=="original_xbox"
            and A.confirmed_baseline(s) and len(history)>=3 and history[-1].get("stage") in (O.STAGE,O.RECOVERY_STAGE)
            and history[-1].get("outcome") in (*FAILURES,"works") and len(s.get("reports",[]))<20)

def linked_shifted_failure(s,records):
    """Only a local, same-outcome, complete single-invocation measurement
    may authorize the release-and-retry experiment. Public evidence never does.
    """
    if not eligible(s) or s["history"][-1].get("stage")!=O.STAGE or s["history"][-1].get("outcome") not in FAILURES or len(s["history"])-1>=A.MAX_TESTS:return None
    h=s["history"][-1];sid=s.get("id")
    if not isinstance(sid,str) or len(sid)!=32:return None
    rid=R.sha256((sid+":reservation:"+h["sha256"]).encode()).hexdigest()[:32]
    if rid not in s.get("reports",[]):return None
    by_id={v["report_id"]:v for v in records if R.valid(v) and v.get("issue") is None}
    report=by_id.get(rid);parent=by_id.get(h["report_id"])
    if matched(parent,h,s["source_sha256"],s["hardware"]) is None or not report:return None
    if (report.get("stage")!=STAGE or report.get("diagnostic_mode")!=MODE or report.get("source_sha256")!=s["source_sha256"] or report.get("baseline")!="yes"
        or report.get("diagnostic_parent_sha256")!=h["sha256"] or report.get("diagnostic_parent_plan_sha256")!=h["key"][5:] or report.get("diagnostic_parent_report_id")!=h["report_id"]
        or report["outcome"]!=h["outcome"] or report["patched_sha256"] in (h["sha256"],s["source_sha256"]) or report.get("plan_sha256")
        or R.hardware_key(report)!=R.hardware_key(parent)):return None
    v=clean(report.get("stage_probe"))
    if not v or "release_attempted" in v or not v["complete"] or v["entered"]!=1 or v["classification"]!="failure_shifted_to_earlier":return None
    return report

def can_recover(s,report_dir):
    try:return linked_shifted_failure(s,A.session_reports(s,report_dir)) is not None
    except (OSError,ValueError,TypeError,KeyError):return False

class OrderingRetest(Retest):
    def __init__(self,folder,s,packer="",converter="",report_dir=None):
        if not eligible(s):raise PatchError("Requires a previously tested guarded allocation-order experiment")
        self.folder=Path(folder).resolve();self.s=s;self.packer=packer;self.converter=converter
        h=s["history"][-1];directory=h.get("directory","")
        if Path(directory).name!=directory or not directory.startswith("test-"):raise PatchError("Invalid ordering test directory")
        path=self.folder/directory/"default.xbe"
        if path.is_symlink() or path.parent.is_symlink():raise PatchError("Ordering test may not be a symlink")
        self.parent=Xbe.load(str(path));m=bounded_json(str(path)+".xbetune-lab.json");j=bounded_json(str(path)+".xbetune-patch.json")
        records=A.session_reports(s,report_dir)
        r=next((v for v in records if v["report_id"]==h.get("report_id")),None)
        recovery=h["stage"]==O.RECOVERY_STAGE
        if (self.parent.sha256()!=h.get("sha256") or m.get("source_sha256")!=s["source_sha256"] or m.get("patched_sha256")!=h["sha256"]
            or m.get("stage")!=h["stage"] or m.get("plan_sha256")!=h["key"][5:] or m.get("target_resolution")!=[1280,720]
            or matched(r,h,s["source_sha256"],s["hardware"]) is None):raise PatchError("Ordering test or local report identity differs")
        self.parent_history={**h,"when":r.get("when","unknown")}
        self.parent_manifest=m
        previous=copy.deepcopy(s);previous["history"]=previous["history"][:-1];previous["phase"]="exhausted"
        if recovery:
            first=OrderingRetest(self.folder,previous,packer,converter,report_dir)
            first.verify_local()
            shifted=linked_shifted_failure(previous,records)
            if shifted is None or shifted["patched_sha256"]!=first.d["patched_sha256"] or R.clean_reservation_recovery(m.get("reservation_recovery_evidence"))!=recovery_evidence(previous,shifted):raise PatchError("Recovery evidence or measured ordering identity differs")
            old,res,sizes,stats,original_report=first.inputs
        else:old,res,sizes,stats,original_report=O.verified_input(self.folder,previous,packer,converter,report_dir)
        self.inputs=(old,res,sizes,stats,original_report)
        d=old.d;args={"ordinal":d["ordinal"],"ram":s["hardware"]["ram_mb"],"statistics":stats,"recover_starvation":recovery}
        normal=O.build(old.parent,res,d["call"],d["later"],sizes,**args)
        info={}
        measured=O.build(old.parent,res,d["call"],d["later"],sizes,observe=True,details=info,**args)
        self.spans=old.spans
        with A.source_game(s["source"],packer,converter) as (x,_):
            A.checked_source(s,x)
            recover_parent(x,self.parent,j,h["key"][5:])
            base=[Recipe("parent-"+str(i),"Reproduce failed graphics edit",va,x.read_va(va,len(raw)),raw,category="tested graphics parent") for i,(va,raw) in enumerate(self.spans)]
            if R.plan_hash(base+normal)!=h["key"][5:] or checked_session(x,base+normal).xbe.sha256()!=self.parent.sha256():raise PatchError("Guarded ordering test could not be reproduced")
            occupied=[(v.va,len(v.new)) for v in measured]+[(info["storage"],sample_bytes(recovery))]
            if any(a<b.va+len(b.new) and b.va<a+n for a,n in occupied for b in base):raise PatchError("Measured ordering overlaps parent edits")
            self.trial=checked_session(x,base+measured)
            if self.trial.xbe.sha256()!=checked_session(old.parent,measured).xbe.sha256():raise PatchError("Measured ordering reconstruction differs")
        self.root=self.folder/("reservation-"+self.parent.sha256()[:16]);self.out=self.root/"default.xbe";self.desc=Path(str(self.out)+".xbetune-probe.json")
        if self.root.is_symlink():raise PatchError("Invalid reservation diagnostic directory")
        self.mode=MODE;self.stage="Guarded reservation paths";self.name="Early success, fallback and subsequent null returns"
        self.d=stage_probe.descriptor(self.parent,self.trial.xbe,self.out,info["call"],info["cave"],info["storage"],MODE,pair_info=info)
        self.meta={"schema":"xbetune-lab-v1","stage":STAGE,"source_sha256":s["source_sha256"],"patched_sha256":self.trial.xbe.sha256(),
            "target_resolution":[1280,720],"patch_ids":[],"quality":"UNVERIFIED","diagnostic_parent_sha256":self.parent.sha256(),"diagnostic_mode":MODE,
            "allocation_order_evidence":m.get("allocation_order_evidence")}
        if recovery:self.meta["reservation_recovery_evidence"]=m["reservation_recovery_evidence"]
        if self.root.exists():self.verify_local()

def recovery_evidence(s,report):
    h=s["history"][-1]
    return {"ordering_sha256":h["sha256"],"ordering_plan_sha256":h["key"][5:],"ordering_report_id":h["report_id"],
            "measured_sha256":report["patched_sha256"],"measured_report_id":report["report_id"],"release_unpublished_on_starvation":True}

def promote_recovery(folder,s,packer="",converter="",report_dir=None,*,reviewed=False,progress=lambda t:None,stopped=lambda:False):
    if reviewed is not True:raise PatchError("Requires explicit review of release-and-retry experiment")
    shifted=linked_shifted_failure(s,A.session_reports(s,report_dir))
    if not shifted:raise PatchError("No matching complete shifted-failure measurement")
    folder=Path(folder).resolve()
    progress("Reproducing measured reservation failure…")
    retest=OrderingRetest(folder,s,packer,converter,report_dir)
    retest.verify_local()
    if shifted["patched_sha256"]!=retest.d["patched_sha256"]:raise PatchError("Measured ordering output differs")
    old,res,sizes,stats,_=retest.inputs;d=old.d
    if stopped():raise PatchError("Cancelled")
    progress("Preparing isolated release-and-retry test…")
    edits=O.build(old.parent,res,d["call"],d["later"],sizes,ordinal=d["ordinal"],ram=s["hardware"]["ram_mb"],statistics=stats,recover_starvation=True)
    with A.source_game(s["source"],packer,converter) as (x,media):
        A.checked_source(s,x)
        base=[Recipe("parent-"+str(i),"Reproduce failed graphics edit",va,x.read_va(va,len(raw)),raw,category="tested graphics parent") for i,(va,raw) in enumerate(old.spans)]
        if any(v.va<p.va+len(p.new) and p.va<v.va+len(v.new) for v in edits for p in base):raise PatchError("Recovery overlaps original HD edits")
        trial=checked_session(x,base+edits)
        if trial.xbe.sha256()!=checked_session(old.parent,edits).xbe.sha256():raise PatchError("Recovery reconstruction differs")
        sha=trial.xbe.sha256();plan=R.plan_hash(base+edits)
        if stopped() or any(v.get("sha256")==sha for v in s["history"]):raise PatchError("Cancelled or duplicate recovery experiment")
        meta={"schema":"xbetune-lab-v1","stage":O.RECOVERY_STAGE,"stage_title":"Experimental guarded reservation recovery","source_sha256":x.sha256(),"patched_sha256":sha,
              "plan_sha256":plan,"target_resolution":[1280,720],"output_filename":"default.xbe","ram_mb":s["hardware"]["ram_mb"],"av_cable":"component",
              "quality":"UNVERIFIED","patch_ids":[v.id for v in base+edits],"tests":[],
              "warnings":["If the smaller request fails after successful early reservation, release the unpublished reservation once and retry original order. Release return and retry do not guarantee recovery."],
              "allocation_order_evidence":retest.parent_manifest.get("allocation_order_evidence"),"reservation_recovery_evidence":recovery_evidence(s,shifted)}
        directory=Path(tempfile.mkdtemp(prefix="test-",dir=folder));out=directory/"default.xbe"
        try:
            with out.open("xb") as f:f.write(trial.xbe.data)
            for suffix,obj in ((".xbetune-patch.json",trial.journal()),(".xbetune-lab.json",meta)):
                with Path(str(out)+suffix).open("x",encoding="utf-8") as f:json.dump(obj,f,indent=2)
            if A.digest(out)!=sha or stopped():raise PatchError("Recovery export changed or cancelled")
        except Exception:
            shutil.rmtree(directory);raise
        s["current"]={"directory":directory.name,"key":"plan:"+plan,"sha256":sha,"title":meta["stage_title"],"author":"XBETune","disc":"","media_pending":bool(media),
            "media_note":"Use the same console, cold start and save. Check whether the previous freeze or black screen is gone, whether the earlier engine system now works, picture/audio, menus and HUD, gameplay and a level transition or cinematic. Stop at the first problem. Do not overwrite the original or the prior ordering test. A separate measured repeat is available after reporting."}
        s["phase"]="test";s["message"]="";A.save(folder,s)
        if media:A.prepare_media(folder,s,media,out,meta,packer,progress,stopped)
        return s,None
