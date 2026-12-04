"""Isolated measured repeat of a previously tested guarded ordering patch.

Reconstruct the original failed HD parent and evidence; regenerate both
normal and measured recipes. No diagnostic outcome is a compatibility result.
"""
import copy
from pathlib import Path
from . import allocation_reorder as O,auto_pipeline as A,reports as R,stage_probe
from .diagnostic_retest import Retest,bounded_json,recover_parent,FAILURES
from .failure_diagnosis import matched
from .runtime_graphics import checked_session
from .patch import Recipe,PatchError
from .xbe import Xbe
from .reservation_probe import MODE,SAMPLE_BYTES

STAGE="allocation-order-diagnostic"
def eligible(s):
    history=s.get("history",[])
    return (s.get("phase") in ("complete","blocked","exhausted") and s.get("current") is None
            and s.get("hardware_confirmed") is True and s.get("hardware",{}).get("environment")=="original_xbox"
            and A.confirmed_baseline(s) and len(history)>=3 and history[-1].get("stage")==O.STAGE
            and history[-1].get("outcome") in (*FAILURES,"works") and len(s.get("reports",[]))<20)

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
        if (self.parent.sha256()!=h.get("sha256") or m.get("source_sha256")!=s["source_sha256"] or m.get("patched_sha256")!=h["sha256"]
            or m.get("stage")!=O.STAGE or m.get("plan_sha256")!=h["key"][5:] or m.get("target_resolution")!=[1280,720]
            or matched(r,h,s["source_sha256"],s["hardware"]) is None):raise PatchError("Ordering test or local report identity differs")
        self.parent_history={**h,"when":r.get("when","unknown")}
        self.parent_manifest=m
        previous=copy.deepcopy(s);previous["history"]=previous["history"][:-1];previous["phase"]="exhausted"
        old,res,sizes,stats,original_report=O.verified_input(self.folder,previous,packer,converter,report_dir)
        d=old.d;args={"ordinal":d["ordinal"],"ram":s["hardware"]["ram_mb"],"statistics":stats}
        normal=O.build(old.parent,res,d["call"],d["later"],sizes,**args)
        info={}
        measured=O.build(old.parent,res,d["call"],d["later"],sizes,observe=True,details=info,**args)
        self.spans=old.spans
        with A.source_game(s["source"],packer,converter) as (x,_):
            A.checked_source(s,x)
            recover_parent(x,self.parent,j,h["key"][5:])
            base=[Recipe("parent-"+str(i),"Reproduce failed graphics edit",va,x.read_va(va,len(raw)),raw,category="tested graphics parent") for i,(va,raw) in enumerate(self.spans)]
            if R.plan_hash(base+normal)!=h["key"][5:] or checked_session(x,base+normal).xbe.sha256()!=self.parent.sha256():raise PatchError("Guarded ordering test could not be reproduced")
            occupied=[(v.va,len(v.new)) for v in measured]+[(info["storage"],SAMPLE_BYTES)]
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
        if self.root.exists():self.verify_local()
