"""One bounded diagnostic-led presentation-cost experiment per game session.

Reconstruct the exact original-relative generated plan and its output
before adding a separately validated single backbuffer/MSAA reduction.
Never modify imported author patches, inferred heaps or depth formats.
"""
import json
from pathlib import Path
from . import auto_pipeline as A,reports as R,test_lab as lab
from . import multi_refinement as F
from .patch import PatchError,PatchSession
from .xbe import Xbe

def request(s,manifest,leads,outcome,current):
    from .memory_recovery import FAILURES
    if s.get("multi_recovery") or s.get("multi_recovery_history") or outcome not in FAILURES:return None
    changed=[r for r in manifest["members"] if r["status"]=="patched"]
    if len(changed)!=1:return None
    row=changed[0];tid=row.get("target_id");lead=leads.get(tid)
    if not tid or F.rank(lead)!=2 or lead.get("clean_sha256")!=row["patched_sha256"]:return None
    if row.get("author")!="XBETune":return None
    return {"parent":dict(current),"target_id":tid,"clean_sha256":row["patched_sha256"],
            "diagnostic_index_sha256":lead["diagnostic_index_sha256"],"run_id":lead["run_id"],
            "outcome":outcome,"status":"queued"}

def reconstruct(x,res,candidates,meta,expected):
    from .runtime_graphics import digest_recipes
    plan=meta.get("plan_sha256")
    if not R.hashval(plan) or meta.get("author","XBETune")!="XBETune" or meta.get("source_sha256")!=x.sha256():
        raise PatchError("Parent is not an exact generated plan")
    for c in candidates:
        if c.kind!="generated" or R.plan_hash(c.value.recipes)!=plan:continue
        exp=c.value
        if lab.preflight(x,res,exp)[0]:continue
        trial=PatchSession(Xbe(bytes(x.data)),res)
        trial.apply(list(exp.recipes),allow_warnings=True)
        trial.apply(digest_recipes(x,trial.xbe))
        if trial.xbe.sha256()==expected:return exp
    raise PatchError("Exact generated parent could not be reconstructed")

def select_variant(x,res,parent):
    from .memory_recovery import variants
    # Preserve resolution, format, depth/stencil features and every parent
    # edit. Only one newly recognized setting changes in this experiment.
    eligible=[]
    for strength,exp in variants(x,res,parent):
        if strength!=1 or exp.target!=parent.target or exp.recipes[:len(parent.recipes)]!=parent.recipes:continue
        if len(exp.recipes)!=len(parent.recipes)+1:continue
        saving=(exp.estimated_color_savings_bytes or 0)+(exp.estimated_depth_savings_bytes or 0)
        if saving<=0 or lab.preflight(x,res,exp)[0]:continue
        eligible.append((saving,R.plan_hash(exp.recipes),exp))
    if not eligible:raise PatchError("No independently validated presentation-cost reduction found")
    # Smallest known nominal saving first, limiting the scope of the test.
    return min(eligible,key=lambda v:(v[0],v[1]))[2]

def build(folder,s,previous,prior,src,out,kb_path,evidence,progress,stopped):
    from . import multi_game as M,executable_state as E
    from .analysis import Analyzer
    from .kb import KnowledgeBase
    q=s["multi_recovery"];parent=q["parent"];directory=Path(folder)/parent["directory"]
    if prior["target_id"]!=q["target_id"] or prior["patched_sha256"]!=q["clean_sha256"] or prior.get("author")!="XBETune":
        raise PatchError("Recovery parent identity differs")
    # Revalidate the original diagnostic evidence rather than trusting the
    # queued hint. A changed/missing observation disables optional recovery.
    leads,_=F.collect(folder,{**s,"current":parent},previous)
    lead=leads.get(q["target_id"])
    if F.rank(lead)!=2 or any(lead.get(k)!=q[k] for k in ("diagnostic_index_sha256","run_id","clean_sha256")):
        raise PatchError("Matching local diagnostic evidence unavailable")
    observation=directory/"observation.json"
    if observation.is_symlink() or not observation.is_file() or observation.stat().st_size>4*1024*1024:
        raise PatchError("Missing original isolated test outcome")
    obs=json.loads(observation.read_text(encoding="utf-8"))
    if obs.get("outcome")!=q["outcome"] or obs.get("bundle")!=previous or obs.get("hardware")!=s["hardware"]:
        raise PatchError("Isolated test outcome differs")
    stored=M.safe(directory/"patches",prior["patch"])
    mp=Path(str(stored)+".xbetune-lab.json")
    if mp.is_symlink() or not mp.is_file() or mp.stat().st_size>2*1024*1024:raise PatchError("Missing generated parent manifest")
    meta=json.loads(mp.read_text(encoding="utf-8"))
    if A.digest(stored)!=prior["patched_sha256"] or meta.get("patched_sha256")!=prior["patched_sha256"] or M.C.binding(prior["path"],meta)!=prior["configuration"]:
        raise PatchError("Parent executable or configuration differs")
    x=Xbe.load(str(src));kb=KnowledgeBase(kb_path)
    try:res=Analyzer(x,kb,False,lambda stage,fraction:progress("Reconstructing exact graphics plan…"),cancel=stopped).run()
    finally:kb.close()
    if stopped():raise A.PipelineError("Cancelled")
    local={**s,"source_sha256":x.sha256(),"history":[],"reports":[]}
    candidates,_,config=A.generated_candidates(x,res,local,evidence)
    exp=reconstruct(x,res,candidates,meta,prior["patched_sha256"])
    reduced=select_variant(x,res,exp)
    if stopped():raise A.PipelineError("Cancelled")
    result=lab.save_experiment(x,res,reduced,out,ram_mb=config["ram"],active_mode="auto",cable=config["cable"])
    # save_experiment returns the manifest; independently read back the file.
    result=json.loads(Path(str(out)+".xbetune-lab.json").read_text(encoding="utf-8"))
    if (result["source_sha256"]!=x.sha256() or result["patched_sha256"]!=A.digest(out)
        or result["patched_sha256"] in (x.sha256(),prior["patched_sha256"])):
        raise PatchError("Recovery output identity differs")
    return result,{"parent_bundle_sha256":parent["sha256"],"parent_xbe_sha256":prior["patched_sha256"],
                   "diagnostic_index_sha256":q["diagnostic_index_sha256"],"run_id":q["run_id"],
                   "nominal_color_savings_bytes":reduced.estimated_color_savings_bytes,
                   "nominal_depth_savings_bytes":reduced.estimated_depth_savings_bytes,
                   "individual_compatibility":"unverified","physical_gpu_attribution_verified":False}
