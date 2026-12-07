"""Matched, isolated native FMV experiment with identical headless probes.

Only the existing original-relative atomic FMV experiment is accepted.
Allocate once; instrument once; derive candidate from the exact baseline.
No automatic deployment, no HD edits, no imported qualification authority.
"""
import argparse
import json
import hashlib
import tempfile
import shutil
from pathlib import Path
from itertools import product
from .patch import PatchError
from .runtime_graphics import checked_session
from . import fmv_format_trial as F,native_live as L,native_memory_capture as N
from . import reports as R

SCHEMA="xbetune-fmv-native-pair-v1"
RESULT="xbetune-fmv-native-comparison-v1"
BASE="native-selftest-fmv-baseline.xbe"
TRIAL="native-selftest-fmv-candidate.xbe"
MANIFEST="fmv-pair.json"
TOLERANCE=128*1024

def recipes(x,res,plan):
    rows=F.candidates(x,res)
    if len(rows)!=1 or R.plan_hash(rows[0].recipes)!=plan or F.preflight(x,res,rows[0]):
        raise PatchError("FMV pair differs from freshly reconstructed atomic experiment")
    return rows[0].recipes

def apply_variant(original,res,instrumented,plan,variant,code,hooks,cave,state):
    """Rebuild variant using the same original recipe pair, never JSON edits."""
    edits=recipes(original,res,plan)
    if variant not in ("baseline","candidate"):raise PatchError("Unknown FMV pair variant")
    protected=[(cave,len(code)),(state,L.METRICS_BYTES)]+[(v,len(b)) for v,b in hooks]
    for r in edits:
        if any(r.va<v+n and v<r.va+len(r.new) for v,n in protected):
            raise PatchError("FMV format edits overlap memory instrumentation")
        if instrumented.read_va(r.va,len(r.expected))!=r.expected:
            raise PatchError("FMV format original bytes differ in diagnostic")
    trial=checked_session(instrumented,edits) if variant=="candidate" else None
    image=trial.xbe if trial else instrumented
    signatures=[(r.va,r.new if trial else r.expected) for r in edits]
    if image.read_va(cave,len(code))!=code or any(image.read_va(v,len(b))!=b for v,b in hooks):
        raise PatchError("Matched memory instrumentation changed")
    return image,signatures

def prepare(x,res,exp,out,*,helper=None,runner=None,stopped=lambda:False):
    """Called after original-mode eligibility and preflight by the scheduler."""
    from .diagnostic_workspace import allocate,rebase_analysis
    from .workspace_reuse import reservation
    from .overlay_hooks import presentation_group
    from .native_overlay import SCHEMA as NS,STATE_BYTES,prepare_capture
    out=Path(out)
    if out.exists() or res.xbe.sha256()!=x.sha256() or stopped():
        raise PatchError("Choose new isolated matched-pair directory")
    plan=R.plan_hash(exp.recipes);edits=recipes(x,res,plan)
    if F.preflight(x,res,exp) or tuple(exp.touched)!=(F.TOUCH,):
        raise PatchError("Requires independent FMV experiment")
    plain=checked_session(x,edits).xbe
    group=presentation_group(x,res,multiple=True)
    calls=[v[0] for v in group]
    if not calls:raise PatchError("No verified original presentation hook")
    out.mkdir()
    try:
        # Temporary source is private and removed after the workspace is made.
        with tempfile.TemporaryDirectory(prefix="xbt-fmv-pair-") as temp:
            src=Path(temp)/"original.xbe";src.write_bytes(x.data)
            parent,_,journal=allocate(src,x,[("memory-code","code",4096),
                ("memory-state","data",4096)],helper,runner=runner,stopped=stopped)
        r=rebase_analysis(res,x,parent)
        pair=reservation(parent);cave,state=(v.vaddr for v in pair)
        extended=False;resolve=False
        try:
            effective,_=L.telemetry_imports(parent,r)
            extended=effective.kernel_imports!=parent.kernel_imports
        except PatchError:
            effective=parent;resolve=L.slots(parent)[1] is not None
        if not resolve and not all(v is not None for v in L.slots(effective)[1:]):
            raise PatchError("No supported physical memory statistics path")
        base,code,hooks=L.session(parent,cave,state,calls,metrics_only=True,analysis=r,
                                 add_imports=extended,runtime_resolve=resolve)
        (out/"storage-only.xbe").write_bytes(parent.data)
        (out/"storage-only.xbe.xbetune-patch.json").write_text(json.dumps(journal,indent=2),encoding="utf-8")
        names={}
        for variant,name in (("baseline",BASE),("candidate",TRIAL)):
            if stopped():raise PatchError("Cancelled")
            image,_=apply_variant(x,res,base.xbe,plan,variant,code,hooks,cave,state)
            path=out/name;path.write_bytes(image.data)
            meta={"schema":NS,"source_sha256":parent.sha256(),"patched_sha256":image.sha256(),
                "file":name,"call_va":calls[0],"code_va":cave,"state_va":state,"state_bytes":STATE_BYTES,
                "code_bytes":len(code),"kind":"memory_timing_observation","visible_overlay":False,
                "present_calls":calls,"metrics_state_bytes":L.METRICS_BYTES,"added_imports":extended,
                "runtime_resolve":resolve,"fmv_pair_variant":variant,"fmv_pair_plan_sha256":plan}
            dp=out/(name+".xbetune-native.json");dp.write_text(json.dumps(meta,indent=2),encoding="utf-8")
            stream=prepare_capture(dp,stopped=stopped,memory_stream=True)
            if stream.source!=x.sha256() or stream.candidate!=image.sha256():
                raise PatchError("Matched memory descriptor readback differs")
            names[variant]=image.sha256()
        if names["baseline"]==names["candidate"]:raise PatchError("Matched variants identical")
        manifest={"schema":SCHEMA,"source_sha256":x.sha256(),"plain_candidate_sha256":plain.sha256(),
            "plan_sha256":plan,"baseline_sha256":names["baseline"],"candidate_sha256":names["candidate"],
            "instrumentation_sha256":hashlib.sha256(code).hexdigest(),"workspace_bytes":sum(v.raw_size for v in pair)}
        (out/MANIFEST).write_text(json.dumps(manifest,indent=2),encoding="utf-8")
        return manifest
    except Exception:
        shutil.rmtree(out,ignore_errors=True);raise

def _read_manifest(path):
    p=Path(path)
    if p.is_symlink() or not p.is_file() or p.stat().st_size>16384:raise ValueError("Invalid matched pair manifest")
    m=json.loads(p.read_text(encoding="utf-8"))
    keys=("source_sha256","plain_candidate_sha256","plan_sha256","baseline_sha256","candidate_sha256","instrumentation_sha256")
    if not isinstance(m,dict) or set(m)!={"schema","workspace_bytes",*keys} or m["schema"]!=SCHEMA or not all(N.digest(m[k]) for k in keys) or m["workspace_bytes"] not in (32768,65536):
        raise ValueError("Invalid matched pair identities")
    if m["baseline_sha256"]==m["candidate_sha256"]:raise ValueError("Matched variants identical")
    return m

def compare(m,baselines,candidates):
    """Research-only comparison of captures tied to declared paired hashes."""
    if not 1<=len(baselines)<=4 or not 1<=len(candidates)<=4:raise ValueError("Select one to four captures of each variant")
    aa=[N.validate(d) for d in baselines];bb=[N.validate(d) for d in candidates]
    all_rows=aa+bb
    if len({d["run_id"] for d in all_rows})!=len(all_rows):raise ValueError("Duplicate native capture run")
    if len({hashlib.sha256(json.dumps(d["rows"],sort_keys=True).encode()).hexdigest() for d in all_rows})!=len(all_rows):
        raise ValueError("Duplicate native sample timeline")
    for rows,variant in ((aa,"baseline"),(bb,"candidate")):
        if any(d["source_sha256"]!=m["source_sha256"] or d["patched_sha256"]!=m[variant+"_sha256"] or d["kind"]!="memory_timing_observation" for d in rows):
            raise ValueError("Capture differs from matched pair executable identity")
    totals={r["total_physical_pages"] for d in all_rows for r in d["rows"]}
    if len(totals)>1:raise ValueError("Reported physical RAM differs")
    pairs=[]
    for a,b in product(aa,bb):
        x,y=N.summarize(a),N.summarize(b)
        row={"baseline_run":a["run_id"],"candidate_run":b["run_id"],"delta":None}
        if x["movie"] is not None and y["movie"] is not None and all(
            min(u["span_ms"],v["span_ms"])>0 and max(u["span_ms"],v["span_ms"])<=1.25*min(u["span_ms"],v["span_ms"])
            and max(u["samples"],v["samples"])<=1.25*min(u["samples"],v["samples"])
            for u,v in zip(x["segments"],y["segments"])):
            row["delta"]={"pre_gameplay_median_bytes":y["segments"][0]["median_bytes"]-x["segments"][0]["median_bytes"],
                "movie_minimum_bytes":y["movie"]["sampled_movie_minimum_bytes"]-x["movie"]["sampled_movie_minimum_bytes"],
                "movie_dip_reduction_bytes":x["movie"]["pre_to_movie_dip_bytes"]-y["movie"]["pre_to_movie_dip_bytes"],
                "post_minus_pre_improvement_bytes":y["movie"]["post_minus_pre_median_bytes"]-x["movie"]["post_minus_pre_median_bytes"]}
        pairs.append(row)
    deltas=[p["delta"] for p in pairs]
    if any(d is None for d in deltas):status="incomplete_or_unmatched_movie_windows"
    elif any(abs(d["pre_gameplay_median_bytes"])>TOLERANCE for d in deltas):status="different_starting_headroom"
    elif any(min(d[k] for k in ("movie_minimum_bytes","movie_dip_reduction_bytes","post_minus_pre_improvement_bytes"))< -TOLERANCE for d in deltas):status="possible_memory_regression"
    elif len(aa)<2 or len(bb)<2:status="repeat_required"
    elif all(min(d["movie_minimum_bytes"],d["movie_dip_reduction_bytes"])>=TOLERANCE for d in deltas):status="repeatable_sampled_headroom_improvement"
    else:status="no_consistent_improvement"
    return {"schema":RESULT,"status":status,"pairs":pairs,"pair_plan_sha256":m["plan_sha256"],
        "reported_physical_pages":next(iter(totals),None),"declared_pair_identity_matched":True,
        "hardware_configuration_verified":False,"scenario_independently_verified":False,
        "runtime_ini_verified":False,"physical_memory_reclamation_verified":False,
        "patch_qualification_authorized":False,"native_720p_verified":False,
        "note":"Imported captures and declared pair hashes are research only. Use the same console, configuration and cinematic; no independent CPU, kernel, INI or playback verification."}

def open_comparison(manifest,baselines,candidates):
    return compare(_read_manifest(manifest),[N.load(p) for p in baselines],[N.load(p) for p in candidates])

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("manifest",type=Path);p.add_argument("--baseline",nargs="+",required=True,type=Path)
    p.add_argument("--candidate",nargs="+",required=True,type=Path)
    a=p.parse_args(argv)
    try:
        if not 1<=len(a.baseline)<=4 or not 1<=len(a.candidate)<=4:raise ValueError("Select one to four captures of each variant")
        print(json.dumps(open_comparison(a.manifest,a.baseline,a.candidate),indent=2))
    except (OSError,ValueError) as exc:p.exit(2,f"Comparison refused: {exc}\n")

if __name__=="__main__":main()
