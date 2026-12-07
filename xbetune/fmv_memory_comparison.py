"""Research-only before/during/after movie comparisons.

This operates on existing Companion capture documents. Imported identities,
stage labels and hardware declarations are not independently verified.
All values are sampled physical free-memory headroom, not heap sizes.
No comparison result grants patch, HD or memory-reclamation eligibility.
"""
import argparse
import json
from itertools import product
from pathlib import Path
from . import companion_capture as C

SCHEMA="xbetune-fmv-memory-comparison-v1"
TOLERANCE=128*1024
MIN_REPEATS=2
MAX_REPEATS=4

def _control(a,b):
    keys=("title_id","source_sha256","ini_sha256","environment","ram_mb","cpu_mhz","scenario","instrumentation")
    C.require(all(a["scope"][k]==b["scope"][k] for k in keys),
              "FMV comparison controls differ (including INI)")
    C.require(a["run_id"]!=b["run_id"],"Independent runs required")
    C.require(a["rows"] and b["rows"],"Both runs need samples")
    t=a["rows"][-1]["physical_bytes"];kernel=a["rows"][-1]["kernel_build"]
    ram=a["scope"]["ram_mb"]
    C.require(t is not None and (ram-4)*1024**2<=t<=ram*1024**2 and kernel is not None
              and all(r["physical_bytes"]==t and r["kernel_build"]==kernel
                      for doc in (a,b) for r in doc["rows"]),
              "Reported RAM or kernel unavailable or different")

def _windows(doc):
    seg=C.summarize(doc)["segments"];rows=C._segments(doc)
    out={}
    for i in range(1,len(seg)-1):
        before,movie,after=seg[i-1:i+2]
        if (before["stage"],movie["stage"],after["stage"])!=("gameplay","fmv","gameplay"):continue
        gaps=[rows[j+1][0]["elapsed_ms"]-rows[j][-1]["elapsed_ms"] for j in (i-1,i)]
        complete=(all(v["memory_coverage"] for v in (before,movie,after))
                  and movie["segment"]==before["segment"]+1 and after["segment"]==movie["segment"]+1
                  and all(0<=gap<=C.MAX_GAP_MS for gap in gaps))
        out[i]={"fmv_segment":movie["segment"],"coverage":complete,
                "before":before,"movie":movie,"after":after,"boundary_gaps_ms":gaps}
    return out

def _comparable(a,b):
    return a["coverage"] and b["coverage"] and all(
        min(a[k]["span_ms"],b[k]["span_ms"])>0
        and max(a[k]["span_ms"],b[k]["span_ms"])<=1.25*min(a[k]["span_ms"],b[k]["span_ms"])
        and max(a[k]["samples"],b[k]["samples"])<=1.25*min(a[k]["samples"],b[k]["samples"])
        for k in ("before","movie","after"))

def _metrics(w):
    pre=w["before"]["free_bytes"]["median"]
    low=w["movie"]["free_bytes"]["min"]
    post=w["after"]["free_bytes"]["median"]
    return {"pre_gameplay_median_bytes":pre,"movie_minimum_bytes":low,
            "post_gameplay_median_bytes":post,"movie_dip_bytes":pre-low,
            "post_minus_pre_bytes":post-pre,"recovery_from_movie_minimum_bytes":post-low}

def _pair(a,b):
    _control(a,b)
    sa,sb=C.summarize(a)["segments"],C.summarize(b)["segments"]
    C.require([v["stage"] for v in sa]==[v["stage"] for v in sb],
              "FMV comparison stage sequence differs")
    aw,bw=_windows(a),_windows(b)
    out=[]
    for i,x in aw.items():
        y=bw.get(i)
        row={"baseline_fmv_segment":x["fmv_segment"],"candidate_fmv_segment":y["fmv_segment"] if y else None,
             "comparable":bool(y and _comparable(x,y)),"baseline":None,"candidate":None,"delta":None,
             "sampled_frame_p95_delta_us":None}
        if row["comparable"]:
            m,n=_metrics(x),_metrics(y)
            row.update(baseline=m,candidate=n,delta={
                "pre_gameplay_median_bytes":n["pre_gameplay_median_bytes"]-m["pre_gameplay_median_bytes"],
                "movie_minimum_bytes":n["movie_minimum_bytes"]-m["movie_minimum_bytes"],
                "movie_dip_reduction_bytes":m["movie_dip_bytes"]-n["movie_dip_bytes"],
                "post_minus_pre_improvement_bytes":n["post_minus_pre_bytes"]-m["post_minus_pre_bytes"]})
            if x["movie"]["frame_coverage"] and y["movie"]["frame_coverage"]:
                row["sampled_frame_p95_delta_us"]=y["movie"]["sampled_frame_us"]["p95"]-x["movie"]["sampled_frame_us"]["p95"]
        out.append(row)
    return out

def _result(status,rows,nb,nc):
    return {"schema":SCHEMA,"state":"research_only","status":status,
            "baseline_runs":nb,"candidate_runs":nc,"pairs":rows,
            "candidate_identity_verified":False,"scenario_independently_verified":False,
            "physical_memory_reclamation_verified":False,"patch_qualification_authorized":False,
            "native_720p_verified":False,"timing_compatibility_verified":False,
            "note":"Sampled physical free-memory differences are not attributable heap savings. Imported stage labels and identities remain unverified."}

def compare(baselines,candidates):
    C.require(isinstance(baselines,(list,tuple)) and isinstance(candidates,(list,tuple))
              and 1<=len(baselines)<=MAX_REPEATS and 1<=len(candidates)<=MAX_REPEATS,
              "Provide one to four independent runs of each variant")
    aa=[C.validate(x) for x in baselines];bb=[C.validate(x) for x in candidates]
    docs=aa+bb
    C.require(len({d["run_id"] for d in docs})==len(docs),"Duplicate run identity")
    # Identical telemetry content with relabeled run IDs is not a repeat.
    C.require(len({C.hashlib.sha256(json.dumps(d["rows"],sort_keys=True,separators=(",",":")).encode()).digest()
                   for d in docs})==len(docs),"Duplicate sample timeline")
    for group in (aa,bb):
        C.require(len({(d["scope"]["candidate_sha256"],d["scope"]["variant"]) for d in group})==1,
                  "Each variant must have one declared executable and label")
    C.require(aa[0]["scope"]["candidate_sha256"]!=bb[0]["scope"]["candidate_sha256"]
              and aa[0]["scope"]["variant"]!=bb[0]["scope"]["variant"],
              "Different executable variants required")
    pairs=[]
    for a,b in product(aa,bb):
        pairs.append({"baseline_run":a["run_id"],"candidate_run":b["run_id"],"windows":_pair(a,b)})
    windows=[w for p in pairs for w in p["windows"]]
    expected=sum(s["stage"]=="fmv" for s in C.summarize(aa[0])["segments"])
    if not expected or any(len(p["windows"])!=expected for p in pairs) or any(not w["comparable"] for w in windows):
        status="incomplete_or_unmatched_movie_windows"
    elif any(abs(w["delta"]["pre_gameplay_median_bytes"])>TOLERANCE for w in windows):
        status="different_starting_headroom"
    elif any(w["delta"]["movie_minimum_bytes"]< -TOLERANCE or w["delta"]["movie_dip_reduction_bytes"]< -TOLERANCE
             or w["delta"]["post_minus_pre_improvement_bytes"]< -TOLERANCE for w in windows):
        status="possible_memory_regression"
    elif any(w["sampled_frame_p95_delta_us"] is not None and w["sampled_frame_p95_delta_us"]>2000 for w in windows):
        status="possible_timing_regression"
    elif len(aa)<MIN_REPEATS or len(bb)<MIN_REPEATS:
        status="repeat_required"
    elif all(w["delta"]["movie_minimum_bytes"]>=TOLERANCE and w["delta"]["movie_dip_reduction_bytes"]>=TOLERANCE for w in windows):
        status="repeatable_sampled_headroom_improvement"
    else:status="no_consistent_improvement"
    return _result(status,pairs,len(aa),len(bb))

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline",nargs="+",required=True,type=Path)
    parser.add_argument("--candidate",nargs="+",required=True,type=Path)
    args=parser.parse_args(argv)
    if not 1<=len(args.baseline)<=MAX_REPEATS or not 1<=len(args.candidate)<=MAX_REPEATS:
        parser.error("Provide one to four captures of each variant")
    try:result=compare([C.load(p) for p in args.baseline],[C.load(p) for p in args.candidate])
    except (OSError,C.CompanionError) as exc:parser.exit(2,f"Comparison refused: {exc}\n")
    print(json.dumps(result,indent=2))

if __name__=="__main__":main()
