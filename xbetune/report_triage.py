"""Read-only, structured maintainer triage of untrusted self-reports.

Never infer an engine identity, a root cause, or patch bytes from a cohort.
The output is bounded, deterministic, and contains no arbitrary report text.
"""
from collections import Counter,defaultdict
import json
from . import reports as R
from .failure_diagnosis import classify,clean_counts

MAX_REPORTS=10000
MAX_MEMBERS=100
FAILURES=("black_screen","freeze","crash","distorted","slow","hud","fmv","no_improvement")
HW_KEYS=("environment","ram_mb","cpu_mhz","encoder","cable","bios","region")
HW_ENUMS={"environment":("original_xbox","xemu"),"encoder":("Conexant","Focus","Xcalibur"),
          "cable":("component","composite","s_video","hdmi"),"bios":("Cerbios","Cerbios debug","stock","other"),"region":("NTSC","PAL")}

def hardware(r):
    h=r["hardware"]
    return {k:(R.enum(h.get(k),HW_ENUMS[k]) if k in HW_ENUMS else h.get(k)) for k in HW_KEYS}

def complete(h):return all(v not in (None,"unknown") for v in h.values())

def identity(r):
    """Only fixed fields survive into the investigation index."""
    issues=[r["issue"]] if type(r.get("issue"))==int and 0<r["issue"]<=0x7fffffff else []
    h=hardware(r)
    from .gameplay_integrity import clean as clean_symptom
    return {"gameplay_symptom":clean_symptom(r.get("gameplay_symptom"),r["outcome"]),"report_id":r["report_id"],"source_sha256":r["source_sha256"],"patched_sha256":r["patched_sha256"],
            "plan_sha256":R.hashval(r.get("plan_sha256")),"outcome":r["outcome"],"baseline":R.enum(r.get("baseline"),R.TRI),
            "stage":R.token(r.get("stage"),120),"hardware":h,"issues":issues,
            "diagnostic":r.get("stage") in ("diagnostic-retest","allocation-order-diagnostic"),
            "parent_sha256":R.hashval(r.get("diagnostic_parent_sha256")),
            "parent_plan_sha256":R.hashval(r.get("diagnostic_parent_plan_sha256")),
            "parent_report_id":r.get("diagnostic_parent_report_id") if isinstance(r.get("diagnostic_parent_report_id"),str) and len(r["diagnostic_parent_report_id"])==32 and all(c in "0123456789abcdef" for c in r["diagnostic_parent_report_id"]) else ""}

def lead(r):
    if r["outcome"]=="no_patch":return "recognition_gap"
    if r["stage"]=="baseline":return "baseline"
    return classify(r)["code"]

def recognition(r):
    """Fixed, validated structural categories; never engine fingerprints."""
    tags=[]
    for k,clean,fields in (
        ("allocation_inventory",R.clean_allocation_inventory,("surface_link","graphics_context")),
        ("heap_inventory",R.clean_heap_inventory,("anchor_slots","matched_release_slots")),
        ("arena_capacity",R.clean_arena_capacity,("initialized_arenas","checked_bump_arenas"))):
        data=clean(r.get(k))
        if data is None:continue
        if data["truncated"]:tags.append(k+":incomplete")
        for field in fields:
            if data["counts"].get(field,0)>0:tags.append(field)
    from .internal_resolution import clean as clean_internal
    internal=clean_internal(r.get("internal_resolution_inventory"))
    if internal:
        if internal["truncated"]:tags.append("internal_resolution:incomplete")
        for key in ("separate_target_arguments","unambiguous_scale_layout","copy_or_draw_lead"):
            if internal["counts"][key]:tags.append("internal_resolution:"+key)
    from .surface_provenance import clean as clean_provenance
    provenance=clean_provenance(r.get("surface_provenance"))
    if provenance:
        if provenance["truncated"]:tags.append("surface_provenance:incomplete")
        for k in ("render_target_bindings","copy_to_backbuffer","copy_then_present"):
            if provenance["counts"][k]:tags.append("surface_provenance:"+k)
        for k,n in provenance.get("dependency_counts",{}).items():
            if n:tags.append("surface_dependency:"+k)
        cross=provenance.get("cross_function",{})
        if cross.get("truncated"):tags.append("cross_function:incomplete")
        for k,n in cross.get("counts",{}).items():
            if n:tags.append("cross_function:"+k)
        for k,n in cross.get("dependency_counts",{}).items():
            if n:tags.append("cross_surface_dependency:"+k)
    from .scale_paths import clean as clean_scaling
    scaling=clean_scaling(r.get("scaling_paths"))
    if scaling:
        if scaling["truncated"]:tags.append("scaling_paths:incomplete")
        for k,n in scaling["counts"].items():
            if n:tags.append("scaling_paths:"+k)
    return sorted(set(tags))

def build(records):
    # Quarantine conflicting IDs rather than resolving them by iteration order.
    # Identical sanitized copies may carry different issue numbers.
    indexed={};conflicts=set();invalid=0;truncated=False
    for i,r in enumerate(records):
        if i>=MAX_REPORTS:truncated=True;break
        if not R.valid(r):invalid+=1;continue
        try:
            row=identity(r);row["lead"]=lead(r);row["recognition"]=recognition(r)
            # A public counter sample is only an observation; validated
            # numeric summaries allow disagreement to be detected.
            row["counts"]=clean_counts(r.get("stage_probe"))
            from .reservation_probe import clean as clean_reservation
            row["reservation_outcome"]=clean_reservation(r.get("stage_probe"))
            from .storage_expansion import clean as clean_storage
            row["storage_expansion"]=clean_storage(r.get("storage_expansion")) if r.get("stage")=="storage-expansion-control" else None
            from .overlay_checkout import clean as clean_overlay
            row["testing_overlay"]=clean_overlay(r.get("testing_overlay")) if r.get("stage")=="testing-overlay-control" else None
            from .overlay_status import clean_public
            row["overlay_status"]=clean_public(r.get("overlay_status"))
            from .memory_checkpoints import clean_profile
            profile=clean_profile(r.get("memory_checkpoints"),r["patched_sha256"])
            row["memory_checkpoints"]=profile["summary"] if profile else None
            from .strategy_knowledge import clean as clean_strategy
            row["strategy"]=clean_strategy(r.get("strategy_signature"))
            from .performance_triage import for_report
            row["performance_actions"]=for_report(r)
        except (ValueError,TypeError,KeyError,AttributeError):invalid+=1;continue
        rid=row["report_id"];previous=indexed.get(rid)
        if previous is not None:
            if {k:v for k,v in previous.items() if k!="issues"}!={k:v for k,v in row.items() if k!="issues"}:conflicts.add(rid)
            else:previous["issues"]=sorted(set(previous["issues"]+row["issues"]))[:MAX_MEMBERS]
        else:indexed[rid]=row
    rows=[r for rid,r in sorted(indexed.items()) if rid not in conflicts]
    by_id={r["report_id"]:r for r in rows}
    groups=defaultdict(list);cohorts=defaultdict(set);diagnostics=[];storage_controls=[];overlay_controls=[]
    overlay_attempts=[]
    for r in rows:
        if r["overlay_status"] is not None:overlay_attempts.append({"report_id":r["report_id"],"source_sha256":r["source_sha256"],"patched_sha256":r["patched_sha256"],**r["overlay_status"]})
        if r["stage"]=="testing-overlay-control":
            overlay_controls.append({"report_id":r["report_id"],"source_sha256":r["source_sha256"],"patched_sha256":r["patched_sha256"],"hardware":r["hardware"],"outcome":r["outcome"],"testing_overlay":r["testing_overlay"],"issues":r["issues"]})
            continue
        if r["stage"]=="storage-expansion-control":
            storage_controls.append({"report_id":r["report_id"],"source_sha256":r["source_sha256"],"patched_sha256":r["patched_sha256"],"hardware":r["hardware"],"outcome":r["outcome"],"baseline":r["baseline"],"storage_expansion":r["storage_expansion"],"issues":r["issues"]})
            continue
        if r["diagnostic"]:
            parent=by_id.get(r["parent_report_id"])
            linked=bool(parent and not parent["diagnostic"] and (parent["outcome"] in FAILURES or parent["stage"] in ("allocation-order-720p","allocation-order-recovery-720p") and parent["outcome"]=="works") and parent["baseline"]=="yes" and r["baseline"]=="yes"
                   and r["source_sha256"]==parent["source_sha256"] and r["parent_sha256"]==parent["patched_sha256"]
                   and r["parent_plan_sha256"] and r["parent_plan_sha256"]==parent["plan_sha256"]
                   and r["patched_sha256"] not in (parent["patched_sha256"],parent["source_sha256"])
                   and r["hardware"]==parent["hardware"] and complete(r["hardware"]))
            diagnostics.append({"report_id":r["report_id"],"parent_report_id":r["parent_report_id"],"parent_sha256":r["parent_sha256"],
                                "status":"matching_report_identity" if linked else "unlinked_or_incomplete",
                                "reproduced_outcome":bool(linked and r["outcome"]==parent["outcome"]),"lead":r["lead"],"issues":r["issues"],"reservation_outcome":r["reservation_outcome"]})
            continue
        h=r["hardware"]
        # Incomplete hardware never forms a compatibility cohort.
        key=(r["source_sha256"],r["patched_sha256"],r["plan_sha256"],r["stage"],tuple(h.values()),"" if complete(h) else r["report_id"])
        groups[key].append(r)
        if r["outcome"]=="no_patch":
            for tag in r["recognition"]:cohorts[tag].add(r["source_sha256"])
    strategies=defaultdict(set)
    for row in rows:
        strategy=row["strategy"]
        if strategy and not row["diagnostic"] and row["plan_sha256"] and row["stage"]=="research-"+strategy["kind"]+"-"+row["plan_sha256"][:16]:
            strategies[(strategy["kind"],strategy["signature"])].add(row["source_sha256"])
    investigations=[]
    for key,members in groups.items():
        head=members[0];counts=Counter(r["outcome"] for r in members)
        confirmed=[r for r in members if r["baseline"]=="yes"]
        failed=[r for r in confirmed if r["outcome"] in FAILURES]
        worked=[r for r in confirmed if r["outcome"]=="works"]
        if counts["no_patch"]:status="recognition_gap";priority=3
        elif failed and worked:status="conflicting_outcomes";priority=4
        elif failed:status="reported_failure";priority=3
        elif worked:status="reported_working";priority=1
        else:status="baseline_or_evidence_incomplete";priority=2
        if head["stage"]=="baseline":status="baseline_observation";priority=1
        ids=[r["report_id"] for r in members]
        issues=sorted({n for r in members for n in r["issues"]})
        investigations.append({"source_sha256":head["source_sha256"],"patched_sha256":head["patched_sha256"],"plan_sha256":head["plan_sha256"],
            "stage":head["stage"],"hardware":head["hardware"],"hardware_complete":complete(head["hardware"]),
            "status":status,"priority":priority,"outcomes":dict(sorted(counts.items())),"report_count":len(members),
            "baseline_confirmed_count":len(confirmed),"leads":dict(sorted(Counter(r["lead"] for r in members).items())),
            "recognition":sorted({t for r in members for t in r["recognition"]}),
            "memory_checkpoint_observations":[{"report_id":r["report_id"],**r["memory_checkpoints"]} for r in members if r["memory_checkpoints"] is not None][:MAX_MEMBERS],
            "performance_actions":sorted({a["code"] for r in members for a in r["performance_actions"]}),
            "performance_action_details":sorted({a["code"]:a for r in members for a in r["performance_actions"]}.values(),key=lambda a:(-a["priority"],a["code"])),
            "report_ids":ids[:MAX_MEMBERS],"issues":issues[:MAX_MEMBERS],"members_truncated":len(ids)>MAX_MEMBERS or len(issues)>MAX_MEMBERS})
    investigations.sort(key=lambda g:(-g["priority"],-g["report_count"],g["source_sha256"],g["patched_sha256"],g["report_ids"][0]))
    structural=[{"pattern":tag,"revision_count":len(revs),"revisions":sorted(revs)[:MAX_MEMBERS],"members_truncated":len(revs)>MAX_MEMBERS} for tag,revs in sorted(cohorts.items())]
    return {"schema":"xbetune-maintainer-triage-v1","self_reported":True,"input_truncated":truncated,"invalid_reports":invalid,
            "conflicting_report_ids":sorted(conflicts),"unique_reports":len(rows),"investigations":investigations,
            "diagnostic_links":diagnostics,"storage_controls":storage_controls,"overlay_controls":overlay_controls,"overlay_attempts":overlay_attempts,"structural_recognition_leads":structural,
            "strategy_leads":[{"kind":kind,"signature":sig,"revision_count":len(revs),"revisions":sorted(revs)[:MAX_MEMBERS],"members_truncated":len(revs)>MAX_MEMBERS} for (kind,sig),revs in sorted(strategies.items())],
            "limitations":["Self-reported observations; not verified compatibility.","Structural categories do not identify shared engines or prove common causes.","Instrumented results do not count toward parent compatibility."]}

def dumps(records):return json.dumps(build(records),indent=2,sort_keys=True)
