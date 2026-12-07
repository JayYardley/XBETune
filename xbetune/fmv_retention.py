"""Local compatibility-gated native FMV composition.

A working original-mode report is an experiment prerequisite, not proof
of a physical memory gain. Imported captures, reports and cohort rankings
cannot provide this local qualification. Preserve original-relative edits.
"""
from dataclasses import replace
from . import fmv_format_trial as F,reports as R
from .patch import PatchError
from .runtime_graphics import checked_session

PREFIX="research-prehd-fmv-"
CHECKS=frozenset(("gameplay","fmv"))
HARDWARE=("environment","ram_mb","cpu_mhz","encoder","cable","bios","region")
FAILURES=frozenset(("black_screen","freeze","crash","distorted","hud","fmv","slow","no_improvement"))
MAX_COMPOSITIONS=4

def checked_playback(s):
    directory=(s.get("current") or {}).get("directory")
    rows=(s.get("ui_checklists") or {}).get(directory,[])
    return isinstance(directory,str) and isinstance(rows,list) and CHECKS.issubset(rows)

def scope(h):
    return {k:h.get(k) for k in HARDWARE}

def receipt(s,meta,obs,report):
    """Called only from the existing local, checked original-mode result path."""
    c=s.get("current") or {}
    h=scope(s.get("hardware",{}))
    if (obs.get("outcome")!="works" or report.get("outcome")!="works" or not checked_playback(s)
        or s.get("hardware_confirmed") is not True or h["environment"] not in ("original_xbox","xemu")
        or h["ram_mb"] not in (64,128) or type(h["cpu_mhz"])!=int
        or obs.get("environment")!=h["environment"]
        or obs.get("launch_identity") in ("different_path","different_disk_bytes")
        or report.get("source_sha256")!=s.get("source_sha256")
        or report.get("patched_sha256")!=c.get("sha256")
        or meta.get("stage")!=F.STAGE or meta.get("target_resolution")!=[]
        or meta.get("original_mode_optimization",{}).get("settings")!=[F.TOUCH]
        or meta.get("plan_sha256")!=report.get("plan_sha256")
        or not all(R.hashval(v) for v in (s.get("source_sha256"),c.get("sha256"),meta.get("plan_sha256")))):
        return None
    return {"schema":"xbetune-local-fmv-compatibility-v1","source_sha256":s["source_sha256"],
        "patched_sha256":c["sha256"],"plan_sha256":meta["plan_sha256"],"report_id":report["report_id"],
        "hardware":h,"checks":sorted(CHECKS),
        "launch_identity":obs.get("launch_identity","not_checked"),
        "compatibility":"user_reported_original_mode","physical_recovery_verified":False}

def retained(x,res,s):
    from .refinement_policy import trials
    from .memory_trial_policy import retained_working
    if s.get("source_sha256")!=x.sha256() or s.get("hardware_confirmed") is not True:return []
    rows=retained_working(trials(s))
    relevant=[r for r in rows if r.get("settings")==[F.TOUCH] and isinstance(r.get("fmv_compatibility"),dict)]
    if not relevant:return []
    result=[]
    for mem in F.candidates(x,res):
        key=R.plan_hash(mem.recipes)
        # Rebuild exact uninstrumented standalone image, not just its plan ID.
        sha=checked_session(x,mem.recipes).xbe.sha256()
        for row in relevant:
            r=row["fmv_compatibility"]
            if (row.get("plan_sha256")!=key or row.get("patched_sha256")!=sha
                or r.get("schema")!="xbetune-local-fmv-compatibility-v1"
                or r.get("source_sha256")!=x.sha256() or r.get("patched_sha256")!=sha
                or r.get("plan_sha256")!=key or r.get("hardware")!=scope(s.get("hardware",{}))
                or r.get("checks")!=sorted(CHECKS) or r.get("report_id")!=row.get("report_id")
                or r.get("report_id") not in s.get("reports",[])
                or r.get("compatibility")!="user_reported_original_mode"
                or r.get("physical_recovery_verified") is not False
                or r.get("launch_identity") not in ("not_checked","unavailable","running_path_disk_match","running_device_path_disk_match")):
                continue
            result.append(mem);break
    return result

def is_combined(stage):return isinstance(stage,str) and stage.startswith(PREFIX)

def native_parent(base):
    # First composition is limited to the independently reconstructed
    # native-mode hypothesis. No scaling, hybrid or additional memory groups.
    return (base.ready and base.target==(1280,720)
        and base.key.startswith("research-native-mode-") and "-scale-factor-" not in base.key
        and F.TOUCH not in base.touched)

def split(x,res,exp):
    """Structural preflight only: validate exact FMV pair and HD parent.
    Automatic selection separately requires the local compatibility receipt.
    """
    rows=tuple(r for r in exp.recipes if r.category==F.CATEGORY or (r.group or "").startswith(F.GROUP))
    if not is_combined(exp.key):
        if rows and exp.key!=F.STAGE:raise PatchError("FMV edits require independent or explicitly composed native experiment")
        if rows:
            errors=F.preflight(x,res,exp)
            if errors:raise PatchError("; ".join(errors))
        return exp
    if not rows or exp.touched.count(F.TOUCH)!=1 or exp.target!=(1280,720):
        raise PatchError("Combined native FMV pair missing or invalid")
    other=tuple(r for r in exp.recipes if r not in rows)
    base=replace(exp,key=exp.key[len(PREFIX):],recipes=other,touched=tuple(t for t in exp.touched if t!=F.TOUCH))
    if not other or not native_parent(base):raise PatchError("Combined FMV experiment requires exact native 720p parent")
    mem=replace(exp,key=F.STAGE,recipes=rows,touched=(F.TOUCH,),target=(640,480))
    errors=F.preflight(x,res,mem)
    if errors:raise PatchError("; ".join(errors))
    ids={r.id for r in rows};base_ids={r.id for r in other}
    if ids&base_ids or any((set(r.depends_on)|set(r.conflicts_with))&base_ids for r in rows) or any((set(r.depends_on)|set(r.conflicts_with))&ids for r in other):
        raise PatchError("Combined FMV and native groups must be independent")
    if any(a.va<b.va+len(b.new) and b.va<a.va+len(a.new) for a in rows for b in other):
        raise PatchError("Combined FMV and native groups overlap")
    from .native_mode_candidate import preflight
    errors=preflight(x,res,base)
    if errors:raise PatchError("; ".join(errors))
    return base

def compose(x,res,s,hd):
    from .test_lab import preflight
    mem=retained(x,res,s)
    if not mem:return []
    result=[]
    for base in hd:
        if not native_parent(base):continue
        for m in mem:
            if any(a.va<b.va+len(b.new) and b.va<a.va+len(a.new) for a in m.recipes for b in base.recipes):continue
            exp=replace(base,key=PREFIX+base.key,title=base.title+" + tested movie format",
                recipes=tuple(base.recipes)+tuple(m.recipes),touched=tuple(base.touched)+m.touched,
                evidence=tuple(base.evidence)+("Exact original-mode movie format trial reported working with gameplay and cinematic checks; physical memory gain unverified.",),
                warnings=tuple(base.warnings)+("New independent combined test: play the same in-game movie, check colour, audio and return to gameplay. No measured RAM or native pixel claim.",))
            if not preflight(x,res,exp)[0]:result.append(exp)
            if len(result)>=MAX_COMPOSITIONS:return result
    return result

def combined_outcome(s,stage,outcome):
    if is_combined(stage) and outcome=="works" and not checked_playback(s):return "unknown"
    return outcome
