"""Guide previously orphaned original-mode native tests; no automatic writes.

Only exact capture results enter session evidence. A private raster or scanout
sample cannot authorize framebuffer writes, heap reductions or native HD.
"""
from pathlib import Path
from .session_log import read_json,append
from .reports import hashval

ORDER=("loader_entry","memory_timing_observation","allocation_observation","display_mode_observation","scanout_observation","private_live_panel")

def pending(folder,s):
    if not folder or s.get("phase")!="prepare" or s.get("hardware",{}).get("environment")!="original_xbox" or s.get("hardware",{}).get("bios")!="Cerbios debug":return None
    if s.get("baseline_overlay_result",{}).get("outcome")!="not_qualified" and not s.get("headless_diagnostic_prepared"):return None
    if any(h.get("key")!="baseline" for h in s.get("history",[])):return None
    state=s.get("native_continuation") or {}
    if state.get("skipped"):return None
    name=(s.get("last_native_overlay_diagnostic") or {}).get("directory","")
    if not isinstance(name,str) or not name.startswith("xbetune-native-overlay-") or Path(name).name!=name:return None
    root=Path(folder)/name
    if root.is_symlink():return None
    report=read_json(root/"native-overlay-report.json")
    if not report or report.get("source_sha256")!=s.get("source_sha256"):return None
    observed={v.get("patched_sha256") for v in state.get("observations",[])}
    kinds=ORDER if not s.get("headless_diagnostic_prepared") else ORDER[:4]
    # One completed AV request is an initial clue, not proof of every mode transition.
    if any(v.get("kind")=="display_mode_observation" or v.get("display_mode_observations") for v in state.get("observations",[])):kinds=tuple(k for k in kinds if k!="display_mode_observation")
    if any(r.get("kind")=="memory_timing_observation" for r in report.get("controls",[])):kinds=tuple(k for k in kinds if k!="private_live_panel")
    for kind in kinds:
        for row in report.get("controls",[]):
            if row.get("kind")!=kind or row.get("patched_sha256") in observed:continue
            if kind=="memory_timing_observation" and row.get("clock_import_present") is False and row.get("memory_imports_present") is False and any(v.get("kind")=="allocation_observation" for v in report.get("controls",[])):continue
            file=row.get("file","")
            if not isinstance(file,str) or Path(file).name!=file or not file.startswith("native-selftest-") or not hashval(row.get("patched_sha256")):continue
            path=root/file
            descriptor=Path(str(path)+".xbetune-native.json")
            if not path.is_file() or path.is_symlink() or not descriptor.is_file() or descriptor.is_symlink():continue
            return {**row,"path":path}
    return None

def record(folder,s,result):
    row=pending(folder,s)
    if not row or result.get("schema")!="xbetune-native-overlay-observation-v1" or result.get("kind")!=row["kind"] or result.get("patched_sha256")!=row["patched_sha256"] or result.get("source_sha256")!=row.get("source_sha256") or result.get("running_disk_identity_verified") is not True or result.get("live_hook_and_payload_verified") is not True:return False
    # A successful debugger read is not proof that the hook has executed.
    if row["kind"]=="memory_timing_observation" and result.get("metrics_sampled") is not True:return False
    if row["kind"]=="allocation_observation" and not (type(result.get("observed_site_count"))==int and result["observed_site_count"]>0):return False
    if row["kind"]=="display_mode_observation" and not isinstance(result.get("last_completed_request"),dict):return False
    if row["kind"]=="loader_entry" and result.get("bootstrap_execution_observed") is not True and "bootstrap_execution_observed" in result:return False
    from .auto_pipeline import save
    from .session_log import safe
    evidence=safe(result)
    if row["kind"] in ("private_live_panel","memory_timing_observation"):
        evidence["clock_import_present"]=row.get("clock_import_present") is True
        evidence["memory_imports_present"]=row.get("memory_imports_present") is True
    s.setdefault("native_continuation",{}).setdefault("observations",[]).append(evidence)
    append(folder,"native_continuation_observed",observation=evidence)
    save(folder,s)
    return True

def skip(folder,s):
    from .auto_pipeline import save
    s.setdefault("native_continuation",{})["skipped"]=True
    append(folder,"native_continuation_skipped")
    save(folder,s)

def baseline_metrics(s):
    """Expose only instrumented, identity-checked observations, never inferred RAM savings."""
    rows=(s.get("native_continuation") or {}).get("observations",[])
    row=next((v for v in reversed(rows) if ((v.get("kind")=="private_live_panel" and v.get("private_panel_rendered") is True) or (v.get("kind")=="memory_timing_observation" and v.get("metrics_sampled") is True)) and v.get("running_disk_identity_verified") is True and v.get("live_hook_and_payload_verified") is True),None)
    if not row:return {}
    out={"scope":"instrumented_original_sample","reclaimed_bytes_verified":False}
    if row.get("clock_import_present") is True:
        v=row.get("presentation_calls_per_second")
        if type(v)==int and 0<v<=999:out["presentation_calls_per_second"]=v
    if row.get("memory_imports_present") is True:
        total=row.get("total_ram_mib");free=row.get("free_ram_mib");minimum=row.get("minimum_free_ram_mib")
        if type(total)==int and total==s.get("hardware",{}).get("ram_mb") and type(free)==int and type(minimum)==int and 0<=minimum<=free<=total:
            out.update(free_ram_mib=free,minimum_free_ram_mib=minimum,total_ram_mib=total)
    if row.get("memory_imports_present") is True and row.get("memory_sample_valid") is True:
        total,free,minimum=(row.get(k) for k in ("total_physical_pages","available_pages","minimum_available_pages"))
        if all(type(v)==int for v in (total,free,minimum)) and type(s.get("hardware",{}).get("ram_mb"))==int and (s["hardware"]["ram_mb"]-4)*256<=total<=s["hardware"]["ram_mb"]*256 and 0<=minimum<=free<=total:
            out.update(total_physical_pages=total,available_pages=free,minimum_available_pages=minimum,minimum_available_bytes=minimum*4096,memory_samples=row.get("memory_samples"))
            for k in ("committed_pages","reserved_pages","cache_pages","pool_pages","stack_pages","image_pages"):
                if type(row.get(k))==int:out[k]=row[k]
    return out

def prepare_if_needed(folder,s,xbe,analysis,*,helper=None,progress=lambda _:None,stopped=lambda:False):
    from .auto_pipeline import save
    from .patch import PatchError
    from .native_overlay import prepare
    from .analysis import ScanCancelled
    from .memory_preparation import first_hd
    h=s.get("hardware",{})
    if not first_hd(s) or h.get("environment")!="original_xbox" or h.get("bios")!="Cerbios debug" or s.get("last_native_overlay_diagnostic") or s.get("headless_diagnostic_attempted") or (s.get("native_continuation") or {}).get("skipped"):return False
    if stopped():return False
    progress("Preparing original-resolution memory and timing diagnostic (no visible overlay)…")
    try:
        result=prepare(xbe.path,folder,helper=helper,progress=progress,stopped=stopped,analysis_cache={"analysis":analysis})
        s["last_native_overlay_diagnostic"]={"directory":Path(result["folder"]).name,"status":result["status"],"controls":len(result.get("controls",[]))}
        s["headless_diagnostic_prepared"]=True
    except ScanCancelled:raise
    except (PatchError,ValueError,OSError,RuntimeError,KeyError) as exc:
        if stopped():return False
        s["headless_diagnostic_blocker"]=str(exc)[:320]
        append(folder,"headless_diagnostic_unavailable",reason=str(exc))
    s["headless_diagnostic_attempted"]=True
    save(folder,s)
    return bool(pending(folder,s))
