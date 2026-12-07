"""Guide previously orphaned original-mode native tests; no automatic writes.

Only exact capture results enter session evidence. A private raster or scanout
sample cannot authorize framebuffer writes, heap reductions or native HD.
"""
from pathlib import Path
from .session_log import read_json,append
from .reports import hashval

ORDER=("unified_observation","memory_timing_observation","allocation_metrics_observation","allocation_observation","allocation_lifetime_observation","display_mode_observation","display_mode_entry_observation","scanout_observation","arena_highwater_observation","surface_graph_observation","loader_entry","private_scratch_selftest")
SUITE_REVISION=191

def physical_supported(s):
    h=s.get("hardware",{})
    return h.get("environment")=="original_xbox" and h.get("bios")=="Cerbios debug"

def diagnostic_supported(s):
    if physical_supported(s):return True
    # The emulator backend does not depend on the physical console's BIOS.
    from .native_xemu import needs_full_game
    source=s.get("source")
    return bool(source and not needs_full_game(source) and Path(source).exists() and s.get("hardware",{}).get("ram_mb") in (64,128))

def pending(folder,s,*,automatic=False):
    if not folder or s.get("phase")!="prepare" or not diagnostic_supported(s):return None
    if s.get("baseline_overlay_result",{}).get("outcome")!="not_qualified" and not s.get("headless_diagnostic_prepared"):return None
    from .memory_preparation import revisit
    if any(h.get("key")!="baseline" for h in s.get("history",[])) and not revisit(s):return None
    state=s.get("native_continuation") or {}
    if state.get("skipped") or state.get("completed"):return None
    name=(s.get("last_native_overlay_diagnostic") or {}).get("directory","")
    if not isinstance(name,str) or not name.startswith("xbetune-native-overlay-") or Path(name).name!=name:return None
    root=Path(folder)/name
    if root.is_symlink():return None
    report=read_json(root/"native-overlay-report.json")
    if not report or report.get("source_sha256")!=s.get("source_sha256"):return None
    observed={v.get("patched_sha256") for v in state.get("observations",[])}
    attempts=state.get("emulator_trials",[])
    attempted={v.get("candidate_sha256") for v in attempts}
    blocked={v.get("candidate_sha256") for v in attempts if v.get("result",{}).get("status")=="probe_blocked"}
    successful={v.get("candidate_sha256") for v in attempts if v.get("verified_observation") is True}
    from .diagnostic_coverage import covered
    unified=[v["result"] for v in attempts if v.get("verified_observation") and v.get("kind")=="unified_observation" and v.get("result",{}).get("original_game_sha256")==s.get("source_sha256")]
    first_unified=next((i for i,v in enumerate(attempts) if v.get("kind")=="unified_observation" and v.get("verified_observation")),len(attempts))
    fallback_count=sum(v.get("kind")!="unified_observation" for v in attempts[first_unified+1:])
    choices=[]
    for row in report.get("controls",[]):
        kind=row.get("kind")
        if kind not in ORDER or row.get("patched_sha256") in observed or row.get("patched_sha256") in blocked:continue
        if any(covered(v,row) for v in unified):continue
        if unified and (fallback_count>=2 or kind in ("loader_entry","private_scratch_selftest")):continue
        if automatic and row.get("patched_sha256") in attempted:continue
        if not automatic and row.get("patched_sha256") in successful:continue
        if kind=="unified_observation":rank=-1
        elif kind=="memory_timing_observation":
            rank=0 if row.get("memory_imports_present") is True or row.get("runtime_resolve") is True else 3 if row.get("clock_import_present") is True else 99
        elif kind=="allocation_metrics_observation":
            if any(v.get("verified_observation") and v.get("result",{}).get("memory_sample_valid") is True for v in attempts):continue
            rank=1
        elif kind=="allocation_observation":rank=2 if row.get("combined_av_calls") else 3
        elif kind=="allocation_lifetime_observation":rank=4
        elif kind=="display_mode_observation":rank=5
        elif kind=="display_mode_entry_observation":
            if any(v.get("verified_observation") and v.get("result",{}).get("last_completed_request") for v in attempts):continue
            rank=5
        elif kind=="scanout_observation":rank=6
        elif kind=="arena_highwater_observation":rank=7
        elif kind=="surface_graph_observation":rank=8
        elif kind=="loader_entry":rank=9
        else:rank=10
        if kind in ("loader_entry","private_scratch_selftest"):
            if not any(v.get("kind") in ("display_mode_observation","scanout_observation","memory_timing_observation") and not v.get("verified_observation") for v in attempts):continue
            if kind=="private_scratch_selftest" and any(v.get("kind")==kind for v in attempts):continue
        if rank==99:continue
        # Spend limited post-unified retries on missing actionable memory
        # ownership/high-water evidence, not duplicate counter-only boots.
        if unified:
            if kind=="arena_highwater_observation":rank=0
            elif kind=="allocation_lifetime_observation":rank=1
            elif kind=="surface_graph_observation":rank=2
            else:rank+=10
        file=row.get("file","")
        if not isinstance(file,str) or Path(file).name!=file or not file.startswith("native-selftest-") or not hashval(row.get("patched_sha256")):continue
        path=root/file;descriptor=Path(str(path)+".xbetune-native.json")
        if not path.is_file() or path.is_symlink() or not descriptor.is_file() or descriptor.is_symlink():continue
        choices.append((rank+(100 if row.get("patched_sha256") in attempted else 0),file,{**row,"path":path}))
    if choices:return min(choices,key=lambda v:(v[0],v[1]))[2]
    return None

def record(folder,s,result):
    if not physical_supported(s):return False
    if result.get("combined_hardware_overlay") is True:
        from .unified_hardware import bundle
        from .native_xemu import useful
        from .diagnostic_coverage import projected
        from .auto_pipeline import save
        from .session_log import safe
        _,m,*_=bundle(folder,s)
        if result.get("source_sha256")!=s["source_sha256"] or result.get("patched_sha256")!=m["patched_sha256"] or result.get("running_disk_identity_verified") is not True or result.get("live_hook_and_payload_verified") is not True or not useful(result,"unified_observation"):return False
        state=s.setdefault("native_continuation",{})
        state["physical_unified_result"]=safe(result)
        state.setdefault("observations",[]).extend(safe({**v,"original_game_sha256":s["source_sha256"],"sample_window_complete":False}) for v in projected(result) if useful(v,v.get("kind")))
        state.update(completed=True,suite_status="physical_sampled")
        s["hardware_diagnostic_reviewed"]=True
        append(folder,"native_continuation_observed",observation=result);save(folder,s)
        return True
    row=pending(folder,s)
    if not row or result.get("schema")!="xbetune-native-overlay-observation-v1" or result.get("kind")!=row["kind"] or result.get("patched_sha256")!=row["patched_sha256"] or result.get("source_sha256")!=row.get("source_sha256") or result.get("running_disk_identity_verified") is not True or result.get("live_hook_and_payload_verified") is not True:return False
    # A successful debugger read is not proof that the hook has executed.
    if row["kind"] in ("memory_timing_observation","allocation_metrics_observation") and result.get("metrics_sampled") is not True:return False
    if row["kind"]=="allocation_metrics_observation" and result.get("memory_sample_valid") is not True:return False
    if row["kind"]=="display_mode_entry_observation" and not isinstance(result.get("last_entered_request"),dict):return False
    if row["kind"]=="allocation_observation" and not (type(result.get("observed_site_count"))==int and result["observed_site_count"]>0):return False
    if row["kind"]=="display_mode_observation" and not isinstance(result.get("last_completed_request"),dict):return False
    if row["kind"]=="unified_observation":
        from .native_xemu import useful
        if not useful(result,"unified_observation"):return False
    if row["kind"]=="loader_entry" and result.get("bootstrap_execution_observed") is not True and "bootstrap_execution_observed" in result:return False
    from .auto_pipeline import save
    from .session_log import safe
    evidence=safe(result)
    if row["kind"] in ("private_live_panel","memory_timing_observation"):
        evidence["clock_import_present"]=row.get("clock_import_present") is True
        evidence["memory_imports_present"]=row.get("memory_imports_present") is True
    state=s.setdefault("native_continuation",{})
    if row["kind"]=="unified_observation":
        from .diagnostic_coverage import projected
        from .native_xemu import useful
        state.setdefault("observations",[]).extend({**v,"sample_window_complete":False,"physical_hardware_verified":True,"original_game_sha256":s.get("source_sha256")} for v in projected(evidence) if useful(v,v.get("kind")))
        state["physical_unified_result"]=evidence
    else:state.setdefault("observations",[]).append({**evidence,"original_game_sha256":s.get("source_sha256"),"physical_hardware_verified":True})
    state["completed"]=True
    if s.get("diagnostic_route")=="hardware":s["hardware_diagnostic_reviewed"]=True
    append(folder,"native_continuation_observed",observation=evidence)
    save(folder,s)
    return True

def skip(folder,s):
    from .auto_pipeline import save
    state=s.setdefault("native_continuation",{})
    state["skipped"]=True
    if any(v.get("verified_observation") for v in state.get("emulator_trials",[])):
        state["suite_status"]="partial";state["completed"]=True;state.pop("emulator_paused",None)
    from .diagnostic_disc_cache import release
    release(folder,s)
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
    if not first_hd(s) or not diagnostic_supported(s) or s.get("last_native_overlay_diagnostic") or s.get("headless_diagnostic_attempted") or (s.get("native_continuation") or {}).get("skipped"):return False
    if stopped():return False
    progress("Preparing original-resolution memory and timing diagnostic (no visible overlay)…")
    try:
        result=prepare(xbe.path,folder,unified=True,helper=helper,progress=progress,stopped=stopped,analysis_cache={"analysis":analysis})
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

def selected(folder,s,*,automatic=False):
    from .auto_pipeline import digest
    from .patch import PatchError
    row=pending(folder,s,automatic=automatic)
    if not row or digest(row["path"])!=row["patched_sha256"]:raise PatchError("Diagnostic identity changed")
    descriptor=read_json(Path(str(row["path"])+".xbetune-native.json")) or {}
    if any(descriptor.get(k)!=row.get(k) for k in ("kind","file","source_sha256","patched_sha256")):raise PatchError("Diagnostic descriptor changed")
    return row

def original_name(folder,s):
    from .replacement_deploy import relpath
    from .patch import PatchError
    scope=read_json(Path(folder)/"executable-scope.json") or {}
    members=[v for v in scope.get("members",[]) if v.get("valid")]
    if len(members)!=1 or members[0].get("sha256")!=s.get("source_sha256"):raise PatchError("Original executable identity unresolved")
    parts=relpath(members[0]["path"])
    if len(parts)!=1 or not parts[0].lower().endswith(".xbe"):raise PatchError("Unsupported executable path")
    return parts[0]

def manual_payload(folder,s):
    import shutil,tempfile
    from .auto_pipeline import digest
    from .patch import PatchError
    if s.get("diagnostic_route")=="hardware" and s.get("hardware_overlay_bundle"):
        from .unified_hardware import bundle
        _,_,transfer,rel,_=bundle(folder,s);return transfer,rel
    row=selected(folder,s);name=original_name(folder,s)
    dest=row["path"].parent/("manual-"+row["patched_sha256"][:16])
    if not dest.exists() and not dest.is_symlink():
        tmp=Path(tempfile.mkdtemp(prefix=".manual-",dir=dest.parent))
        try:
            shutil.copy2(row["path"],tmp/name)
            if digest(tmp/name)!=row["patched_sha256"]:raise PatchError("Diagnostic copy differs")
            tmp.rename(dest)
        finally:
            if tmp.exists():shutil.rmtree(tmp)
    if dest.is_symlink() or not dest.is_dir() or {p.name for p in dest.iterdir()}!={name} or (dest/name).is_symlink() or digest(dest/name)!=row["patched_sha256"]:raise PatchError("Diagnostic transfer files changed")
    return dest,name

def deploy(folder,s,host,user,password,path,*,progress=lambda _:None,stopped=lambda:False):
    from .replacement_deploy import replace,history_location
    if s.get("diagnostic_route")=="hardware" and s.get("hardware_overlay_bundle"):
        from .unified_hardware import bundle
        root,m,transfer,name,ini=bundle(folder,s)
        sessions,history=history_location(folder)
        return replace([{"path":name,"file":transfer/name,"source_sha256":s["source_sha256"],"sha256":m["patched_sha256"]},{"path":ini,"file":transfer/ini,"source_sha256":None,"sha256":m["ini_sha256"]}],Path(folder)/"deployment-backups",s["source_sha256"],m["patched_sha256"],name,host,user,password,path,approved=True,allow_unknown_space=True,progress=progress,stopped=stopped,sessions=sessions,history=history)
    if not physical_supported(s):raise ValueError("Physical diagnostic transfer requires a compatible debug console")
    row=selected(folder,s);name=original_name(folder,s)
    sessions,history=history_location(folder)
    return replace([{"path":name,"file":row["path"],"source_sha256":s["source_sha256"],"sha256":row["patched_sha256"]}],Path(folder)/"deployment-backups",s["source_sha256"],row["patched_sha256"],name,host,user,password,path,approved=True,allow_unknown_space=True,progress=progress,stopped=stopped,sessions=sessions,history=history)

def capture(folder,s,host,*,progress=lambda _:None,stopped=lambda:False):
    from .native_overlay import capture as read
    from .xbdm_reader import Monitor
    from .xbox_deploy import local_address
    if not physical_supported(s):raise ValueError("Physical diagnostic capture requires a compatible debug console")
    if s.get("diagnostic_route")=="hardware" and s.get("hardware_overlay_bundle",{}).get("unified"):
        from .unified_hardware import capture
        with Monitor(local_address(host)) as monitor:return capture(folder,s,monitor,stopped=stopped)
    row=selected(folder,s)
    with Monitor(local_address(host)) as monitor:
        return read(str(row["path"])+".xbetune-native.json",monitor,stopped=stopped)

def emulation_due(folder,s):
    state=s.get("native_continuation") or {}
    if state.get("emulator_paused") or s.get("diagnostic_route")=="hardware":return False
    if state.get("emulator_attempted") and "emulator_trials" not in state:return False
    return bool(pending(folder,s,automatic=True))

def emulated_observations(s):
    """Per-candidate observations, not a merged cross-kernel measurement."""
    state=s.get("native_continuation") or {}
    if "emulator_trials" in state:
        from .diagnostic_coverage import projected
        return [r for v in state["emulator_trials"] if v.get("verified_observation") is True for r in projected(v["result"])]
    row=state.get("emulator_result") or {}
    if row.get("environment")=="xemu" and row.get("disc_readback_verified") is True and row.get("live_hook_and_payload_verified") is True:
        return [row]
    return []

def refresh_legacy_suite(s):
    state=s.get("native_continuation") or {}
    if state.get("emulator_attempted") and "emulator_trials" not in state and not state.get("observations") and not state.get("skipped"):
        state["legacy_emulator_result"]=state.pop("emulator_result",{})
        for key in ("completed","emulator_attempted","emulator_paused","emulator_readiness_reason"):state.pop(key,None)
        state["emulator_trials"]=[]
        return True
    return False

def resume_fixed_validation(s):
    """Retry only a previously paused local workspace validation after upgrade."""
    state=s.get("native_continuation") or {}
    if state.get("suite_revision",0)>=SUITE_REVISION or not state.get("emulator_paused") or state.get("skipped"):return False
    result=state.get("emulator_result") or {}
    if result.get("status")!="unavailable" or result.get("reason")!="Storage intersects a discovered function":return False
    state.pop("emulator_paused",None)
    state["suite_revision"]=SUITE_REVISION;state["suite_status"]="in_progress"
    return True

def refresh_partial_suite(s):
    """Rebuild probes once after upgrade; retain previous observations."""
    state=s.get("native_continuation") or {}
    if state.get("skipped") or state.get("observations") or state.get("suite_revision",0)>=SUITE_REVISION:return False
    if state.get("suite_status") not in ("partial","no_observations","sampled","interrupted") or (any(h.get("key")!="baseline" for h in s.get("history",[])) and not __import__("xbetune.memory_preparation",fromlist=["revisit"]).revisit(s)):return False
    old=s.pop("native_continuation",{})
    s["previous_native_continuation"]={k:old[k] for k in ("suite_status","emulator_trials","emulator_result") if k in old}
    for key in ("last_native_overlay_diagnostic","headless_diagnostic_prepared","headless_diagnostic_attempted","headless_diagnostic_blocker"):s.pop(key,None)
    s["native_continuation"]={"suite_revision":SUITE_REVISION}
    return True

def record_emulation(folder,s,result):
    from .auto_pipeline import save
    from .session_log import safe
    state=s.setdefault("native_continuation",{})
    row=pending(folder,s,automatic=not state.get("manual_retry"))
    state.pop("manual_retry",None)
    state["emulator_attempted"]=True
    state["suite_revision"]=SUITE_REVISION
    state.pop("emulator_readiness_reason",None)
    # A late callback from another candidate must not consume the scheduled
    # probe or be mistaken for verified observations. Missing identity on an
    # early unavailable/cancelled result is permitted, but not on success.
    reported=result.get("candidate_sha256") or result.get("patched_sha256")
    if reported is not None and (not row or reported!=row["patched_sha256"]):
        result={"status":"unavailable","reason":"Diagnostic result does not match scheduled candidate"}
    elif result.get("status")=="observed" and (not row or result.get("patched_sha256")!=row["patched_sha256"] or result.get("source_sha256")!=row.get("source_sha256") or result.get("kind")!=row.get("kind")):
        result={"status":"unavailable","reason":"Diagnostic observation identity differs"}
    state["emulator_result"]=safe(result)
    trials=state.setdefault("emulator_trials",[])
    verified=bool(row and result.get("environment")=="xemu" and result.get("disc_readback_verified") is True and result.get("source_sha256")==row.get("source_sha256") and result.get("kind")==row.get("kind") and result.get("patched_sha256")==row["patched_sha256"] and result.get("live_hook_and_payload_verified") is True and result.get("useful") is True)
    # Source SHA in a descriptor is the expanded diagnostic storage parent,
    # not the original game. Keep both identities explicit.
    if row and result.get("status") not in ("cancelled","unavailable"):
        trials.append({"candidate_sha256":row["patched_sha256"],"kind":row["kind"],"verified_observation":verified,"result":safe({**result,"original_game_sha256":s.get("source_sha256")})})
    remaining=pending(folder,s,automatic=True)
    if result.get("status") in ("cancelled","unavailable"):
        state["emulator_paused"]=True
        state["suite_status"]="interrupted"
    elif result.get("user_finished"):
        state.pop("emulator_paused",None);state["completed"]=True
        state["suite_status"]="partial" if any(v.get("verified_observation") for v in trials) else "no_observations"
    elif remaining:
        state.pop("emulator_paused",None)
        state["suite_status"]="in_progress"
    elif any(v.get("verified_observation") and v.get("kind") not in ("loader_entry","private_scratch_selftest") for v in trials):
        state["completed"]=True
        state["suite_status"]="sampled" if all(v.get("verified_observation") and v["result"].get("sample_window_complete") is True for v in trials) else "partial"
    elif result.get("status")=="probe_blocked":
        state["completed"]=True
        state["suite_status"]="no_observations"
    else:
        state["emulator_paused"]=True
        state["suite_status"]="no_observations"
    append(folder,"native_emulator_result",result=result)
    save(folder,s)
    if state.get("completed") or state.get("emulator_paused"):
        from .diagnostic_disc_cache import release
        release(folder,s)
