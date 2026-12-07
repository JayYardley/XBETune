"""Original-resolution memory preparation before HD development.

Static heap recognition is not evidence of unused or reclaimable memory.
Only the existing exact arena/checkpoint/paired-comparison gate authorizes
a heap experiment. No arbitrary free calls or blind heap-size reductions.
"""
from .patch import PatchError

MEMORY_SCAN_REVISION=220

def supported(s):
    h=s.get("hardware",{})
    return (s.get("hardware_confirmed") is True and h.get("ram_mb") in (64,128)
            and h.get("cable")=="component" and h.get("environment") in ("original_xbox","xemu")
            and not s.get("executable_scope",{}).get("multi_executable")
            and any(r.get("key")=="baseline" and r.get("outcome")=="works" for r in s.get("history",[])))

def first_hd(s):
    return supported(s) and (not any(r.get("key")!="baseline" for r in s.get("history",[])) or revisit(s))

def revisit(s):
    # Re-enter original-mode recovery on an upgraded failed HD session;
    # preserve failed plan hashes, never restart an already working HD path.
    m=s.get("memory_preparation") or {}
    rows=[r for r in s.get("history",[]) if r.get("key")!="baseline"]
    return bool(rows and s.get("hardware",{}).get("ram_mb")==64 and m and
                not m.get("heap_recovery_verified") and
                all(r.get("outcome") not in (None,"works") for r in rows) and
                (s.get("memory_revisit_revision")==MEMORY_SCAN_REVISION or
                 m.get("memory_scan_revision",0)<MEMORY_SCAN_REVISION))

def due(s):
    from .qualification import requested
    return (s.get("phase")=="prepare" and first_hd(s) and not s.get("qualification_return")
            and (not requested(s) or bool(s.get("baseline_overlay_result")))
            and (not s.get("memory_preparation") or (
                not s["memory_preparation"].get("heap_recovery_verified")
                and s["memory_preparation"].get("memory_scan_revision",0)<MEMORY_SCAN_REVISION)))

def awaiting(s):
    m=s.get("memory_preparation") or {}
    return (s.get("phase")=="prepare" and first_hd(s) and m.get("source_sha256")==s.get("source_sha256")
            and m.get("status")=="awaiting_measurement")

def scan(x,res,s,*,media=None,stopped=lambda:False):
    from . import heap_inventory,arena_capacity,allocation_inventory,recovery_workspace,tagged_pool,pushbuffer_recovery,tagged_pool_recovery
    out={"source_sha256":x.sha256(),"status":"no_supported_reduction",
         "ram_mib":s["hardware"]["ram_mb"],"heap_recovery_verified":False,
         "observed_reclaimed_bytes":None,"nominal_color_depth_increase_bytes":(1280*720-640*480)*8,
         "note":"No supported heap reduction established; no physical RAM recovered yet."}
    errors=[]
    for name,fn in (("heap_inventory",heap_inventory.summary),("arena_capacity",arena_capacity.summary),("allocation_inventory",allocation_inventory.summary),("tagged_pool_inventory",tagged_pool.summary),("pushbuffer_inventory",pushbuffer_recovery.summary),("tagged_pool_backing_inventory",tagged_pool_recovery.summary)):
        try:out[name]=fn(x,res)
        except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError) as exc:errors.append(name+": "+str(exc)[:160])
    try:choices=recovery_workspace.ranked_arena_choices(x,res,out["ram_mib"],include_expanded=True)
    except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError) as exc:
        choices=[];errors.append("arena measurement: "+str(exc)[:160])
    out["eligible_arena_count"]=len(choices)
    out["expanded_arena_count"]=sum(isinstance(c,(tuple,list)) and len(c)==5 and c[3] is None for c in choices)
    out["memory_scan_revision"]=MEMORY_SCAN_REVISION
    from . import frame_analysis,nv2a_dependencies,render_dependencies,simulation_risk
    out["performance_preparation"]={"status":"static_analysis_only","frame_pacing":None,"gpu":None,"render_dependencies":None}
    for key,fn in (("frame_pacing",frame_analysis.summary),("gpu",nv2a_dependencies.summary),("render_dependencies",render_dependencies.inventory),("simulation_risk",simulation_risk.inventory)):
        try:out["performance_preparation"][key]=fn(res)
        except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError) as exc:errors.append(key+": "+str(exc)[:160])
    out["performance_preparation"]["note"]="Original-mode timing and GPU dependency analysis. No measured performance improvement or blind timing edits."
    from .offline_trace import capability as offline_capability
    out["offline_trace_capability"]=offline_capability(x)
    from .offline_inject import discover as offline_sites
    try:out["offline_trace_capability"]["reviewable_startup_sites"]=offline_sites(x,res)
    except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError) as exc:errors.append("Offline trace sites: "+str(exc)[:160])
    from .fmv_memory import summary as fmv_summary
    try:out["fmv_memory_inventory"]=fmv_summary(x,res)
    except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError) as exc:errors.append("FMV memory: "+str(exc)[:160])
    from . import fmv_texture_research as movie
    try:
        asset_inventory=movie.assets(media,stopped=stopped)
        path_inventory=movie.paths(res,stopped=stopped)
        # Session logs may be shared; do not include game asset filenames.
        out["fmv_asset_inventory"]={k:v for k,v in asset_inventory.items() if k!="assets"}
        out["fmv_texture_paths"]=path_inventory
        out["fmv_texture_review"]=movie.review(asset_inventory,path_inventory)
        from .fmv_selector import inspect as selector_inspect
        out["fmv_selector_leads"]=selector_inspect(x,res,stopped=stopped)
        from . import fmv_copy_flow
        out["fmv_copy_flow"]=fmv_copy_flow.inspect(x,res,stopped=stopped)
        out["fmv_format_dependency_review"]=fmv_copy_flow.review(out["fmv_selector_leads"],out["fmv_copy_flow"])
        from . import fmv_wrapper_flow
        out["fmv_wrapper_flow"]=fmv_wrapper_flow.inspect(x,res,stopped=stopped)
        from . import fmv_wrapper_creation
        out["fmv_wrapper_creation"]=fmv_wrapper_creation.inspect(x,res,out["fmv_wrapper_flow"],stopped=stopped)
        from . import fmv_wrapper_table
        out["fmv_wrapper_table"]=fmv_wrapper_table.inspect(x,res,stopped=stopped)
        from . import fmv_resource_link
        out["fmv_resource_links"]=fmv_resource_link.inspect(x,res,out["fmv_selector_leads"],out["fmv_copy_flow"],stopped=stopped)
        from . import fmv_lifetime_audit
        out["fmv_lifetime_audit"]=fmv_lifetime_audit.inspect(x,res,out["fmv_resource_links"],stopped=stopped)
        link_rows=out["fmv_resource_links"]["links"]
        complete=not any(out[k].get("truncated") for k in ("fmv_selector_leads","fmv_copy_flow","fmv_resource_links"))
        out["fmv_runtime_plan"]={"status":"unique_creation_observation_lead" if complete and len(link_rows)==1 and not stopped() else "additional_linkage_required",
            "probe_kind":"fmv_texture_result","copy_probe_kind":"fmv_copy_arguments","combined_probe_kind":"fmv_combined_observation","resource_trace_kind":"fmv_resource_trace",
            "unique_copy_observation_lead":not out["fmv_copy_flow"].get("truncated") and len(out["fmv_copy_flow"]["leads"])==1 and not stopped(),"static_only":True,
            "probe_placement_verified":False,"patch_eligible":False,
            "note":"Optional passive creation observation in the existing debugger; no new mandatory test."}
    except (OSError,ValueError,TypeError,AttributeError,KeyError,RuntimeError) as exc:
        errors.append("FMV texture research: "+type(exc).__name__)
    from .video_table import report
    out["video_mode_investigation"]=report(res,s)
    # Current guided capture is supported on real hardware with an XBDM
    # monitor. No new mandatory test if no verifiable probe can be placed.
    if choices:
        if s["hardware"].get("environment")=="original_xbox" and s["hardware"].get("bios")=="Cerbios debug":
            out.update(status="awaiting_measurement",note="Recognized arena measurement available. XBETune can allocate its own RX/RW probe workspace. Test original-mode memory use before authorizing reduction.")
        else:
            out.update(status="measurement_requires_debugger",note="Recognized arena leads, but verified physical memory comparison requires a compatible debug monitor.")
    if errors:out["analysis_limits"]=errors
    if out["status"]=="no_supported_reduction" and (any(e.startswith(("heap_inventory:","arena_capacity:","allocation_inventory:","arena measurement:")) for e in errors) or (out.get("arena_capacity") or {}).get("truncated")):
        out.update(status="analysis_incomplete",note="Memory discovery incomplete; no physical RAM recovery established. Unknown allocations are not evidence of zero reclaimable RAM.")
    from .depth_format_leads import inspect as depth_leads
    try:out["depth_format_leads"]=depth_leads(x,res,target=tuple(s.get("target",[1280,720])))
    except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError) as exc:out.setdefault("analysis_limits",[]).append("Depth format: "+str(exc)[:160])
    from .budget import preparation_budget
    out["presentation_memory_budget"]=preparation_budget(res,tuple(s.get("target",[1280,720])))
    # Keep the legacy report field for consumers, but account for the front
    # buffer as well as backbuffer and depth rather than two surfaces only.
    out["nominal_color_depth_increase_bytes"]=out["presentation_memory_budget"]["nominal_increase_bytes"]
    counts=(out.get("allocation_inventory") or {}).get("counts",{})
    out["unclassified_allocation_count"]=sum(v for k,v in counts.items() if k.endswith("_unclassified"))
    from .native_continuation import baseline_metrics
    metrics=baseline_metrics(s)
    if metrics:
        out["instrumented_original_metrics"]=metrics
        free=metrics.get("minimum_available_bytes")
        if type(free)==int:
            required=out["nominal_color_depth_increase_bytes"]
            out["sampled_headroom"]={"nominal_hd_increase_bytes":required,"sampled_minimum_available_bytes":free,"nominal_shortfall_bytes":max(0,required-free),"qualified":False,"estimated_aligned_hd_increase_bytes":out["presentation_memory_budget"]["estimated_aligned_increase_bytes"],"note":"Includes front/back/depth. Sampled original-mode free pages are not proof of contiguous allocation capacity or a complete gameplay memory budget."}
    for observation in (s.get("native_continuation") or {}).get("observations",[]):
        if observation.get("kind")=="allocation_observation" and observation.get("running_disk_identity_verified") is True and observation.get("live_hook_and_payload_verified") is True:
            out["runtime_allocation_observations"]={k:observation[k] for k in ("allocation_sites","observed_site_count","scope") if k in observation}
    from .native_continuation import emulated_observations
    emulated=[]
    for emulator in emulated_observations(s):
        entry={k:emulator[k] for k in ("kind","source_sha256","patched_sha256","original_game_sha256","allocation_sites","observed_site_count","display_mode_observations","last_completed_request","last_entered_request","scanout_observed","memory_sample_valid","total_physical_pages","available_pages","minimum_available_pages","ram_profile_mib","presentation_calls_per_second","sample_scope","firmware_profile","sample_window_complete","sample_count","run_seconds","navigation","runtime_fault_observed","arena_call_va","capacity_bytes","peak_observed_bytes","writer_store_vas","writer_observations","observed_writers","writer_count","fault_flags","render_targets","surface_sites","runtime_viewports","surface_event_count","allocation_lifetime_ledgers","tagged_pool_observations","surface_graph_stable_samples","surface_graph_ambiguities") if k in emulator}
        entry.update(physical_hardware_verified=False,reclaimed_bytes_verified=False)
        if entry.get("memory_sample_valid") is True:
            total,free,minimum=(entry.get(k) for k in ("total_physical_pages","available_pages","minimum_available_pages"))
            if all(type(y)==int for y in (total,free,minimum)) and 0<=minimum<=free<=total<=s["hardware"]["ram_mb"]*256:
                entry["sampled_emulator_headroom_bytes"]=minimum*4096
                entry["nominal_hd_shortfall_bytes"]=max(0,out["nominal_color_depth_increase_bytes"]-minimum*4096)
                entry["headroom_qualified"]=False
        emulated.append(entry)
    if emulated:
        out["emulated_original_diagnostics"]=emulated[0]
        out["emulated_diagnostic_trials"]=emulated
        out["emulated_diagnostic_suite_status"]=(s.get("native_continuation") or {}).get("suite_status","legacy_single_sample")
    # Prefer a concrete original-mode trial when exact emulator high-water
    # evidence can produce one. The physical comparison route is retained.
    try:
        from .runtime_refinement import arena_trials
        eligible=arena_trials(x,res,s)
        pools=tagged_pool_recovery.candidates(x,res,s)
        out["runtime_tagged_pool_trial_count"]=len(pools)
        if not pools and (out.get("tagged_pool_backing_inventory") or {}).get("structures"):
            out["tagged_pool_trial_blocker"]="Root backing size discovered; no matching stable peak/free evidence with adequate headroom. No blind reduction."
        eligible+=pools
        out["runtime_arena_trial_count"]=len(eligible)-len(pools)
        if eligible:
            out.update(status="runtime_trial_ready",note="Measured checked arena or tagged root pool supports an isolated original-mode capacity experiment. Physical savings not established.")
    except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError) as exc:
        out["runtime_arena_trial_blocker"]=str(exc)[:240]
    # Keep exact completed trials across upgrades, but permit new methods
    # to run within a fresh bounded budget. Do not erase negative evidence.
    old=s.get("memory_preparation") or {}
    if old.get("source_sha256")==x.sha256():
        trials=old.get("optimization_trials",[])
        if trials:
            out["optimization_trials"]=trials
            out["optimization_generation_start"]=len(trials)
            out["working_optimization_count"]=sum(t.get("outcome")=="works" for t in trials)
    from .native_research import plan as research_plan
    research=research_plan(s,nominal_hd_bytes=out["nominal_color_depth_increase_bytes"])
    if research["observations"]:out["native_research"]=research
    from .fmv_format_trial import baseline as fmv_baseline,eligible as fmv_candidates
    out["fmv_baseline_observed"]=fmv_baseline(s)
    out["runtime_fmv_trial_count"]=0
    if out["fmv_baseline_observed"] and not stopped():
        try:out["runtime_fmv_trial_count"]=len(fmv_candidates(x,res,s))
        except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError) as exc:out["fmv_trial_blocker"]=str(exc)[:200]
        if out["runtime_fmv_trial_count"] and out["status"]=="no_supported_reduction":
            out.update(status="runtime_trial_ready",note="Original movie format has a compatible selected runtime observation and a structurally eligible independent trial. Physical savings unverified.")
        elif not out["runtime_fmv_trial_count"]:
            out.setdefault("fmv_trial_blocker","Selected runtime evidence exists, but no complete independent native movie format group passed reconstruction.")
    # The observed free-memory minimum is a sample, not a verified reclaimable heap.
    return out

def skip(folder,s):
    from . import auto_pipeline as A
    if not awaiting(s):raise A.PipelineError("No original-mode memory measurement awaiting a decision")
    s["memory_preparation"].update(status="continued_without_heap_change",note="Original heap capacities retained; measurement was not completed.")
    A.save(folder,s)

def prefer_lean(s):
    m=s.get("memory_preparation") or {}
    return (first_hd(s) and s["hardware"]["ram_mb"]==64 and
            m.get("source_sha256")==s.get("source_sha256") and m.get("status")!="awaiting_measurement"
            and not m.get("heap_recovery_verified"))
