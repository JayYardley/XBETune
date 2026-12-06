"""Presentation-only, identity-bound results; never authorizes patches."""
NAMES={"memory_timing_observation":"Memory and timing","allocation_metrics_observation":"Allocator memory","allocation_observation":"Allocation tracking","allocation_lifetime_observation":"Allocation lifetimes","display_mode_observation":"Display mode","display_mode_entry_observation":"Display entry","scanout_observation":"Framebuffer scanout","arena_highwater_observation":"Heap high-water mark","surface_graph_observation":"Render-target graph"}
def summary(s):
    state=s.get("native_continuation") or {}
    trials=state.get("emulator_trials") or []
    good=[v for v in trials if v.get("verified_observation") is True and v.get("result",{}).get("original_game_sha256")==s.get("source_sha256")]
    from .diagnostic_coverage import projected
    results=[r for v in good for r in projected(v["result"])]
    out={"verified":len(good),"samples":sum(max(0,v["result"].get("sample_count",0)) for v in good if type(v["result"].get("sample_count"))==int),
         "reused":sum(v["result"].get("media_reused") is True for v in good),"rows":[],
         "status":state.get("suite_status","ready"),"reason":(state.get("emulator_result") or {}).get("reason","")}
    for v in trials:
        r=v.get("result") or {}
        if v in good and v.get("kind")=="unified_observation":
            out["rows"].append(("Unified gameplay session","Observed"))
            for part in projected(r):out["rows"].append((NAMES.get(part.get("kind"),part.get("kind","Diagnostic")),"Observed" if part.get("sample_window_complete") else "Partial evidence"))
            for kind in (r.get("coverage") or {}).get("missing_components",[]):out["rows"].append((NAMES.get(kind,kind),"Not exercised"))
            continue
        out["rows"].append((NAMES.get(v.get("kind"),str(v.get("kind","Diagnostic")).replace("_"," ")),
                            "Observed" if v in good else "Blocked before launch" if r.get("status")=="probe_blocked" else "Not verified"))
    physical=state.get("physical_unified_result") or {}
    if physical.get("running_disk_identity_verified") and physical.get("live_hook_and_payload_verified"):
        out["verified"]+=1
        for v in projected(physical):out["rows"].append((NAMES.get(v.get("kind"),v.get("kind","Diagnostic")),"Physical snapshot"))
    if out["status"]=="interrupted" and out["reason"]:
        out["rows"].append(("Pending diagnostic","Interrupted"))
    for r in reversed(results):
        total,free,low=(r.get(k) for k in ("total_physical_pages","available_pages","minimum_available_pages"))
        if r.get("memory_sample_valid") is True and all(type(x)==int for x in (total,free,low)) and total==s.get("hardware",{}).get("ram_mb",0)*256 and 0<=low<=free<=total:
            out.update(free_mib=free/256,minimum_mib=low/256,total_mib=total/256);break
    visuals=[(v.get("result") or {}).get("visual_evidence") or {} for v in trials]
    states={v.get("screen_capture_status") for v in visuals}
    out["screen_captured"]="nonblack_surface_observed" in states
    out["screen_status"]="Image collected" if out["screen_captured"] else "Emulator window only (not framebuffer proof)" if "window_only" in states else "Captured surface near-black" if "all_near_black" in states else "Capture unavailable — game output unknown"
    out["optimization_trials"]=len((s.get("memory_preparation") or {}).get("optimization_trials") or [])
    return out
