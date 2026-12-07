"""Research-only triage of raw Companion observations.

Recompute reports from input captures; never trust imported summary flags.
Priorities select the next investigation, not a patch or eligibility change.
The existing memory-preparation, static preflight and verification paths
remain the sole authority for candidate generation and promotion.
"""
from . import companion_capture as C, companion_lifetime as L
from .overlay_companion import summarize as raw_summary

ACTIONS = {
    "repeat_capture": ("Repeat missing or incomplete observations", "Match stage, hardware and instrumentation; keep the baseline."),
    "memory_pressure": ("Investigate available memory before HD", "Use allocation lifetime and arena high-water probes; do not guess capacities."),
    "movie_texture": ("Inspect FMV output textures", "Check native format alternatives, pitch, conversion, sampling and release together."),
    "movie_decoder": ("Inspect FMV decoder and streaming allocations", "Check decoder working-set and paired buffer consumers; never halve a buffer in isolation."),
    "movie_lifetime": ("Investigate in-mission FMV memory transition", "Compare before/during/after playback; scope texture and decoder ownership separately."),
    "graphics_memory": ("Investigate render-target memory", "Reconstruct format, pitch, dimensions, depth, viewport and consumer dependencies."),
    "allocation_failure": ("Investigate allocation failure", "Correlate a failed request with its caller and failure handling; requested size is not physical cost."),
    "timing": ("Investigate frame-time regression", "Separate simulation and rendering; measure waits and workload before changing presentation intervals."),
    "effects": ("Investigate heavy effects", "Profile GPU fence waits and effects workload; do not bypass synchronization."),
    "retained": ("Inspect resources retained across FMV", "Distinguish expected caches and live consumers from delayed releases."),
}
ORDER = tuple(ACTIONS)


def plan(capture, candidate=None, allocation_trace=None):
    base=C.validate(capture)
    chosen=C.validate(candidate) if candidate is not None else base
    summary=C.summarize(chosen)
    comparison=C.compare(base,chosen) if candidate is not None else None
    allocation=L.analyze(chosen,allocation_trace) if allocation_trace is not None else None
    movie_comparison=None
    if candidate is not None and any(r["stage"]=="fmv" for r in chosen["rows"]):
        from .fmv_memory_comparison import compare as compare_movie
        try:movie_comparison=compare_movie([base],[chosen])
        except C.CompanionError as exc:movie_comparison={"status":"comparison_refused","reason":str(exc),"patch_qualification_authorized":False}
    leads={}
    def add(key,score,reason):
        if key not in leads: leads[key]={"key":key,"priority":score,"reasons":[]}
        row=leads[key]
        row["priority"]=max(row["priority"],score)
        if reason not in row["reasons"] and len(row["reasons"])<8:row["reasons"].append(reason)
    if not summary["segments"] or chosen["end_state"]!="finished":
        add("repeat_capture",100,"Missing or incomplete observation session.")
    for seg in summary["segments"]:
        stage=seg["stage"]
        if not seg["memory_coverage"] or not seg["frame_coverage"]:
            add("repeat_capture",80,f"{stage}: one or more metrics lack coverage.")
        if seg["memory_coverage"] and seg["free_bytes"]["min"] < 2*1024**2:
            add("memory_pressure",85,f"{stage}: sampled free memory below 2 MiB.")
            if stage=="fmv":add("movie_lifetime",90,"FMV window shows low observed headroom.")
    for transition in summary["fmv_transitions"]:
        if not transition["coverage"]:continue
        if transition["pre_gameplay_to_fmv_min_drop_bytes"] >= 512*1024:
            add("movie_lifetime",85,"Annotated FMV transition shows a substantial free-memory dip.")
        if transition["post_minus_pre_gameplay_median_bytes"] <= -512*1024:
            add("retained",70,"Post-FMV sampled median remains below pre-FMV median.")
    if comparison:
        for seg in comparison["segments"]:
            if not seg["memory_comparable"] or not seg["frame_comparable"]:
                add("repeat_capture",90,f"{seg['stage']}: paired metric not comparable.")
            for hint in seg["research_hints"]:
                key,score={
                    "investigate_lower_sampled_memory_headroom":("memory_pressure",90),
                    "investigate_sampled_frame_time_regression":("timing",85),
                    "investigate_movie_texture_and_decoder_lifetimes":("movie_lifetime",65),
                    "investigate_effect_workload_and_fence_waits":("effects",65),
                }[hint]
                add(key,score,f"{seg['stage']}: paired sampled observation.")
    if movie_comparison:
        status=movie_comparison["status"]
        if status in ("possible_memory_regression","different_starting_headroom"):
            add("movie_lifetime",90,"Movie-relative memory comparison indicates differing headroom or possible regression.")
        elif status=="possible_timing_regression":add("timing",90,"Movie comparison indicates possible sampled timing regression.")
        elif status in ("repeat_required","incomplete_or_unmatched_movie_windows","comparison_refused"):
            add("repeat_capture",90,"Matched before/during/after movie windows and repeated independent runs are needed.")
    if allocation:
        if not allocation["scope_consistent"]:
            add("repeat_capture",95,"Allocation trace incomplete, ambiguous or lossy.")
        else:
            for site in allocation["sites"]:
                domain=site["domain"]
                if site["failed"]:
                    add("allocation_failure",95,f"Site {site['site_id']} ({domain}) reported allocation failure.")
                if site["fmv_peak_requested_bytes"] >= 256*1024 and domain in ("movie_texture","movie_decoder"):
                    add(domain,90,f"Site {site['site_id']}: FMV-scoped requested bytes, not physical RAM.")
                if domain in ("render_target","depth_surface","shadow") and site["peak_requested_bytes"] >= 1024**2:
                    add("graphics_memory",75,f"Site {site['site_id']}: selected requested-byte peak at least 1 MiB.")
    actions=[]
    for row in sorted(leads.values(),key=lambda x:(-x["priority"],ORDER.index(x["key"]))):
        title,next_step=ACTIONS[row["key"]]
        actions.append({**row,"title":title,"next_step":next_step,"auto_apply":False})
    return {"schema":"xbetune-companion-research-plan-v1","state":"research_only",
            "summary":summary,"comparison":comparison,"allocation":allocation,"fmv_memory_comparison":movie_comparison,
            "actions":actions,"candidate_identity_verified":False,
            "patch_qualification_authorized":False,"memory_reclamation_authorized":False,
            "native_720p_verified":False,"timing_compatibility_verified":False}


def open_report(path, comparison_path=None, allocation_path=None):
    if str(path).lower().endswith(".xbt"):
        C.require(comparison_path is None and allocation_path is None,"Raw telemetry has no paired session scope")
        with open(path,"rb") as stream: report=raw_summary(stream)
        return report
    return plan(C.load(path),C.load(comparison_path) if comparison_path else None,
                L.load(allocation_path) if allocation_path else None)


def display(report):
    """Plain readable debugger text; report stays exportable as structured JSON."""
    def mib(n):
        return "Unavailable" if n is None else f"{n/1024**2:.2f} MiB"
    if report["schema"]=="xbetune-companion-xbt1-observation-v1":
        return ("XBETune | Companion — offline observations\n"
                "Title identity and live connection unverified.\n\n"
                f"Records: {report['record_count']} | Missing: {report['missing_sequence_records']}\n"
                f"Lowest sampled free RAM: {mib(report['memory']['lowest_sampled_free_bytes'])}\n"
                "No automatic patch decisions.")
    out=["XBETune | Companion — research only",
         "Imported scope and runtime identity are not independently verified.",""]
    for seg in report["summary"]["segments"]:
        mem=seg["free_bytes"]
        frame=seg["sampled_frame_us"]
        out.append(f"{seg['stage'].replace('_',' ').title()} · {seg['samples']} samples")
        out.append("  Lowest sampled free RAM: "+mib(mem["min"] if mem else None))
        out.append("  Sampled p95 frame time: "+(f"{frame['p95']/1000:.2f} ms" if frame else "Unavailable"))
        if not seg["memory_coverage"] or not seg["frame_coverage"]:out.append("  Incomplete metric coverage")
    if report["comparison"]:
        out.extend(["","Paired observations"])
        for seg in report["comparison"]["segments"]:
            delta=seg["sampled_p95_frame_delta_us"]
            out.append(f"  {seg['stage']}: free RAM delta {mib(seg['minimum_sampled_free_delta_bytes'])}; "
                       +("frame delta unavailable" if delta is None else f"sampled p95 delta {delta/1000:+.2f} ms"))
    movie=report.get("fmv_memory_comparison")
    if movie:
        out.extend(["","Movie-relative memory comparison", "  "+movie["status"].replace("_"," ").capitalize()])
        if movie.get("reason"):out.append("  "+movie["reason"])
        for pair in movie.get("pairs",[]):
            for w in pair["windows"]:
                if w["delta"] is None:out.append("  Incomplete before/during/after playback coverage");continue
                d=w["delta"]
                out.append(f"  Movie minimum delta {mib(d['movie_minimum_bytes'])}; dip reduction {mib(d['movie_dip_reduction_bytes'])}; post-movie relative recovery {mib(d['post_minus_pre_improvement_bytes'])}")
        out.append("  Sampled headroom only; not measured heap savings or patch qualification.")
    if report["allocation"]:
        allocation=report["allocation"]
        out.extend(["","Selected allocator observations",
                    "  Peak requested bytes: "+mib(allocation["observed_peak_requested_bytes"]),
                    "  Live requested bytes: "+mib(allocation["observed_live_requested_bytes"])])
        if allocation["faults"]:out.append("  Incomplete: "+", ".join(allocation["faults"]))
        for site in allocation["sites"][:32]:
            out.append(f"  {site['label']} ({site['domain']}): peak "+mib(site["peak_requested_bytes"])+f"; failures {site['failed']}")
        if len(allocation["sites"])>32:out.append("  Additional sites in exported snapshot.")
    out.extend(["","Suggested investigations"])
    for row in report["actions"]:out.extend([row["title"],"  "+row["next_step"]])
    if not report["actions"]:out.append("No specific lead from these observations.")
    out.extend(["","No patches applied or qualified."])
    return "\n".join(out)
