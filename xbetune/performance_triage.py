"""Evidence-bounded performance investigation routing.

Recommendations are not bottleneck proofs, safe patch locations, or
compatibility outcomes. Standalone instrumented traces stay separate from
ordinary test reports. Public self-reports cannot authorize writes.
"""
from statistics import median
from . import reports as R

def advice(code,priority,evidence,action):
    return {"code":code,"priority":priority,"evidence":evidence,"next_action":action}

def for_report(report):
    """Derive a deterministic queue from an ordinary structured observation."""
    if not R.valid(report):return []
    if report.get("baseline")!="yes":
        return [advice("confirm_baseline",100,"Original compatibility is unconfirmed.","Test the original game on the same hardware first.")]
    if report.get("outcome") not in ("slow","fmv","freeze","black_screen","crash","no_improvement"):return []
    from .failure_diagnosis import clean_counts
    from .frame_analysis import clean as clean_timing
    probe=report.get("stage_probe")
    out=[]
    from .sync_research import guidance,single
    timing_wait=single(probe)
    if timing_wait:
        finding=guidance(probe)
        out.append(advice(timing_wait["classification"],85 if timing_wait["classification"]=="selected_wait_dominant" else 65,*finding))
    pressure=R.clean_allocation_pressure(probe)
    counts=clean_counts(probe)
    if pressure and pressure["failure_observed"]:
        cls=pressure.get("classification")
        if pressure.get("constraint_class") in ("empty_or_reversed_window","non_power_of_two_alignment","request_exceeds_window"):
            out.append(advice("allocation_request_constraints",105,"The failed allocation has invalid or insufficient declared address-window/alignment constraints.","Review original call arguments and size calculation. Do not prioritize heap reduction on this observation alone."))
        elif cls=="post_failure_aggregate_shortfall":
            out.append(advice("memory_cost",100,"Available pages after a null return were below the rounded request.","Review independently recognized lower-cost graphics configurations. Repeat the measurement."))
        elif cls=="aggregate_sufficient_cause_unknown":
            out.append(advice("allocation_constraints",100,"Aggregate pages could cover the failed request; contiguity is unknown.","Inspect physical bounds, alignment and contiguous availability. Do not infer that a smaller heap is safe."))
        else:
            out.append(advice("allocation_constraints",90,"Selected contiguous allocator returned null; usable statistics are unavailable.","Inspect exact request and obtain a failure-time memory observation."))
    if counts and counts.get("null_returns"):
        out.append(advice("allocation_failure",90,"Selected allocation returned null; cause is unknown.","Inspect request size, allocator constraints and independently supported memory-cost reductions."))
    for validator in (R.clean_memory_ledger,R.clean_memory_trace):
        s=validator(probe)
        if s and s.get("null_returns") and not s.get("fault_flags") and not s.get("overflow"):
            out.append(advice("allocation_failure",90,"Selected allocation trace contains a null return.","Review lifetime and allocation constraints; no automatic heap edit."))
            break
    if counts and counts["mode"]=="return" and counts["returned"] and counts["last_hresult"]&0x80000000:
        out.append(advice("call_error",95,"Selected call returned a failing HRESULT.","Investigate the selected call and its arguments before tuning performance."))
    from .memory_checkpoints import clean_profile
    profile=clean_profile(report.get("memory_checkpoints"),report.get("patched_sha256"))
    if profile:
        s=profile["summary"];intervals=s["intervals"]
        if s["initial_null_returns"] or any(v["null_returns_delta"] for v in intervals):
            out.append(advice("checkpoint_allocation_failure",92,"A scoped ledger recorded null allocation returns before or between identified checkpoints.","Repeat the affected interval with an exact request and failure-time physical-page diagnostic; a null return does not establish a safe heap reduction."))
        if any(v["peak_increase_bytes"]>=2*1048576 for v in intervals):
            out.append(advice("checkpoint_peak_growth",78,"The tracked high-water mark increased by at least 2 MiB between checkpoints.","Reproduce the largest-growth interval using the same save and route. Retain headroom; investigate temporary allocations and physical pages before reducing capacity."))
        if any(v["requested_bytes_delta"]<=-2*1048576 and v["matched_releases_delta"] for v in intervals):
            out.append(advice("checkpoint_release_activity",65,"Tracked requested bytes decreased alongside matched releases between checkpoints.","Investigate resource lifetime and whether the allocations recur. A decrease is not proof of unused arena capacity or reclaimed physical pages."))
    from .allocation_order import clean as clean_order
    order=clean_order(report.get("allocation_order"))
    if order and order["pairs"] and not order["truncated"]:
        out.append(advice("allocation_order_lead",58,"A large immediate contiguous request precedes a graphics-context request on a bounded static straight-line path.","Measure the later request and compare memory pressure across startup checkpoints. Do not reorder calls or reserve memory early without dependency and lifetime evidence."))
    from .allocation_dependencies import clean as clean_dependencies
    dependencies=clean_dependencies(report.get("allocation_dependencies"))
    if dependencies and not dependencies["truncated"] and dependencies["counts"]["larger_later_candidates"]:
        out.append(advice("allocation_dependency_candidate",59,"A larger later allocation has a narrow local constant-argument and distinct-result-slot ordering lead.","Inspect all result-slot consumers, allocator side effects and asynchronous access. Reproduce the allocation failure with linked physical-page and lifetime observations before any isolated ordering experiment. Local independence is not permission to reorder."))
    if dependencies and not dependencies["truncated"] and dependencies["counts"].get("larger_later_gap_candidates"):
        out.append(advice("allocation_early_reservation_lead",60,"A larger later allocation is separated by a bounded sequence of exact global initialization writes.","An isolated earlier-reservation test may be possible after matched local runtime and consumer checks. Unknown concurrent access and allocator side effects remain risks."))
    from .allocation_consumers import clean as clean_consumers
    consumers=clean_consumers(report.get("allocation_consumers"))
    if consumers and consumers["slots"]:
        c=consumers["counts"]
        if consumers["truncated"] or any(c[k] for k in ("other_write","read_escape","read_unresolved","address_reference","unresolved_reference")):
            out.append(advice("allocation_consumer_blockers",80,"Indexed result-pointer consumers include additional writers, escapes, unresolved references or incomplete coverage.","Investigate the identified consumers and aliases before any ordering experiment. Missing indexed references cannot establish independence."))
        else:
            out.append(advice("allocation_consumer_review",59,"The bounded indexed consumer audit found no explicit escape or additional writer.","Review indirect callers, data-table aliases, concurrent access and failure handling; this is not proof of safe allocation reordering."))
        if c.get("read_null_branch"):
            out.append(advice("allocation_failure_branch",77,"An indexed pointer null comparison has a decoded zero/nonzero branch.","Inspect both paths for cleanup, early return and error propagation. A branch alone is not proof of graceful failure."))
        paths=consumers.get("failure_paths",{})
        if paths.get("null_unresolved"):
            out.append(advice("allocation_failure_path_unresolved",79,"A null-result branch could not be followed to a bounded return.","Investigate its unresolved calls or control flow before changing allocation order."))
        if paths.get("null_cleanup_return"):
            out.append(advice("allocation_cleanup_path",78,"A bounded null path includes a recognized release call and a return.","Inspect the cleanup argument lifetime and callers; do not assume cleanup or recovery succeeds."))
        if paths.get("null_constant_return"):
            out.append(advice("allocation_error_return",73,"A bounded null path sets an explicit return value.","Inspect caller interpretation of the return value before any ordering experiment."))
        callers=consumers.get("caller_paths",{}).get("counts",{})
        if callers.get("overwritten") or callers.get("allocation_without_check"):
            out.append(advice("allocation_caller_unchecked",82,"A direct caller overwrites a selected return value or reaches another allocation without a recognized check.","Inspect caller return semantics and subsequent allocation requirements. This is a conditional static path, not proof of an ignored error."))
        if callers.get("checked_branch") or callers.get("propagated"):
            out.append(advice("allocation_caller_propagation",75,"A direct caller checks or forwards a selected explicit null-path return value.","Review the conditional branch and higher-level caller outcome before proposing an ordering experiment."))
        if c.get("read_leaf_dereference") or c.get("read_release"):
            out.append(advice("allocation_cross_function_consumer",61,"Exact direct leaf read or matching-family release consumer recognized.","Review pointer ownership, release timing and caller dependencies before a separate ordering experiment."))
    timing=clean_timing(report.get("timing_inventory"))
    inv=R.clean_allocation_inventory(report.get("allocation_inventory"))
    # Static recognition only suggests which independent measurement might
    # be feasible. It never establishes which code is expensive.
    if report["outcome"] in ("slow","no_improvement","fmv"):
        if timing and timing["counts"]["presentation_call"]:
            out.append(advice("measure_presentation",60,"Named presentation call recognized statically.","Measure presentation-call activity in a repeatable scene."))
            if timing["counts"]["linked_interval"] and not timing["truncated"]:
                out.append(advice("review_pacing",45,"Linked presentation interval recognized; value and live behavior need checking.","Review a supported isolated pacing experiment after baseline measurement."))
            if inv and not inv["truncated"] and inv["counts"]["surface_link"]+inv["counts"]["graphics_context"]==1:
                out.append(advice("correlate_activity",55,"One graphics allocation lead and a presentation call were recognized.","Try the isolated correlated trace if exact call and storage checks pass."))
        if report["outcome"]=="fmv":
            out.append(advice("cinematic_checkpoint",70,"Tester reported cinematic or menu trouble.","Compare memory and presentation activity at the same cinematic checkpoint."))
        if report.get("target")==[1280,720]:
            out.append(advice("compare_resolution",50,"720p is the requested target, not a measured rendering resolution.","Compare equivalent gameplay scenes at original mode and the candidate mode. Review framebuffer costs."))
    if not out:
        out.append(advice("collect_observation",20,"No validated evidence distinguishes a performance bottleneck.","Collect matched symptom, scene and hardware observations."))
    unique={}
    for item in out:
        if item["code"] not in unique or item["priority"]>unique[item["code"]]["priority"]:unique[item["code"]]=item
    return sorted(unique.values(),key=lambda a:(-a["priority"],a["code"]))

def for_trace(trace,*,source,patched):
    """Recompute from bounded local interval data; never trust summary flags."""
    if not isinstance(trace,dict) or not R.hashval(source) or not R.hashval(patched) or source==patched or trace.get("source_sha256")!=source or trace.get("patched_sha256")!=patched:return []
    mode=trace.get("schema")
    if mode not in ("xbetune-presentation-timestamps-v1","xbetune-presentation-allocation-v1"):return []
    if trace.get("samples")!=64 or trace.get("interval_count")!=63 or type(trace.get("skipped_calls"))!=int or trace["skipped_calls"] not in (0,120,600):return []
    ticks=trace.get("interval_ticks")
    if not isinstance(ticks,list) or len(ticks)!=63 or any(type(v)!=int or not 0<v<=0xffffffffffffffff for v in ticks):return []
    threshold=2*median(ticks);long=[i for i,t in enumerate(ticks) if t>threshold]
    if mode=="xbetune-presentation-allocation-v1":
        if type(trace.get("allocator_ordinal"))!=int or trace["allocator_ordinal"] not in (14,15,165,166) or trace.get("allocation_context") not in ("surface_link","graphics_context"):return []
        rows=trace.get("intervals")
        if not isinstance(rows,list) or len(rows)!=len(ticks):return []
        active=[];nulls=0
        for i,(row,t) in enumerate(zip(rows,ticks)):
            if not isinstance(row,dict) or type(row.get("ticks"))!=int or row["ticks"]!=t:return []
            keys=("allocation_entries","allocation_returns","null_returns")
            if any(type(row.get(k))!=int or not 0<=row[k]<=0xffffffff for k in keys) or row["null_returns"]>row["allocation_returns"]:return []
            if any(row[k] for k in keys):active.append(i)
            nulls+=row["null_returns"]
        if nulls:
            return [advice("trace_allocation_failure",90,"A selected allocator returned null during the recorded intervals.","Capture request constraints and failure-time memory statistics; do not infer heap size.")]
        if set(active)&set(long):
            return [advice("trace_overlap",70,"Selected allocation activity coincided with long presentation intervals.","Repeat matched traces and inspect the selected allocation path. Association does not establish a cause.")]
        if long:
            return [advice("trace_unexplained_intervals",60,"Long intervals occurred without observed activity from the selected allocator.","Investigate other allocation sites, synchronization and streaming; selected-site silence does not rule out memory.")]
    elif long:
        return [advice("trace_long_intervals",60,"Some selected call intervals exceed twice the median.","Repeat the trace in a reproducible scene and investigate timing or resource activity.")]
    return [advice("trace_no_long_intervals",20,"No selected interval exceeded twice the median in this finite capture.","Repeat in a representative stress scene; this does not establish smooth displayed frames.")]
