"""Conservative diagnostic routing; observations are not proof of cause.

Only exact locally associated reports may influence candidate ordering.
No inferred failure stage from missing observations or zero counters.
"""
from . import reports as R

def uint(v):return type(v)==int and 0<=v<=0xffffffff

def clean_counts(sample):
    if not isinstance(sample,dict):return None
    mode=sample.get("mode")
    entered=sample.get("entered")
    if not uint(entered):return None
    if mode=="counter":return {"mode":mode,"entered":entered,"returned":None,"last_hresult":None}
    returned=sample.get("returned")
    if not uint(returned) or returned>entered:return None
    if mode=="return":
        hr=sample.get("last_hresult")
        if returned and not uint(hr):return None
        if not returned and hr is not None:return None
        return {"mode":mode,"entered":entered,"returned":returned,"last_hresult":hr}
    if mode not in ("allocation","memory_pair"):return None
    null=sample.get("null_returns");size=sample.get("last_request_bytes")
    if not uint(null) or null>returned or not uint(size):return None
    ordinal=sample.get("allocator_ordinal")
    if ordinal is None and mode=="allocation" and "allocator_ordinal" not in sample:pass # legacy, family unknown
    elif type(ordinal)!=int or ordinal not in (14,15,165,166):return None
    result={"mode":mode,"entered":entered,"returned":returned,"null_returns":null,"last_request_bytes":size}
    if ordinal is not None:result["allocator_ordinal"]=ordinal
    if mode=="memory_pair":
        releases=sample.get("release_entries")
        if not uint(releases):return None
        result["release_entries"]=releases
    return result

def classify(report):
    def result(code,observation,next_action,memory=False):
        return {"code":code,"observation":observation,"next_action":next_action,"memory_priority":memory}
    if report.get("baseline")!="yes":
        return result("baseline_unknown","Original compatibility not established.","Confirm the unmodified game first.")
    from .reservation_probe import clean as clean_reservation
    reservation=clean_reservation(report.get("stage_probe"))
    if reservation:
        c=reservation["classification"]
        if c=="not_reached":return result("reservation_not_reached","The selected guarded ordering block was not observed.","Check the correct test executable and earlier initialization failure.")
        if c=="incomplete":return result("reservation_incomplete","A selected reservation invocation had not completed at capture.","Repeat at a stable checkpoint; do not infer which request failed without a return observation.")
        if reservation.get("release_returned"):
            if reservation["fallback_a_null"] or reservation["fallback_b_null"]:return result("reservation_recovery_failed","Unpublished reservation release returned, but a fallback allocation still failed.","Retain both tests. Review memory cost and physical constraints; release return does not prove reclaimed pages.",True)
            return result("reservation_recovery_returned","A reservation release returned and the measured fallback allocations returned non-null.","Compare visible results against both uninstrumented tests; do not infer native resolution or general compatibility.")
        if reservation["reserved_a_null"]:return result("reservation_shifted_failure","Early reservation succeeded but the earlier engine allocation returned null.","Do not promote this ordering as a memory fix. A separately reviewed release-and-retry experiment may be available with exact local evidence.",True)
        if reservation["fallback_a_null"] or reservation["fallback_b_null"]:return result("reservation_fallback_failure","An allocation returned null on the original-order fallback path.","Retain original and alternative tested builds; investigate allocation constraints.",True)
        if reservation["early_success"] and not reservation["early_null"]:return result("reservation_both_returned","Both selected requests returned non-null in the measured ordering path.","Compare the visible outcome with the uninstrumented test. Other initialization or rendering failures remain possible.")
        return result("reservation_fallback_returned","Fallback occurred and the measured requests returned non-null.","Do not attribute improvement to early reservation alone; compare the uninstrumented result.")
    if report.get("outcome") in ("works","no_patch","unknown"):
        return result("no_failure_evidence","No failed patched test established.","Continue normal verification.")
    probe=report.get("stage_probe")
    from .frame_timing_probe import clean as clean_timing
    timing=clean_timing(probe)
    if timing and not timing["fault_flags"] and timing["matched_intervals"]:
        wait=timing["last_original_wait_ticks"];interval=timing["last_presentation_interval_ticks"]
        if wait*4>=interval*3:
            return result("original_sync_wait_dominant","The selected original synchronization call occupied at least 75% of the last matched presentation-entry interval.","Investigate graphics queue synchronization, compare matched original and patched scenes; this is CPU elapsed wait, not verified GPU workload.")
        return result("original_sync_wait_observed","The selected original synchronization call returned inside a measured presentation-entry interval.","Investigate other CPU, graphics and streaming work too. Do not infer frame completion or GPU busy time.")
    from .visibility_query_probe import clean as clean_visibility
    visibility=clean_visibility(probe)
    if visibility and not visibility["fault_flags"] and visibility["successful_returns"]:
        return result("visibility_result_observed","An original selected visibility query returned successfully; its pixels and raw timestamp interval are observations, not GPU busy time.","Compare equivalent gameplay scenes and query intervals. Establish timing units and query scope before adaptive changes; do not infer allocation failure.")
    from .frame_lifecycle_probe import clean as clean_frame
    frame=clean_frame(probe)
    if frame and not frame["fault_flags"] and frame["entries"]:
        counts=frame["selected_entry_counts"]
        if counts["bind"] and not counts["present"]:
            return result("selected_bind_no_present","Selected target-binding entries observed without a selected presentation entry.","Inspect changed target/depth/viewport paths; other presentation paths remain possible.")
        if counts["present"]:
            return result("selected_present_entry","Selected presentation calls entered; completed frames and visible output unknown.","Compare presentation arguments, active raster and screenshots. Entry counts are not FPS.")
        if frame["lifecycle_boundary_entries"]:
            return result("selected_lifecycle_entry","Selected device boundaries entered without selected binding or presentation.","Investigate initialization and reset returns; entry does not establish success.")
    from .surface_lifetime import clean as clean_lifetime
    lifetime=clean_lifetime(probe)
    if not lifetime:
        from .surface_ledger import clean as clean_ledger
        lifetime=clean_ledger(probe)
    if lifetime and lifetime.get("boundary_invalidated"):
        return result("surface_generation_invalidated","A selected device boundary invalidated resource identity tracking.",
                      "Restart the exact diagnostic title and capture before the transition; inspect reset and release paths. Stale totals do not establish a leak or free memory.")
    if lifetime and not lifetime["coverage_incomplete"] and lifetime["events"]:
        if lifetime["failed_creations"]:
            return result("paired_surface_error","A selected surface creation returned a failing HRESULT during the paired trace.",
                          "Compare the selected format/dimensions and linked physical page observations before isolating the next graphics change.")
        if lifetime["nominal_peak_pixel_bytes"] is not None and lifetime["successful_creations"]:
            return result("paired_surface_footprint","A scoped paired trace established a nominal pixel footprint for selected successful creation and release observations.",
                          "Compare matched scenes and formats, then prioritize isolated surface edits; pitch, tiling and other allocations remain unknown.")
    from .surface_runtime_probe import clean as clean_surface
    surface=clean_surface(probe)
    if surface and surface["surface_kind"]=="creation_result" and not surface["coverage_incomplete"] and surface["completed_calls"]:
        if surface["failed_hresult_returns"]:
            return result("surface_creation_error","A selected surface creation call returned a failing HRESULT.",
                          "Review dimensions, format, allocation constraints and error handling; isolate graphics edits without inferring a memory shortfall.")
        return result("surface_creation_returned","A selected surface creation call returned a non-failing HRESULT.",
                      "Check the resource output and subsequent binding or rendering. Successful return does not establish live allocation size.")
    if surface and not surface["coverage_incomplete"] and surface.get("observed_requests"):
        if surface["surface_kind"]=="creation" and surface["last_requested_dimensions"] is not None:
            return result("surface_creation_observed","A selected surface creation API received measured dimensions; creation success and the active target are unknown.",
                          "Compare exact requested dimensions and linked viewport/pitch/format; isolate recognized surface and display edits before further changes.")
        if surface["surface_kind"]=="binding":
            return result("surface_binding_observed","A selected render-target API received measured binding arguments; successful binding is unverified.",
                          "Investigate the selected target provenance and viewport, then retest a smaller isolated graphics change.")
    c=clean_counts(probe)
    if c and c["mode"] in ("allocation","memory_pair") and c["null_returns"]:
        ordinal=c.get("allocator_ordinal")
        return result("contiguous_allocation_failure" if ordinal in (165,166) else "allocation_failure",
                      "A selected allocator returned null; the cause is not established.",
                      "Inspect allocation constraints and try recognized lower graphics memory costs.",ordinal in (165,166))
    pressure=R.clean_allocation_pressure(probe)
    if pressure and pressure["failure_observed"]:
        cls=pressure["classification"]
        if pressure.get("constraint_class") in ("empty_or_reversed_window","non_power_of_two_alignment","request_exceeds_window"):
            return result("contiguous_request_constraint","Selected failed request has an empty/reversed physical window, unsupported alignment or a page-rounded size exceeding the entire window.","Inspect the original allocator arguments and size calculation before changing heaps; aggregate free pages cannot resolve an impossible request window.")
        if cls=="post_failure_aggregate_shortfall":
            return result("post_failure_shortfall","After a null allocation, available pages were below the rounded request.","Prioritize recognized graphics memory reductions; inspect allocation timing.",True)
        if cls=="aggregate_sufficient_cause_unknown":
            return result("contiguous_constraints_unknown","After a null allocation, aggregate pages could cover the request.","Inspect physical bounds, alignment and contiguous availability before further heap changes.")
        if cls=="zero_size_request":
            return result("zero_size_allocation","A selected allocator received a zero-byte request and returned null.","Inspect size calculation and the caller's handling of zero-size requests.")
        return result("contiguous_allocation_failure","A contiguous allocation returned null; usable statistics are unavailable.","Inspect the exact allocation request and constraints.")
    from .allocation_order_probe import clean as clean_order
    order=clean_order(probe)
    if order and any(order["null_counts"]):
        pressure=(order.get("failure_pressure") or {}).get("statistics")
        if pressure and pressure.get("constraint_class") in ("empty_or_reversed_window","non_power_of_two_alignment","request_exceeds_window"):
            return result("contiguous_request_constraint","A traced later allocation failed with invalid or insufficient declared allocation constraints.","Inspect request arguments before reducing heaps.")
        if pressure and pressure["classification"]=="post_failure_aggregate_shortfall":
            return result("post_failure_shortfall","The linked later null return was followed by an aggregate physical-page shortfall.","Prioritize recognized graphics memory reductions and inspect the earlier allocation's consumers; this is not proof of fragmentation.",True)
        if order.get("release_tracking") and order.get("lifetime_valid") and any(order["first_site_live_at_later_failures"]):
            return result("ordered_allocation_failure","A later contiguous allocation returned null while earlier-site requested bytes remained live in the selected trace.","Check the earlier allocation's consumers and actual physical-page availability. A live request is not proof that its memory can be released or reserved earlier.")
        return result("ordered_allocation_failure","A selected contiguous allocation returned null in a two-site observation trace.","Inspect the recorded entry/return sequence and request sizes; collect failure-time physical-page statistics. No allocation reordering is justified by this alone.")
    ledger=R.clean_memory_ledger(probe)
    trace=R.clean_memory_trace(probe)
    for sample in (ledger,trace):
        if sample and sample["null_returns"] and not sample.get("fault_flags") and not sample.get("overflow"):
            return result("allocation_failure","Selected allocation return observations include null.","Review allocator lifetime and constraints; do not infer a safe heap size.",sample["allocator_ordinal"] in (165,166))
    if c and c["mode"]=="return" and c["returned"] and c["last_hresult"]&0x80000000:
        return result("graphics_call_error","Selected graphics call returned a failing HRESULT.","Inspect presentation arguments, formats, dimensions and caller error handling.")
    if c and c["mode"]=="return" and c["returned"]:
        return result("graphics_call_returned","The latest selected graphics call returned a non-failing HRESULT.","Investigate subsequent rendering and presentation; this is not proof of successful initialization.")
    if c and c["entered"] and c["mode"]=="return" and not c["returned"]:
        return result("entered_no_return_observed","Selected call entered but no return was observed.","Repeat capture; inspect the selected call, not a proven hang.")
    from .gameplay_integrity import clean as clean_symptom,advice as symptom_advice,SYMPTOMS
    symptom=clean_symptom(report.get("gameplay_symptom"),report.get("outcome"))
    if symptom:return result("gameplay_"+symptom,SYMPTOMS[symptom][1],symptom_advice(symptom))
    if report.get("outcome")=="black_screen" and report.get("audio")=="yes":
        return result("audio_without_picture","Tester reported audio with no picture.","Investigate output mode, presentation and viewport; memory failure is not established.")
    if report.get("outcome") in ("distorted","hud","no_improvement"):
        return result("rendering_symptom","Tester reported incorrect or unchanged rendering.","Inspect internal surface dimensions, pitch, viewport and projection.")
    if report.get("outcome")=="fmv":
        return result("cinematic_symptom","Tester reported menu or cinematic trouble.","Inspect video surfaces, decoder buffers and stage-specific memory use.")
    if report.get("outcome")=="slow":
        from .performance_triage import for_report
        queue=for_report(report)
        action=queue[0]["next_action"] if queue else "Investigate multisampling, framebuffer costs and frame pacing."
        return result("performance_symptom","Tester reported poor performance.",action)
    return result("inconclusive","Failure reported; no decisive selected-call observation.","Collect signal, audio and failure timing or a matched diagnostic capture.")

def matched(report,history,source,hardware):
    if not isinstance(report,dict) or not R.valid(report) or report.get("issue") is not None or report.get("report_id")!=history.get("report_id"):return None
    if report.get("source_sha256")!=source or report.get("patched_sha256")!=history.get("sha256"):return None
    if report.get("configuration_identity")!=history.get("configuration_identity"):return None
    key=history.get("key","")
    if not key.startswith("plan:") or not R.hashval(key[5:]) or report.get("plan_sha256")!=key[5:]:return None
    if report.get("baseline")!="yes" or report.get("outcome")!=history.get("outcome") or R.hardware_key(report)!=R.hardware_key({"hardware":hardware}):return None
    return classify(report)


def matched_retest(report,history,parent_report,session):
    """A local, explicitly linked diagnostic is a weak ordering hint only.

    Instrumentation changes timing and memory use. Require the same failure
    outcome and hardware; never treat a diagnostic as the parent itself.
    """
    if not isinstance(report,dict) or not R.valid(report) or report.get("issue") is not None:return None
    parent=matched(parent_report,history,session.get("source_sha256"),session.get("hardware",{}))
    if parent is None:return None
    if report.get("stage")!="diagnostic-retest" or report.get("source_sha256")!=session.get("source_sha256") or report.get("baseline")!="yes":return None
    if report.get("diagnostic_parent_sha256")!=history.get("sha256") or report.get("diagnostic_parent_plan_sha256")!=history.get("key","")[5:] or report.get("diagnostic_parent_report_id")!=history.get("report_id"):return None
    if report.get("patched_sha256") in (history.get("sha256"),session.get("source_sha256")) or report.get("plan_sha256"):return None
    if report.get("outcome")!=history.get("outcome") or report.get("outcome") not in ("black_screen","freeze","crash","slow","fmv","distorted","hud","no_improvement"):return None
    if R.hardware_key(report)!=R.hardware_key(parent_report):return None
    sid=session.get("id")
    if not isinstance(sid,str) or len(sid)!=32:return None
    expected=R.sha256((sid+":diagnostic:"+history["sha256"]).encode()).hexdigest()[:32]
    rid=report["report_id"]
    if rid!=expected or rid not in session.get("reports",[]):return None
    links=session.get("diagnostic_links",{})
    if not isinstance(links,dict):return None
    link=links.get(history["sha256"])
    if link!={"report_id":rid,"diagnostic_sha256":report["patched_sha256"],"parent_report_id":history["report_id"]}:return None
    mode=report.get("diagnostic_mode")
    if mode=="allocation_pressure":
        sample=R.clean_allocation_pressure(report.get("stage_probe"))
        if sample is None or not sample["failure_observed"]:return None
    elif mode=="allocation_order_trace":
        from .allocation_order_probe import clean
        sample=clean(report.get("stage_probe"))
        if sample is None or not any(sample["null_counts"]):return None
    elif mode in ("frame_lifecycle","surface_ledger","visibility_query","frame_timing"):
        if mode=="frame_timing":
            from .frame_timing_probe import clean
        elif mode=="visibility_query":
            from .visibility_query_probe import clean
        elif mode=="frame_lifecycle":
            from .frame_lifecycle_probe import clean
        else:
            from .surface_ledger import clean
        sample=clean(report.get("stage_probe"))
        if sample is None:return None
    else:
        sample=clean_counts(report.get("stage_probe"))
        if sample is None or sample["mode"]!=mode or mode not in ("allocation","return","counter"):return None
    return classify(report)


# These observations favor checking the changed presentation/size arguments
# before more memory reductions. They do not establish that RAM is sufficient.
ISOLATION_HINTS=frozenset(("audio_without_picture","graphics_call_error","graphics_call_returned",
                          "entered_no_return_observed","contiguous_constraints_unknown","zero_size_allocation","contiguous_request_constraint","ordered_allocation_failure",
                          "surface_creation_observed","surface_binding_observed","surface_creation_error","surface_creation_returned","paired_surface_error","paired_surface_footprint"))

ISOLATION_HINTS=ISOLATION_HINTS|frozenset(("selected_bind_no_present","selected_present_entry","selected_lifecycle_entry","surface_generation_invalidated","visibility_result_observed"))

def session_diagnosis(session,evidence):
    """Revalidate the newest local test and any linked diagnostic observation.

    A direct measured hint takes precedence over an instrumented retest.
    Never trust a cached UI diagnosis or a public report as a local observation.
    """
    history=session.get("history",[])
    if not history:return None
    last=history[-1]
    ids=session.get("reports",[])
    if last.get("report_id") not in ids:return None
    local={r.get("report_id"):r for r in evidence if isinstance(r,dict) and r.get("issue") is None}
    parent=local.get(last.get("report_id"))
    direct=matched(parent,last,session.get("source_sha256"),session.get("hardware",{}))
    if direct is None:return None
    if direct["memory_priority"] or direct["code"] in ("graphics_call_error","graphics_call_returned",
            "entered_no_return_observed","contiguous_constraints_unknown","zero_size_allocation","contiguous_request_constraint"):
        return direct
    links=session.get("diagnostic_links",{})
    link=links.get(last.get("sha256"),{}) if isinstance(links,dict) else {}
    retest=matched_retest(local.get(link.get("report_id")) if isinstance(link,dict) else None,last,parent,session)
    if retest and (retest["memory_priority"] or retest["code"] in ISOLATION_HINTS):return retest
    return direct
