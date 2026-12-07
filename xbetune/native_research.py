"""Read existing locally accepted native probes as research leads.

No conversion to XBT1, no invented timestamps/stages, no cross-boot totals.
Only a local workflow state is accepted by callers; imported Companion
documents must never be passed into this adapter as workflow state.
This module does not independently authenticate saved state or authorize edits.
"""
from .companion_research import ACTIONS
from .companion_capture import digest, uint

MAX_RUNS = 128
MAX_COMPONENTS = 64
MAX_SITES = 64
ACTIONS_LOCAL = {
    **ACTIONS,
    "arena": ("Inspect measured arena high-water", "Reconstruct checked writers and exclusive bounds; use existing capacity trial preflight."),
    "surface_graph": ("Close render-target dependencies", "Match creation, description, binding, viewport and consumers against the original XBE."),
    "surface_unknown": ("Resolve render-target ambiguity", "Repeat scoped surface observation; do not enlarge unclassified or texture-backed targets."),
    "fmv_resource_chain": ("Investigate native movie texture mode", "Match selector, decoder conversion, pitch and lifetime; no automatic format change from a finite trace."),
    "fmv_resource_ambiguity": ("Resolve movie resource ambiguity", "Review generation, release, lock output and decoder path; do not infer physical memory savings."),
    "fmv_creation_failure": ("Investigate movie texture creation failure", "Inspect original HRESULT and allocation pressure in the matching scenario; a failure is not automatically out of memory."),
    "probe_coverage": ("Complete missing diagnostic coverage", "Use the existing isolated probe fallback when available; do not infer gameplay completion."),
}

def _items(value, limit):
    return value[:limit] if isinstance(value,list) else []

def _healthy(row):
    return (uint(row.get("fault_flags",0)) and row.get("fault_flags",0)==0
            and row.get("runtime_fault_observed",False) is False
            and row.get("component_runtime_fault",False) is False)

def _same_identity(component, root):
    # Nested component fields cannot replace the accepted parent's identity.
    fields=("source_sha256","original_game_sha256","patched_sha256","environment",
            "disc_readback_verified","running_disk_identity_verified",
            "live_hook_and_payload_verified","ram_profile_mib")
    return all(k not in component or component[k]==root.get(k) for k in fields)

def _project(root):
    if root.get("kind")!="unified_observation":
        return [root]
    common={k:v for k,v in root.items() if k not in ("kind","components","component_errors",
            "sample_count","sample_window_complete","fault_flags")}
    components=_items(root.get("components"),MAX_COMPONENTS)
    return [{**common,**c,"runtime_fault_observed":bool(root.get("runtime_fault_observed")
             or c.get("runtime_fault_observed") or c.get("component_runtime_fault")),
             "fault_flags":c.get("fault_flags",0)|root.get("fault_flags",0)}
             for c in components if isinstance(c,dict) and _same_identity(c,root)
             and uint(c.get("fault_flags",0)) and uint(root.get("fault_flags",0))]

def accepted(state):
    source=state.get("source_sha256")
    if not digest(source):return []
    h=state.get("hardware") or {}
    ram=h.get("ram_mb")
    if type(ram)!=int or ram not in (64,128):return []
    native=state.get("native_continuation") or {}
    out=[]
    for trial in _items(native.get("emulator_trials"),MAX_RUNS):
        if not isinstance(trial,dict) or trial.get("verified_observation") is not True:continue
        r=trial.get("result")
        if not isinstance(r,dict) or not digest(r.get("patched_sha256")):continue
        if (r.get("original_game_sha256")!=source or r.get("patched_sha256")!=trial.get("candidate_sha256")
            or r.get("kind")!=trial.get("kind") or r.get("environment")!="xemu"
            or r.get("disc_readback_verified") is not True or r.get("live_hook_and_payload_verified") is not True
            or r.get("ram_profile_mib")!=ram):continue
        for p in _project(r):out.append(("xemu",p))
    # Physical rows are recorded only after the existing native continuation
    # checks. Old isolated rows without explicit original SHA stay excluded.
    if h.get("environment")=="original_xbox":
        for r in _items(native.get("observations"),MAX_RUNS):
            if (not isinstance(r,dict) or r.get("original_game_sha256")!=source
                or not digest(r.get("patched_sha256")) or r.get("running_disk_identity_verified") is not True
                or r.get("live_hook_and_payload_verified") is not True
                or r.get("environment") not in (None,"original_xbox")):continue
            out.append(("original_xbox",r))
    return out

def _memory(row,ram):
    if row.get("memory_sample_valid") is not True:return None
    t,f,m=(row.get(k) for k in ("total_physical_pages","available_pages","minimum_available_pages"))
    if not all(uint(v) for v in (t,f,m)) or not (ram-4)*256<=t<=ram*256 or not 0<=m<=f<=t:return None
    return {"reported_total_bytes":t*4096,"available_bytes":f*4096,"minimum_available_bytes":m*4096}

def _ledger(row):
    if not isinstance(row,dict) or not uint(row.get("fault_flags")) or row.get("fault_flags")!=0:return None
    keys=("events","allocation_returns","null_returns","release_returns","matched_releases",
          "live_allocations","observed_current_requested_bytes","observed_peak_requested_bytes")
    if not all(uint(row.get(k)) for k in keys):return None
    e,a,n,r,m,l,c,p=(row[k] for k in keys)
    if not e or e!=a+r or n>a or m!=r or a-n-m!=l or l>64 or c>p or (not l and c):return None
    return {"requested_peak_bytes":p,"requested_live_bytes":c,"null_returns":n,"events":e}

def _arena(row):
    cap,peak,n,seen=(row.get(k) for k in ("capacity_bytes","peak_observed_bytes","writer_count","observed_writers"))
    counts=row.get("writer_observations")
    if not all(uint(v) for v in (cap,peak,n,seen)) or not 0<peak<=cap or not 1<=n<=64:return None
    if not isinstance(counts,list) or len(counts)!=n or not all(uint(v) for v in counts):return None
    if seen!=sum(v>0 for v in counts) or not seen:return None
    return {"capacity_bytes":cap,"observed_peak_bytes":peak,"observed_writers":seen,"writer_count":n,
            "all_writers_observed":seen==n}

def _surface(row):
    targets=row.get("render_targets")
    if not isinstance(targets,list) or len(targets)>MAX_SITES:return None
    out=[]
    for t in targets:
        if not isinstance(t,dict) or t.get("pointer_correlation_observed") is not True:continue
        d=t.get("dimensions")
        if not isinstance(d,list) or len(d)!=2 or not all(uint(v,4096) and v>0 for v in d):continue
        if t.get("role") not in ("color","depth","backbuffer") or not uint(t.get("format")):continue
        out.append({"role":t["role"],"dimensions":d[:],"format":t["format"],
                    "texture_backed":t.get("texture_backed") is True})
    if not out:return None
    ambiguity=row.get("surface_graph_ambiguities")
    stable=row.get("surface_graph_stable_samples")
    return {"targets":out,"ambiguities":ambiguity if uint(ambiguity) else None,
            "stable_samples":stable if uint(stable) else None}

def plan(state, *, nominal_hd_bytes=None):
    ram=(state.get("hardware") or {}).get("ram_mb")
    leads={}
    records=[]
    def add(key,score,reason,index):
        if key not in leads:leads[key]={"key":key,"priority":score,"reasons":[],"observation_indices":[]}
        item=leads[key]
        item["priority"]=max(score,item["priority"])
        if reason not in item["reasons"] and len(item["reasons"])<8:item["reasons"].append(reason)
        if index not in item["observation_indices"] and len(item["observation_indices"])<16:item["observation_indices"].append(index)
    for env,r in accepted(state):
        kind=r.get("kind")
        if kind not in ("private_live_panel","memory_timing_observation","allocation_metrics_observation",
            "allocation_observation","allocation_lifetime_observation","arena_highwater_observation","surface_graph_observation","fmv_resource_trace","fmv_continuous_observation"):continue
        i=len(records)
        complete=kind not in ("fmv_resource_trace","fmv_continuous_observation") and env=="xemu" and r.get("sample_window_complete") is True and uint(r.get("sample_count")) and r["sample_count"]>=3
        record={"environment":env,"candidate_sha256":r["patched_sha256"],"kind":kind,
                "scope":"sample_window" if complete else "snapshot_or_partial",
                "gameplay_coverage_verified":False,"metrics":{}}
        records.append(record)
        if not _healthy(r):
            add("probe_coverage",95,"A selected probe reported a runtime fault.",i)
            continue
        memory=_memory(r,ram)
        if memory:
            record["metrics"]["memory"]=memory
            low=memory["minimum_available_bytes"]
            if low<2*1024**2:add("memory_pressure",90,"Observed kernel free-page minimum below 2 MiB.",i)
            if uint(nominal_hd_bytes) and nominal_hd_bytes>low:
                record["metrics"]["nominal_hd_shortfall_bytes"]=nominal_hd_bytes-low
                add("memory_pressure",85,"Nominal presentation storage increase exceeds sampled available memory.",i)
        if kind=="allocation_lifetime_observation":
            ledgers=[v for row in _items(r.get("allocation_lifetime_ledgers"),MAX_SITES)
                     if (v:=_ledger(row)) is not None]
            if ledgers:
                record["metrics"]["selected_ledgers"]=ledgers
                if any(v["null_returns"] for v in ledgers):
                    add("allocation_failure",95,"A selected allocator returned null; correlate with caller and failure path.",i)
                if any(v["requested_peak_bytes"]>=1024**2 for v in ledgers):
                    add("memory_pressure",65,"A selected allocator ledger has a substantial requested-byte peak.",i)
            else:add("probe_coverage",80,"No valid selected allocator lifetime counters.",i)
        if kind=="arena_highwater_observation":
            arena=_arena(r)
            if arena:
                record["metrics"]["arena"]=arena
                if arena["all_writers_observed"] and complete:
                    add("arena",80,"All recorded writers observed in an emulator window; use existing exact capacity checks.",i)
                else:add("probe_coverage",85,"Arena writer or sampling coverage incomplete.",i)
            else:add("probe_coverage",85,"No consistent arena high-water observation.",i)
        if kind=="fmv_continuous_observation":
            from .fmv_continuous import clean
            trace=clean(r)
            if not trace or trace["coverage_fault"] or not trace["total_selected_events"]:
                add("probe_coverage",80,"No healthy continuous FMV observation.",i)
            else:
                record["metrics"]["fmv_lifecycle"]=trace
                counts=trace["counts"]
                if counts["creation_failures"]:
                    add("fmv_creation_failure",90,"Selected movie texture creation returned failure.",i)
                if counts["ambiguous_lifecycle_events"] or trace["lifecycle_events_omitted"]:
                    add("fmv_resource_ambiguity",80,"Selected movie lifecycle is ambiguous or its prefix is full.",i)
                elif counts["matched_texture_zero_returns"] or counts["matched_surface_zero_returns"]:
                    add("fmv_resource_chain",75,"Selected movie resource has a matching zero-reference release return; inspect cleanup and other aliases.",i)
                else:add("fmv_resource_ambiguity",65,"No selected matching zero-reference return yet.",i)
        if kind=="fmv_resource_trace":
            from .fmv_resource_trace import clean
            trace=clean(r)
            if trace is None or trace["coverage_fault"] or not trace["events"]:
                add("probe_coverage",80,"No healthy selected FMV prefix.",i)
            else:
                record["metrics"]["fmv_prefix"]={"events":trace["events"],"prefix_full":trace["prefix_full"],
                    "counts":trace["counts"],"status":trace["status"]}
                if trace["counts"]["creation_failures"]:
                    add("fmv_creation_failure",90,"Selected movie texture creation returned failure.",i)
                if trace["status"]=="selected_ordered_chain_observed":
                    add("fmv_resource_chain",75,"Selected movie creation, view, lock and compatible decoder entries were ordered.",i)
                else:add("fmv_resource_ambiguity",80,"Selected FMV prefix is incomplete, mixed or ambiguous.",i)
        if kind=="surface_graph_observation":
            surface=_surface(r)
            if surface:
                record["metrics"]["surface_graph"]=surface
                if surface["ambiguities"]==0 and (surface["stable_samples"] or 0)>=2 and complete:
                    add("surface_graph",75,"Repeated selected surface correlations; consumers still require static closure.",i)
                else:add("surface_unknown",80,"Surface observations are partial or ambiguous.",i)
            else:add("surface_unknown",80,"No valid correlated surface descriptors.",i)
    actions=[]
    for item in sorted(leads.values(),key=lambda v:(-v["priority"],v["key"])):
        title,step=ACTIONS_LOCAL[item["key"]]
        actions.append({**item,"title":title,"next_step":step,"auto_apply":False})
    return {"schema":"xbetune-native-research-v1","state":"research_only",
            "source_sha256":state.get("source_sha256"),"observations":records,
            "actions":actions,"patch_qualification_authorized":False,
            "memory_reclamation_authorized":False,"native_720p_verified":False,
            "timing_compatibility_verified":False,
            "note":"Locally accepted scoped observations; no new runtime attestation or cross-run totals."}
