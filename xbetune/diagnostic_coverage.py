"""Bounded adaptive sampling, no inferred gameplay completion."""
import json
from .surface_sample_consensus import Consensus

MIN_SECONDS=120
MAX_SECONDS=360
QUIET_SECONDS=30
MIN_SAMPLES=3
class Coverage:
    def __init__(self,parts,started):
        self.expected={i:p["kind"] for i,p in enumerate(parts) if p["kind"]!="input_observation"}
        self.optional={i for i,k in self.expected.items() if k in ("fmv_resource_trace","fmv_continuous_observation")}
        self.started=started;self.first=None;self.changed=started;self.latest={}
        self.counts={};self.recent={};self.faults=set();self.signatures={};self.graphs={};self.first_by={};self.changed_by={};self.counters={};self.reset=False
    def observe(self,now,rows,useful):
        for row in rows:
            i=row.get("component");k=self.expected.get(i)
            if k!=row.get("kind"):continue
            if row.get("fault_flags"):self.faults.add(i)
            if k=="surface_graph_observation":
                row={**row,"surface_graph_stable_samples":self.graphs.setdefault(i,Consensus()).observe(row)}
            if not useful(row,k):continue
            if self.first is None:self.first=now
            self.first_by.setdefault(i,now)
            counters={k:row[k] for k in ("panel_updates","presentation_entries","observations","surface_event_count","fmv_trace_events") if type(row.get(k))==int}
            if any(v<self.counters.get(i,{}).get(k,0) for k,v in counters.items()):self.reset=True
            self.counters[i]=counters
            self.counts[i]=self.counts.get(i,0)+1;self.recent[i]=now
            signature=json.dumps([row.get("minimum_available_pages"),row.get("peak_observed_bytes"),
                [v.get("call_va") for v in row.get("allocation_sites",[]) if v.get("entries")],
                row.get("last_completed_request"),row.get("render_targets"),row.get("runtime_viewports"),
                [(v.get("allocation_call_va"),v.get("observed_peak_requested_bytes")) for v in row.get("allocation_lifetime_ledgers",[])]],sort_keys=True)
            if self.signatures.get(i)!=signature:self.changed=now;self.changed_by[i]=now;self.signatures[i]=signature
            self.latest[i]=row
    def ready(self,now):
        healthy=set(self.expected)-self.faults-self.optional
        # Sticky component faults cannot be repaired by waiting. Complete
        # independent healthy streams, then schedule the failed probe alone.
        return bool(healthy and self.first is not None and not self.reset and now-self.first>=MIN_SECONDS and all(self.counts.get(i,0)>=MIN_SAMPLES and now-self.first_by[i]>=MIN_SECONDS and now-self.changed_by[i]>=QUIET_SECONDS and now-self.recent[i]<=20 for i in healthy))
    def expired(self,now):return now-self.started>=MAX_SECONDS
    def results(self,now,completed):
        return [{**row,"sample_count":self.counts[i],"sample_window_complete":bool(completed and not self.reset and self.counts[i]>=MIN_SAMPLES and now-self.first_by[i]>=MIN_SECONDS and now-self.changed_by[i]>=QUIET_SECONDS and now-self.recent[i]<=20 and i not in self.faults and i not in self.optional),
                 "component_runtime_fault":i in self.faults or self.reset} for i,row in sorted(self.latest.items())]
    def report(self,now):
        return {"planned_components":len(self.expected),"observed_components":len(self.latest),"missing_components":[k for i,k in self.expected.items() if i not in self.latest],
                "optional_components":[self.expected[i] for i in sorted(self.optional)],
                "elapsed_seconds":round(now-self.started,2),"quiet_seconds":round(now-self.changed,2),"gameplay_coverage_verified":False,"guest_reset":self.reset}

def projected(result):
    """Preserve one boot identity; expose per-component observations to planners."""
    if result.get("kind")!="unified_observation":return [result]
    common={k:v for k,v in result.items() if k not in ("components","component_errors","kind","sample_count","sample_window_complete","fault_flags")}
    return [{**common,**v,"unified_boot":True,"runtime_fault_observed":bool(result.get("runtime_fault_observed") or v.get("component_runtime_fault"))} for v in result.get("components",[]) if isinstance(v,dict)]

def covered(result,row):
    """Only suppress an isolated probe with actual matching evidence."""
    from .native_xemu import useful
    if result.get("kind")!="unified_observation":return False
    for v in projected(result):
        k=row["kind"];vk=v.get("kind")
        if v.get("component_runtime_fault") or v.get("fault_flags") or v.get("sample_count",0)<MIN_SAMPLES:continue
        if result.get("runtime_fault_observed") and v.get("sample_window_complete") is not True:continue
        if k=="allocation_metrics_observation" and v.get("memory_sample_valid") is True:return True
        if k in ("display_mode_observation","display_mode_entry_observation") and v.get("last_completed_request"):return True
        if k!=vk or not useful(v,k):continue
        if k in ("arena_highwater_observation","surface_graph_observation") and v.get("sample_window_complete") is not True:continue
        if k=="arena_highwater_observation":
            spec=row.get("arena_spec") or {}
            if spec.get("allocation_call_va")!=v.get("arena_call_va") or v.get("observed_writers")!=v.get("writer_count"):continue
        if k=="memory_timing_observation" and row.get("memory_imports_present") and not v.get("memory_sample_valid"):continue
        if k=="surface_graph_observation" and (not v.get("render_targets") or v.get("surface_graph_stable_samples",0)<2):continue
        return True
    return False
