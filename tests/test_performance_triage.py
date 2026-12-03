import copy
from xbetune import performance_triage as T,reports as R
from xbetune.frame_analysis import KINDS
from tests.test_auto_pipeline import HW

def report():
    return R.manifest_report({"source_sha256":"a"*64,"patched_sha256":"b"*64,"stage":"display","target_resolution":[1280,720]},
        {"outcome":"slow","baseline":"yes","environment":"original_xbox"},HW)

def test_report_routing_does_not_assert_cause():
    r=report()
    r["timing_inventory"]={"counts":{k:int(k in ("presentation_call","linked_interval")) for k in KINDS},"truncated":False,"instructions_scanned":100}
    queue=T.for_report(r)
    assert [a["code"] for a in queue]==["measure_presentation","compare_resolution","review_pacing"]
    r["stage_probe"]={"mode":"allocation","entered":2,"returned":2,"null_returns":1,"last_request_bytes":4096,"allocator_ordinal":165}
    assert T.for_report(r)[0]["code"]=="allocation_failure"
    r["stage_probe"]["null_returns"]=3
    assert T.for_report(r)[0]["code"]=="measure_presentation"
    r["baseline"]="unknown"
    assert T.for_report(r)[0]["code"]=="confirm_baseline"
    assert T.for_report({})==[]

def test_trace_exact_identity_and_recomputed_observations():
    t={"schema":"xbetune-presentation-allocation-v1","source_sha256":"a"*64,"patched_sha256":"b"*64,
       "samples":64,"interval_count":63,"skipped_calls":120,"allocator_ordinal":165,"allocation_context":"graphics_context",
       "interval_ticks":[100]*62+[300]}
    t["intervals"]=[{"ticks":v,"allocation_entries":int(i==62),"allocation_returns":int(i==62),"null_returns":0} for i,v in enumerate(t["interval_ticks"])]
    def assess(s):return T.for_trace(s,source="a"*64,patched="b"*64)
    assert assess(t)[0]["code"]=="trace_overlap"
    s=copy.deepcopy(t);s["intervals"][-1]["null_returns"]=1
    assert assess(s)[0]["code"]=="trace_allocation_failure"
    s["intervals"][-1]["null_returns"]=2
    assert assess(s)==[]
    s=copy.deepcopy(t);s["patched_sha256"]="c"*64
    assert assess(s)==[]
    s=copy.deepcopy(t);s["intervals"][-1]["allocation_entries"]=0;s["intervals"][-1]["allocation_returns"]=0
    s["long_intervals_with_allocation_activity"]=99
    assert assess(s)[0]["code"]=="trace_unexplained_intervals"
