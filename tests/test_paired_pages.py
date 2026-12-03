import pytest
from xbetune import paired_pages as P,heap_comparison as C
from tests.test_heap_comparison import IDS,rows

PAIR={**IDS,"diagnostics":{"original":{"source_sha256":IDS["source_sha256"],"patched_sha256":"c"*64},"reduced":{"source_sha256":IDS["patched_sha256"],"patched_sha256":"d"*64}}}
def captures():
    out={}
    for i in range(8):
        for name in P.NAMES:
            out[i,name]={"schema":"xbetune-stage-sample-v1","mode":"physical_pages",**PAIR["diagnostics"][name],
                         "utc":f"2026-01-01T00:00:{i:02d}+00:00","successful_queries":i%4+1,"fault_flags":0,
                         "total_pages":16384,"available_pages":2000+(1024 if name=="reduced" else 0),"minimum_observed_available_pages":1000}
    return out
def test_import_without_manual_numbers():
    r=rows(0)
    c=P.compare(PAIR,r,captures(),environment="original_xbox",attested=True)
    assert c["status"]=="partial_observed_recovery" and c["minimum_observed_delta_bytes"]==4*1048576
    assert c["measurement_evidence"]=="matched_instrumented_query_captures"
    s=captures();s.pop((0,"reduced"))
    assert P.compare(PAIR,r,s,environment="xemu",attested=True)["status"]=="incomplete_evidence"
    r[0]["reduced_outcome"]="freeze"
    assert P.compare(PAIR,r,s,environment="xemu",attested=True)["status"]=="compatibility_failure"
@pytest.mark.parametrize("change",[{"source_sha256":"f"*64},{"patched_sha256":"f"*64},{"fault_flags":1},{"successful_queries":1},{"total_pages":32768},{"utc":"2026-01-01T00:00:00+00:00"}])
def test_refuse_wrong_or_stale_capture(change):
    s=captures();s[1,"reduced"].update(change)
    with pytest.raises(ValueError):P.compare(PAIR,rows(),s,environment="original_xbox",attested=True)

def test_matching_requires_identical_layout(monkeypatch):
    class Dummy:pass
    x,r,y,rr=Dummy(),Dummy(),Dummy(),Dummy()
    monkeypatch.setattr(P.P,"suggestions",lambda r:[("physical_pages","test",1,2,3)])
    monkeypatch.setattr(P.P,"layout",lambda x,*args:(b"a",b"b",b"c",{"slot":4}))
    assert P.matching(x,r,y,rr)==[(1,2,3)]
    monkeypatch.setattr(P.P,"layout",lambda source,*args:(b"a",b"b",b"c" if source is x else b"d",{"slot":4}))
    assert not P.matching(x,r,y,rr)
