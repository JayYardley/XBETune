import json
import pytest
from xbetune.fragmentation import PAGE,analyze,load,describe

def snapshot(ranges,request,**kwargs):
    return {"schema":"xbetune-physical-free-v1","address_space":"physical","complete":True,
            "installed_bytes":64*1024*1024,"free_ranges":[[a*PAGE,b*PAGE] for a,b in ranges],
            "request":{"bytes":request*PAGE,**kwargs}}

@pytest.mark.parametrize("ranges,request_pages,opts,expected",[
    ([(0,2)],3,{},"insufficient_total_free"),
    ([(0,6),(16,1)],3,{"lowest":16*PAGE},"physical_range_restriction"),
    ([(0,2),(4,2)],3,{},"fragmented_within_range"),
    ([(1,3)],3,{"alignment":4*PAGE},"alignment_restriction"),
    ([(0,2),(2,2)],4,{},"snapshot_has_candidate"),
    ([(1,4)],2,{"lowest":PAGE+1,"highest":4*PAGE-1},"snapshot_has_candidate"),
    ([(1,4)],3,{"lowest":PAGE+1,"highest":4*PAGE-1},"physical_range_restriction"),
    ([],1,{},"insufficient_total_free"),
])
def test_classifications(ranges,request_pages,opts,expected):
    r=analyze(snapshot(ranges,request_pages,**opts))
    assert r["classification"]==expected
    assert 0<=r["largest_aligned_run_bytes"]<=r["largest_eligible_run_bytes"]<=r["eligible_free_bytes"]<=r["total_free_bytes"]
    assert expected in ("insufficient_total_free","physical_range_restriction","fragmented_within_range","alignment_restriction","snapshot_has_candidate")
    assert "free_ranges" not in r and "lowest" not in r and "highest" not in r

def test_merge_rounding_and_clipping():
    s=snapshot([(4,2),(0,2),(2,2)],1,lowest=PAGE+1,highest=5*PAGE-1,alignment=2*PAGE)
    s["request"]["bytes"]=2*PAGE+1
    r=analyze(s)
    assert r["free_run_count"]==1 and r["largest_free_run_bytes"]==6*PAGE
    assert r["required_page_bytes"]==3*PAGE and r["largest_aligned_run_bytes"]==3*PAGE
    assert r["classification"]=="snapshot_has_candidate"

@pytest.mark.parametrize("change",[
    {"complete":False},{"address_space":"virtual"},{"installed_bytes":True},
    {"free_ranges":[[0,PAGE],[0,PAGE]]},{"free_ranges":[[1,PAGE]]},
    {"free_ranges":[[0,PAGE-1]]},{"free_ranges":[[64*1024*1024,PAGE]]},
    {"request":{"bytes":0}},{"request":{"bytes":1,"alignment":3}},
    {"request":{"bytes":True}},{"request":{"bytes":1,"lowest":2,"highest":1}},
])
def test_reject_ambiguous_or_invalid_input(change):
    with pytest.raises(ValueError):analyze({**snapshot([(0,4)],2),**change})

def test_load_and_description(tmp_path):
    p=tmp_path/"snapshot.json";p.write_text(json.dumps(snapshot([(0,2),(4,2)],3)))
    r=load(p)
    assert r["classification"]=="fragmented_within_range"
    assert "no single contiguous run" in describe(r)


def test_aligned_fit_counts_and_reduction_bound():
    s=analyze(snapshot([(0,8),(12,4)],3,alignment=2*PAGE))
    assert s["fitting_run_count"]==2 and s["aligned_candidate_start_count"]==4
    assert s["minimum_request_reduction_bytes"]==0
    s=analyze(snapshot([(0,2),(4,2)],3))
    assert s["fitting_run_count"]==s["aligned_candidate_start_count"]==0
    assert s["minimum_request_reduction_bytes"]==PAGE
