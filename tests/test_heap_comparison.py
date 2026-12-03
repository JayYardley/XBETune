import pytest
from xbetune import heap_comparison as C
M=1048576
IDS={"source_sha256":"a"*64,"patched_sha256":"b"*64,"ram_mib":64,"nominal_reduction_bytes":4*M,"estimated_extra_video_bytes":6*M}
def rows(delta=1024):
    return [{"run":run,"stage":stage,"original_free_pages":2000,"reduced_free_pages":2000+delta,
             "original_outcome":"works","reduced_outcome":"works"} for run in (1,2) for stage in C.STAGES]
def compare(r):
    return C.compare(IDS,r,method="kernel_physical_pages",environment="original_xbox",attested=True)
def test_results():
    c=compare(rows())
    assert c["status"]=="partial_observed_recovery" and c["minimum_observed_delta_bytes"]==4*M
    assert compare(rows(1536))["status"]=="review_hd_experiment"
    assert compare(rows(0))["status"]=="no_consistent_recovery"
    r=rows();r[3]["reduced_free_pages"]=1999
    assert compare(r)["status"]=="no_consistent_recovery"
    r[3]["reduced_outcome"]="crash"
    assert compare(r)["status"]=="compatibility_failure"
    r=rows();r[0]["original_free_pages"]=None
    assert compare(r)["status"]=="incomplete_evidence"
    assert "No automatic" in C.describe(c)
@pytest.mark.parametrize("change",[{"original_free_pages":True},{"reduced_free_pages":16385},{"run":2},{"stage":"wrong"}])
def test_invalid(change):
    r=rows();r[0].update(change)
    with pytest.raises(ValueError):compare(r)
def test_exact_isolated_identity(tmp_path):
    from tests.test_arena_resize import fixture
    from xbetune import arena_resize
    x,res,path,samples,_=fixture(tmp_path)
    out=tmp_path/"reduced.xbe"
    info=arena_resize.export(x,res,path,samples,out,reviewed=True,attested=True)
    ids=C.identity(x,res,info["manifest"])
    assert ids["nominal_reduction_bytes"]==4*M
    raw=bytearray(out.read_bytes());raw[-1]^=1;out.write_bytes(raw)
    with pytest.raises(ValueError,match="hash mismatch"):C.identity(x,res,info["manifest"])
