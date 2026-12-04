import pytest
from xbetune import memory_checkpoints as C,reports as R

SHA="a"*64
def sample(alloc=2,free=0,current=8192,peak=8192,**kw):
    return {"schema":"xbetune-stage-sample-v1","patched_sha256":SHA,"mode":"memory_ledger","allocator_ordinal":165,
            "events":alloc+free,"allocation_returns":alloc,"null_returns":0,"release_returns":free,
            "matched_releases":free,"fault_flags":0,"live_allocations":alloc-free,
            "observed_current_requested_bytes":current,"observed_peak_requested_bytes":peak,
            "longest_completed_tsc_ticks":100 if free else None,**kw}

def test_checkpoint_summary_and_report_privacy():
    p=C.append(None,sample(),"startup",same_run_attested=True)
    p=C.append(p,sample(free=1,current=4096),"gameplay",same_run_attested=True)
    assert p["summary"]["largest_sampled_decrease_bytes"]==4096
    assert p["summary"]["matched_releases_delta"]==1
    assert p["summary"]["stages"]==["startup","gameplay"]
    r={"patched_sha256":SHA}
    assert R.add_memory_checkpoints(r,{**p,"private_path":"private","summary":{"forged":1}})
    assert r["memory_checkpoints"]==p
    assert not R.add_memory_checkpoints({"patched_sha256":"b"*64},p)

def test_invalid_run_and_reset_rejected():
    p=C.append(None,sample(),"startup",same_run_attested=True)
    for s in (sample(alloc=1,current=4096),sample(current=4096),sample(patched_sha256="b"*64),sample(fault_flags=1)):
        with pytest.raises(ValueError):C.append(p,s,"gameplay",same_run_attested=True)
    with pytest.raises(ValueError):C.append(p,sample(),"menu")
    for _ in range(C.LIMIT-1):p=C.append(p,sample(),"menu",same_run_attested=True)
    with pytest.raises(ValueError):C.append(p,sample(),"menu",same_run_attested=True)
