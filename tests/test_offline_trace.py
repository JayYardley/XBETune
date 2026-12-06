import struct
import pytest
from types import SimpleNamespace
from xbetune.offline_trace import decode,checksum,capability,MAGIC

def record(seq,site,phase,variant=3):
    raw=struct.pack("<15I",MAGIC,variant,seq,site,phase,1,phase,0x80004005,*([0]*7))
    return raw+struct.pack("<I",checksum(raw))

def test_persisted_prefix_and_return():
    a,b=record(0,1,0),record(1,1,1)
    r=decode(a+b+b"torn",variant=3)
    assert len(r["events"])==2 and r["valid_prefix_bytes"]==128
    assert r["events"][0]["eax"] is None and r["events"][1]["eax"]==0x80004005
    assert r["tail_problem"] and not r["complete"]

def test_invalid_records_stop_not_infer():
    a=record(0,1,0)
    for bad in (record(2,1,1),record(1,1,1,4),record(1,1,0),record(1,19,1)):
        assert len(decode(a+bad)["events"])==1
    assert decode(a[:-1]+bytes([a[-1]^1]))["events"]==[]
    with pytest.raises(ValueError):decode(bytes(2433))

def test_capability_requires_irql_without_assuming_network():
    r=capability(SimpleNamespace(kernel_imports={0x10000:187,0x10004:190,0x10008:198,0x1000c:236}))
    assert r["missing_or_ambiguous"]==["KeGetCurrentIrql"] and not r["injection_implemented"]

def test_compare_distinguishes_hresult_from_raw_eax():
    from xbetune.offline_trace import compare
    def trace(values):
        return {"events":[{"site":i,"phase":"return","eax":v,"sequence":i} for i,v in enumerate(values)]}
    sites=[{"label":"raw","return_type":"raw"},{"label":"display","return_type":"HRESULT"},{"label":"device","return_type":"HRESULT"}]
    out=compare(trace([1,0,0]),trace([0x80004005,0x80004005,0x80004005]),sites)
    assert out["first_observed_failure"]["site"]==1
    assert len(out["differences"])==2 and not out["identity_verified"]

def test_failure_snapshots_separate_pool_and_kernel_pages():
    from xbetune.offline_trace import failure_snapshots
    def row(seq,site,eax,words):
        raw=struct.pack("<15I",MAGIC,9,seq,site,1,1,1,eax,*words,0)
        return raw+struct.pack("<I",checksum(raw))
    a=row(0,0,0,[0,0,0,0,0,512])
    b=row(1,1,0,[8192,1,24*1024*1024,4096,23*1024*1024,512])
    out=failure_snapshots(a+b,variant=9,sites=["device_return","pool_failure","allocator_null"])
    p=out["observations"][1]
    assert p["sampled_available_bytes"]==2*1024*1024
    assert p["pool_internal_free_bytes"]==4096 and p["request_exceeds_reported_pool_free"]
    assert out["missing_site_kinds"]==["allocator_null"] and not out["complete"] and not out["qualified"]
    c=row(2,2,0,[8192,1,0x11000,0,0,0xffffffff])
    out=failure_snapshots(a+b+c,variant=9,sites=["device_return","pool_failure","allocator_null"])
    assert out["observations"][2]["available_pages"] is None
    assert not out["identity_verified"]
    bad=row(1,1,0,[8192,1,0,0,0,512])
    out=failure_snapshots(a+bad,variant=9,sites=["device_return","pool_failure","allocator_null"])
    assert out["observations"][1]["pool_internal_free_bytes"] is None

def test_near_capacity_with_system_pages_does_not_prove_fragmentation():
    from xbetune.offline_trace import failure_snapshots
    raw=struct.pack("<15I",MAGIC,8,0,0,1,1,1,0,16440,4,25165824,23340,25142360,2379,0)
    row=failure_snapshots(raw+struct.pack("<I",checksum(raw)),variant=8,sites=["pool_failure"])["observations"][0]
    assert row["near_capacity_at_failure"] and row["pool_failure_with_system_headroom"]
    assert row["remaining_aggregate_covers_request"] and not row["request_exceeds_reported_pool_free"]
    assert row["sampled_available_bytes"]==2379*4096
