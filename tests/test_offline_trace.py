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
