import pytest
from xbetune import combined_hd as H,guided_heap as G
from xbetune.patch import PatchError
from tests.test_paired_pages import PAIR,captures

def completed(environment="original_xbox",extra=2048):
    s=G.Session(PAIR,environment)
    c=captures()
    for (i,role),v in c.items():
        if role=="reduced":v["available_pages"]=2000+extra
    while s.current:
        i,role=s.current;s.record("works",c[i,role])
    return s

def test_gate_and_absolute_headroom():
    r=H.gate(completed())
    assert H.evidence_budget(r,6*H.MIB)==6*H.MIB
    with pytest.raises(PatchError,match="recalculated"):H.evidence_budget(r,9*H.MIB)
    r["rows"][0]["reduced_free_pages"]=1024
    with pytest.raises(PatchError,match="absolute"):H.evidence_budget(r,6*H.MIB)

def test_incomplete_partial_failed_and_emulation_refused():
    for s in (G.Session(PAIR),completed(extra=1024),completed("xemu")):
        with pytest.raises(PatchError):H.gate(s)
    s=G.Session(PAIR);s.record("freeze")
    while s.current:s.record("unknown")
    with pytest.raises(PatchError):H.gate(s)

def test_requires_approval_before_reading_files():
    with pytest.raises(PatchError,match="approval"):H.export(None,None,None,None,None,None)
