import copy
from types import SimpleNamespace as NS
import pytest
from xbetune import fmv_native_pair as P
from xbetune.patch import Recipe,PatchError
from tests.test_native_memory_capture import document

def manifest():
    return dict(source_sha256="a"*64,baseline_sha256="b"*64,candidate_sha256="c"*64,plan_sha256="d"*64)

def capture(candidate=False,offset=0,movie=800):
    d=document()
    d["run_id"]=f"{offset+1:032x}"
    if candidate:d["patched_sha256"]="c"*64
    low=1000
    for r in d["rows"]:
        r["elapsed_ms"]+=offset
        if candidate and r["stage"]=="fmv":r["available_pages"]=movie
        low=min(low,r["available_pages"])
        r["minimum_available_pages"]=low
    return d

def test_comparison_independent_pairs_and_exact_identity():
    m=manifest();a=capture();b=capture(True,1)
    r=P.compare(m,[a],[b])
    assert r["status"]=="repeat_required"
    assert r["pairs"][0]["delta"]["movie_dip_reduction_bytes"]==200*4096
    r=P.compare(m,[a,capture(offset=2)],[b,capture(True,3,810)])
    assert r["status"]=="repeatable_sampled_headroom_improvement"
    assert not r["patch_qualification_authorized"] and not r["hardware_configuration_verified"]
    b["patched_sha256"]="e"*64
    with pytest.raises(ValueError,match="executable identity"):P.compare(m,[a],[b])

def test_compare_missing_phases_and_memory_regression():
    m=manifest();a=capture();b=capture(True,1,500)
    assert P.compare(m,[a],[b])["status"]=="possible_memory_regression"
    b=capture(True,1);b["end_state"]="cancelled";b["boundary_identity_verified"]=False
    assert P.compare(m,[a],[b])["status"]=="incomplete_or_unmatched_movie_windows"
    b=capture(True,1)
    for r in b["rows"]:r["total_physical_pages"]=32768
    with pytest.raises(ValueError,match="RAM differs"):P.compare(m,[a],[b])

def test_relabelled_capture_refused():
    a=capture();b=copy.deepcopy(a);b["run_id"]="f"*32;b["patched_sha256"]="c"*64
    with pytest.raises(ValueError,match="Duplicate native sample"):P.compare(manifest(),[a],[b])

def test_variant_refuses_overlapping_instrumentation(monkeypatch):
    edit=Recipe("a","test",0x20000,b"\x6a\x00",b"\x6a\x03")
    monkeypatch.setattr(P,"recipes",lambda *_:[edit])
    x=NS(read_va=lambda va,n:b"\x6a\x00")
    with pytest.raises(PatchError,match="overlap"):P.apply_variant(None,None,x,"plan","candidate",b"\x90"*16,[],0x20000,0x30000)
    with pytest.raises(PatchError,match="original bytes differ"):P.apply_variant(None,None,NS(read_va=lambda *_:b"\x90\x90"),"plan","baseline",b"\x90",[],0x40000,0x30000)

def test_baseline_variant_keeps_original_bytes(monkeypatch):
    edit=Recipe("a","test",0x20000,b"\x6a\x00",b"\x6a\x03")
    monkeypatch.setattr(P,"recipes",lambda *_:[edit])
    x=NS(read_va=lambda va,n:b"\x6a\x00" if va==0x20000 else b"\x90")
    image,sig=P.apply_variant(None,None,x,"plan","baseline",b"\x90",[],0x40000,0x30000)
    assert image is x and sig==[(0x20000,b"\x6a\x00")]
