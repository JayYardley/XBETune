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


def test_matched_pair_prepare_reconstruct_and_reject_tamper(tmp_path,monkeypatch):
    """Exercise real workspace, journals, session writes, descriptors and reconstruction.
    Only recognition, external allocator and payload compiler are fixtures.
    """
    import struct,json
    from xbetune import native_overlay as O,native_live as L,overlay_hooks
    from xbetune.xbe import Xbe
    from tests.test_xploder_adapter import fixture,fake
    raw=fixture()
    va=0x11d00;target=0x11d80
    raw[va-0x10000:va-0x10000+5]=b"\xe8"+struct.pack("<i",target-va-5)
    raw[target-0x10000]=0xc3
    raw[0x1e00:0x1e04]=b"\x6a\x00\x6a\x03"
    struct.pack_into("<4I",raw,0x2000,0x8000007d,0x800000b5,0x80000067,0)
    x=Xbe(raw);res=NS(xbe=x)
    from xbetune import fmv_format_trial as F
    monkeypatch.setattr(F,"structural",lambda *_:[(0x11e00,b"\x6a\x00",b"\x6a\x03"),(0x11e02,b"\x6a\x03",b"\x6a\x0a")])
    exp=F.candidates(x,res)[0]
    monkeypatch.setattr(overlay_hooks,"presentation_group",lambda *a,**k:[(va,x.read_va(va,5),target)])
    monkeypatch.setattr(O,"Analyzer",lambda original,**kw:NS(run=lambda:NS(xbe=original)))
    monkeypatch.setattr(L,"payload",lambda *a,**kw:b"\x90\xc3")
    helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    out=tmp_path/"pair"
    m=P.prepare(x,res,exp,out,helper=helper,runner=fake)
    b=Xbe.load(str(out/P.BASE));c=Xbe.load(str(out/P.TRIAL))
    assert b.sha256()==m["baseline_sha256"] and c.sha256()==m["candidate_sha256"]
    assert b.read_va(0x11e00,4)==b"\x6a\x00\x6a\x03"
    assert c.read_va(0x11e00,4)==b"\x6a\x03\x6a\x0a"
    assert b.read_va(va,5)==c.read_va(va,5)
    assert bytes(x.data)==bytes(raw)
    assert P._read_manifest(out/P.MANIFEST)==m
    dp=out/(P.TRIAL+".xbetune-native.json")
    stream=O.prepare_capture(dp,memory_stream=True)
    assert (0x11e00,b"\x6a\x03") in stream.quick
    d=json.loads(dp.read_text());d["fmv_pair_variant"]="baseline";dp.write_text(json.dumps(d))
    with pytest.raises(Exception,match="reconstruction differs"):O.prepare_capture(dp,memory_stream=True)
