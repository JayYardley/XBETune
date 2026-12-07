from types import SimpleNamespace as N
from dataclasses import replace
import pytest
from xbetune import fmv_format_trial as T
from xbetune.patch import PatchSession
from tests.test_fmv_selector import body

def test_exact_immediate_edit_rejects_mismatch_and_referenced_interior():
    x=N(read_va=lambda va,n:b"\x6a\x00",section_of_va=lambda va:N(flags=6,executable=True,vaddr=0x20000,vsize=64,raw_size=64))
    r=N(disasm_function=lambda va:[(va,2,"push","0")],xrefs={},branch_destinations=set())
    assert T.edit_push(x,r,0x20000,0,3)==(0x20000,b"\x6a\x00",b"\x6a\x03")
    r.xrefs={0x20001:[0x30000]}
    assert T.edit_push(x,r,0x20000,0,3) is None
    r.xrefs={};x.read_va=lambda va,n:b"\x6a\x01"
    assert T.edit_push(x,r,0x20000,0,3) is None

def test_exact_atomic_trial_reconstruction_and_no_hd_composition(monkeypatch):
    monkeypatch.setattr(T,"structural",lambda *a:[(0x20000,b"\x6a\x00",b"\x6a\x03"),(0x30000,b"\x6a\x03",b"\x6a\x0a")])
    e=T.candidates(None,None)[0]
    assert e.touched==(T.TOUCH,) and len(e.recipes)==2
    assert e.recipes[0].depends_on==[e.recipes[1].id]
    assert not T.preflight(None,None,e)
    assert T.preflight(None,None,replace(e,recipes=e.recipes[:1]))
    assert T.preflight(None,None,replace(e,key="research-native-720p",target=(1280,720)))
    assert T.preflight(None,None,replace(e,recipes=(replace(e.recipes[0],new=b"\x6a\x04"),e.recipes[1])))

def test_minimal_helper_refuses_extra_selector_uses():
    a=body()[:7]
    va=a[-1][0]+a[-1][1]
    for o in ("0x60000","0","eax","0","1","dword ptr [ebp + 0xc]","dword ptr [ebp + 8]"):
        a.append((va,1,"push",o));va+=1
    a.extend([(va,5,"call","0x40000"),(va+5,1,"pop","ebp"),(va+6,1,"ret","")])
    lead={"function_va":a[0][0],"compare_va":a[2][0],"join_va":a[7][0],"local_format_consumer":{"call_va":a[14][0]},"result_register":"eax","argument_index":3}
    res=N(disasm_function=lambda va:a)
    assert T.minimal_helper(res,lead)
    a[12]=(a[12][0],1,"push","dword ptr [ebp + 0x14]")
    assert not T.minimal_helper(res,lead)

def test_fmv_unchecked_playback_never_working():
    s={"current":{"directory":"attempt"},"ui_checklists":{"attempt":["gameplay"]}}
    assert T.outcome(s,{"outcome":"works"})["outcome"]=="unknown"
    s["ui_checklists"]["attempt"].append("fmv")
    assert T.outcome(s,{"outcome":"works"})["outcome"]=="works"
    assert T.outcome(s,{"outcome":"freeze"})["outcome"]=="freeze"

def test_runtime_evidence_required(monkeypatch):
    x=N(sha256=lambda:"a"*64)
    monkeypatch.setattr(T,"candidates",lambda *a:["trial"])
    assert not T.eligible(x,None,{"source_sha256":"a"*64})
    monkeypatch.setattr(T,"baseline",lambda _:True)
    assert not T.eligible(x,None,{"source_sha256":"b"*64})
    assert T.eligible(x,None,{"source_sha256":"a"*64})==["trial"]

def test_continuous_matching_pair_not_future_generation():
    from xbetune import fmv_continuous as C
    from tests.test_fmv_continuous import sample,release
    from tests.test_fmv_resource_trace import CREATE,VIEW,LOCK,COPY
    v=C.summarize(sample([CREATE,VIEW,LOCK,COPY]))
    assert v["recent_compatible_32bit_pairs"]==1 and C.clean(v)==v
    assert C.summarize(sample([LOCK,COPY,CREATE,VIEW]))["recent_compatible_32bit_pairs"]==0
    assert C.summarize(sample([CREATE,VIEW,release(VIEW[3]),LOCK,COPY]))["recent_compatible_32bit_pairs"]==0
    v["recent_compatible_32bit_pairs"]=2
    assert C.clean(v) is None
