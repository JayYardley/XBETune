import struct
from types import SimpleNamespace as NS
from dataclasses import replace
import pytest
from xbetune import tagged_pool as T,tagged_pool_recovery as P

def test_tracker_retains_peak_and_rejects_reset():
    tr=T.Tracker()
    def row(peak,free):
        return {"head_va":0x20000,"root_pool":{"configured_extent_bytes":32*P.MIB,"peak_accounted_bytes":peak,"internal_free_bytes":free}}
    for t,peak,free in ((0,10,20),(30,12,18),(60,12,22)):
        tr.observe(t,[row(peak*P.MIB,free*P.MIB)])
    r=tr.results(62)[0]
    assert r["root_sample_count"]==3 and r["root_sample_span_seconds"]==60
    assert r["root_min_free_bytes"]==18*P.MIB and r["root_sample_age_seconds"]==2
    tr.observe(63,[row(8*P.MIB,22*P.MIB)])
    assert tr.results(63)[0]["root_sample_invalid"]

def test_pool_trial_uses_measured_slack_and_preserves_other_mode(monkeypatch):
    cap=30*P.MIB;g=0x30000;site=0x10000;h=0x31000
    d={"head_va":h,"capacity_global_va":g,"capacity_bytes":cap,"writer_va":site}
    original=b"\xc7\x05"+P.u(g)+P.u(cap)
    x=NS(read_va=lambda va,n:original,sha256=lambda:"a"*64)
    monkeypatch.setattr(P,"discover",lambda *a:[d])
    root={"configured_extent_bytes":cap,"peak_accounted_bytes":18*P.MIB,
          "current_accounted_bytes":16*P.MIB,"internal_free_bytes":14*P.MIB}
    row={"head_va":h,"root_pool":root,"root_max_peak_bytes":19*P.MIB,"root_min_free_bytes":10*P.MIB,
         "root_sample_count":3,"root_sample_span_seconds":90,"root_sample_age_seconds":0}
    r={"kind":"unified_observation","original_game_sha256":x.sha256(),"environment":"xemu","ram_profile_mib":64,
       "disc_readback_verified":True,"live_hook_and_payload_verified":True,"tagged_pool_observations":[row]}
    s={"hardware":{"ram_mb":64},"native_continuation":{"emulator_trials":[{"verified_observation":True,"result":r}]}}
    out=P.candidates(x,None,s)
    assert out and P.n(out[0].recipes[0].new[-4:])<cap
    assert P.split(x,None,out[0])==out[0]
    with pytest.raises(ValueError):P.split(x,None,replace(out[0],recipes=(replace(out[0].recipes[0],new=original[:6]+P.u(P.MIB)),)))
    row["root_sample_invalid"]=True
    assert not P.candidates(x,None,s)

def test_capacity_reduction_is_bounded():
    assert not P.trial_capacities(30*P.MIB,29*P.MIB,P.MIB)
    caps=P.trial_capacities(30*P.MIB,10*P.MIB,15*P.MIB)
    assert caps and 30*P.MIB-caps[0]<=30*P.MIB//8
    assert 30*P.MIB-P.trial_capacities(30*P.MIB,10*P.MIB,15*P.MIB,True)[0]<=P.MIB
