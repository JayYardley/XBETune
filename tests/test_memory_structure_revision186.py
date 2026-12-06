import struct
from types import SimpleNamespace as NS
from xbetune import native_memory_ledger as N, memory_ledger as M
from xbetune.diagnostic_coverage import Coverage,covered
from xbetune import prehd_optimization as O,test_lab as L
from xbetune.plan import MSAA_CODES

def test_discovered_family_without_static_pairs(monkeypatch):
    res=NS(funcs={1:NS(kernel_calls=[(0x1000,165,0),(0x2000,166,0)]),2:NS(kernel_calls=[(0x3000,171,0)])})
    monkeypatch.setattr(N,"at",lambda *args:None)
    rows=N.family_specs(None,res)
    assert len(rows)==1
    assert rows[0]["allocation_calls"]==[[0x1000,165],[0x2000,166]]
    assert rows[0]["release_calls"]==[0x3000]
    assert len(N.hook_specs(rows[0]))==3
    assert N.size(rows)==48+64*16
    raw=struct.pack("<12I",0,0,42,41,0,1,1,40,40960,41984,1,0)
    sample=N.sample(lambda va,n:raw,0x10000,rows)
    assert sample["allocation_lifetime_ledgers"][0]["live_allocations"]==40
    assert b"\xb9\x40\x00\x00\x00" in M.wrapper(0x12000,0x13000,5,1,capacity=64)

def test_failed_component_does_not_force_timeout():
    c=Coverage([{"kind":"memory_timing_observation"},{"kind":"surface_graph_observation"}],0)
    good={"component":0,"kind":"memory_timing_observation","memory_sample_valid":True}
    bad={"component":1,"kind":"surface_graph_observation","fault_flags":1}
    useful=lambda row,kind:kind=="memory_timing_observation"
    for now in (1,100,121):c.observe(now,[good,bad],useful)
    assert c.ready(121)
    rows=c.results(121,True)
    assert rows[0]["sample_window_complete"]
    result={"kind":"unified_observation","runtime_fault_observed":True,"components":rows}
    assert covered(result,{"kind":"memory_timing_observation"})
    assert not covered(result,{"kind":"surface_graph_observation"})

def test_multi_request_original_resolution_memory_only(monkeypatch):
    old=MSAA_CODES["2x"]
    def f(va,ltcg=False):
        return NS(category="resolution_setup",data={"linked":not ltcg,"ltcg_display_leads":[{"symbol_confirmed":True}] if ltcg else [],"width":640,"height":480,"fields":{"MultiSampleType":old},"sites":[{"role":"MultiSampleType","imm_va":va,"imm":old}]})
    res=NS(findings=[f(0x1000),f(0x2000,True)])
    x=NS(read_va=lambda va,n:struct.pack("<I",old))
    monkeypatch.setattr("xbetune.research_patch._checked_immediate",lambda *a:True)
    monkeypatch.setattr(L,"preflight",lambda *a:([],[]))
    exp=O.original_mode_candidates(x,res)
    assert len(exp)==1 and len(exp[0].recipes)==2
    assert all(r.new==struct.pack("<I",MSAA_CODES["none"]) for r in exp[0].recipes)
    assert exp[0].target==(640,480)
    res.findings[1].data["sites"]=[]
    assert O.original_mode_candidates(x,res)==[]
