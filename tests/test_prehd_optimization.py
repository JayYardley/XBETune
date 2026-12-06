from types import SimpleNamespace
from xbetune import prehd_optimization as O,auto_pipeline as A,test_lab as L
from xbetune.patch import Recipe
from xbetune.plan import MSAA_CODES
from dataclasses import replace
import struct

def test_original_mode_trial_keeps_only_verified_memory_edits(monkeypatch):
    def u(v):return struct.pack("<I",v)
    width=Recipe("width","width",0x1000,u(640),u(1280))
    mem=Recipe("aa","MSAA",0x2000,u(MSAA_CODES["2x"]),u(MSAA_CODES["none"]),depends_on=["width"])
    base=L.Experiment("display","HD","", "ready",(),(),(width,),"probable",(),(1280,720))
    variant=replace(base,key="display-lean-msaa",recipes=(width,mem))
    x=SimpleNamespace(read_va=lambda va,n:mem.expected)
    site={"role":"MultiSampleType","imm_va":mem.va,"imm":MSAA_CODES["2x"]}
    res=SimpleNamespace(findings=[SimpleNamespace(category="resolution_setup",data={"linked":True,"width":640,"height":480,"fields":{"MultiSampleType":MSAA_CODES["2x"]},"sites":[site]})])
    monkeypatch.setattr("xbetune.research_patch._checked_immediate",lambda *args:True)
    monkeypatch.setattr(L,"preflight",lambda *args:([],[]))
    result=O.isolate(x,res,base,variant)
    assert result.target==(640,480)
    assert O.edits(result.recipes)==O.edits([mem])
    assert not result.recipes[0].depends_on
    site["role"]="width"
    assert O.isolate(x,res,base,variant) is None

def test_separate_original_mode_result_prioritizes_matching_hd():
    good="a"*64;bad="b"*64
    s={"history":[],"hardware":{"ram_mb":64},"memory_preparation":{"optimization_trials":[{"outcome":"works","matching_hd_plans":[good]},{"outcome":"freeze","matching_hd_plans":[bad]}]}}
    assert O.hd_preferences(s)==({"plan:"+good},{"plan:"+bad})
    candidates=[A.Candidate("plan:"+good,"display-lean-msaa","generated",None,"good",0),A.Candidate("plan:"+bad,"display-lean-buffers","generated",None,"bad",100),A.Candidate("hd:known","known","known","known","known",100)]
    chosen,phase,_=A.select_next(candidates,s)
    assert chosen.key=="plan:"+good and phase=="test"


def test_independent_original_mode_candidate_without_hd_parent(monkeypatch):
    from xbetune import prehd_optimization as O
    from xbetune.plan import MSAA_CODES
    old=MSAA_CODES["2x"];raw=struct.pack("<I",old)
    x=SimpleNamespace(read_va=lambda va,n:raw)
    site={"role":"MultiSampleType","imm_va":0x1000,"imm":old}
    res=SimpleNamespace(findings=[SimpleNamespace(category="resolution_setup",data={"linked":"Direct3D_CreateDevice","width":720,"height":480,"fields":{"MultiSampleType":old},"sites":[site]})])
    monkeypatch.setattr("xbetune.research_patch._checked_immediate",lambda *args:True)
    monkeypatch.setattr(L,"preflight",lambda *args:([],[]))
    result=O.original_mode_candidates(x,res)
    assert len(result)==1 and result[0].target==(720,480)
    assert result[0].recipes[0].new==struct.pack("<I",MSAA_CODES["none"])
    res.findings.append(SimpleNamespace(category="d3d_callsite",va=0x2000,data={"callee":"D3DDevice_SetRenderState_MultiSampleAntiAlias","args":{"Value":1}}))
    assert not O.original_mode_candidates(x,res)
