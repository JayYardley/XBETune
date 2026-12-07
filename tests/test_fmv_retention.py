from dataclasses import replace
from types import SimpleNamespace as N
import pytest
from xbetune import fmv_retention as T,fmv_format_trial as F
from xbetune import reports as R
from xbetune.patch import Recipe,PatchError
from xbetune.test_lab import Experiment

SOURCE="a"*64
PATCHED="b"*64

def experiments(monkeypatch):
    monkeypatch.setattr(F,"structural",lambda *_:[(0x20000,b"\x6a\x00",b"\x6a\x03"),(0x30000,b"\x6a\x03",b"\x6a\x0a")])
    mem=F.candidates(None,None)[0]
    base=Experiment("research-native-mode-fixture","Native","test","ready",(),(),
        (Recipe("native","test",0x40000,b"\x90",b"\x91"),),"probable",("display",),(1280,720))
    monkeypatch.setattr(T,"checked_session",lambda *a:N(xbe=N(sha256=lambda:PATCHED)))
    return mem,base

def state(mem):
    plan=R.plan_hash(mem.recipes)
    s={"source_sha256":SOURCE,"hardware_confirmed":True,"hardware":{"environment":"original_xbox","ram_mb":64,"cpu_mhz":733},
       "current":{"directory":"attempt","sha256":PATCHED},"ui_checklists":{"attempt":["gameplay","fmv"]},"reports":["local"]}
    meta={"stage":F.STAGE,"plan_sha256":plan,"target_resolution":[],"original_mode_optimization":{"settings":[F.TOUCH]}}
    obs={"outcome":"works","environment":"original_xbox","launch_identity":"not_checked"}
    report={"outcome":"works","plan_sha256":plan,"source_sha256":SOURCE,"patched_sha256":PATCHED,"report_id":"local"}
    row={"settings":[F.TOUCH],"outcome":"works","patched_sha256":PATCHED,"plan_sha256":plan,"report_id":"local","fmv_compatibility":T.receipt(s,meta,obs,report)}
    s["memory_preparation"]={"source_sha256":SOURCE,"optimization_trials":[row]}
    return s,meta,obs,report

def test_local_compatibility_receipt_exact_source_hardware_and_checklist(monkeypatch):
    mem,_=experiments(monkeypatch);s,m,o,r=state(mem);x=N(sha256=lambda:SOURCE)
    assert T.retained(x,None,s)==[mem]
    s["hardware"]["ram_mb"]=128
    assert not T.retained(x,None,s)
    s["hardware"]["ram_mb"]=64
    s["ui_checklists"]["attempt"]=["gameplay"]
    assert T.receipt(s,m,o,r) is None
    s["ui_checklists"]["attempt"].append("fmv")
    assert T.receipt(s,m,{**o,"launch_identity":"different_disk_bytes"},r) is None

def test_imported_comparison_or_legacy_works_not_authorization(monkeypatch):
    mem,_=experiments(monkeypatch);s,*_=state(mem);x=N(sha256=lambda:SOURCE)
    row=s["memory_preparation"]["optimization_trials"][0]
    row.pop("fmv_compatibility")
    row["comparison"]={"status":"repeatable_sampled_headroom_improvement","patch_qualification_authorized":True}
    assert not T.retained(x,None,s)

def test_standalone_fmv_failure_revokes_not_combined_failure(monkeypatch):
    mem,_=experiments(monkeypatch);s,*_=state(mem);x=N(sha256=lambda:SOURCE)
    s["history"]=[{"sha256":"c"*64,"outcome":"fmv"}]
    assert T.retained(x,None,s)==[mem]
    s["qualification_results"]=[{"sha256":PATCHED,"outcome":"fmv"}]
    assert not T.retained(x,None,s)

def test_composition_structural_split_and_independent_checks(monkeypatch):
    mem,base=experiments(monkeypatch);s,*_=state(mem);x=N(sha256=lambda:SOURCE)
    import xbetune.test_lab as lab
    import xbetune.native_mode_candidate as native
    monkeypatch.setattr(native,"preflight",lambda *a:[])
    monkeypatch.setattr(lab,"preflight",lambda x,res,e:([] if T.split(x,res,e).recipes==base.recipes else ["bad"],[]))
    rows=T.compose(x,None,s,[base,replace(base,key=base.key+"-scale-factor-0.5")])
    assert len(rows)==1
    exp=rows[0]
    assert T.split(x,None,exp).recipes==base.recipes
    assert len(exp.recipes)==3
    with pytest.raises(PatchError):T.split(x,None,replace(exp,recipes=exp.recipes[:-1]))
    with pytest.raises(PatchError):T.split(x,None,replace(exp,key=base.key))
    with pytest.raises(PatchError):T.split(x,None,replace(exp,target=(720,480)))
    s["ui_checklists"]["attempt"]=["gameplay"]
    assert T.combined_outcome(s,exp.key,"works")=="unknown"
    assert T.combined_outcome(s,exp.key,"fmv")=="fmv"
    s["ui_checklists"]["attempt"].append("fmv")
    assert T.combined_outcome(s,exp.key,"works")=="works"

def test_compose_never_overlaps_and_keeps_base(monkeypatch):
    mem,base=experiments(monkeypatch);s,*_=state(mem);x=N(sha256=lambda:SOURCE)
    other=replace(base,recipes=(replace(base.recipes[0],va=mem.recipes[0].va),))
    assert T.compose(x,None,s,[other])==[]
    assert other.recipes[0].va==mem.recipes[0].va
