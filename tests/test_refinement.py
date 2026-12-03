from pathlib import Path
import json
from xbetune import reports as R,test_lab,refinement,workbench
from xbetune.xbe import Xbe
from tests.synth import build
from tests.test_test_lab import fake_rows,fake_analysis

def test_shared_cache_and_exact_known(tmp_path):
    hardware={"environment":"original_xbox","ram_mb":64,"cpu_mhz":733,"encoder":"Focus","cable":"component","bios":"Cerbios","region":"NTSC"}
    m={"source_sha256":"a"*64,"patched_sha256":"b"*64,"author":"Mulzoffh","source_revision":"abc","option_key":"10"}
    r=R.manifest_report(m,{"environment":"original_xbox","outcome":"works","baseline":"yes"},hardware)
    R.save_shared_cache(tmp_path,[r])
    assert R.load_shared_cache(tmp_path)==[r]
    g={"options":[{"id":"hd"},{"id":"overlay"}],"combos":{"00":"a","10":"b","11":"c"}}
    assert R.rank_known(g,"11",[r],"a"*64,hardware,"abc")[0]=="10"
    assert R.rank_known(g,"11",[r],"a"*64,{**hardware,"ram_mb":128},"abc")[0]=="11"
    assert R.rank_known(g,"11",[r],"a"*64,hardware,"different")[0]=="11"

def test_refinement_baseline_and_bounded_runs(tmp_path,monkeypatch):
    x=Xbe(build());res=fake_analysis()
    monkeypatch.setattr(test_lab,"build_plan",lambda *a:fake_rows(x))
    monkeypatch.setattr(test_lab,"memory_recovery_variants",lambda *a,**k:[])
    calls=[]
    def evaluate(r):
        calls.append(r["stage"])
        return {"state":"only_smaller_surfaces_observed" if r["stage"]=="baseline" else "target_sized_surface_observed","exited_before_timeout":False}
    history=refinement.refine(x,res,workbench.HardwareProfile(),(1280,720),tmp_path,evaluate,budget=5)
    assert calls[0]=="baseline" and 2<=len(history)<=5
    state=json.loads(next(tmp_path.glob("refinement-*/refinement.json")).read_text())
    assert state["gameplay_verified"] is False and state["best"]
    other=tmp_path/"other";other.mkdir()
    history=refinement.refine(x,res,workbench.HardwareProfile(),(1280,720),other,lambda r:{"state":"no_nv2a_surface_events"},budget=5)
    assert len(history)==1


def test_upstream_adaptive_retest_only_known_combinations(tmp_path):
    from xbetune import hd_catalog as hd
    original=bytes(build());x=Xbe(original)
    a=bytearray(original);a[-4:]=b"TEST"
    both=bytearray(a);both[-8:-4]=b"MORE"
    g={"id":"synthetic","name":"Synthetic","size":len(original),"md5":hd.md5(original),"options":[{"id":"hd","label":"HD","default":True},{"id":"overlay","label":"Overlay","default":True}],
       "sizes":[len(original),len(original)],"groups":[{"needs":[0],"runs":[[len(original)-4,original[-4:].hex(),"54455354"]]},{"needs":[1],"runs":[[len(original)-8,original[-8:-4].hex(),"4d4f5245"]]}],
       "combos":{"00":hd.md5(original),"10":hd.md5(a),"11":hd.md5(both)}}
    match=hd.identify(original,[g]);assert match
    history=refinement.refine_known(x,match,workbench.HardwareProfile(),(1280,720),tmp_path,lambda rec:{"state":"target_sized_surface_observed"},external=True,budget=5)
    assert [v["option_key"] for v in history]==["00","10"]
    assert Path(history[1]["record"]["output"]).read_bytes()==a
