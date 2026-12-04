"""Tests for exact-parent recovery eligibility and conservative one-edit selection."""
from types import SimpleNamespace as NS
import pytest
from xbetune import multi_recovery as M,memory_recovery as R
from xbetune.patch import Recipe,PatchError

def test_request_requires_one_failed_changed_member_and_exact_local_evidence():
    current={"sha256":"b"*64,"directory":"test-multi-fixture"}
    row={"status":"patched","target_id":"a"*64,"patched_sha256":"c"*64,"author":"XBETune"}
    lead={"clean_sha256":row["patched_sha256"],"max_observed_failed_creations":1,
          "diagnostic_index_sha256":"d"*64,"run_id":"e"*32}
    leads={row["target_id"]:lead};manifest={"members":[row,{"status":"unchanged"}]}
    v=M.request({},manifest,leads,"black_screen",current)
    assert v["status"]=="queued" and v["parent"]==current and v["target_id"]==row["target_id"]
    assert M.request({},manifest,leads,"works",current) is None
    assert M.request({},manifest,leads,"no_improvement",current) is None
    assert M.request({"multi_recovery_history":v},manifest,leads,"black_screen",current) is None
    assert M.request({},{"members":[row,row]},leads,"black_screen",current) is None
    assert M.request({},{"members":[{**row,"author":"mulzoffh"}]},leads,"black_screen",current) is None
    assert M.request({},manifest,{row["target_id"]:{**lead,"clean_sha256":"f"*64}},"black_screen",current) is None

def test_select_smallest_single_validated_reduction(monkeypatch):
    a=Recipe("width","Width",0x11000,b"abcd",b"ABCD")
    b=Recipe("buffers","Buffer count",0x11010,b"abcd",b"ABCD")
    c=Recipe("msaa","MSAA",0x11020,b"abcd",b"ABCD")
    parent=NS(target=(1280,720),recipes=(a,))
    def exp(recipes,saving,target=(1280,720)):
        return NS(recipes=recipes,target=target,estimated_color_savings_bytes=saving,estimated_depth_savings_bytes=0)
    small=exp((a,b),100);large=exp((a,c),200)
    monkeypatch.setattr(R,"variants",lambda *a:[(1,large),(1,small),(2,exp((a,b,c),50)),
         (1,exp((b,),1)),(1,exp((a,b),None)),(1,exp((a,b),1,(640,480)))])
    monkeypatch.setattr(M.lab,"preflight",lambda *a:([],[]))
    assert M.select_variant(None,None,parent) is small
    assert M.select_variant(None,None,parent,{M.R.plan_hash(small.recipes)}) is large
    with pytest.raises(PatchError,match="No independently"):
        M.select_variant(None,None,parent,{M.R.plan_hash(small.recipes),M.R.plan_hash(large.recipes)})
    monkeypatch.setattr(M.lab,"preflight",lambda *a:(["invalid"],[]))
    with pytest.raises(PatchError,match="No independently"):M.select_variant(None,None,parent)

def test_generated_parent_requires_reproduced_hash(monkeypatch):
    from xbetune import runtime_graphics as G
    a=Recipe("width","Width",0x11000,b"abcd",b"ABCD")
    exp=NS(recipes=(a,))
    candidates=[NS(kind="generated",value=exp)]
    x=NS(data=b"fixture",sha256=lambda:"a"*64)
    meta={"source_sha256":"a"*64,"plan_sha256":M.R.plan_hash(exp.recipes)}
    monkeypatch.setattr(M.lab,"preflight",lambda *a:([],[]))
    monkeypatch.setattr(M,"Xbe",lambda *a:NS(sha256=lambda:"b"*64))
    monkeypatch.setattr(M,"PatchSession",lambda x,res:NS(xbe=x,apply=lambda *a,**kw:None))
    monkeypatch.setattr(G,"digest_recipes",lambda *a:[])
    assert M.reconstruct(x,None,candidates,meta,"b"*64) is exp
    with pytest.raises(PatchError,match="reconstructed"):M.reconstruct(x,None,candidates,meta,"c"*64)
    with pytest.raises(PatchError,match="generated plan"):M.reconstruct(x,None,candidates,{**meta,"author":"other"},"b"*64)

def test_recovery_queued_after_isolation_then_completes_once(tmp_path,monkeypatch):
    from xbetune import multi_game as G,multi_refinement as F,executable_state as E
    tid="a"*64;other="b"*64
    row={"status":"patched","target_id":tid,"patched_sha256":"c"*64,"author":"XBETune"}
    lead={"clean_sha256":row["patched_sha256"],"max_observed_failed_creations":1,
          "diagnostic_index_sha256":"d"*64,"run_id":"e"*32}
    def control(name,sha,target):
        d=tmp_path/("test-multi-"+name);d.mkdir()
        return {"sha256":sha,"directory":d.name,"key":"multi:"+sha,"isolation_target":target}
    c=control("first","f"*64,tid)
    s={"id":"fixture","hardware":{},"current":c,"phase":"test",
       "multi_isolation":{"parent":{"sha256":"1"*64},"pending":[tid,other],"completed":[]}}
    manifest={"members":[row],"isolated_target":tid}
    monkeypatch.setattr(G,"verify",lambda *a:(None,manifest))
    monkeypatch.setattr(E,"observe",lambda *a:None)
    monkeypatch.setattr(F,"collect",lambda *a:({tid:lead},[]))
    monkeypatch.setattr(F,"persist",lambda *a:None)
    G.record(tmp_path,s,"black_screen",{})
    assert s["multi_recovery"]["status"]=="queued"
    assert s["multi_isolation"]["pending"]==[other] and s["phase"]=="prepare"
    s["current"]=control("second","2"*64,other);s["phase"]="test"
    manifest={"members":[{"status":"patched","target_id":other,"patched_sha256":"3"*64}],"isolated_target":other}
    G.record(tmp_path,s,"works",{})
    assert s["multi_recovery"]["status"]=="ready" and "multi_isolation" not in s
    assert s["multi_recovery"]["parent"]==c and s["phase"]=="prepare"
    s["current"]={**control("recovery","4"*64,tid),"diagnostic_recovery":True};s["phase"]="test"
    manifest={"members":[{**row,"patched_sha256":"5"*64}],"isolated_target":tid,
              "diagnostic_recovery":True,"parent_bundle_sha256":c["sha256"]}
    G.record(tmp_path,s,"works",{})
    assert s["phase"]=="complete" and "multi_recovery" not in s
    assert s["multi_recovery_history"]["status"]=="tested"
    assert s["multi_recovery_history"]["game_outcome"]=="works"

def test_bounded_sibling_attempts_stop_on_success_or_budget():
    q={"parent":{"sha256":"a"*64},"target_id":"b"*64,"clean_sha256":"c"*64,
       "diagnostic_index_sha256":"d"*64,"run_id":"e"*32,"attempts":[]}
    def candidate(i):
        return {"directory":"test-multi-"+str(i),"sha256":str(i)*64}
    def manifest(i):
        return {"members":[{"status":"patched","target_id":q["target_id"],
                "patched_sha256":str(i+3)*64,"recovery":{
                 "attempt":i,"variant_plan_sha256":str(i)*64,"parent_bundle_sha256":q["parent"]["sha256"],
                 "parent_xbe_sha256":q["clean_sha256"],"diagnostic_index_sha256":q["diagnostic_index_sha256"],
                 "run_id":q["run_id"]}}]}
    first,retry=M.completed_attempt(q,candidate(1),manifest(1),"black_screen","report1")
    assert retry and first["parent"]==q["parent"] and len(first["attempts"])==1
    works,retry=M.completed_attempt(first,candidate(2),manifest(2),"works","report2")
    assert not retry and works["status"]=="tested" and len(works["attempts"])==2
    second,retry=M.completed_attempt(first,candidate(2),manifest(2),"freeze","report2")
    assert retry
    third,retry=M.completed_attempt(second,candidate(3),manifest(3),"crash","report3")
    assert not retry and len(third["attempts"])==3
    with pytest.raises(PatchError):M.completed_attempt(third,candidate(4),manifest(4),"crash","report4")
    with pytest.raises(PatchError):M.completed_attempt(first,candidate(1),manifest(1),"crash","report1")
    assert not M.completed_attempt(q,candidate(1),manifest(1),"unknown","report1")[1]

def test_recheck_previous_sibling_observations(tmp_path,monkeypatch):
    import json
    from xbetune import multi_game as G
    q={"parent":{"sha256":"a"*64},"target_id":"b"*64,"clean_sha256":"c"*64,
       "diagnostic_index_sha256":"d"*64,"run_id":"e"*32}
    c={"directory":"test-multi-first","diagnostic_recovery":True}
    row={"status":"patched","target_id":q["target_id"],"patched_sha256":"f"*64,
         "recovery":{"attempt":1,"variant_plan_sha256":"1"*64,
                     "parent_xbe_sha256":q["clean_sha256"],"diagnostic_index_sha256":q["diagnostic_index_sha256"],"run_id":q["run_id"]}}
    m={"members":[row],"diagnostic_recovery":True,"parent_bundle_sha256":q["parent"]["sha256"],"isolated_target":q["target_id"]}
    q["attempts"]=[{"control":c,"plan_sha256":"1"*64,"patched_sha256":"f"*64,"game_outcome":"freeze","report_id":"r1"}]
    d=tmp_path/c["directory"];d.mkdir();obs={"bundle":m,"hardware":{},"outcome":"freeze","report_id":"r1"}
    op=d/"observation.json";op.write_text(json.dumps(obs))
    monkeypatch.setattr(G,"verify",lambda *a:(None,m))
    assert M.checked_attempts(tmp_path,{"hardware":{}},q)==({"1"*64},{"f"*64})
    op.write_text(json.dumps({**obs,"outcome":"works"}))
    with pytest.raises(PatchError,match="outcome differs"):M.checked_attempts(tmp_path,{"hardware":{}},q)


def test_composite_fallback_only_after_presentation_options_exhausted(monkeypatch):
    from xbetune import internal_composite_experiment as C
    a=Recipe("parent","Parent",0x11000,b"abcd",b"ABCD")
    b=Recipe("buffer","Buffer",0x11010,b"abcd",b"ABCD")
    c=Recipe("inner","Inner",0x11020,b"abcd",b"ABCD")
    parent=NS(target=(1280,720),recipes=(a,))
    def exp(recipes,saving):
        return NS(target=parent.target,recipes=recipes,estimated_color_savings_bytes=saving,estimated_depth_savings_bytes=0)
    simple=exp((a,b),200);inner=exp((a,c),100)
    monkeypatch.setattr(R,"variants",lambda *a:[(1,simple)])
    monkeypatch.setattr(C,"recovery_variants",lambda *a:[inner])
    monkeypatch.setattr(M.lab,"preflight",lambda *a:([],[]))
    assert M.select_variant(None,None,parent) is simple
    excluded={M.R.plan_hash(simple.recipes)}
    assert M.select_variant(None,None,parent,excluded) is inner
    with pytest.raises(PatchError,match="No independently"):
        M.select_variant(None,None,parent,excluded|{M.R.plan_hash(inner.recipes)})
