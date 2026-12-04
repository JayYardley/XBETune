from xbetune import recovery_workspace as R

def test_eligibility():
    s={"phase":"exhausted","hardware_confirmed":True,"hardware":{"environment":"original_xbox","ram_mb":64,"cable":"component"},
       "history":[{"key":"baseline","outcome":"works"},{"key":"plan:1","outcome":"black_screen"}]}
    assert R.eligible(s)
    for phase in ("baseline","prepare","test","complete"):
        assert not R.eligible({**s,"phase":phase})
    assert not R.eligible({**s,"history":s["history"][1:]})
    assert not R.eligible({**s,"hardware":{**s["hardware"],"environment":"xemu"}})
    assert not R.eligible({**s,"hardware_confirmed":False})

def test_phases_and_interrupted_archive(tmp_path):
    import json
    class X:
        def sha256(self):return "a"*64
    w=R.Workspace.__new__(R.Workspace);w.root=tmp_path;w.x=X()
    w.descriptor=tmp_path/"arena.json";w.measurements=tmp_path/"checkpoints.json"
    w.manifest=tmp_path/"reduced.json";w.pair=tmp_path/"pair.json";w.combined=tmp_path/"combined.xbe"
    assert w.phase()=="prepare"
    w.descriptor.touch();assert w.phase()=="capture"
    w.measurements.write_text(json.dumps({"schema":"xbetune-recovery-checkpoints-v1","source_sha256":"a"*64,"samples":{R.H.STAGES[0]:{}}}))
    w.reset_partial()
    assert not w.measurements.exists() and len(list(tmp_path.glob("interrupted-*.json")))==1
    w.manifest.touch();assert w.phase()=="pair"
    w.pair.touch();assert w.phase()=="compare"
    w.combined.touch();assert w.phase()=="review"


def test_arena_ranking_only_supported_reduction_candidates(tmp_path,monkeypatch):
    from tests.test_arena_resize import fixture
    from dataclasses import replace
    x,res,path,samples,a=fixture(tmp_path)
    real,pairs=R.arena_multi.groups(x,res)[0]
    assert real==a
    choice=("arena_multi","supported",pairs[0][0],123,456)
    monkeypatch.setattr(R.arena_multi,"suggestions",lambda *args,**kwargs:[("arena_multi","unknown",999,123,456),choice])
    assert R.ranked_arena_choices(x,res,64)==[choice]
    monkeypatch.setattr(R.arena_capacity,"scan",lambda *args:([a],True))
    import pytest
    with pytest.raises(ValueError,match="incomplete"):R.ranked_arena_choices(x,res,64)


def test_smaller_trial_requires_completed_original_hardware_failure():
    from xbetune import guided_heap as G
    from tests.test_paired_pages import PAIR,captures
    s=G.Session(PAIR)
    while s.current:
        i,role=s.current
        if role=="reduced":s.record("freeze")
        else:s.record("works",captures()[i,role])
    result=s.result()
    plan={"maximum_trial_reduction_bytes":4*R.H.MIB}
    assert R.smaller_trial(plan,4*R.H.MIB,result,complete=True)==2
    assert R.smaller_trial(plan,2*R.H.MIB,result,complete=True)==4
    assert R.smaller_trial(plan,R.H.MIB,result,complete=True) is None
    assert R.smaller_trial(plan,4*R.H.MIB,result,complete=False) is None
    assert R.smaller_trial(plan,4*R.H.MIB,{**result,"environment":"xemu"},complete=True) is None
    result["rows"][0]["original_outcome"]="freeze"
    assert R.smaller_trial(plan,4*R.H.MIB,result,complete=True) is None

def test_active_trial_preserves_legacy_and_rejects_invalid_pointer(tmp_path):
    import json,pytest
    sha="a"*64
    assert R.active_trial(tmp_path,sha)==tmp_path
    trial=tmp_path/"trial-4096";trial.mkdir()
    (trial/"reduced.xbe.xbetune-lab.json").touch()
    p=tmp_path/"active-trial.json"
    data={"schema":"xbetune-arena-trial-v1","directory":trial.name,"source_sha256":sha}
    p.write_text(json.dumps(data))
    assert R.active_trial(tmp_path,sha)==trial
    for change in ({"source_sha256":"b"*64},{"directory":"../trial-4096"},{"directory":"trial-8192"}):
        p.write_text(json.dumps({**data,**change}))
        with pytest.raises(ValueError):R.active_trial(tmp_path,sha)


def test_alternate_arena_gate_and_bounded_selection():
    from xbetune import guided_heap as G
    from tests.test_paired_pages import PAIR,captures
    s=G.Session(PAIR)
    while s.current:
        i,role=s.current
        s.record("works",captures()[i,role])
    result=s.result()
    assert result["status"]=="partial_observed_recovery"
    assert R.alternate_justified(result,complete=True,smaller_available=False)
    assert not R.alternate_justified(result,complete=False,smaller_available=False)
    assert not R.alternate_justified({**result,"environment":"xemu"},complete=True,smaller_available=False)
    result["rows"][0]["original_outcome"]="freeze"
    assert not R.alternate_justified(result,complete=True,smaller_available=False)
    choices=[("arena_multi","test",i,123,456) for i in range(5)]
    assert R.untested_arena(choices,{0,1})==choices[2]
    assert R.untested_arena(choices,{0,1,2,3}) is None

def test_nested_arena_and_trial_paths(tmp_path):
    import json,pytest
    sha="a"*64
    arena=tmp_path/"arena-00010000";arena.mkdir()
    (arena/"arena.xbe.xbetune-probe.json").touch()
    p=tmp_path/"active-arena.json"
    data={"schema":"xbetune-active-arena-v1","source_sha256":sha,"directory":arena.name}
    p.write_text(json.dumps(data))
    assert R.active_arena(tmp_path,sha)==arena
    assert R.active_trial(tmp_path,sha)==arena
    trial=arena/"trial-4096";trial.mkdir()
    (trial/"reduced.xbe.xbetune-lab.json").touch()
    (arena/"active-trial.json").write_text(json.dumps({"schema":"xbetune-arena-trial-v1","source_sha256":sha,"directory":trial.name}))
    assert R.active_trial(tmp_path,sha)==trial
    for name in ("../arena-00010000","arena-00020000"):
        p.write_text(json.dumps({**data,"directory":name}))
        with pytest.raises(ValueError):R.active_trial(tmp_path,sha)
