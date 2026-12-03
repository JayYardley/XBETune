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
