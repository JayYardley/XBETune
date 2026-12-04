from types import SimpleNamespace
import pytest
from xbetune import xemu_compare as C

def inventory(rows):
    return SimpleNamespace(executables=[SimpleNamespace(path=p,sha256=h,valid=True) for p,h in rows])

def test_exact_member_identity_and_sampled_transitions():
    a=C.member_index(inventory([("default.xbe","a"),("Engine/game.xbe","b"),("Extras/game.xbe","c")]))
    b=C.member_index(inventory([("default.xbe","a"),("Engine/game.xbe","d"),("Extras/game.xbe","c")]))
    before={"guest_images":[{"device":"disc","path":"default.xbe"},{"device":"disc","path":"Extras/game.xbe"}]}
    after={"guest_images":[{"device":"disc","path":"DEFAULT.XBE"},{"device":"disc","path":"Engine/game.xbe"}]}
    report=C.summarize(a,b,before,after)
    assert report["changed_count"]==1 and report["changed_member_names_observed"]==1
    assert report["baseline_only_sampled_names"]==["extras/game.xbe"]
    assert report["candidate_only_sampled_names"]==["engine/game.xbe"]
    assert report["quality"]=="UNVERIFIED" and not report["automatic_promotion_allowed"]
    assert all(r["compatibility"]=="unverified" for r in report["members"])
    with pytest.raises(C.R.RunnerError):C.member_index(inventory([("default.xbe","a"),("DEFAULT.XBE","b")]))

def test_compare_isolated_runs_and_hash_checks(tmp_path,monkeypatch):
    a=tmp_path/"baseline.iso";b=tmp_path/"candidate.iso";h=tmp_path/"hdd"
    for f in (a,b,h):f.write_bytes(f.name.encode())
    monkeypatch.setattr(C,"inventory_game",lambda path,**kw:inventory([("default.xbe",path.name)]))
    calls=[]
    def run(**kw):
        calls.append(kw)
        return {"disc_sha256":C.R._sha(kw["iso"]),"guest_images":[{"device":"disc","path":"default.xbe"}]}
    monkeypatch.setattr(C.R,"run",run)
    args=dict(baseline=a,candidate=b,hdd=h,xdvdfs="tool",xemu="xemu",mcpx="private",bios="private")
    r=C.run(**args)
    assert [v["iso"] for v in calls]==[a,b]
    assert r["hdd_backing_unchanged"] and r["changed_count"]==1
    assert str(tmp_path) not in str(r)
    def mutate(**kw):
        h.write_bytes(b"mutated")
        return run(**kw)
    monkeypatch.setattr(C.R,"run",mutate)
    with pytest.raises(C.R.RunnerError,match="changed"):C.run(**args)
