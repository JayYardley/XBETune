import json
from xbetune import reports as R
from tests.test_test_lab import fake_analysis,fake_rows
def sample():
    return R.manifest_report({"source_sha256":"a"*64,"patched_sha256":"b"*64,"stage":"display","patch_ids":["abc"],"output_filename":"C:\\private\\game.xbe"},{"outcome":"black_screen","baseline":"yes","audio":"yes","environment":"original_xbox","notes":"private IP 192.168.1.2"},{"ram_mb":64,"cpu_mhz":733})
def test_report_privacy_and_aggregation(tmp_path):
    r=sample();s=json.dumps(r)
    assert "private" not in s and "192.168" not in s and r["hardware"]["ram_mb"]==64
    R.store(tmp_path,r);assert R.read_reports(tmp_path)==[r]
    assert R.aggregate([r,r])["total"]==1
    assert "issues/new?" in R.issue_url(r)
    issue={"title":"[Test report] black_screen","body":"\x60\x60\x60json\n"+s+"\n\x60\x60\x60","number":5}
    assert R.parse_issue(issue)["issue"]==5
    assert R.parse_issue({"title":"bad","body":s}) is None
    assert R.advice(r)
def test_known_alternatives():
    g={"options":[{"id":"hd","label":"HD"},{"id":"overlay","label":"Overlay"}],"combos":{"00":"a","10":"b","11":"c"}}
    assert R.known_alternatives(g,"11",True)==[("10","Disable Overlay"),("00","Restore original baseline")]
def test_minimization_preserves_dependencies(monkeypatch,tmp_path):
    from xbetune import test_lab
    from xbetune.xbe import Xbe
    from tests.synth import build
    x=Xbe(build());res=fake_analysis()
    monkeypatch.setattr(test_lab,"build_plan",lambda *a:fake_rows(x))
    c=test_lab.experiments(res,ram_mb=128)[-1]
    variants=R.reduced_variants(c,x,res)
    assert variants
    assert all(not test_lab.preflight(x,res,v)[0] and len(v.recipes)<len(c.recipes) for v in variants)


def test_exact_plan_ranking(monkeypatch):
    from xbetune import test_lab
    from xbetune.xbe import Xbe
    from tests.synth import build
    x=Xbe(build());res=fake_analysis()
    monkeypatch.setattr(test_lab,"build_plan",lambda *a:fake_rows(x))
    cs=test_lab.experiments(res,ram_mb=128)
    hw={"environment":"original_xbox","ram_mb":128,"cpu_mhz":733,"encoder":"Focus","cable":"component","bios":"Cerbios","region":"NTSC"}
    r=R.manifest_report({"source_sha256":x.sha256(),"patched_sha256":"b"*64,"stage":cs[0].key,"plan_sha256":R.plan_hash(cs[0].recipes),"patch_ids":[v.id for v in cs[0].recipes]},{"outcome":"black_screen","baseline":"yes","environment":"original_xbox"},hw)
    pairs=[(v,[]) for v in cs]
    assert R.rank_candidates(pairs,[r],x.sha256(),hw)[-1][0].key==cs[0].key
    assert R.rank_candidates(pairs,[r],x.sha256(),{**hw,"ram_mb":64})==pairs
    r["plan_sha256"]="0"*64
    assert R.rank_candidates(pairs,[r],x.sha256(),hw)==pairs


def test_baseline_campaign_does_not_modify_original(monkeypatch,tmp_path):
    from xbetune import workbench,test_lab
    from xbetune.xbe import Xbe
    from tests.synth import build
    game=tmp_path/"game";game.mkdir();p=game/"default.xbe";p.write_bytes(build())
    dest=tmp_path/"tests";dest.mkdir();x=Xbe.load(str(p))
    monkeypatch.setattr(workbench,"campaign_variants",lambda *a:[])
    result=workbench.create_campaign(x,fake_analysis(),workbench.HardwareProfile(),(1280,720),dest,baseline=True)
    r=result["variants"][0]
    from pathlib import Path
    assert r["stage"]=="baseline" and Path(r["output"]).read_bytes()==p.read_bytes()
    assert json.loads(Path(r["manifest"]).read_text())["source_sha256"]==x.sha256()
