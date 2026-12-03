import pytest
from xbetune import reports as R,auto_pipeline as A
from tests.test_auto_pipeline import HW

def test_recovery_summary_privacy():
    v={"heap_sha256":"a"*64,"minimum_observed_delta_bytes":4096,"maximum_observed_delta_bytes":8192,
       "nominal_reduction_bytes":4096,"checkpoint_pairs":8,"path":"private","address":123}
    m={"source_sha256":"b"*64,"patched_sha256":"c"*64,"stage":"arena-reduction-display-720p","heap_recovery_evidence":v}
    r=R.manifest_report(m,{"outcome":"black_screen","baseline":"yes","environment":"original_xbox"},HW)
    assert r["heap_recovery_evidence"]=={k:v[k] for k in v if k not in ("path","address")}
    assert R.clean_heap_recovery({**v,"checkpoint_pairs":7}) is None
    assert R.clean_heap_recovery({**v,"minimum_observed_delta_bytes":12288}) is None

def test_combined_report_terminal(tmp_path,monkeypatch):
    from tests.synth import build
    original=tmp_path/"original";original.mkdir()
    source=original/"game.xbe";source.write_bytes(build())
    folder,s=A.create(tmp_path/"sessions",source,HW)
    A.report(folder,s,tmp_path/"reports","works")
    output=folder/"test-recovery";output.mkdir()
    raw=bytearray(source.read_bytes());raw[-1]^=1
    x=output/"default.xbe";x.write_bytes(raw)
    m={"schema":"xbetune-lab-v1","source_sha256":s["source_sha256"],"patched_sha256":A.digest(x),"stage":"arena-reduction-display-720p","patch_ids":[]}
    A.atomic(str(x)+".xbetune-lab.json",m)
    s["phase"]="test";s["current"]={"directory":output.name,"key":"plan:recovery","sha256":m["patched_sha256"]}
    A.save(folder,s)
    A.report(folder,s,tmp_path/"reports","freeze")
    assert s["phase"]=="exhausted" and s["history"][-1]["stage"]==m["stage"]
