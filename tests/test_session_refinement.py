from types import SimpleNamespace
from xbetune.research_patch import weak_automatic_candidate
from xbetune.session_analysis import reuse_or_scan
from xbetune import native_continuation as N

def test_weak_candidate_is_not_automatic():
    row=SimpleNamespace(rationale="no linked graphics consumer and zero supporting presentation fields")
    c=SimpleNamespace(kind="generated",value=SimpleNamespace(recipes=[row]))
    assert weak_automatic_candidate(c)
    row.rationale="linked presentation"
    assert not weak_automatic_candidate(c)

def test_analysis_reuse_requires_exact_hash():
    x=SimpleNamespace(sha256=lambda:"a")
    y=SimpleNamespace(sha256=lambda:"b")
    res=SimpleNamespace(xbe=x);other=SimpleNamespace(xbe=y)
    cache={}
    assert reuse_or_scan(x,cache,lambda:res) is res
    assert reuse_or_scan(x,cache,lambda:None) is res
    assert reuse_or_scan(y,cache,lambda:other) is other

def test_native_capture_is_scoped(tmp_path,monkeypatch):
    import json
    from xbetune import auto_pipeline as A
    monkeypatch.setattr(A,"save",lambda *a:None)
    root=tmp_path/"xbetune-native-overlay-test";root.mkdir()
    name="native-selftest-entry.xbe";(root/name).touch();(root/(name+".xbetune-native.json")).touch()
    row={"kind":"loader_entry","file":name,"source_sha256":"b"*64,"patched_sha256":"c"*64}
    (root/"native-overlay-report.json").write_text(json.dumps({"source_sha256":"a"*64,"controls":[row]}))
    s={"phase":"prepare","source_sha256":"a"*64,"hardware":{"environment":"original_xbox","bios":"Cerbios debug"},"baseline_overlay_result":{"outcome":"not_qualified"},"last_native_overlay_diagnostic":{"directory":root.name},"history":[{"key":"baseline"}]}
    assert N.pending(tmp_path,s)["file"]==name
    result={"schema":"xbetune-native-overlay-observation-v1",**row,"running_disk_identity_verified":True,"live_hook_and_payload_verified":True}
    assert not N.record(tmp_path,s,{**result,"patched_sha256":"d"*64})
    assert N.record(tmp_path,s,result)
    assert N.pending(tmp_path,s) is None
    assert len(s["native_continuation"]["observations"])==1
