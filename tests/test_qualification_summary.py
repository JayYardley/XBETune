import pytest
from xbetune.qualification_summary import describe
from xbetune.patch import PatchError

def fixtures(kind="storage"):
    a="a"*64;b="b"*64;c="c"*64
    return ({"sha256":c,"key":"overlay-"+kind+":"+c},
            {"diagnostic_control":{"kind":kind,"index":0 if kind=="storage" else 1,"parent_sha256":a,"overlay_sha256":b}},
            {"sha256":b},{"patched_sha256":b,"testing_overlay":{"parent_sha256":a,"workspace_bytes":32768,"code_bytes":8318,"state_bytes":7096,"presentation_hook_count":2,"heartbeat":True,"startup_mode":2,"draw_after_hook_entries":120}})

def test_storage_notes_distinguish_active_from_prepared():
    c,m,p,pm=fixtures()
    lines=describe(c,m,p,pm)
    assert "No overlay code or drawing is active" in lines[1]
    assert any("8318 code bytes, 7096 data bytes" in v for v in lines)
    assert any("0 of 3" in v for v in lines)
    assert any("prepared separately" in v for v in lines)

def test_hook_progress_and_no_false_visibility():
    c,m,p,pm=fixtures("hook")
    results=[{"diagnostic_control":{**m["diagnostic_control"],"kind":"storage","index":0},"outcome":"works"}]
    lines=describe(c,m,p,pm,results)
    assert "drawing is disabled" in lines[1]
    assert any("1 of 3" in v for v in lines)
    p["sha256"]="d"*64
    with pytest.raises(PatchError):describe(c,m,p,pm)

def test_actual_overlay_does_not_claim_runtime_success():
    _,_,p,m=fixtures()
    p["key"]="overlay:"+p["sha256"]
    lines=describe(p,m)
    assert "drawing-enabled" in lines[0]
    assert "not yet verified" in lines[1]
