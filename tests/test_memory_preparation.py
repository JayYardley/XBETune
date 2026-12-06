from types import SimpleNamespace
from xbetune import memory_preparation as M,recovery_workspace as R,auto_pipeline as A

def state():
    return {"phase":"prepare","source_sha256":"a"*64,"hardware_confirmed":True,
            "hardware":{"environment":"original_xbox","bios":"Cerbios debug","ram_mb":64,"cable":"component"},
            "history":[{"key":"baseline","outcome":"works"}],"overlay_preference":"advanced"}

def test_memory_stage_follows_overlay_and_precedes_hd(monkeypatch,tmp_path):
    s=state()
    assert not M.due(s)
    s["baseline_overlay_result"]={"visibility":"visible"}
    assert M.due(s)
    from xbetune import heap_inventory,arena_capacity,allocation_inventory
    for module in (heap_inventory,arena_capacity,allocation_inventory):
        monkeypatch.setattr(module,"summary",lambda *a:{"counts":{}})
    monkeypatch.setattr(R,"ranked_arena_choices",lambda *a,**kw:[("arena_multi","lead",1,2,3)])
    x=SimpleNamespace(sha256=lambda:s["source_sha256"])
    s["memory_preparation"]=M.scan(x,None,s)
    assert M.awaiting(s) and R.eligible(s)
    assert not s["memory_preparation"]["heap_recovery_verified"]
    assert s["memory_preparation"]["observed_reclaimed_bytes"] is None
    assert not M.prefer_lean(s)
    monkeypatch.setattr(A,"save",lambda *a:None)
    M.skip(tmp_path,s)
    assert not M.awaiting(s) and not M.due(s) and M.prefer_lean(s)

def test_no_debugger_or_no_verified_arena_does_not_gate(monkeypatch):
    from xbetune import heap_inventory,arena_capacity,allocation_inventory
    for module in (heap_inventory,arena_capacity,allocation_inventory):
        monkeypatch.setattr(module,"summary",lambda *a:{})
    s=state();s["baseline_overlay_result"]={"visibility":"visible"}
    x=SimpleNamespace(sha256=lambda:s["source_sha256"])
    monkeypatch.setattr(R,"ranked_arena_choices",lambda *a,**kw:[])
    s["memory_preparation"]=M.scan(x,None,s)
    assert not M.awaiting(s) and s["memory_preparation"]["status"]=="no_supported_reduction"
    monkeypatch.setattr(R,"ranked_arena_choices",lambda *a,**kw:[1])
    s["hardware"]["bios"]="stock"
    s["memory_preparation"]=M.scan(x,None,s)
    assert s["memory_preparation"]["status"]=="measurement_requires_debugger"
    assert not M.awaiting(s)
    assert M.prefer_lean(s)

def test_memory_preflight_not_repeated_after_hd_history():
    s=state();s["baseline_overlay_result"]={"visibility":"visible"}
    s["history"].append({"key":"plan:hd","outcome":"black_screen"})
    assert not M.due(s) and not M.prefer_lean(s)

def test_preparation_budget_includes_front_buffer():
    from xbetune.budget import preparation_budget
    b=preparation_budget(None)
    assert b["nominal_increase_bytes"]==(1280*720-640*480)*12
    assert b["estimated_aligned_increase_bytes"]>=b["nominal_increase_bytes"]
    assert b["paths"][0]["front_buffers"]==1
    assert not b["qualified"]

def test_preparation_budget_linked_count_and_depth():
    from xbetune.budget import preparation_budget
    f=SimpleNamespace(category="resolution_setup",data={"linked":True,"width":640,"height":480,
      "fields":{"BackBufferCount":2,"EnableAutoDepthStencil":0,"BackBufferFormat":6,"MultiSampleType":0x11}})
    b=preparation_budget(SimpleNamespace(findings=[f]))
    assert b["paths"][0]["back_buffers"]==2
    assert b["paths"][0]["depth_bpp"]==0
    assert b["nominal_increase_bytes"]==(1280*720-640*480)*12

def test_preparation_budget_depth_format_separate_from_texture_formats():
    from xbetune.budget import preparation_budget
    f=SimpleNamespace(category="resolution_setup",data={"linked":True,"width":640,"height":480,
      "fields":{"BackBufferCount":1,"EnableAutoDepthStencil":1,"AutoDepthStencilFormat":0x2C,"BackBufferFormat":6,"MultiSampleType":0x11}})
    b=preparation_budget(SimpleNamespace(findings=[f]))
    assert b["paths"][0]["depth_bpp"]==2
    assert b["nominal_increase_bytes"]==(1280*720-640*480)*10
