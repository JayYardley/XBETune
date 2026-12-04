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
