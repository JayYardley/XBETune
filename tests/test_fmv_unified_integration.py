import struct
from types import SimpleNamespace as N
import pytest
from xbetune import unified_diagnostics as U,fmv_resource_trace as F
from xbetune import xploder_adapter as X,overlay_hooks
from xbetune.xbe import Xbe
from xbetune.patch import PatchError
from tests.test_xploder_adapter import fixture,fake
from tests.test_fmv_resource_trace import raw,CREATE,VIEW,LOCK,COPY

def test_unified_decoder_keeps_fmv_prefix_separate():
    part={"kind":F.MODE,"state_va":0x30000,"state_bytes":F.SIZE}
    v=U.decode(None,[part],lambda *_:raw([CREATE,VIEW,LOCK,COPY]))
    row=v["components"][0]
    assert row["kind"]==F.MODE and row["fmv_trace_events"]==4
    assert row["counts"]["compatible_copy_entries"]==1
    assert not row["patch_eligible"] and not v["fault_flags"]
    v=U.decode(None,[part],lambda *_:raw([CREATE],fault=1))
    assert v["fault_flags"]==1
    assert v["components"][0]["fault_flags"]==1

def test_workspace_fmv_uses_disjoint_reservation(tmp_path,monkeypatch):
    original=fixture()
    calls=[0x11000,0x11010,0x11020,0x11030]
    targets=[0x11080,0x11090,0x110a0,0x110b0]
    for a,b in zip(calls,targets):
        struct.pack_into("<Bi",original,a-0x10000,0xe8,b-a-5)
        original[b-0x10000]=0xc3
    slot=0x13040
    original[0x3040:0x3044]=bytes(4)
    path=tmp_path/"game.xbe";path.write_bytes(original)
    helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    expanded,_,_=X.shared_workspace(path,[("code","code",24576),("data","data",4096)],helper,runner=fake,capacity=65536)
    x=Xbe(expanded);c,d=x.sections[-2:]
    res=N(xbe=x,funcs={},symbols={},xrefs={},branch_destinations=set())
    spec=dict(zip(("call","view_call","lock_call","copy_call","creation_target","view_target","lock_target","copy_target","texture_slot"),calls+targets+[slot]))
    monkeypatch.setattr(F,"discover",lambda *a,**k:spec)
    trial,code,hooks=F.workspace_session(x,res,c.vaddr,d.vaddr,spec)
    assert len(hooks)==4 and trial.xbe.read_va(c.vaddr,len(code))==code
    assert all(trial.xbe.read_va(va,5)==h for va,h in hooks)
    assert trial.xbe.read_va(slot,4)==bytes(4)
    assert path.read_bytes()==original
    with pytest.raises(PatchError):F.workspace_session(x,res,c.vaddr,d.vaddr,{**spec,"copy_call":calls[0]})
    readonly={**spec,"texture_slot":0x12040}
    monkeypatch.setattr(F,"discover",lambda *a,**k:readonly)
    with pytest.raises(PatchError,match="non-preloaded FMV trace spans"):F.workspace_session(x,res,c.vaddr,d.vaddr,readonly)
    monkeypatch.setattr(F,"discover",lambda *a,**k:spec)
    with pytest.raises(PatchError):F.workspace_session(x,res,c.vaddr,d.vaddr+d.raw_size-16,spec)

def test_optional_fmv_mixed_compatibility_not_all_compatible():
    bad=(4,0x400000,1280,480,3,0,0,0)
    r=F.summarize(raw([CREATE,VIEW,LOCK,COPY,LOCK,bad]))
    assert r["status"]=="mixed_copy_compatibility"
