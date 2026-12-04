from types import SimpleNamespace
from xbetune import nv2a_dependencies as N,reports as R
from tests.test_auto_pipeline import HW

def stores(words,base="edi"):
    return [(0x10000+7*i,7,"mov",f"dword ptr [{base} + {4*i:#x}], {v:#x}") for i,v in enumerate(words)]

def test_two_packets_and_surface_state():
    # Stencil enable plus incrementing blend source/destination packet.
    words=[0x4032c,1,0x80344,0x304,1,0x40208,0x128,0x4020c,0x14001400]
    i=N.Inventory();i.instructions(stores(words));i.finish([])
    v=i.summary()
    assert v["candidate_runs"]==1 and N.clean(v)==v
    assert v["counts"]["stencil_enable"]==v["counts"]["destination_alpha"]==1
    assert v["counts"]["surface_format"]==v["counts"]["surface_pitch"]==1
    before={"BackBufferFormat":6,"AutoDepthStencilFormat":0x2a,"MultiSampleType":0x1022}
    after={"BackBufferFormat":5,"AutoDepthStencilFormat":0x2c,"MultiSampleType":0x11}
    assert {k for k,_ in N.compatibility(before,after,v)}=={"inline_depth_state","inline_alpha_state","inline_aa_state","inline_surface_layout"}
    assert N.compatibility(before,before,v)==[]
    report=R.manifest_report({"source_sha256":"a"*64,"patched_sha256":"b"*64,"nv2a_dependencies":{**v,"address":123}},{"outcome":"black_screen","baseline":"yes","environment":"original_xbox"},HW)
    assert report["nv2a_dependencies"]==v

def test_refuse_isolated_stack_discontinuous_and_unknown_commands():
    words=[0x4032c,1,0x40344,0x305]
    assert not list(N.sequences(stores(words[:2])))
    assert not list(N.sequences(stores(words,"esp")))
    assert not list(N.sequences(stores([0x4032c,7,0x40344,0x305])))
    assert not list(N.sequences(stores([0x4032c,1,0x20000344,0x305])))
    rows=stores(words);rows[2]=(rows[2][0]+1,*rows[2][1:])
    assert not list(N.sequences(rows))
    i=N.Inventory();i.instructions(stores(words));i.finish([0x10007])
    assert i.summary()["candidate_runs"]==0
    assert N.clean(i.summary())==i.summary()
    assert N.clean({**i.summary(),"candidate_runs":1}) is None
