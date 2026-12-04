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


def layout_words(width=640,height=480,pitch=2560,fmt=0x128,channel=0):
    # Incrementing clip X/Y and format packet, then pitch and offset packet.
    return [0xc0200|(channel<<13),width<<16,height<<16,fmt,
            0xc020c|(channel<<13),pitch|(pitch<<16),0x100000,0x300000]

def test_correlated_layout_and_pitch_growth():
    i=N.Inventory();i.instructions(stores(layout_words()));i.finish([])
    v=i.summary();l=v["layouts"]
    assert l["paired_layouts"]==l["linear_layouts"]==l["explicit_offsets"]==1
    assert l["color_pitch_short"]==l["depth_pitch_short"]==0
    assert N.clean(v)==v
    r=SimpleNamespace(nv2a_inventory=i)
    before={"width":640,"height":480};after={"width":1280,"height":720}
    assert {k for k,_ in N.layout_compatibility(before,after,r)}=={"inline_color_pitch_growth","inline_depth_pitch_growth"}
    assert not N.layout_compatibility({"width":720,"height":480},after,r)
    assert not N.layout_compatibility(before,after,r,[SimpleNamespace(va=0x10002,new=b"x")])
    bad={**v,"layouts":{**l,"swizzled_layouts":1}}
    assert N.clean(bad) is None
    old={k:v[k] for k in v if k!="layouts"}
    assert N.clean(old)==old

def test_layout_refuses_channel_mix_and_repeated_format():
    words=layout_words()
    mixed=words[:4]+[words[4]|(1<<13)]+words[5:]
    i=N.Inventory();i.instructions(stores(mixed));assert i.summary()["layouts"]["paired_layouts"]==0
    i=N.Inventory();i.instructions(stores(words+[0x40208,0x128]))
    assert i.summary()["layouts"]["paired_layouts"]==0
    i=N.Inventory();i.instructions(stores(layout_words(fmt=0x228,pitch=1)))
    l=i.summary()["layouts"]
    assert l["swizzled_layouts"]==1 and l["color_pitch_short"]==l["depth_pitch_short"]==0
    i=N.Inventory();i.instructions(stores(layout_words(fmt=0x1128)))
    l=i.summary()["layouts"]
    assert l["multisampled_layouts"]==l["color_pitch_short"]==l["depth_pitch_short"]==1
