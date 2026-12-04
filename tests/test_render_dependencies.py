from types import SimpleNamespace
from xbetune import render_dependencies as D,reports as R
from tests.test_auto_pipeline import HW

def call(va,name,**args):
    return SimpleNamespace(category="d3d_callsite",va=va,data={"callee":name,"args":args})

def test_dependency_inventory_and_private_report():
    calls=[call(1,"D3DDevice_SetRenderState_StencilEnable",Value=1),
           call(2,"D3DDevice_Clear",Flags=3),call(3,"D3DDevice_GetBackBuffer2",BackBuffer=1),
           call(4,"D3DDevice_GetBackBuffer2",BackBuffer="eax"),call(5,"D3DDevice_SetRenderState_MultiSampleMode",Value=0x1022),
           call(6,"D3DDevice_SetRenderTarget"),call(7,"D3DDevice_CopyRects"),call(8,"D3DDevice_SetTile"),
           call(9,"D3DDevice_SetRenderState_SampleAlpha"),call(10,"D3DDevice_GetDepthStencilSurface2")]
    v=D.inventory(SimpleNamespace(findings=calls+calls))
    assert v["named_calls_examined"]==10 and v["highest_observed_backbuffer_index"]==1
    assert v["counts"]["stencil_enable"]==v["counts"]["stencil_clear"]==1
    assert v["counts"]["unknown_backbuffer_index"]==1
    assert D.clean(v)==v
    before={"BackBufferCount":2,"MultiSampleType":0x1022,"BackBufferFormat":6,"AutoDepthStencilFormat":0x2a}
    after={"BackBufferCount":1,"MultiSampleType":0x11,"BackBufferFormat":5,"AutoDepthStencilFormat":0x2c}
    assert {k for k,_ in D.compatibility(before,after,v)}=={"observed_buffer_index","dynamic_buffer_index","observed_depth_consumers","observed_alpha_consumers","observed_runtime_aa","observed_surface_binding","observed_copy_lock","observed_tiles"}
    assert D.compatibility(before,before,v)==[]
    report=R.manifest_report({"source_sha256":"a"*64,"patched_sha256":"b"*64,"render_dependencies":{**v,"address":123}},{"outcome":"black_screen","baseline":"yes","environment":"original_xbox"},HW)
    assert report["render_dependencies"]==v
    assert D.clean({**v,"highest_observed_backbuffer_index":None}) is None
    assert D.clean({**v,"counts":{**v["counts"],"stencil_enable":True}}) is None

def test_no_symbol_evidence_is_not_proof_of_safety():
    v=D.inventory(SimpleNamespace(findings=[]))
    assert v["named_calls_examined"]==0 and v["highest_observed_backbuffer_index"] is None
    assert D.clean(v)==v
