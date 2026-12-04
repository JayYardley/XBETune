import struct
from types import SimpleNamespace as NS
from xbetune import frame_lifecycle as F
from xbetune.symbols import SIGS

def fixture(depth=True):
    names=["Direct3D_CreateDevice","D3DDevice_Reset","D3DDevice_Release","D3DDevice_SetRenderTarget","D3DDevice_Swap"]
    base=0x11000;targets={n:0x12000+i*0x100 for i,n in enumerate(names)}
    offsets=[0,10,20,30,50]
    calls=[(base+i,targets[n]) for i,n in zip(offsets,names)]
    raw={a:b"\xe8"+struct.pack("<i",t-a-5) for a,t in calls}
    def section(va):
        return NS(executable=True,flags=6,vaddr=base,vsize=0x2000,raw_size=0x2000) if base<=va<base+0x2000 else None
    x=NS(sha256=lambda:"a"*64,section_of_va=section,read_va=lambda a,n:raw.get(a))
    r=NS(xbe=x,symbols={v:NS(base=k,ltcg=False,sig=SIGS[k]) for k,v in targets.items()},
         funcs={base:NS(size=100,calls=calls)},xrefs={},branch_destinations=set(),
         findings=[NS(category="resolution_setup",data={"linked":True,"width":640,"height":480,
         "fields":{"BackBufferCount":1,"BackBufferFormat":6,"MultiSampleType":0x11,
                   "EnableAutoDepthStencil":int(depth),"AutoDepthStencilFormat":0x2a}})])
    direct=[{"function_va":base,"binding_call_va":base+30,"draw_call_va":base+40,"presentation_call_va":base+50}]
    return x,r,direct,raw

def test_lifecycle_scope_and_reset_blockers():
    x,r,direct,raw=fixture()
    out=F.inventory(x,r,direct)
    assert out["counts"]["present"]==1 and out["counts"]["reset"]==1
    assert out["local_frame_pairs"][0]["scene_bind_call"]==0x11000+30
    assert "device_reset_path_requires_invalidation" in out["blockers"]
    assert "device_release_path_requires_cleanup" in out["blockers"]
    assert not out["persistent_redirection_authorized"]
    r.xrefs[0x11000+31]=[0x14000]
    assert not F.inventory(x,r,direct)["local_frame_pairs"]
    raw[0x11000+50]=bytes(5)
    assert F.inventory(x,r,direct)["counts"]["present"]==0

def test_persistent_budget_separates_depth_replacement_and_retention():
    _,r,_,_=fixture()
    b=F.budget(r)
    assert b["original_nominal_bytes"]==640*480*8
    assert b["native_hd_nominal_bytes"]==1280*720*8
    assert b["replacement_depth_nominal_bytes"]==1280*720*4+640*480*8
    assert b["retained_hd_depth_nominal_bytes"]==1280*720*8+640*480*8
    assert b["replacement_delta_vs_native_bytes"]<0<b["retained_delta_vs_native_bytes"]
    assert not b["fits_stock_ram_verified"]
    _,r,_,_=fixture(False)
    assert F.budget(r)["replacement_delta_vs_native_bytes"]==640*480*4
    r.findings[0].data["fields"]["MultiSampleType"]=0x1021
    assert not F.budget(r)["available"]
