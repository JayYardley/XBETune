from types import SimpleNamespace as S
import pytest
from xbetune import internal_resolution as I

def fixture(monkeypatch):
    x=S(sha256=lambda:"a"*64,section_of_va=lambda va:S(executable=True,flags=2,vaddr=0x10000,vsize=4096,raw_size=4096))
    monkeypatch.setattr(I,"_checked_immediate",lambda x,s:True)
    def finding(cat,va,**data):
        return S(category=cat,va=va+32,func_va=0x10000,data={"width":1280,"height":720,"sites":[{"role":"width","imm":1280,"imm_va":va},{"role":"height","imm":720,"imm_va":va+8}],**data})
    display=finding("resolution_setup",0x10100,linked="D3DDevice_CreateDevice")
    surface=finding("render_target",0x10200,callee="D3DDevice_CreateRenderTarget")
    texture=finding("render_target",0x10300,callee="D3DDevice_CreateTexture")
    res=S(xbe=x,findings=[display,surface,texture],funcs={0x10000:S(calls=[])},surface_layouts=[])
    return x,res

def test_separate_arguments_not_independent_resources(monkeypatch):
    x,res=fixture(monkeypatch);r=I.scan(x,res)
    assert r["counts"]["separate_target_arguments"]==1
    assert r["counts"]["other_texture"]==1
    assert len(r["rows"])==1 and r["rows"][0]["blockers"]
    assert r["scale_options"][-1]["pixel_fraction"]==.5625
    assert I.clean(I.summary(x,res))==I.summary(x,res)
    res.findings[1].data["sites"]=res.findings[0].data["sites"]
    assert I.scan(x,res)["counts"]["separate_target_arguments"]==0
    res.findings[0].data["sites"]=[]
    assert I.scan(x,res)["counts"]["separate_target_arguments"]==0

def test_layout_is_not_allocation_proof(monkeypatch):
    x,res=fixture(monkeypatch)
    from xbetune.surface_layout import Store
    stores=tuple(Store(i,i,"eax",i*4,v,{"imm":v,"imm_va":0x10400+i*8}) for i,v in enumerate((1280,720,5120,3686400)))
    res.surface_layouts=[(0x10000,stores,4,(1,16,32,64,128,256,512,1024),0x10500)]
    result=I.scan(x,res)
    # Many possible original alignments give different scaled pitches.
    assert [p["dimensions"] for p in result["rows"][-1]["proposals"]]==[(1024,576)]
    res.surface_layouts=[(0x10000,stores,4,(1,16),0x10500)]
    r=I.scan(x,res)
    assert r["counts"]["unambiguous_scale_layout"]==1
    assert r["rows"][-1]["proposals"][-1]["nominal_descriptor_delta_bytes"]==1612800
    assert "blockers" in r["rows"][-1]
    clean=I.summary(x,res)
    assert I.clean({**clean,"rows":r["rows"]})==clean
    assert I.clean({**clean,"counts":{**clean["counts"],"unambiguous_scale_layout":2}}) is None

def test_mismatched_source(monkeypatch):
    x,res=fixture(monkeypatch)
    with pytest.raises(ValueError):I.scan(S(sha256=lambda:"b"*64),res)
