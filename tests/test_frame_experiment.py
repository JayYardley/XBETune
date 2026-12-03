import pytest,struct
from types import SimpleNamespace
from xbetune import frame_experiment as F
from xbetune.patch import PatchError

def test_rate_bounds_and_reset():
    w=F.rate_window((0,.1,100),(3.1,3.2,190))
    assert w["lower_calls_per_second"]<w["calls_per_second"]<w["upper_calls_per_second"]
    assert w["calls_per_second"]==pytest.approx(90/3.1)
    with pytest.raises(PatchError):F.rate_window((0,.1,100),(3.1,3.2,10))
    with pytest.raises(PatchError):F.rate_window((0,.1,100),(.2,.3,190))

def test_interval_requires_unique_link(monkeypatch):
    monkeypatch.setattr(F,"_checked_immediate",lambda x,s:True)
    site={"role":"FullScreen_PresentationInterval","imm":2,"imm_va":0x20004}
    f=SimpleNamespace(category="resolution_setup",data={"linked":"D3D_CreateDevice","sites":[site],"fields":{"FullScreen_PresentationInterval":2}})
    x=SimpleNamespace(section_of_va=lambda va:SimpleNamespace(executable=True,flags=2,vaddr=0x20000,vsize=4096,raw_size=4096))
    res=SimpleNamespace(findings=[f])
    r=F.interval_recipe(x,res)
    assert r.expected==struct.pack("<I",2) and r.new==struct.pack("<I",1)
    f.data["linked"]=False
    with pytest.raises(PatchError):F.interval_recipe(x,res)
    f.data["linked"]=True;site["imm"]=1
    with pytest.raises(PatchError):F.interval_recipe(x,res)
