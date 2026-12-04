import struct
from types import SimpleNamespace as NS
import pytest
from xbetune import hd_region_composite as H
from xbetune.patch import PatchError

def fixture():
    memory={};va=0x11000
    def finding(category,fields,**kw):
        nonlocal va
        sites=[]
        for role,value in fields.items():
            memory[va]=b"\x68"+struct.pack("<I",value)
            sites.append({"role":role,"imm":value,"imm_va":va+1,"insn_va":va,"insn_len":5})
            va+=8
        return NS(category=category,data={"width":640,"height":480,"fields":fields,"sites":sites,**kw})
    display=finding("resolution_setup",{"width":640,"height":480,**H.FIELDS,"BackBufferFormat":0x12,"FullScreen_RefreshRateInHz":60},linked="Direct3D_CreateDevice")
    vp=finding("viewport_setup",{"width":640,"height":480},linked="D3DDevice_SetViewport",origin=[0,0])
    def read(a,n):
        for start,raw in memory.items():
            if start<=a and a+n<=start+len(raw):return raw[a-start:a-start+n]
        return None
    x=NS(sha256=lambda:"a"*64,read_va=read,section_of_va=lambda a:NS(executable=True,flags=6,vaddr=0x11000,vsize=4096,raw_size=4096))
    r=NS(xbe=x,findings=[display,vp])
    cfg={"dimensions":[640,480],"color_format":0x12,"depth_format":None}
    return x,r,cfg,memory

def test_only_display_dimensions_change_and_viewport_remains_exact():
    x,r,cfg,memory=fixture()
    rows=H.contract(x,r,cfg);cfg["hd_mode_sites"]=rows
    assert [(v["role"],v["old"],v["new"]) for v in rows if v["old"]!=v["new"]]==[("width",640,1280),("height",480,720)]
    H.verify(x,cfg,patched=False)
    for row in rows:memory[row["insn_va"]]=b"\x68"+struct.pack("<I",row["new"])
    H.verify(x,cfg,patched=True)
    vp=next(row for row in rows if row["scope"]=="viewport")
    memory[vp["insn_va"]]=b"\x68"+struct.pack("<I",1280)
    with pytest.raises(PatchError):H.verify(x,cfg,patched=True)

@pytest.mark.parametrize("issue",["depth","flags","guard","msaa","origin","overlap","refresh"])
def test_refuse_incompatible_contract(issue):
    x,r,cfg,memory=fixture()
    d,v=(f.data for f in r.findings)
    if issue=="depth":cfg["depth_format"]=0x2e
    elif issue=="flags":d["fields"]["Flags"]=0x20
    elif issue=="guard":d["guard"]={"name":"video"}
    elif issue=="msaa":d["fields"]["MultiSampleType"]=0x1021
    elif issue=="origin":v["origin"]=[8,0]
    elif issue=="overlap":v["sites"][0]={**d["sites"][0]}
    elif issue=="refresh":d["fields"]["FullScreen_RefreshRateInHz"]=50
    with pytest.raises(PatchError):H.contract(x,r,cfg)
