import struct
from types import SimpleNamespace as NS
from dataclasses import replace
from xbetune import native_mode_candidate as N,graphics_contracts as G,auto_pipeline as A

def fixture(depth=True):
    memory={};va=0x11000
    def finding(category,fields,**kw):
        nonlocal va
        sites=[]
        for role,value in fields.items():
            memory[va]=b"\x68"+struct.pack("<I",value)
            sites.append(dict(role=role,imm=value,imm_va=va+1,insn_va=va,insn_len=5))
            va+=8
        return NS(category=category,func_va=0x11000,data=dict(width=640,height=480,fields=fields,sites=sites,**kw))
    fields=dict(width=640,height=480,Flags=0x40,SwapEffect=1,MultiSampleType=0x11,BackBufferCount=1,
                BackBufferFormat=0x12,EnableAutoDepthStencil=int(depth),FullScreen_RefreshRateInHz=60)
    if depth:fields["AutoDepthStencilFormat"]=0x2e
    d=finding("resolution_setup",fields,linked="Direct3D_CreateDevice")
    v=finding("viewport_setup",dict(width=640,height=480),linked="D3DDevice_SetViewport",origin=[0,0])
    def read(addr,n):
        for base,raw in memory.items():
            if base<=addr and addr+n<=base+len(raw):return raw[addr-base:addr-base+n]
        return None
    x=NS(sha256=lambda:"a"*64,read_va=read,section_of_va=lambda _:NS(executable=True,flags=2,vaddr=0x10000,vsize=0x10000,raw_size=0x10000))
    return x,NS(xbe=x,findings=[d,v],funcs={},symbols={})

def test_real_decoded_native_group_preserves_depth_and_format():
    x,r=fixture()
    e=N.candidate(x,r)
    assert e and len(e.recipes)==4 and len({v.group for v in e.recipes})==1
    assert [struct.unpack("<I",v.new)[0] for v in e.recipes]==[1280,720,1280,720]
    assert all(len(v.depends_on)==3 for v in e.recipes)
    assert not N.preflight(x,r,e)
    assert N.preflight(x,r,replace(e,recipes=e.recipes[:2]))
    assert "7372800" in e.evidence[1]
    assert N.candidate(*fixture(False))
    assert N.candidate(x,r,target=(720,480)) is None

def test_refuses_inset_secondary_and_unproved_mode():
    x,r=fixture();r.findings[1].data["origin"]=[1,0]
    assert N.candidate(x,r) is None
    x,r=fixture();r.findings.append(NS(category="render_target",data=dict(width=640,height=480)))
    assert N.candidate(x,r) is None
    x,r=fixture();r.findings[0].data["fields"]["Flags"]=0x20
    assert N.candidate(x,r) is None
    x,r=fixture();r.findings[0].data["fields"]["AutoDepthStencilFormat"]=0
    assert N.candidate(x,r) is None
    x,r=fixture();r.findings[1].func_va=0x12000
    assert N.candidate(x,r) is None

def test_positive_hazards_block_optional_drawing_not_native_mode():
    x,r=fixture()
    r.findings.append(NS(category="d3d_callsite",va=0x13000,data={"callee":"D3DDevice_SetVertexShaderConstantFast"}))
    assert G.drawing_blockers(G.inventory(r))
    assert N.candidate(x,r) is not None
    r.findings.append(NS(category="d3d_callsite",va=0x13005,data={"callee":"D3DDevice_RunPushBuffer"}))
    assert N.candidate(x,r) is None
    assert not G.drawing_blockers(G.inventory(NS()))

def test_native_priority_and_scaled_explicit_optin():
    x,r=fixture();e=N.candidate(x,r)
    native=A.Candidate("native",e.key,"generated",e,e.title,130)
    display=A.Candidate("display","display","generated",e,"display",100)
    scaled=A.Candidate("scaled","research-sd-composite-test","generated",e,"scaled",999)
    s={"history":[]}
    assert A.select_next([display,scaled,native],s)[0]==native
    assert A.select_next([scaled],s)[0] is None
    assert A.select_next([scaled],dict(history=[],allow_scaled_output=True))[0]==scaled
    assert A.select_next([display,scaled],dict(history=[],allow_scaled_output=True))[0]==display


def test_fast_variants_are_detected_even_without_a_stdcall_signature():
    for name in ("D3DDevice_SetVertexShaderConstant1Fast","D3DDevice_SetVertexShaderConstantNotInlineFast","D3DDevice_SetVertexShaderConstant4Fast"):
        r=NS(funcs={1:NS(calls=[(10,20)])},symbols={20:NS(base=name)})
        assert G.inventory(r)["counts"]["fast_shader_constants"]==1
        assert G.drawing_blockers(G.inventory(r))
    assert not G.groups("D3DDevice_SetVertexShaderConstant4")

def test_progressive_720x480_direct_source():
    x,r=fixture()
    memory={}
    for f in r.findings:
        f.data["width"]=720
        f.data["fields"]["width"]=720
        site=next(s for s in f.data["sites"] if s["role"]=="width")
        site["imm"]=720
        memory[site["insn_va"]]=b"\x68"+struct.pack("<I",720)
    old=x.read_va
    def read(va,n):
        for base,raw in memory.items():
            if base<=va and va+n<=base+len(raw):return raw[va-base:va-base+n]
        return old(va,n)
    x.read_va=read
    e=N.candidate(x,r)
    assert e and "720x480" in e.key and not N.preflight(x,r,e)


def test_native_memory_recovery_reconstructs_exact_complete_group():
    from xbetune.memory_recovery import variants
    x,r=fixture()
    f=r.findings[0];f.data["fields"]["BackBufferCount"]=2
    site=next(s for s in f.data["sites"] if s["role"]=="BackBufferCount")
    site["imm"]=2
    old=x.read_va;raw=b"\x68"+struct.pack("<I",2);base=site["insn_va"]
    x.read_va=lambda va,n:raw[va-base:va-base+n] if base<=va and va+n<=base+5 else old(va,n)
    e=N.candidate(x,r)
    assert e
    recovery=variants(x,r,e,validate=False)[0][1]
    assert not N.preflight(x,r,recovery)
    assert N.preflight(x,r,replace(recovery,recipes=recovery.recipes[:-1]))
    assert N.preflight(x,r,replace(recovery,recipes=recovery.recipes[:-1]+(replace(recovery.recipes[-1],new=struct.pack("<I",0)),)))

def test_multiple_primary_viewports_require_positive_target_identity(monkeypatch):
    from copy import deepcopy
    from xbetune import viewport_ownership as V
    x,r=fixture(False)
    v=deepcopy(r.findings[1]);r.findings.append(v)
    extra={}
    for s in v.data["sites"]:
        s["imm_va"]+=0x400;s["insn_va"]+=0x400
        extra[s["insn_va"]]=b"\x68"+struct.pack("<I",s["imm"])
    old=x.read_va
    def read(va,n):
        for base,raw in extra.items():
            if base<=va and va+n<=base+5:return raw[va-base:va-base+n]
        return old(va,n)
    x.read_va=read
    rows=[]
    for i,f in enumerate(r.findings[1:]):
        f.data.update(call_va=0x12000+i*5,call_func_va=f.func_va)
        rows.append(dict(function_va=f.func_va,call_va=f.data["call_va"],target_role="backbuffer",
                         viewport=(0,0,640,480),explicit_null_depth=True))
    monkeypatch.setattr(V,"scan",lambda *a:dict(rows=rows,truncated=False,runtime_verified=False))
    e=N.candidate(x,r)
    assert e and len(e.recipes)==6 and not N.preflight(x,r,e)
    rows[1]["target_role"]="surface"
    e=N.candidate(x,r)
    assert e and len(e.recipes)==4
    rows[1]["target_role"]="backbuffer";rows[1]["explicit_null_depth"]=False
    assert N.candidate(x,r) is None
    rows.pop()
    assert N.candidate(x,r) is None


def test_native_msaa_recovery_preserves_resolution_and_depth():
    from xbetune.memory_recovery import variants
    x,r=fixture()
    f=r.findings[0];f.data["fields"]["MultiSampleType"]=0x1021
    site=next(s for s in f.data["sites"] if s["role"]=="MultiSampleType")
    site["imm"]=0x1021
    old=x.read_va;raw=b"\x68"+struct.pack("<I",0x1021);base=site["insn_va"]
    x.read_va=lambda va,n:raw[va-base:va-base+n] if base<=va and va+n<=base+5 else old(va,n)
    e=N.candidate(x,r)
    assert e and len(e.recipes)==4
    assert "14745600" in e.evidence[1]
    v=variants(x,r,e,validate=False)[0][1]
    assert len(v.recipes)==5 and v.estimated_color_savings_bytes==3686400 and v.estimated_depth_savings_bytes==3686400
    assert not N.preflight(x,r,v)
    r.findings.append(NS(category="render_target",data=dict(width=256,height=256)))
    assert N.candidate(x,r) is None


def test_projection_sibling_requires_exact_linked_ratio():
    x,r=fixture()
    addr=0x18000;raw=struct.pack("<f",4/3)
    old_read=x.read_va;old_section=x.section_of_va
    x.read_va=lambda va,n:raw[va-addr:va-addr+n] if addr<=va and va+n<=addr+4 else old_read(va,n)
    x.section_of_va=lambda va:NS(executable=False,flags=2,vaddr=addr,vsize=4,raw_size=4) if addr<=va<addr+4 else old_section(va)
    f=NS(category="projection_ratio_flow",func_va=0x11000,data={"candidate_eligible":True,"representation":"aspect","const":{"va":addr,"bits":struct.unpack("<I",raw)[0]}})
    r.findings.append(f)
    e=N.candidate(x,r,projection=True)
    assert e and len(e.recipes)==5 and e.key.endswith("-projection")
    assert abs(struct.unpack("<f",e.recipes[-1].new)[0]-16/9)<1e-6
    assert not N.preflight(x,r,e)
    assert len(N.candidate(x,r).recipes)==4
    f.data["shared"]=True
    assert N.candidate(x,r,projection=True) is None

def test_fallback_priority_and_derived_scaled_optin():
    from xbetune.quality_selection import hypothesis,report_fields
    x,r=fixture();e=N.candidate(x,r)
    native=A.Candidate("native",e.key,"generated",e,e.title,1)
    enhanced=A.Candidate("enhanced","research-enhanced-composite-640x480-to-720p-scene-1152x648","generated",e,"enhanced",1000)
    from copy import deepcopy
    scaled_e=deepcopy(e)
    scaled_e.recipes[0].group="research-sd-composite-x"
    scaled=A.Candidate("scaled","research-memory-recovery-x","generated",scaled_e,"scaled",2000)
    s={"history":[],"allow_scaled_output":True}
    assert A.select_next([native,enhanced,scaled],s)[0]==native
    assert A.select_next([enhanced,scaled],s)[0]==enhanced
    assert A.select_next([scaled],{"history":[]})[0] is None
    assert hypothesis(scaled.stage,scaled_e.recipes)=="scaled_output"
    assert report_fields({"rendering_hypothesis":"native_mode","native_raster_verified":True})=={"rendering_hypothesis":"native_mode","native_raster_verified":False}


def test_native_unit_scale_and_optin_fixed_factor_siblings(monkeypatch):
    from xbetune import scale_contract as S
    from xbetune.quality_selection import hypothesis,allowed
    x,r=fixture()
    r.findings.append(NS(category="d3d_callsite",va=0x14010,data={"callee":"D3DDevice_SetBackBufferScale"}))
    monkeypatch.setattr(S,"unit_site",lambda *a:{"function_va":0x11000,"call_va":0x14010,"target_va":0x15000,
        "argument_vas":[0x14001,0x14006],"sequence_span":(0x14000,0x14015)})
    e=N.candidate(x,r)
    assert e and len(e.recipes)==4 and not N.preflight(x,r,e)
    v=N.candidate(x,r,scale_factor=.875)
    assert v and len(v.recipes)==6 and not N.preflight(x,r,v)
    assert all(struct.unpack("<f",q.new)[0]==.875 for q in v.recipes[-2:])
    assert N.preflight(x,r,replace(v,recipes=v.recipes[:-1]))
    c=A.Candidate("factor",v.key,"generated",v,v.title,999)
    assert hypothesis(v.key,v.recipes)=="scale_factor_experiment"
    assert not allowed(c,{}) and allowed(c,{"allow_scaled_output":True})
    r.findings.append(NS(category="d3d_callsite",va=0x14020,data={"callee":"D3DDevice_SetRenderTargetScale"}))
    assert N.candidate(x,r) is None


def test_reset_coordinated_native_group_and_atomic_memory_recovery(monkeypatch):
    from copy import deepcopy
    from xbetune import native_display_scope as S,memory_recovery as M
    x,r=fixture()
    init=r.findings[0]
    init.data["fields"]["BackBufferCount"]=3
    init.data["fields"]["MultiSampleType"]=0x1022
    altered={}
    for site in init.data["sites"]:
        if site["role"] in ("BackBufferCount","MultiSampleType"):
            site["imm"]=init.data["fields"][site["role"]];altered[site["insn_va"]]=b"\x68"+struct.pack("<I",site["imm"])
    init.data["presentation_calls"]=[dict(api="Direct3D_CreateDevice",call_va=0x15000,function_va=init.func_va)]
    reset=deepcopy(init);reset.data["linked"]="D3DDevice_Reset"
    reset.data["presentation_calls"]=[dict(api="D3DDevice_Reset",call_va=0x15010,function_va=reset.func_va)]
    extra=dict(altered)
    for site in reset.data["sites"]:
        site["imm_va"]+=0x800;site["insn_va"]+=0x800
        extra[site["insn_va"]]=b"\x68"+struct.pack("<I",site["imm"])
    old=x.read_va
    def read(va,n):
        for base,raw in extra.items():
            if base<=va and va+n<=base+5:return raw[va-base:va-base+n]
        return old(va,n)
    x.read_va=read
    r.findings.append(reset)
    known={0x15000:("Direct3D_CreateDevice",init.func_va),0x15010:("D3DDevice_Reset",reset.func_va)}
    monkeypatch.setattr(S,"calls",lambda x,res,names:known if names==S.APIS else {})
    e=N.candidate(x,r)
    assert e and "-reset-coordinated" in e.key and len(e.recipes)==6
    assert not N.preflight(x,r,e)
    assert N.preflight(x,r,replace(e,recipes=e.recipes[:-1]))
    variants=M.variants(x,r,e,validate=False)
    assert len(variants)==8
    for _,v in variants:
        assert len(v.recipes) in (8,10) and not N.preflight(x,r,v)
        assert N.preflight(x,r,replace(v,recipes=v.recipes[:-1]))
        changes=v.recipes[len(e.recipes):]
        assert len(changes)%2==0
        assert all(len(q.depends_on)==len(v.recipes)-1 for q in changes)
    both=next(v for _,v in variants if len(v.recipes)==10 and v.estimated_color_savings_bytes==11*1280*720*4)
    assert both.estimated_depth_savings_bytes==3*1280*720*4
    known[0x15020]=("D3DDevice_Reset",reset.func_va)
    assert N.candidate(x,r) is None
    del known[0x15020]
    reset.data["fields"]["BackBufferFormat"]=0x11
    assert N.candidate(x,r) is None

def test_default_viewport_native_hypothesis_requires_positive_draw(monkeypatch):
    from xbetune import native_display_scope as S
    x,r=fixture(False);d=r.findings[0];r.findings=[d]
    d.data["presentation_calls"]=[dict(api="Direct3D_CreateDevice",call_va=0x15000,function_va=d.func_va)]
    monkeypatch.setattr(S,"calls",lambda x,res,names:{0x15000:("Direct3D_CreateDevice",d.func_va)} if names==S.APIS else {})
    assert N.candidate(x,r) is None
    monkeypatch.setattr(S,"implicit_primary",lambda *a:True)
    e=N.candidate(x,r)
    assert e and "-default-viewport" in e.key and len(e.recipes)==2
    assert not N.preflight(x,r,e)
    assert N.preflight(x,r,replace(e,recipes=e.recipes[:-1]))

def test_linked_mode_flags_change_is_atomic(monkeypatch):
    from xbetune import video_table as V
    x,r=fixture()
    monkeypatch.setattr(V,"progressive_target_flags",lambda *a:{"flags":0x50,"contracts":[],"runtime_verified":False})
    e=N.candidate(x,r)
    assert e and len(e.recipes)==5 and "mode-flags" in e.key
    assert e.recipes[-1].new==struct.pack("<I",0x50)
    assert not N.preflight(x,r,e)
    assert N.preflight(x,r,replace(e,recipes=e.recipes[:-1]))

def test_target_flags_require_linked_unanimous_rows(monkeypatch):
    from xbetune import video_table as V
    x=NS(read_va=lambda va,n:b"\xe8"+struct.pack("<i",0x20000-va-5))
    d=NS(data={"presentation_calls":[{"call_va":0x10000}]})
    rows=[dict(width=640,height=480,mode=0x88070701,selector=0x480104),
          dict(width=1280,height=720,mode=0x880b0a02,selector=0x430104),
          dict(width=1280,height=720,mode=0x880b0a02,selector=0x430204)]
    t={"start_va":0x30000,"rows":rows}
    monkeypatch.setattr(V,"_linked_selector_tables",lambda *a:[(0x22000,t)])
    assert V.progressive_target_flags(x,None,d,(640,480),(1280,720),0x40)["flags"]==0x50
    rows.append(dict(width=1280,height=720,mode=0x880b0a02,selector=0x420104))
    assert V.progressive_target_flags(x,None,d,(640,480),(1280,720),0x40) is None
    monkeypatch.setattr(V,"_linked_selector_tables",lambda *a:[])
    assert V.progressive_target_flags(x,None,d,(640,480),(1280,720),0x40) is None
