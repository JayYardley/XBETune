import struct
from types import SimpleNamespace as S
from xbetune import texture_composite_paths as T
from xbetune.symbols import SIGS

def fixture():
    symbols={0x30000+i*0x100:S(base=name,ltcg=False,sig=SIGS[name]) for i,name in enumerate(T.EXPECTED)}
    addresses={v.base:k for k,v in symbols.items()}
    vertices=b"".join(struct.pack("<6f",x,y,0.,1.,u,v) for x,y,u,v in
                      [(0,0,0,0),(1280,0,1,0),(0,720,0,1),(1280,720,1,1)])
    def sec(va):
        if 0x20000<=va<0x21000:return S(executable=False,writable=True,flags=2,vaddr=0x20000,vsize=4096,raw_size=4096)
        if 0x22000<=va<0x23000:return S(executable=False,writable=False,flags=2,vaddr=0x22000,vsize=4096,raw_size=4096)
        return None
    x=S(sha256=lambda:"a"*64,kernel_imports={},section_of_va=sec,read_va=lambda va,n:vertices if va==0x22000 and n==96 else None)
    ops=[]
    def call(name,*args):
        ops.extend(("push",a) for a in reversed(args));ops.append(("call",hex(addresses[name])))
    call("D3DDevice_CreateTexture","1024","576","1","1","6","0","0x20000")
    call("D3DTexture_GetSurfaceLevel2","dword ptr [0x20000]","0")
    ops.append(("mov","dword ptr [0x20004], eax"))
    call("D3DDevice_SetRenderTarget","dword ptr [0x20004]","0")
    call("D3DDevice_DrawVerticesUP","5","3","0x22000","24")
    call("D3DDevice_GetBackBuffer2","0")
    ops.append(("mov","dword ptr [0x20008], eax"))
    call("D3DDevice_SetRenderTarget","dword ptr [0x20008]","0")
    call("D3DDevice_SetTexture","0","dword ptr [0x20000]")
    call("D3DDevice_SetVertexShader","0x104")
    call("D3DDevice_SetPixelShader","0")
    call("D3DDevice_DrawVerticesUP","6","4","0x22000","24")
    call("D3DDevice_Swap","0")
    ins=[(0x10000+i*5,5,m,o) for i,(m,o) in enumerate(ops)]
    f=S(size=len(ins)*5,calls=[(va,int(o,16)) for va,_,m,o in ins if m=="call"])
    res=S(xbe=x,funcs={0x10000:f},symbols=symbols,branch_destinations=set(),disasm_function=lambda va:ins,
          findings=[S(category="resolution_setup",data={"linked":True,"width":1280,"height":720})])
    return x,res,ins,addresses

def test_linked_texture_composite_and_literal_quad():
    x,r,ins,a=fixture()
    result=T.scan(x,r)
    assert result["counts"]=={**dict.fromkeys(T.KEYS,1),"explicit_viewport_composite":0}
    assert not result["resize_authorized"]
    assert result["rows"][-1]["output_dimensions"]==[1280,720]

def test_unknown_calls_or_wrong_texture_break_identity():
    x,r,ins,a=fixture()
    bind=next(i for i,v in enumerate(ins) if v[2]=="call" and v[3]==hex(a["D3DDevice_SetTexture"]))
    va,n,m,o=ins[bind-2]
    ins[bind-2]=(va,n,m,"dword ptr [0x20004]")
    assert not T.scan(x,r)["counts"]["quad_present_leads"]
    x,r,ins,a=fixture()
    r.symbols[a["D3DTexture_GetSurfaceLevel2"]].ltcg=True
    assert not T.scan(x,r)["counts"]["render_to_texture"]

def test_geometry_mismatch_retains_only_conditional_path():
    x,r,ins,a=fixture()
    r.findings[0].data["width"]=640
    result=T.scan(x,r)
    assert result["counts"]["quad_present_leads"]==1
    assert result["counts"]["literal_fullscreen_quad_leads"]==0

def test_branch_join_discards_resource_identity():
    x,r,ins,a=fixture()
    r.branch_destinations.add(next(v[0] for v in ins if v[2]=="call" and v[3]==hex(a["D3DDevice_SetTexture"])))
    assert not T.scan(x,r)["counts"]["quad_present_leads"]


def linear_fixture(paired=False,depth_height=720,source=(1280,720)):
    w,h=source
    x,r,ins,a=fixture()
    ops=[(m,o) for _,_,m,o in ins]
    ops[2]=("push","0x12");ops[5]=("push",str(h));ops[6]=("push",str(w))
    out=[]
    binding=0;draw=0
    for m,o in ops:
        if m=="call" and o==hex(a["D3DDevice_SetRenderTarget"]):
            binding+=1
            if paired and binding==1:
                rt=out.pop();out.pop()
                out.extend([("push","0x2000c"),("push","0x2e"),("push",str(depth_height)),("push",str(w)),("call",hex(a["D3DDevice_CreateImageSurface"])),("push","dword ptr [0x2000c]"),rt])
            out.append((m,o))
            base=0x20020 if binding==1 else 0x20040
            for i,v in enumerate((0,0,w,h,0,0x3f800000)):
                out.append(("mov",f"dword ptr [{base+i*4:#x}], {v:#x}"))
            out.extend([("push",hex(base)),("call",hex(a["D3DDevice_SetViewport"]))])
            continue
        if m=="call" and o==hex(a["D3DDevice_DrawVerticesUP"]):
            draw+=1
            if draw==1:out[-3]=("push","0x22100")
        out.append((m,o))
    memory={};ins=[];va=0x10000;refs={}
    from xbetune.disasm import parse_imm
    for m,o in out:
        raw=None
        if m=="push":
            n=parse_imm(o)
            if n is not None:raw=b"\x68"+struct.pack("<I",n)
        if m=="mov" and o.startswith("dword ptr [") and not o.endswith("eax"):
            dst,src=o.split(", ");addr=int(dst[11:-1],16);n=int(src,16)
            raw=b"\xc7\x05"+struct.pack("<II",addr,n)
        if raw is None:raw=bytes(5)
        ins.append((va,len(raw),m,o))
        for i,v in enumerate(raw):memory[va+i]=v
        if m=="push":
            n=parse_imm(o)
            if n is not None:refs.setdefault(n,[]).append(va)
        va+=len(raw)
    r.funcs[0x10000]=S(size=va-0x10000,calls=[(va,int(o,16)) for va,_,m,o in ins if m=="call"])
    r.disasm_function=lambda va:ins
    for addr in (0x20004,0x20008):
        refs[addr]=[next(v[0] for v in ins if v[2]=="mov" and hex(addr) in v[3])]
    r.xrefs=refs
    vertices=b"".join(struct.pack("<6f",x,y,0.,1.,u,v) for x,y,u,v in
                      [(0,0,0,0),(w,0,w,0),(0,h,0,h),(w,h,w,h)])
    for i,v in enumerate(vertices):memory[0x22000+i]=v
    oldsec=x.section_of_va
    x.section_of_va=lambda va:S(executable=True,writable=False,flags=2,vaddr=0x10000,vsize=4096,raw_size=4096) if 0x10000<=va<0x11000 else oldsec(va)
    for i,n in enumerate(source):
        va=0x10800+i*8
        raw=b"\x68"+struct.pack("<I",n)
        for j,v in enumerate(raw):memory[va+j]=v
    r.findings[0].data.update(width=w,height=h)
    r.findings[0].data["sites"]=[{"role":role,"insn_va":0x10800+i*8,"insn_len":5,"imm_va":0x10801+i*8,"imm":n}
        for i,(role,n) in enumerate((("width",w),("height",h)))]
    x.read_va=lambda va,n:bytes(memory[va+i] for i in range(n)) if all(va+i in memory for i in range(n)) else None
    return x,r,ins,a

def test_reviewed_linear_composite_changes_only_inner_dimensions_and_uv(monkeypatch):
    from xbetune import internal_composite_experiment as E,test_lab
    x,r,ins,a=linear_fixture()
    result=T.scan(x,r);assert result["counts"]["explicit_viewport_composite"]==1
    lead=result["rows"][-1]
    assert lead["geometry"]["texel_uv_literals"] and not lead["geometry"]["normalized_uv_literals"]
    monkeypatch.setattr(test_lab,"preflight",lambda *a:([],[]))
    variants=E.variants(x,r)
    assert len(variants)==3
    c=variants[-1];assert c.target==(1280,720) and len(c.recipes)==8
    assert len({v.group for v in c.recipes})==1
    assert c.estimated_color_savings_bytes==1612800
    assert not {s["imm_va"] for s in lead["output_viewport"]["sites"]}&{v.va for v in c.recipes}
    assert all(v.expected==x.read_va(v.va,len(v.expected)) for v in c.recipes)
    assert {struct.unpack("<f",v.new)[0] for v in c.recipes[4:]}=={960.,540.}
    r.xrefs[0x22000].append(0x60000)
    assert not E.variants(x,r)

def test_explicit_viewport_composite_requires_resolved_depth_and_viewport():
    x,r,ins,a=linear_fixture()
    bind=next(i for i,v in enumerate(ins) if v[2]=="call" and v[3]==hex(a["D3DDevice_SetRenderTarget"]))
    va,n,m,o=ins[bind-2];ins[bind-2]=(va,n,m,"eax")
    assert not T.scan(x,r)["counts"]["explicit_viewport_composite"]


def test_paired_depth_composite_and_complete_group(monkeypatch):
    from dataclasses import replace
    from xbetune import internal_composite_experiment as E,test_lab
    x,r,ins,a=linear_fixture(paired=True)
    lead=T.scan(x,r)["rows"][-1]
    assert lead["kind"]=="explicit_viewport_composite"
    assert lead["depth"]["format"]==0x2e and lead["depth"]["dimensions"]==[1280,720]
    monkeypatch.setattr(test_lab,"preflight",lambda *a:([],[]))
    c=E.variants(x,r)[-1]
    assert len(c.recipes)==10
    assert c.estimated_depth_savings_bytes==c.estimated_color_savings_bytes==1612800
    assert all(set(v.depends_on)=={q.id for q in c.recipes if q.id!=v.id} for v in c.recipes)
    assert not E.preflight(x,r,c)
    assert E.preflight(x,r,replace(c,recipes=c.recipes[:-1]))
    altered=replace(c.recipes[0],new=struct.pack("<I",640))
    assert E.preflight(x,r,replace(c,recipes=(altered,)+c.recipes[1:]))
    x,r,ins,a=linear_fixture(paired=True,depth_height=480)
    assert not E.variants(x,r)


def test_composite_recovery_keeps_disjoint_parent_and_rejects_changed_path(monkeypatch):
    from dataclasses import replace
    from xbetune import internal_composite_experiment as E,test_lab
    from xbetune.patch import Recipe
    x,r,_,_=linear_fixture(paired=True)
    monkeypatch.setattr(test_lab,"preflight",lambda *a:([],[]))
    inner=E.variants(x,r)[0]
    parent=replace(inner,key="parent",recipes=(Recipe("parent","Separate setting",0x10900,b"ABCD",b"EFGH"),),
                   evidence=("Parent test",))
    candidates=E.recovery_variants(x,r,parent)
    assert len(candidates)==3
    c=candidates[0]
    assert c.recipes[:1]==parent.recipes and len(c.recipes)==11
    assert not E.preflight(x,r,c)
    incomplete=c.recipes[:-1]
    assert E.preflight(x,r,replace(c,recipes=incomplete,key=E.recovery_key(incomplete)))
    altered=replace(parent,recipes=(replace(parent.recipes[0],va=0x10000),))
    assert not E.recovery_variants(x,r,altered)
    output=replace(parent,recipes=(replace(parent.recipes[0],va=0x10801),))
    assert not E.recovery_variants(x,r,output)
    geometry=replace(parent,recipes=(replace(parent.recipes[0],va=0x22000),))
    assert not E.recovery_variants(x,r,geometry)
    assert not E.recovery_variants(x,r,parent,cable="composite")


def test_single_xbe_recovery_requires_local_positive_diagnostic_and_parent_hash(monkeypatch):
    from types import SimpleNamespace as NS
    from xbetune import internal_composite_experiment as E,failure_diagnosis as F,runtime_graphics as G,patch,xbe,reports

    x=NS(data=b"fixture",sha256=lambda:"a"*64)
    parent=NS(recipes=(patch.Recipe("p","Parent",0x11000,b"abcd",b"ABCD"),))
    session={"source_sha256":"a"*64,"hardware":{"cable":"component"},"reports":["r"]}
    history={"key":"plan:"+reports.plan_hash(parent.recipes),"sha256":"b"*64,"outcome":"black_screen","report_id":"r"}
    monkeypatch.setattr(F,"matched",lambda *a:{"memory_priority":True,"code":"post_failure_shortfall"})
    monkeypatch.setattr(xbe,"Xbe",lambda *a:NS(sha256=lambda:"b"*64))
    monkeypatch.setattr(patch,"PatchSession",lambda x,res:NS(xbe=x,apply=lambda *a,**kw:None))
    monkeypatch.setattr(G,"digest_recipes",lambda *a:[])
    sentinel=[object()]
    monkeypatch.setattr(E,"recovery_variants",lambda *a:sentinel)
    assert E.scoped_recovery(x,None,parent,history,session,{}) is sentinel
    assert not E.scoped_recovery(x,None,parent,{**history,"sha256":"c"*64},session,{})
    assert not E.scoped_recovery(x,None,parent,history,{**session,"reports":[]},{})
    assert not E.scoped_recovery(x,None,parent,{**history,"outcome":"works"},session,{})
    monkeypatch.setattr(F,"matched",lambda *a:{"memory_priority":False,"code":"unknown"})
    assert not E.scoped_recovery(x,None,parent,history,session,{})
    monkeypatch.setattr(F,"matched",lambda *a:None)
    assert not E.scoped_recovery(x,None,parent,history,session,{})


def test_sd_compositor_does_not_require_existing_hd(monkeypatch):
    from dataclasses import replace
    from xbetune import sd_composite_experiment as E,test_lab
    x,r,_,_=linear_fixture(source=(640,480))
    lead=T.scan(x,r)["rows"][-1]
    assert lead["kind"]=="explicit_viewport_composite" and lead["dimensions"]==[640,480]
    monkeypatch.setattr(test_lab,"preflight",lambda *a:([],[]))
    c=E.variants(x,r)[0]
    assert c.target==(1280,720)
    protected={s["imm_va"] for s in lead["creation_sites"]+lead["internal_viewport"]["sites"]}
    assert not protected.intersection(v.va for v in c.recipes)
    vertex=lead["geometry"]["vertex_va"]
    assert not {vertex+i*24+j for i in range(4) for j in (16,20)}.intersection(v.va for v in c.recipes)
    assert {struct.unpack("<f",v.new)[0] for v in c.recipes if v.va>=vertex}=={160.,1120.,720.}
    assert not E.preflight(x,r,c)
    assert E.preflight(x,r,replace(c,recipes=c.recipes[:-1]))
    assert all(v.expected==x.read_va(v.va,len(v.expected)) for v in c.recipes)
    assert not E.variants(x,r,cable="composite")
    r.xrefs[vertex].append(0x50000)
    assert not E.variants(x,r)

def test_anamorphic_sd_and_existing_hd_not_assumed_to_be_4_3(monkeypatch):
    from xbetune import sd_composite_experiment as E,test_lab
    monkeypatch.setattr(test_lab,"preflight",lambda *a:([],[]))
    for source in ((720,480),(1280,720)):
        x,r,_,_=linear_fixture(source=source)
        assert not E.variants(x,r)


def test_source_first_inventory_without_hd_or_compositor():
    from xbetune import output_strategies as O
    x,r,ins,a=fixture()
    r.findings[0].data.update(width=640,height=480)
    # Keep the explicit backbuffer bind and draw/present only.
    start=next(i for i,v in enumerate(ins) if v[2]=="call" and v[3]==hex(a["D3DDevice_GetBackBuffer2"]))-1
    ops=[(m,o) for _,_,m,o in ins[start:]]
    bind=next(i for i,(m,o) in enumerate(ops) if m=="call" and o==hex(a["D3DDevice_SetRenderTarget"]))
    draw=next(i for i,(m,o) in enumerate(ops) if m=="call" and o==hex(a["D3DDevice_DrawVerticesUP"]))
    ops=ops[:bind+1]+ops[draw-4:]
    ins=[(0x10000+i*5,5,m,o) for i,(m,o) in enumerate(ops)]
    r.funcs[0x10000]=S(size=len(ins)*5,calls=[(va,int(o,16)) for va,_,m,o in ins if m=="call"])
    r.disasm_function=lambda va:ins
    result=O.inventory(x,r)
    assert result["source_sd_dimensions"]==[[640,480]]
    assert result["source_hd_dimensions"]==[]
    assert result["existing_hd_required"] is False
    assert result["quality_policy"]["existing_hd_required"] is False
    assert not result["sd_composite_leads"] and not result["hd_composite_leads"]
    assert result["native_hd_conversion_lead"]
    assert len(result["explicit_backbuffer_draw_leads"])==1
    assert not result["new_compositor_implemented"]
    r.branch_destinations.add(ins[-1][0])
    assert not O.inventory(x,r)["explicit_backbuffer_draw_leads"]


def native_sd_fixture(paired=False):
    x,r,ins,a=linear_fixture(paired=paired,depth_height=480,source=(640,480))
    f=r.findings[0];f.func_va=0x10000
    f.data["linked"]="Direct3D_CreateDevice"
    f.data["fields"]=dict(Flags=0x40,SwapEffect=1,MultiSampleType=0x11,BackBufferCount=1,
                          BackBufferFormat=0x12,EnableAutoDepthStencil=0)
    memory={}
    for i,(role,value) in enumerate(f.data["fields"].items()):
        va=0x10820+i*8
        raw=b"\x68"+struct.pack("<I",value)
        memory.update({va+j:b for j,b in enumerate(raw)})
        f.data["sites"].append(dict(role=role,imm=value,imm_va=va+1,insn_va=va,insn_len=5))
    old=x.read_va
    x.read_va=lambda va,n:bytes(memory[va+i] for i in range(n)) if all(va+i in memory for i in range(n)) else old(va,n)
    return x,r

def test_native_sd_composite_changes_scene_not_just_output():
    from xbetune import sd_composite_experiment as E
    from dataclasses import replace
    for paired in (False,True):
        x,r=native_sd_fixture(paired)
        lead=T.scan(x,r)["rows"][-1]
        scaled=E.candidates(x,r)[0]
        c=E.candidates(x,r,native=True)[0]
        assert c.key.startswith(E.NATIVE_PREFIX) and len(c.recipes)==(18 if paired else 16)
        edits={q.va:q for q in c.recipes}
        for sites in (lead["creation_sites"],lead["internal_viewport"]["sites"])+((lead["depth"]["creation_sites"],) if paired else ()):
            assert [struct.unpack("<I",edits[s["imm_va"]].new)[0] for s in sites]==[1280,720]
        vertex=lead["geometry"]["vertex_va"]
        assert struct.unpack("<f",edits[vertex+24+16].new)[0]==1280.
        assert struct.unpack("<f",edits[vertex+48+20].new)[0]==720.
        assert not E.preflight(x,r,c) and not E.preflight(x,r,scaled)
        assert E.preflight(x,r,replace(c,recipes=c.recipes[:-1]))
        assert all(q.expected==x.read_va(q.va,len(q.expected)) for q in c.recipes)
        assert all(len(q.depends_on)==len(c.recipes)-1 for q in c.recipes)
        assert not {s["imm_va"] for s in lead["creation_sites"]}.intersection(q.va for q in scaled.recipes)
        r.findings.append(S(category="render_target",data=dict(width=640,height=480,sites=[])))
        assert not E.candidates(x,r,native=True)


def test_enhanced_sd_origin_keeps_output_and_resizes_paired_scene():
    from xbetune import sd_composite_experiment as E
    from dataclasses import replace
    x,r=native_sd_fixture(True)
    lead=T.scan(x,r)["rows"][-1]
    for dims in E.ENHANCED:
        c=E.candidates(x,r,native=True,scene=dims)[0]
        assert c.key.startswith(E.ENHANCED_PREFIX) and c.target==(1280,720)
        edits={v.va:v for v in c.recipes}
        for sites in (lead["creation_sites"],lead["internal_viewport"]["sites"],lead["depth"]["creation_sites"]):
            assert tuple(struct.unpack("<I",edits[s["imm_va"]].new)[0] for s in sites)==dims
        assert tuple(struct.unpack("<I",edits[s["imm_va"]].new)[0] for s in lead["output_viewport"]["sites"])==(1280,720)
        vertex=lead["geometry"]["vertex_va"]
        assert struct.unpack("<f",edits[vertex+24+16].new)[0]==dims[0]
        assert struct.unpack("<f",edits[vertex+48+20].new)[0]==dims[1]
        assert c.estimated_color_savings_bytes>0 and c.estimated_depth_savings_bytes>0
        assert not E.preflight(x,r,c)
        assert E.preflight(x,r,replace(c,recipes=c.recipes[:-1]))
    assert not E.candidates(x,r,native=True,scene=(640,480))


def test_hybrid_original_output_ui_draw_is_independent():
    from xbetune import sd_composite_experiment as E
    from dataclasses import replace
    x,r=native_sd_fixture(True)
    ins=r.disasm_function(0x10000)
    symbols={s.base:va for va,s in r.symbols.items()}
    ins=ins[:-2];va=ins[-1][0]+ins[-1][1]
    ops=[]
    def call(name,*args):
        ops.extend(("push",a) for a in reversed(args));ops.append(("call",hex(symbols[name])))
    call("D3DDevice_SetTexture","0","0")
    call("D3DDevice_SetVertexShader","0x44")
    call("D3DDevice_DrawVerticesUP","6","4","0x22200","20")
    call("D3DDevice_Swap","0")
    for m,o in ops:
        ins.append((va,5,m,o));va+=5
    r.funcs[0x10000]=S(size=va-0x10000,calls=[(a,int(o,16)) for a,_,m,o in ins if m=="call"])
    r.disasm_function=lambda _:ins
    r.xrefs[0x22200]=[a for a,_,m,o in ins if m=="push" and o=="0x22200"]
    raw=b"".join(struct.pack("<4fI",a,b,0.,1.,0xffffffff) for a,b in ((20,20),(120,20),(20,80),(120,80)))
    old=x.read_va
    x.read_va=lambda a,n:raw[a-0x22200:a-0x22200+n] if 0x22200<=a and a+n<=0x22250 else old(a,n)
    assert not T.scan(x,r)["counts"]["explicit_viewport_composite"]
    assert T.scan(x,r,hybrid=True)["counts"]["hybrid_viewport_composite"]==1
    c=E.candidates(x,r,native=True,scene=(1152,648),hybrid=True)[0]
    assert c.key.startswith(E.HYBRID_PREFIX) and not E.preflight(x,r,c)
    edits={v.va:v for v in c.recipes}
    assert struct.unpack("<f",edits[0x22200].new)[0]==190.
    assert struct.unpack("<f",edits[0x22204].new)[0]==30.
    assert not any(0x22200<=v.va<0x22250 and (v.va-0x22200)%20 not in (0,4) for v in c.recipes)
    assert E.preflight(x,r,replace(c,recipes=c.recipes[:-1]))
    r.xrefs[0x22200].append(0x70000)
    assert not E.candidates(x,r,native=True,scene=(1152,648),hybrid=True)
