from types import SimpleNamespace as S
from xbetune import surface_provenance as P
from xbetune.symbols import SIGS

def fixture():
    names=["D3DDevice_CreateImageSurface","D3DDevice_GetBackBuffer","D3DDevice_CopyRects","D3DDevice_Present","D3DDevice_SetRenderTarget"]
    addresses={n:0x30000+i*0x100 for i,n in enumerate(names)}
    symbols={v:S(base=k,ltcg=False,sig=SIGS[k]) for k,v in addresses.items()}
    x=S(sha256=lambda:"a"*64,kernel_imports={},section_of_va=lambda va:S(executable=False,writable=True,flags=2,vaddr=0x20000,vsize=4096,raw_size=4096) if 0x20000<=va<0x21000 else None)
    ops=[]
    def call(name,args):
        ops.extend(("push",a) for a in reversed(args));ops.append(("call",hex(addresses[name])))
    call(names[0],["0x500","0x2d0","0x6","0x20000"])
    call(names[1],["0","0","0x20004"])
    call(names[4],["dword ptr [0x20000]","0"])
    call(names[2],["dword ptr [0x20000]","0","0","dword ptr [0x20004]","0"])
    call(names[3],["0","0","0","0"])
    ins=[(0x10000+i*5,5,m,o) for i,(m,o) in enumerate(ops)]
    f=S(size=len(ins)*5,calls=[(va,int(o,16)) for va,_,m,o in ins if m=="call"])
    res=S(xbe=x,funcs={0x10000:f},symbols=symbols,branch_destinations=set(),disasm_function=lambda va:ins)
    return x,res,ins

def test_same_function_copy_path():
    x,r,ins=fixture()
    v=P.scan(x,r)
    assert v["counts"]==dict.fromkeys(P.KEYS,1)
    assert "does not establish scaling" in v["interpretation"]
    assert P.clean(v)==P.summary(x,r)
    assert P.clean({**v,"counts":{**v["counts"],"copy_then_present":2}}) is None

def test_unknown_call_and_branch_destroy_provenance():
    x,r,ins=fixture()
    copy=next(va for va,_,m,o in ins if m=="call" and int(o,16)==0x30200)
    r.branch_destinations.add(copy-25)
    assert P.scan(x,r)["counts"]["copy_to_backbuffer"]==0
    r.branch_destinations.clear()
    r.symbols[0x30400].ltcg=True
    assert P.scan(x,r)["counts"]["copy_then_present"]==0


def test_static_dependencies_protect_whole_copy_and_external_refs():
    from xbetune import static_surface_dependencies as D
    x,r,ins=fixture()
    r.xrefs={0x20000:[ins[0][0],0x50000]}
    result=D.scan(x,r);row=result["rows"][0]
    assert result["counts"]["origins"]==1
    assert row["dimensions"]==[1280,720] and row["nominal_pixel_bytes"]==3686400
    assert row["observed_color_binding"] and row["whole_surface_copy"]
    assert row["external_slot_reference_count"]==1
    assert not row["resize_authorized"] and not row["arithmetic_alternatives"]
    assert any("CopyRects" in b for b in row["blockers"])
    assert D.clean(result)==D.summary(x,r)
    assert D.clean({**result,"resize_authorized":True}) is None

def test_static_dependencies_follow_alias_and_release_without_lifetime_claim():
    from xbetune import static_surface_dependencies as D
    x,r,ins=fixture()
    release=0x30600;r.symbols[release]=S(base="D3DResource_Release",ltcg=False,sig=SIGS["D3DResource_Release"])
    # Begin with only the creation call, then copy its handle into a second
    # absolute slot. Bind it as depth and observe Release on the alias.
    ops=[(m,o) for _,_,m,o in ins[:5]]
    ops += [("mov","eax, dword ptr [0x20000]"),("mov","dword ptr [0x20008], eax"),
            ("push","dword ptr [0x20008]"),("push","0"),("call","0x30400"),
            ("push","dword ptr [0x20008]"),("call",hex(release))]
    ins=[(0x10000+i*5,5,m,o) for i,(m,o) in enumerate(ops)]
    r.funcs[0x10000]=S(size=len(ins)*5,calls=[(va,int(o,16)) for va,_,m,o in ins if m=="call"])
    r.disasm_function=lambda va:ins;r.xrefs={0x20000:[0x10000],0x20008:[0x50000]}
    row=D.scan(x,r)["rows"][0]
    assert row["alias_slots"]==[0x20008]
    assert row["observed_depth_binding"] and not row["observed_color_binding"]
    assert row["release_return_unknown"] and row["external_slot_reference_count"]==1
    assert not row["resize_authorized"] and not row["lifetime_verified"]

def test_static_dependencies_unknown_coverage_is_not_safety():
    from xbetune import static_surface_dependencies as D
    x,r,ins=fixture()
    r.xrefs={0x20000:list(range(D.MAX_REFS+1))}
    result=D.scan(x,r)
    assert result["truncated"] and result["rows"][0]["reference_inventory_incomplete"]
    assert not result["rows"][0]["arithmetic_alternatives"]
    with __import__("pytest").raises(ValueError,match="identity"):
        D.scan(S(sha256=lambda:"b"*64),r)


def paired_fixture():
    x,r,ins=fixture()
    viewport=0x30700
    r.symbols[viewport]=S(base="D3DDevice_SetViewport",ltcg=False,sig=SIGS["D3DDevice_SetViewport"])
    ops=[(m,o) for _,_,m,o in ins[:5]]
    ops += [("push","0x20008"),("push","0x2a"),("push","0x2d0"),("push","0x500"),("call","0x30000"),
            ("push","dword ptr [0x20008]"),("push","dword ptr [0x20000]"),("call","0x30400")]
    for i,v in enumerate((0,0,1280,720,0,0x3f800000)):
        ops.append(("mov",f"dword ptr [{0x20020+i*4:#x}], {v:#x}"))
    ops += [("push","0x20020"),("call",hex(viewport))]
    ins=[(0x10000+i*5,5,m,o) for i,(m,o) in enumerate(ops)]
    r.funcs[0x10000]=S(size=len(ins)*5,calls=[(va,int(o,16)) for va,_,m,o in ins if m=="call"])
    r.disasm_function=lambda va:ins;r.xrefs={}
    return x,r,ins

def test_coordinated_color_depth_and_viewport_group():
    from xbetune import static_surface_dependencies as D
    x,r,ins=paired_fixture()
    result=D.scan(x,r)
    groups=result["dependency_groups"];assert groups["group_count"]==groups["linked_group_count"]==1
    g=groups["groups"][0]
    assert len(g["origins"])==2 and g["paired_bindings"][0]["dimensions_match"]
    assert g["nominal_creation_site_sum_bytes"]==7372800
    assert len(g["arithmetic_alternatives"])==3
    assert g["arithmetic_alternatives"][-1]["nominal_creation_site_delta_bytes"]==3225600
    assert result["rows"][0]["viewport_dependency"]
    assert not g["resize_authorized"] and not g["simultaneous_allocations_verified"]

def test_unknown_viewport_and_reused_slot_block_arithmetic():
    from xbetune import static_surface_dependencies as D
    from xbetune.surface_dependency_groups import group
    x,r,ins=paired_fixture()
    last=ins[-2];ins[-2]=(last[0],last[1],"push","eax")
    result=D.scan(x,r);g=result["dependency_groups"]["groups"][0]
    assert any("Viewport dimensions are unknown" in b for b in g["blockers"])
    assert g["nominal_creation_site_sum_bytes"] is None
    # Distinct origins sharing storage are ambiguity, never additive memory.
    rows=result["rows"];rows[1]["output_slot_va"]=rows[0]["output_slot_va"]
    g=group(rows,[])["groups"][0]
    assert any(e["kind"]=="shared_slot_ambiguity" for e in g["links"])
    assert g["nominal_creation_site_sum_bytes"] is None

def test_paired_preflight_requires_matching_exact_size_edits(monkeypatch):
    import struct
    from xbetune import internal_resolution as I,surface_dependency_groups as G
    from xbetune.patch import Recipe
    x,r,ins=paired_fixture()
    f=[]
    for call,w,h in ((ins[4][0],ins[3][0]+1,ins[2][0]+1),(ins[9][0],ins[8][0]+1,ins[7][0]+1)):
        f.append(S(category="render_target",va=call,func_va=0x10000,
             data={"callee":"D3DDevice_CreateImageSurface","width":1280,"height":720,
                   "sites":[{"role":"width","imm":1280,"imm_va":w},{"role":"height","imm":720,"imm_va":h}]}))
    r.findings=f
    data={s["imm_va"]:struct.pack("<I",s["imm"]) for v in f for s in v.data["sites"]}
    x.read_va=lambda va,n:data.get(va,b"")
    monkeypatch.setattr(I,"pair",lambda *a:True)
    edits=[Recipe(str(i),"width",v.data["sites"][0]["imm_va"],struct.pack("<I",1280),struct.pack("<I",1024)) for i,v in enumerate(f)]
    assert G.preflight(x,r,edits[:1])
    assert not G.preflight(x,r,edits)
    assert not G.preflight(x,r,[])
