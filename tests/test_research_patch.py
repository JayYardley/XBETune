from pathlib import Path
import struct,json
from xbetune import auto_pipeline as P,research_patch as D,hd_catalog as hd,reports as R,test_lab as lab
from xbetune.analysis import Analyzer
from xbetune.xbe import Xbe
from tests.synth import build,TEXT,RDATA
from tests.test_auto_pipeline import HW

def test_unknown_engine_real_analyzer_generates_patch_and_retry(tmp_path,monkeypatch):
    monkeypatch.setattr(hd,"load_catalog",lambda:[])
    original=tmp_path/"original";original.mkdir()
    source=original/"default.xbe";source.write_bytes(build())
    x=Xbe.load(str(source));res=Analyzer(x,symbols=False).run()
    assert not lab.render_evidence(res)["linked_backbuffer"]
    candidates=D.discover(x,res,(1280,720))
    assert candidates and any(c.key.startswith("research-present-structure") for _,c in candidates)
    folder,s=P.create(tmp_path/"sessions",source,HW);reports=tmp_path/"reports"
    P.report(folder,s,reports,"works")
    s,_=P.advance(folder,s,reports,str(tmp_path/"kb.json"),analysis=res)
    first,m=P.current_manifest(folder,s)
    assert first.read_bytes()!=source.read_bytes() and m["stage"].startswith("research-")
    assert m["patch_ids"] and m["plan_sha256"]
    P.report(folder,s,reports,"black_screen")
    s,_=P.advance(folder,s,reports,str(tmp_path/"kb.json"),analysis=res)
    if s["phase"]=="test":
        second,m2=P.current_manifest(folder,s)
        assert m2["patched_sha256"]!=m["patched_sha256"]
        assert second.read_bytes()!=source.read_bytes()
    else:assert s["phase"] in ("blocked","exhausted")
    assert source.read_bytes()==build()

def test_reference_pair_discovery_requires_code_reference():
    data=bytearray(build())
    struct.pack_into("<II",data,0x2200,640,480)
    # Add actual decoded MOV EAX,[width] / MOV ECX,[height] to entry function before return.
    # Use an independently discovered synthetic function with valid prologue/padding.
    code=b"\x55\x8b\xec\xa1"+struct.pack("<I",RDATA+0x200)+b"\x8b\x0d"+struct.pack("<I",RDATA+0x204)+b"\x5d\xc3"
    data[0x1d00:0x1d10]=b"\xcc"*16
    data[0x1d10:0x1d10+len(code)]=code
    x=Xbe(bytes(data));res=Analyzer(x,symbols=False).run()
    assert any(v[0]==RDATA+0x200 for v in D._referenced_pairs(x,res))
    assert any(c.key.startswith("research-data-dimensions") for _,c in D.discover(x,res,(1280,720)))
    res.xrefs.clear()
    assert not list(D._referenced_pairs(x,res))

def test_immediate_validation_rejects_displacement():
    x=Xbe(build());res=Analyzer(x,symbols=False).run()
    f=next(f for f in res.findings if f.category=="resolution_setup" and f.data.get("fields"))
    site=next(v for v in f.data["sites"] if v["role"]=="width")
    assert D._checked_immediate(x,site)
    assert not D._checked_immediate(x,{**site,"imm_va":site["imm_va"]-1})


def test_register_loaded_dimensions_detected_without_symbols():
    data=bytearray(build())
    code=(b"\x55\x8b\xec\x83\xec\x60"
          +b"\xb8"+struct.pack("<I",640)+b"\x89\x44\x24\x10"
          +b"\xb9"+struct.pack("<I",480)+b"\x89\x4c\x24\x14"
          +b"\xc7\x44\x24\x18"+struct.pack("<I",6)
          +b"\xc7\x44\x24\x1c"+struct.pack("<I",1)
          +b"\x8b\xe5\x5d\xc3")
    data[0x1000:0x1100]=code+b"\xcc"*(0x100-len(code))
    x=Xbe(bytes(data));res=Analyzer(x,symbols=False).run()
    assert any(f.category=="resolution_setup" and f.func_va==TEXT and f.data.get("width")==640 for f in res.findings)
    assert any(any(r.va==TEXT+7 for r in c.recipes) for _,c in D.discover(x,res,(1280,720)))

def test_blocked_session_automatically_eligible_after_engine_upgrade(tmp_path):
    original=tmp_path/"original";original.mkdir()
    source=original/"default.xbe";source.write_bytes(build())
    folder,s=P.create(tmp_path/"sessions",source,HW)
    P.report(folder,s,tmp_path/"reports","works")
    s["phase"]="blocked";s["development_revision"]=1;P.save(folder,s)
    assert P.can_resume_development(s)
    P.resume_development(folder,s)
    assert P.load(folder)["phase"]=="prepare" and len(s["history"])==1
    s["phase"]="blocked";s["development_revision"]=P.DEVELOPMENT_REVISION
    assert not P.can_resume_development(s)


def test_delayed_register_stores_and_copy_detected_without_symbols():
    data=bytearray(build())
    # Width and height definitions are interleaved and copied before stores;
    # there is no immediate in either actual dimension store.
    code=(b"\x55\x8b\xec\x83\xec\x60"
          +b"\xb8"+struct.pack("<I",640)
          +b"\xb9"+struct.pack("<I",480)
          +b"\x89\xc2\x90\x89\x54\x24\x10\x89\x4c\x24\x14"
          +b"\xc7\x44\x24\x18"+struct.pack("<I",6)
          +b"\xc7\x44\x24\x1c"+struct.pack("<I",1)
          +b"\x8b\xe5\x5d\xc3")
    data[0x1000:0x1100]=code+b"\xcc"*(0x100-len(code))
    x=Xbe(bytes(data));res=Analyzer(x,symbols=False).run()
    f=next(f for f in res.findings if f.category=="resolution_setup" and f.func_va==TEXT and f.data.get("width")==640)
    sites={v["role"]:v["imm_va"] for v in f.data["sites"]}
    assert sites["width"]==TEXT+7 and sites["height"]==TEXT+12
    assert any({TEXT+7,TEXT+12}<={r.va for r in c.recipes} for _,c in D.discover(x,res,(1280,720)))

def test_coordinated_hypotheses_require_no_improvement_component():
    from types import SimpleNamespace
    from xbetune.patch import Recipe
    w=Recipe("w","width",0x10000,b"\x01",b"\x02")
    h=Recipe("h","height",0x10004,b"\x01",b"\x02")
    first=P.Candidate("plan:a","research-present-structure-a","generated",SimpleNamespace(recipes=(w,)),"first",70)
    combo=P.Candidate("plan:b","research-coordinated-b","generated",SimpleNamespace(recipes=(w,h)),"combo",80)
    s={"history":[]}
    assert P.select_next([combo,first],s)[0]==first
    s["history"]=[{"key":first.key,"outcome":"no_improvement","stage":first.stage}]
    assert P.select_next([combo,first],s)[0]==combo
    s["history"][0]["outcome"]="black_screen"
    assert P.select_next([combo,first],s)[0] is None


def test_computed_dimensions_real_analyzer_and_writer(tmp_path,monkeypatch):
    from xbetune.computed_dimensions import pairs
    from xbetune.disasm import disasm
    # 320*2=640; 120*4=480. Inverse seeds 640 and 180 for 1280*720.
    code=(b"\x55\x8b\xec\x83\xec\x60"
          +b"\xb8"+struct.pack("<I",320)+b"\xd1\xe0\x89\x44\x24\x10"
          +b"\xb9"+struct.pack("<I",120)+b"\xc1\xe1\x02\x89\x4c\x24\x14"
          +b"\x8b\xe5\x5d\xc3")
    data=bytearray(build());data[0x1000:0x1100]=code+b"\xcc"*(0x100-len(code))
    x=Xbe(bytes(data));res=Analyzer(x,symbols=False).run()
    pair=next((w,h) for fn,w,h,end in res.computed_dimensions if fn==TEXT)
    assert (pair[0].value,pair[1].value)==(640,480)
    assert pair[0].replacement(1280)==640 and pair[1].replacement(720)==180
    assert pair[0].replacement(1279) is None
    exp=next(c for _,c in D.discover(x,res,(1280,720)) if c.key.startswith("research-computed-dimensions"))
    path=tmp_path/"computed.xbe"
    lab.save_experiment(x,res,exp,path,ram_mb=64,active_mode="auto")
    patched=Xbe.load(str(path))
    check=list(pairs(disasm(patched.read_va(TEXT,len(code)),TEXT)))
    assert any((w.value,h.value)==(1280,720) for w,h,_ in check)
    assert bytes(x.data)==bytes(data)
    assert all(len(v.expected)==len(v.new)==4 for v in exp.recipes)

def test_computed_refuses_unknown_arithmetic_or_branch():
    from xbetune.computed_dimensions import pairs
    from xbetune.disasm import disasm
    chain=b"\xb8"+struct.pack("<I",320)+b"\xd1\xe0\x89\x44\x24\x10"
    second=b"\xb9"+struct.pack("<I",120)+b"\xc1\xe1\x02\x89\x4c\x24\x14"
    assert list(pairs(disasm(chain+second,TEXT)))
    assert not list(pairs(disasm(chain+b"\x75\x00"+second,TEXT)))
    assert not list(pairs(disasm(chain.replace(b"\xd1\xe0",b"\x31\xc0")+second,TEXT)))
    # A different register used as the destination base is not a fixed structure.
    assert not list(pairs(disasm(chain+second.replace(b"\x89\x4c\x24\x14",b"\x89\x48\x14"),TEXT)))


def test_linear_layout_actual_binary_patch(tmp_path):
    from xbetune.surface_layout import layouts
    from xbetune.disasm import disasm
    # Width, height, pitch, allocation size are adjacent fields.
    vals=(640,480,2560,1228800)
    code=b"\x55\x8b\xec\x83\xec\x60"+b"".join(b"\xc7\x44\x24"+bytes([16+4*i])+struct.pack("<I",v) for i,v in enumerate(vals))+b"\x8b\xe5\x5d\xc3"
    data=bytearray(build());data[0x1000:0x1100]=code+b"\xcc"*(0x100-len(code))
    x=Xbe(bytes(data));res=Analyzer(x,symbols=False).run()
    assert any(fn==TEXT and tuple(v.value for v in stores)==vals for fn,stores,_,_,_ in res.surface_layouts)
    exp=next(c for _,c in D.discover(x,res,(1280,720)) if c.key.startswith("research-linear-layout"))
    assert len(exp.recipes)==4 and len({v.group for v in exp.recipes})==1
    out=tmp_path/"surface.xbe";lab.save_experiment(x,res,exp,out,ram_mb=64,active_mode="auto")
    patched=Xbe.load(str(out))
    assert any(tuple(v.value for v in stores)==(1280,720,5120,3686400) for stores,_,_,_ in layouts(disasm(patched.read_va(TEXT,len(code)),TEXT)))
    assert bytes(x.data)==bytes(data)

def test_layout_rejects_ambiguous_pitch_and_wrong_byte_count():
    from xbetune.surface_layout import layouts,targets_for
    from xbetune.disasm import disasm
    def scan(vals):
        code=b"".join(b"\xc7\x44\x24"+bytes([16+4*i])+struct.pack("<I",v) for i,v in enumerate(vals))
        return list(layouts(disasm(code,TEXT)))
    # 640*2 rounds to 2048; 640*4 rounds to 4096, so 4096 is ambiguous.
    assert not scan((640,480,4096,4096*480))
    assert not scan((640,480,2560,123))
    stores,bpp,alignments,_=scan((640,480,2560,2560*480))[0]
    assert targets_for(stores,bpp,alignments,(1280,720),64)==[1280,720,5120,3686400]
    assert targets_for(stores,bpp,alignments,(854,480),64) is None
    # 1920*1080*4 exceeds the conservative 8 MiB? It is 7.91 MiB,
    # so test ambiguity instead of incorrectly claiming an over-budget result.
    assert targets_for(stores,bpp,alignments,(2048,1080),64) is None


def _allocation_fixture(size=1228800,highest=0xffffffff,ordinal=166,intervening=b""):
    vals=(640,480,2560,1228800)
    code=b"\x55\x8b\xec\x83\xec\x60"+b"".join(b"\xc7\x44\x24"+bytes([16+4*i])+struct.pack("<I",v) for i,v in enumerate(vals))
    code+=intervening+b"\x6a\x04\x6a\x00\x68"+struct.pack("<I",highest)+b"\x6a\x00\x68"+struct.pack("<I",size)+b"\xff\x15"+struct.pack("<I",RDATA+8)+b"\x8b\xe5\x5d\xc3"
    data=bytearray(build())
    struct.pack_into("<I",data,0x2008,0x80000000|ordinal)
    data[0x1000:0x1100]=code+b"\xcc"*(0x100-len(code))
    return Xbe(bytes(data)),code

def test_allocated_layout_actual_binary_and_boundaries(tmp_path):
    from xbetune.allocation_layout import adjacent_allocation
    x,code=_allocation_fixture()
    res=Analyzer(x,symbols=False).run()
    linked=next((stores for fn,stores,_,_,_ in res.surface_layouts if fn==TEXT),None)
    assert linked is not None
    a=adjacent_allocation(x,res,TEXT,linked)
    assert a and a.ordinal==166 and a.args==(1228800,0,0xffffffff,0,4)
    assert a.permits(3686400,64)
    assert not a.permits(9*1024*1024,64)
    exp=next(c for _,c in D.discover(x,res,(1280,720)) if c.key.startswith("research-allocated-layout"))
    assert len(exp.recipes)==5 and len({v.group for v in exp.recipes})==1
    assert not any(c.key.startswith("research-linear-layout") and any(v.va==a.site["imm_va"] for v in c.recipes) for _,c in D.discover(x,res,(1280,720)))
    out=tmp_path/"allocated.xbe"
    lab.save_experiment(x,res,exp,out,ram_mb=64,active_mode="auto")
    patched=Xbe.load(str(out))
    assert struct.unpack("<I",patched.read_va(a.site["imm_va"],4))[0]==3686400
    newres=Analyzer(patched,symbols=False).run()
    stores=next(stores for fn,stores,_,_,_ in newres.surface_layouts if fn==TEXT)
    new=adjacent_allocation(patched,newres,TEXT,stores)
    assert new and new.args[0]==3686400 and new.args[1:]==a.args[1:]
    assert bytes(x.data)==bytes(_allocation_fixture()[0].data)

def test_allocation_link_rejects_mismatch_and_unrelated_instructions():
    from xbetune.allocation_layout import adjacent_allocation
    for x,code in (_allocation_fixture(size=123456),_allocation_fixture(ordinal=24),_allocation_fixture(intervening=b"\x31\xc0")):
        res=Analyzer(x,symbols=False).run()
        stores=next(stores for fn,stores,_,_,_ in res.surface_layouts if fn==TEXT)
        assert adjacent_allocation(x,res,TEXT,stores) is None
    x,_=_allocation_fixture(highest=0x1fffff)
    res=Analyzer(x,symbols=False).run()
    stores=next(stores for fn,stores,_,_,_ in res.surface_layouts if fn==TEXT)
    a=adjacent_allocation(x,res,TEXT,stores)
    assert a and not a.permits(3686400,64)
    assert not any(c.key.startswith("research-allocated-layout") for _,c in D.discover(x,res,(1280,720)))


def test_targeted_memory_recovery_preserves_failed_plan(tmp_path):
    from xbetune.memory_recovery import variants,observed_failure
    from xbetune.plan import MSAA_CODES
    data=bytearray(build())
    # A real decoded PP-like structure with 2 buffers and 4x MSAA.
    vals=((16,640),(20,480),(24,6),(28,2),(32,MSAA_CODES["4x"]),(48,1),(52,0x2a))
    code=b"\x55\x8b\xec\x83\xec\x60"+b"".join(b"\xc7\x44\x24"+bytes([off])+struct.pack("<I",v) for off,v in vals)+b"\x8b\xe5\x5d\xc3"
    data[0x1000:0x1100]=code+b"\xcc"*(0x100-len(code))
    x=Xbe(bytes(data));res=Analyzer(x,symbols=False).run()
    parent=next(c for _,c in D.discover(x,res,(1280,720)) if c.key.startswith("research-present-structure") and any(v.va==TEXT+10 for v in c.recipes))
    vv=variants(x,res,parent)
    assert len(vv)==5
    strongest=max((c for _,c in vv),key=lambda c:c.estimated_color_savings_bytes)
    assert strongest.target==parent.target and strongest.recipes[:len(parent.recipes)]==parent.recipes
    assert {struct.unpack("<I",v.new)[0] for v in strongest.recipes[len(parent.recipes):]}=={1,MSAA_CODES["none"]}
    assert not variants(x,res,strongest)
    assert strongest.estimated_color_savings_bytes==1280*720*4*7
    assert sorted(c.estimated_color_savings_bytes for _,c in vv)==[1280*720*4*n for n in (4,4,6,6,7)]
    assert strongest.estimated_depth_savings_bytes==1280*720*4*3
    assert len(variants(x,res,parent,graduated=False))==3
    assert any(struct.pack("<I",MSAA_CODES["2x"])==v.new for _,c in vv for v in c.recipes[len(parent.recipes):])
    out=tmp_path/"lean.xbe";lab.save_experiment(x,res,strongest,out,ram_mb=64,active_mode="auto")
    assert bytes(x.data)==bytes(data)
    manifest=json.loads(Path(str(out)+".xbetune-lab.json").read_text())
    assert manifest["estimated_color_savings_bytes"]==1280*720*4*7
    assert manifest["estimated_depth_savings_bytes"]==1280*720*4*3
    key="plan:"+R.plan_hash(parent.recipes)
    report=R.manifest_report({"source_sha256":x.sha256(),"patched_sha256":"b"*64,"plan_sha256":key[5:],"stage":parent.key},{"outcome":"black_screen","baseline":"yes","environment":HW["environment"]},HW)
    hist={"key":key,"sha256":"b"*64,"report_id":report["report_id"],"stage":parent.key,"outcome":"black_screen"}
    report["stage_probe"]={"mode":"allocation","entered":4,"returned":4,"null_returns":1,"last_request_bytes":4096,"allocator_ordinal":165}
    legacy={k:v for k,v in report["stage_probe"].items() if k!="allocator_ordinal"}
    assert not observed_failure({**report,"stage_probe":legacy},hist,x.sha256(),HW)
    assert observed_failure(report,hist,x.sha256(),HW)
    assert not observed_failure({**report,"patched_sha256":"c"*64},hist,x.sha256(),HW)
    assert not observed_failure({**report,"stage_probe":{"mode":"allocation","entered":1,"returned":1,"null_returns":2}},hist,x.sha256(),HW)
    state={"history":[hist],"hardware":HW,"source_sha256":x.sha256()}
    candidates,_,_=P.generated_candidates(x,res,state,[report])
    chosen,phase,_=P.select_next(candidates,state)
    assert phase=="test" and chosen.stage.startswith("research-memory-recovery-")
    assert chosen.score>=140



def test_nominal_color_estimates_reject_unknown_layouts():
    from xbetune.memory_recovery import nominal_color_savings
    from xbetune.plan import MSAA_CODES as M
    target=(1280,720)
    assert nominal_color_savings(target,(5,3,M["2x"]),(5,1,M["none"]))==1280*720*2*5
    assert nominal_color_savings(target,(0xff,2,M["4x"]),(0xff,1,M["none"])) is None
    assert nominal_color_savings(target,(6,2,0xffff),(6,1,M["none"])) is None
    assert nominal_color_savings(target,(6,2,M["4x"]),(5,1,M["none"])) is None
    assert nominal_color_savings(target,(6,1,M["none"]),(6,2,M["4x"])) is None
    assert nominal_color_savings((640,480),(6,2,M["4x"]),(6,1,M["none"])) is None



def test_allocation_inventory_real_link_and_report_privacy():
    from xbetune.allocation_inventory import inventory,summary,KINDS
    from types import SimpleNamespace
    x,_=_allocation_fixture()
    res=Analyzer(x,symbols=False).run()
    leads,truncated=inventory(x,res)
    assert not truncated and any(v.context=="surface_link" and v.ordinal==166 for v in leads)
    linked=next(v for v in leads if v.context=="surface_link")
    # A second unclassified import is not a graphics-owned heap merely because
    # it is in the same executable. Repeated calls are deduplicated by identity.
    res.funcs[0x700000]=SimpleNamespace(kernel_calls=[(0x700010,14,[]),(0x700010,14,[]),(0x700020,184,[])])
    a=summary(x,res)
    assert a["counts"]["pool_unclassified"]>=1 and a["counts"]["virtual_unclassified"]>=1
    assert a["counts"]["surface_link"]>=1
    m={"source_sha256":x.sha256(),"patched_sha256":"a"*64,"stage":"test","allocation_inventory":{**a,"address":linked.call,"counts":{**a["counts"],"secret":99}}}
    r=R.manifest_report(m,{"outcome":"black_screen","baseline":"yes","environment":"xemu"},HW)
    assert r["allocation_inventory"]==a
    assert set(r["allocation_inventory"]["counts"])==set(KINDS)
    assert R.clean_allocation_inventory({"counts":{**a["counts"],"surface_link":-1},"truncated":False}) is None
    assert R.clean_allocation_inventory({"counts":{k:4096 for k in KINDS},"truncated":False}) is None

def test_allocation_inventory_does_not_invent_surface_link():
    from xbetune.allocation_inventory import inventory
    x,_=_allocation_fixture(size=123456)
    res=Analyzer(x,symbols=False).run()
    leads,_=inventory(x,res)
    assert any(v.ordinal==166 for v in leads)
    assert not any(v.context=="surface_link" for v in leads)


def test_nominal_depth_estimates_preserve_stencil_and_reject_unknown_formats():
    from xbetune.memory_recovery import nominal_depth_savings as depth
    from xbetune.plan import MSAA_CODES as M
    t=(1280,720)
    assert depth(t,(1,0x2a,M["4x"]),(1,0x2a,M["none"]))==1280*720*4*3
    assert depth(t,(1,0x30,M["4x"]),(1,0x30,M["2x"]))==1280*720*2*2
    assert depth(t,(1,0x2a,M["4x"]),(1,0x2c,M["none"])) is None
    assert depth(t,(0,0x2a,M["4x"]),(0,0x2a,M["none"])) is None
    assert depth(t,(1,0xff,M["4x"]),(1,0xff,M["none"])) is None
    assert depth(t,(1,0x2a,M["none"]),(1,0x2a,M["4x"])) is None


def test_allocation_preflight_blocks_partial_layout_and_request_edits():
    from dataclasses import replace
    from xbetune.allocation_layout import preflight
    x,_=_allocation_fixture()
    res=Analyzer(x,symbols=False).run()
    exp=next(c for _,c in D.discover(x,res,(1280,720)) if c.key.startswith("research-allocated-layout"))
    assert not preflight(x,res,exp.recipes)
    for i in range(len(exp.recipes)):
        subset=exp.recipes[:i]+exp.recipes[i+1:]
        assert preflight(x,res,subset)
    assert preflight(x,res,(exp.recipes[0],))
    bad=replace(exp.recipes[-1],new=struct.pack("<I",4096))
    assert preflight(x,res,exp.recipes[:-1]+(bad,))

def test_gpu_allocation_links_require_unique_same_function_descriptor():
    from xbetune import allocation_layout as A,nv2a_dependencies as N
    from types import SimpleNamespace
    x,_=_allocation_fixture()
    res=Analyzer(x,symbols=False).run()
    inv=N.Inventory()
    layout=N.layout_for([(0x200,640<<16),(0x204,480<<16),(0x208,0x128),(0x20c,0x0a000a00)])
    inv.runs=[(TEXT,TEXT+4,{},layout)]
    res.nv2a_inventory=inv
    v=A.gpu_links(x,res)
    assert v=={"descriptor_matches":1,"allocation_matches":1,"ambiguous_matches":0}
    assert A.clean_gpu_links(v)==v
    inv.runs=[(0x900000,0x900004,{},layout)]
    assert A.gpu_links(x,res)["descriptor_matches"]==0
    assert A.clean_gpu_links({**v,"allocation_matches":2}) is None
