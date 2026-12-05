import struct
import pytest
from xbetune import direct_scene_probe as D,direct_scene_binding as B
from xbetune.patch import PatchError

@pytest.mark.parametrize("has_depth",[False,True])
@pytest.mark.parametrize("scenario",["ok","wrong_viewport","bind_ignored","restore_ignored","viewport_restore_ignored","viewport_retry_ok","viewport_retry_failed","target_retry_forbidden"])
def test_guest_binding_round_trip(has_depth,scenario):
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x20000)
    cave,target,state,sp,stop=0x11000,0x16000,0x18000,0x28000,0x29000
    cfg={"dimensions":[640,480],"color_format":0x12,"depth_format":0x2e if has_depth else None,
         "nominal_pixel_bytes":640*480*(8 if has_depth else 4)}
    if scenario in ("viewport_retry_ok","viewport_retry_failed","target_retry_forbidden"):cfg["restore_viewport_retry"]=True
    names={**D.APIS,**B.APIS}
    if not has_depth:del names["depth"]
    apis={k:0x16100+i*0x100 for i,k in enumerate(names)}
    stub=D.blob(cave,target,state,apis,cfg,binding=True)
    assert len(stub)<4096
    em.mem_write(cave,stub);em.mem_write(target,b"\xc2\x04\x00")
    for k,va in apis.items():
        n=names[k][1];em.mem_write(va,b"\xc2"+struct.pack("<H",4*n) if n else b"\xc3")
    texture,view,new_depth,original,original_depth=0x30000,0x31000,0x32000,0x33000,0x34000
    old=(original,original_depth if has_depth else 0);new=(view,new_depth if has_depth else 0)
    full=(0,0,640,480,0,0x3f800000);partial=(0,0,320,240,0,0x3f800000)
    current=old;vp=partial if scenario=="wrong_viewport" else full
    binds=[];viewport_sets=[];releases=[];present=[];refs={v:0 for v in (texture,view,new_depth,original,original_depth)}
    def acquire(v):
        if v:refs[v]+=1
        return v
    def hook(m,va,size,user):
        nonlocal current,vp
        top=m.reg_read(U.UC_X86_REG_ESP)
        if va==target:
            present.append((m.reg_read(U.UC_X86_REG_EAX),m.reg_read(U.UC_X86_REG_EBX),m.reg_read(U.UC_X86_REG_EFLAGS)&0x8d5))
            assert struct.unpack("<I",bytes(m.mem_read(top+4,4)))[0]==0
            return
        k=next((k for k,v in apis.items() if va==v),None)
        if k is None:return
        n=names[k][1];args=struct.unpack("<"+"I"*n,bytes(m.mem_read(top+4,n*4))) if n else ()
        result=0
        if k=="texture":
            assert args==(640,480,1,1,0x12,0,state+D.TEX)
            m.mem_write(args[-1],struct.pack("<I",acquire(texture)))
        elif k=="view":
            assert args==(texture,0);result=acquire(view)
        elif k=="depth":
            assert args==(640,480,0x2e,state+D.DEPTH_PTR)
            m.mem_write(args[-1],struct.pack("<I",acquire(new_depth)))
        elif k=="get_target":result=acquire(current[0])
        elif k=="get_depth":result=acquire(current[1])
        elif k=="get_viewport":m.mem_write(args[0],struct.pack("<6I",*vp))
        elif k=="set_target":
            binds.append(args)
            assert args==(new if len(binds)==1 else old)
            if not (scenario=="bind_ignored" and len(binds)==1 or scenario in ("restore_ignored","target_retry_forbidden") and len(binds)==2):current=args
            vp=partial
        elif k=="set_viewport":
            wanted=struct.unpack("<6I",bytes(m.mem_read(args[0],24)))
            assert wanted==full
            viewport_sets.append(wanted)
            if not (scenario in ("viewport_restore_ignored","viewport_retry_failed","target_retry_forbidden") and len(binds)==2 or scenario=="viewport_retry_ok" and len(viewport_sets)==2):vp=wanted
        elif k=="release":
            assert refs[args[0]]>0
            refs[args[0]]-=1;releases.append(args[0]);result=refs[args[0]]
        m.reg_write(U.UC_X86_REG_EAX,result);m.reg_write(U.UC_X86_REG_ECX,0xdead)
        m.reg_write(U.UC_X86_REG_EFLAGS,0x246)
    em.hook_add(u.UC_HOOK_CODE,hook)
    for _ in range(2):
        em.mem_write(sp,struct.pack("<2I",stop,0));em.reg_write(U.UC_X86_REG_ESP,sp)
        em.reg_write(U.UC_X86_REG_EAX,0x11223344);em.reg_write(U.UC_X86_REG_EBX,0x55667788)
        em.reg_write(U.UC_X86_REG_EFLAGS,0x203)
        em.emu_start(cave,stop,count=6000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+8
    raw=bytes(em.mem_read(state,B.SIZE));summary=D.summarize(raw,cfg,binding=True)
    assert present==[(0x11223344,0x55667788,0x203&0x8d5)]*2
    assert summary["binding_status"]=={
        "ok":"binding_and_restore_readback_matched","wrong_viewport":"original_context_mismatch",
        "bind_ignored":"binding_mismatch_restored","restore_ignored":"restore_readback_mismatch",
        "viewport_restore_ignored":"restore_readback_mismatch","viewport_retry_ok":"binding_and_restore_readback_matched",
        "viewport_retry_failed":"restore_readback_mismatch","target_retry_forbidden":"restore_readback_mismatch"}[scenario]
    assert summary["all_graphics_state_restored_verified"] is False and summary["hd_output_verified"] is False
    if scenario=="wrong_viewport":assert not binds
    else:assert binds==[new,old]
    if scenario in ("viewport_retry_ok","viewport_retry_failed","target_retry_forbidden"):
        assert len(viewport_sets)==(2 if scenario=="target_retry_forbidden" else 3)
        assert summary["viewport_retry_supported"]
        assert summary["viewport_retry_observed"] is (True if scenario=="viewport_retry_ok" else None)
    if scenario in ("restore_ignored","viewport_restore_ignored","viewport_retry_failed","target_retry_forbidden"):
        assert summary["resources_quarantined"] and summary["restart_recommended"]
        assert summary["release_calls_returned"]==0
        assert refs[original]==refs[texture]==refs[view]==1
        assert refs[original_depth]==refs[new_depth]==int(has_depth)
    else:
        assert not summary["resources_quarantined"] and not summary["restart_recommended"]
        assert all(v==0 for v in refs.values())
        assert current==old and vp==(partial if scenario=="wrong_viewport" else full)
    assert struct.unpack_from("<2I",raw,B.ORIGINAL_TARGET)==(0,0)
    assert struct.unpack_from("<3I",raw,D.TEX)==(0,0,0)

def test_summary_rejects_false_restore_and_uncleared_pointer():
    cfg={"dimensions":[640,480],"depth_format":None,"nominal_pixel_bytes":640*480*4}
    base=struct.pack("<12I",2,0,0,0,0,0,3,3,0,0,0,0)
    def sample(stage=3,ptr=0,refs=1,released=1,queries=2,query_released=2):
        return base+struct.pack("<5I",stage,ptr,0,refs,released)+struct.pack("<6I",0,0,640,480,0,0x3f800000)*2+struct.pack("<2I",queries,query_released)
    assert D.summarize(sample(),cfg,binding=True)["restoration_readback_matched"]
    for raw in (sample(ptr=0x30000),sample(released=0),sample(query_released=1),sample(stage=4)):
        with pytest.raises(PatchError):D.summarize(raw,cfg,binding=True)


def test_structural_export_reconstruction_and_read_only_capture(tmp_path):
    from types import SimpleNamespace as S
    import json
    from tests.synth import build,TEXT,DATA
    from xbetune.xbe import Xbe
    from xbetune.symbols import SIGS
    from xbetune.runtime_graphics import checked_session,_rel32
    from xbetune import stage_probe
    from xbetune.xbdm_reader import DebugError
    from xbetune.patch import rollback_from_journal
    x=Xbe(build())
    off=x.va_to_off(TEXT);x.data[off:off+4096]=bytes(4096)
    call=TEXT+0x10;target=TEXT+0x40;cave=TEXT+0x600;state=DATA+0xe00
    apis={k:TEXT+0x100+i*32 for i,k in enumerate({**D.APIS,**B.APIS})}
    specs={**D.APIS,**B.APIS,"present":("D3DDevice_Swap",1)}
    addresses={**apis,"present":target}
    def write(va,b):
        off=x.va_to_off(va);x.data[off:off+len(b)]=b
    write(call,b"\xe8"+_rel32(call,target))
    funcs={call:S(va=call,size=5,calls=[(call,target)])}
    symbols={};decoded={call:[(call,5,"call",hex(target))]}
    for k,va in addresses.items():
        name,n=specs[k];raw=b"\xc2"+struct.pack("<H",4*n) if n else b"\xc3"
        write(va,raw)
        funcs[va]=S(va=va,size=len(raw),calls=[])
        decoded[va]=[(va,len(raw),"ret",hex(4*n) if n else "")]
        symbols[va]=S(base=name,ltcg=False,sig=SIGS[name])
    r=S(xbe=x,funcs=funcs,symbols=symbols,xrefs={},branch_destinations=set(),
        disasm_function=lambda va:decoded.get(va,[]),
        findings=[S(category="resolution_setup",data={"linked":True,"width":640,"height":480,
                    "fields":{"BackBufferFormat":6,"EnableAutoDepthStencil":1,"AutoDepthStencilFormat":0x2a}})])
    with pytest.raises(PatchError):D.recipes(x,r,cave,state,binding=True)
    feasibility=D.feasibility(x,r)
    assert feasibility["stages"]["allocation"]["eligible_for_review"]
    assert feasibility["stages"]["binding_restore"]["eligible_for_review"]
    assert feasibility["stages"]["binding_restore"]["data_bytes"]==B.SIZE
    assert feasibility["stages"]["binding_restore"]["shared_workspace_fits"]
    assert not feasibility["normal_native_conversion_blocked"]
    del r.symbols[apis["get_target"]]
    limited=D.feasibility(x,r)
    assert limited["stages"]["allocation"]["eligible_for_review"]
    assert not limited["stages"]["binding_restore"]["eligible_for_review"]
    assert not limited["normal_native_conversion_blocked"]
    r.symbols[apis["get_target"]]=S(base=specs["get_target"][0],ltcg=False,sig=SIGS[specs["get_target"][0]])
    recipes,info=D.recipes(x,r,cave,state,reviewed=True,binding=True)
    trial=checked_session(x,recipes);out=tmp_path/"default.xbe";out.write_bytes(trial.xbe.data)
    d=stage_probe.descriptor(x,trial.xbe,out,call,cave,state,"direct_scene_binding",
         pair_info={"scene_configuration":info["configuration"],"scene_apis":info["apis"],
                    "scene_target":target,"scene_presentation_argc":1})
    path=tmp_path/"default.xbe.xbetune-probe.json";path.write_text(json.dumps(d))
    assert stage_probe.validate_descriptor(path)[0]==d
    viewport=struct.pack("<6I",0,0,640,480,0,0x3f800000)
    live=struct.pack("<12I",2,0,0,0,0,0,7,7,0,0,0,0)+struct.pack("<5I",3,0,0,2,2)+viewport*2+struct.pack("<2I",4,4)
    class Monitor:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):
            assert n<=64
            if state<=va<state+B.SIZE:return live[va-state:va-state+n]
            return trial.xbe.read_va(va,n)
    assert stage_probe.capture(path,Monitor())["restoration_readback_matched"]
    class Wrong(Monitor):
        def read_probe_bytes(self,va,n,regions):
            if va==apis["get_target"]:return bytes(n)
            return super().read_probe_bytes(va,n,regions)
    with pytest.raises(DebugError,match="API signatures"):stage_probe.capture(path,Wrong())
    jp=tmp_path/"journal.json";jp.write_text(json.dumps(trial.journal()))
    restored=tmp_path/"restored.xbe";rollback_from_journal(str(out),str(jp),str(restored))
    assert restored.read_bytes()==bytes(x.data)
