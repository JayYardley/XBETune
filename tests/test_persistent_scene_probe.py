import struct
import pytest
from xbetune import direct_scene_probe as D,direct_scene_binding as B,persistent_scene_probe as P
from xbetune.patch import PatchError

@pytest.mark.parametrize("has_depth",[False,True])
@pytest.mark.parametrize("scenario",["ok","reset","release","active_boundary","wrong_viewport","restore_failed","recreate","reset_failed","reset_early"])
def test_reuse_three_presentation_entries(has_depth,scenario):
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x30000)
    cave,state,target,sp,stop=0x11000,0x18000,0x20000,0x38000,0x39000
    cfg={"dimensions":[640,480],"color_format":0x12,"depth_format":0x2e if has_depth else None,
         "nominal_pixel_bytes":640*480*(8 if has_depth else 4)}
    recreate=scenario in ("recreate","reset_failed","reset_early")
    if recreate:cfg["generation_reuse"]=True
    names={**D.APIS,**B.APIS}
    if not has_depth:del names["depth"]
    apis={k:0x21000+i*0x100 for i,k in enumerate(names)}
    call=0x10000
    rows=[[0x10010,0x23000,"Direct3D_CreateDevice"],[0x10020,0x23100,"D3DDevice_Reset"],[0x10030,0x23200,"D3DDevice_Release"]]
    code,hooks=P.payloads(cave,state,cfg,call,target,apis,1,rows)
    from xbetune.xploder_adapter import shared_plan
    assert shared_plan([("reuse-code","code",len(code)),("reuse-state","data",P.storage_size(cfg))])["capacity_bytes"]==32768
    em.mem_write(cave,code);em.mem_write(target,b"\xc2\x04\x00")
    for k,va in apis.items():
        n=names[k][1];em.mem_write(va,b"\xc2"+struct.pack("<H",4*n) if n else b"\xc3")
    for _,va,name in rows:
        n=P.NAMES[name][1];em.mem_write(va,b"\xc2"+struct.pack("<H",4*n) if n else b"\xc3")
    texture,view,new_depth,original,original_depth=0x41000,0x42000,0x43000,0x44000,0x45000
    old=(original,original_depth if has_depth else 0);new=(view,new_depth if has_depth else 0)
    full=(0,0,640,480,0,0x3f800000);partial=(0,0,320,240,0,0x3f800000)
    current=old;vp=full
    refs=dict.fromkeys((texture,view,new_depth,original,original_depth),0)
    counts={k:0 for k in names};binds=[];present=[];transitions=[]
    def acquire(v):
        if v:refs[v]+=1
        return v
    def hook(m,va,size,user):
        nonlocal current,vp
        top=m.reg_read(U.UC_X86_REG_ESP)
        if va==target:
            present.append(m.reg_read(U.UC_X86_REG_EAX));return
        for _,t,name in rows:
            if va==t:
                n=P.NAMES[name][1]
                assert bytes(m.mem_read(top+4,n*4))==bytes(range(n*4)) if n else True
                assert struct.unpack("<I",bytes(m.mem_read(state+P.BOUNDARY_ACTIVE,4)))[0]==1
                transitions.append(name);m.reg_write(U.UC_X86_REG_EAX,(0x80004005 if scenario=="reset_failed" and name=="D3DDevice_Reset" else 0) if recreate else 0x55667788)
                m.reg_write(U.UC_X86_REG_EFLAGS,0x246);return
        k=next((k for k,v in apis.items() if va==v),None)
        if k is None:return
        counts[k]+=1;n=names[k][1];args=struct.unpack("<"+"I"*n,bytes(m.mem_read(top+4,n*4))) if n else ()
        result=0
        if k=="texture":
            assert args==(640,480,1,1,0x12,0,state+P.TEX)
            m.mem_write(args[-1],struct.pack("<I",acquire(texture)))
        elif k=="view":
            assert args==(texture,0);result=acquire(view)
        elif k=="depth":
            assert args==(640,480,0x2e,state+P.DEPTH_PTR)
            m.mem_write(args[-1],struct.pack("<I",acquire(new_depth)))
        elif k=="get_target":result=acquire(current[0])
        elif k=="get_depth":result=acquire(current[1])
        elif k=="get_viewport":m.mem_write(args[0],struct.pack("<6I",*vp))
        elif k=="set_target":
            binds.append(args)
            assert args==(new if len(binds)%2 else old)
            if not (scenario=="restore_failed" and len(binds)==4):current=args
            vp=partial
        elif k=="set_viewport":vp=struct.unpack("<6I",bytes(m.mem_read(args[0],24)))
        elif k=="release":
            assert refs[args[0]]>0
            refs[args[0]]-=1;result=refs[args[0]]
        m.reg_write(U.UC_X86_REG_EAX,result);m.reg_write(U.UC_X86_REG_ECX,0xdead)
        m.reg_write(U.UC_X86_REG_EFLAGS,0x246)
    em.hook_add(u.UC_HOOK_CODE,hook)
    def invoke(i,args):
        a,b=hooks[i];entry=a+5+struct.unpack_from("<i",b,1)[0]
        em.mem_write(sp,struct.pack("<I",stop)+args);em.reg_write(U.UC_X86_REG_ESP,sp)
        em.reg_write(U.UC_X86_REG_EAX,0x12345678);em.reg_write(U.UC_X86_REG_EFLAGS,0x203)
        em.emu_start(entry,stop,count=10000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+4+len(args)
        assert em.reg_read(U.UC_X86_REG_EAX)==((0x80004005 if scenario=="reset_failed" and i==2 else 0) if recreate else 0x55667788) if i else em.reg_read(U.UC_X86_REG_EAX)==0x12345678
    def summary():return P.summarize(bytes(em.mem_read(state,P.storage_size(cfg))),cfg)
    invoke(1,bytes(range(24)));assert summary()["status"]=="not_reached"
    if recreate:
        assert summary()["observed_initialized_generations"]==1
        for _ in range(1 if scenario=="reset_early" else 3):invoke(0,bytes(4))
        if scenario=="reset_early":
            assert summary()["status"]=="retained"
            invoke(2,bytes(range(4)));invoke(0,bytes(4))
            v=summary();assert v["status"]=="quarantined" and counts["texture"]==1 and v["successful_reset_rearms"]==0
            assert refs[texture]==refs[view]==1
            return
        assert summary()["completed_generation_batches"]==1 and all(n==0 for n in refs.values())
        invoke(2,bytes(range(4)))
        if scenario=="reset_failed":
            for _ in range(3):invoke(0,bytes(4))
            v=summary();assert v["fault_flags"]==1 and v["successful_reset_rearms"]==0 and counts["texture"]==1
            return
        v=summary();assert v["observed_initialized_generations"]==2 and v["successful_reset_rearms"]==1 and not v["fresh_allocation_after_reset_observed"]
        for _ in range(3):invoke(0,bytes(4))
        v=summary();assert v["two_generation_binding_trials_completed"] and v["fresh_allocation_after_reset_observed"] and counts["texture"]==2
        assert all(n==0 for n in refs.values()) and not v["gpu_retirement_verified"]
        invoke(2,bytes(range(4)));invoke(0,bytes(4))
        assert counts["texture"]==2 and summary()["fault_flags"]==1
        return
    if scenario=="active_boundary":em.mem_write(state+P.BOUNDARY_ACTIVE,struct.pack("<I",1))
    invoke(0,bytes(4))
    if scenario=="active_boundary":
        em.mem_write(state+P.BOUNDARY_ACTIVE,bytes(4))
        assert summary()["status"]=="quarantined" and counts["texture"]==0
    else:
        assert summary()["status"]=="retained" and refs[texture]==refs[view]==1
        assert current==old and vp==full
        if scenario in ("reset","release"):
            invoke(2 if scenario=="reset" else 3,bytes(range(4)) if scenario=="reset" else b"")
            assert summary()["status"]=="invalidated_pending"
        if scenario=="wrong_viewport":vp=partial
    for _ in range(4):invoke(0,bytes(4))
    v=summary()
    expected={"ok":"completed","reset":"quarantined","release":"quarantined","active_boundary":"quarantined",
              "wrong_viewport":"stopped","restore_failed":"quarantined"}[scenario]
    assert v["status"]==expected and v["reuse_verified_by_selected_readback"]==(scenario=="ok")
    assert v["allocation_batches"]==int(scenario!="active_boundary")
    assert counts["texture"]==int(scenario!="active_boundary")
    assert len(present)==5 and not v["completed_frames_verified"]
    if scenario=="ok":
        assert v["matched_binding_restore_roundtrips"]==3 and len(binds)==6
    if scenario in ("ok","wrong_viewport"):
        assert all(n==0 for n in refs.values())
    elif scenario!="active_boundary":
        assert refs[texture]==refs[view]==1
    if scenario in ("reset","release","active_boundary"):assert v["known_boundary_invalidated"]
    assert struct.unpack_from("<3I",bytes(em.mem_read(state,P.SIZE)),P.TEX)==(0,0,0)

def test_invalid_reuse_sample():
    cfg={"dimensions":[640,480],"color_format":0x12,"depth_format":None}
    b=bytearray(P.SIZE);assert P.summarize(b,cfg)["status"]=="not_reached"
    struct.pack_into("<I",b,P.PHASE,2)
    with pytest.raises(PatchError):P.summarize(b,cfg)
