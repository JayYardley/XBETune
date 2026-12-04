import struct
import pytest
from xbetune import direct_scene_probe as D,direct_scene_state as S
from xbetune.patch import PatchError

CFG={"dimensions":[640,480],"color_format":0x12,"depth_format":None,"nominal_pixel_bytes":640*480*4}

@pytest.mark.parametrize("scenario",["ok","wrong_fvf","wrong_viewport","create_failure","ambiguous_token","null_token","mutation_ignored","apply_ignored","apply_corrupts_stream","delete_corrupts_texture","fallback_ignored"])
def test_guest_stateblock_transaction(scenario):
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x30000)
    cave,target,state,sp,stop=0x11000,0x16000,0x18000,0x38000,0x39000
    names={**D.APIS,**S.APIS};del names["depth"]
    apis={k:0x16100+i*0x100 for i,k in enumerate(names)}
    payload=D.blob(cave,target,state,apis,CFG,binding="state")
    assert len(payload)<0x5000
    em.mem_write(cave,payload);em.mem_write(target,b"\xc2\x04\x00")
    for k,va in apis.items():em.mem_write(va,b"\xc2"+struct.pack("<H",4*names[k][1]))
    texture,view,t0,t2,stream,other=0x41000,0x42000,0x43000,0x44000,0x45000,0x46000
    initial_textures=[t0,0,t2,0];textures=initial_textures.copy()
    initial_fvf=0xdeadbeef if scenario=="wrong_fvf" else 2
    fvf=initial_fvf;current_stream=stream;stride=32
    vp=(0,0,320,240,0,0x3f800000) if scenario=="wrong_viewport" else (0,0,640,480,0,0x3f800000)
    refs={v:0 for v in (texture,view,t0,t2,stream,other)}
    token=0x1234;captured=None;counts={k:0 for k in names};present=[]
    def acquire(v):
        if v:refs[v]+=1
        return v
    def hook(m,va,size,user):
        nonlocal textures,fvf,current_stream,stride,vp,captured
        top=m.reg_read(U.UC_X86_REG_ESP)
        if va==target:
            present.append((m.reg_read(U.UC_X86_REG_EAX),m.reg_read(U.UC_X86_REG_EBX),m.reg_read(U.UC_X86_REG_EFLAGS)&0x8d5))
            return
        k=next((k for k,v in apis.items() if va==v),None)
        if k is None:return
        counts[k]+=1;n=names[k][1]
        args=struct.unpack("<"+"I"*n,bytes(m.mem_read(top+4,n*4)))
        result=0
        if k=="texture":
            assert args==(640,480,1,1,0x12,0,state+D.TEX)
            m.mem_write(args[-1],struct.pack("<I",acquire(texture)))
        elif k=="view":
            assert args==(texture,0);result=acquire(view)
        elif k=="get_texture":result=acquire(textures[args[0]])
        elif k=="get_vertex":m.mem_write(args[0],struct.pack("<I",fvf))
        elif k=="get_stream":
            assert args[0]==0
            m.mem_write(args[1],struct.pack("<I",stride));result=acquire(current_stream)
        elif k=="get_viewport":m.mem_write(args[0],struct.pack("<6I",*vp))
        elif k=="block_create":
            assert args==(1,state+S.TOKEN)
            if scenario in ("create_failure","ambiguous_token"):result=0x80004005
            if scenario not in ("create_failure","null_token"):m.mem_write(args[1],struct.pack("<I",token))
        elif k=="block_capture":
            assert args==(token,)
            captured=(textures.copy(),fvf,current_stream,stride,vp)
        elif k=="set_texture":
            assert args[0]==0 and args[1] in (t0,texture)
            if scenario!="mutation_ignored" and not (scenario=="fallback_ignored" and counts[k]>1):textures[0]=args[1]
        elif k=="set_vertex":
            assert args[0] in (2,0x104)
            if scenario!="mutation_ignored" and not (scenario=="fallback_ignored" and counts[k]>1):fvf=args[0]
        elif k=="block_apply":
            assert args==(token,) and captured is not None
            if scenario not in ("apply_ignored","fallback_ignored"):
                textures,fvf,current_stream,stride,vp=captured
                textures=textures.copy()
                if scenario=="apply_corrupts_stream":current_stream=other
        elif k=="block_delete":
            assert args==(token,)
            if scenario=="delete_corrupts_texture":textures[0]=texture
        elif k=="release":
            assert refs[args[0]]>0
            refs[args[0]]-=1;result=refs[args[0]]
        m.reg_write(U.UC_X86_REG_EAX,result);m.reg_write(U.UC_X86_REG_ECX,0xdead)
        m.reg_write(U.UC_X86_REG_EFLAGS,0x246)
    em.hook_add(u.UC_HOOK_CODE,hook)
    for _ in range(2):
        em.mem_write(sp,struct.pack("<2I",stop,0));em.reg_write(U.UC_X86_REG_ESP,sp)
        em.reg_write(U.UC_X86_REG_EAX,0x12345678);em.reg_write(U.UC_X86_REG_EBX,0x87654321);em.reg_write(U.UC_X86_REG_EFLAGS,0x203)
        em.emu_start(cave,stop,count=12000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+8
    raw=bytes(em.mem_read(state,S.SIZE));summary=D.summarize(raw,CFG,binding="state")
    assert present==[(0x12345678,0x87654321,0x203&0x8d5)]*2
    expected={"ok":5,"wrong_fvf":1,"wrong_viewport":1,"create_failure":2,"ambiguous_token":8,
              "null_token":3,"mutation_ignored":4,"apply_ignored":6,"apply_corrupts_stream":7,
              "delete_corrupts_texture":6,"fallback_ignored":7}[scenario]
    assert summary["stateblock_status"]==S.RESULTS[expected]
    assert not summary["all_graphics_state_restored_verified"] and not summary["draw_performed"]
    assert summary["resources_quarantined"]==(expected==7)
    assert summary["restart_recommended"]==(expected in (7,8))
    if expected==7:
        assert refs[texture]==refs[view]==refs[t0]==refs[t2]==refs[stream]==1
        assert summary["release_calls_returned"]==0
    else:
        assert all(v==0 for v in refs.values())
        assert textures==initial_textures and fvf==initial_fvf
    assert struct.unpack_from("<4I",raw,S.TEXTURES)==(0,0,0,0)
    assert struct.unpack_from("<2I",raw,S.VERTEX)==(0,0)
    assert struct.unpack_from("<I",raw,S.TOKEN)==(0,)
    assert counts["block_create"]==int(expected!=1)
    assert counts["block_delete"]==int(expected in (4,5,6,7))

def test_summary_rejects_forged_success_and_raw_handles():
    base=struct.pack("<12I",2,0,0,0,0,0,3,3,0,0,0,0)
    def sample(**kw):
        b=bytearray(base+bytes(S.SIZE-D.SIZE))
        for k,v in {"STATUS":5,"ORIGINAL_REFS":2,"RELEASED_REFS":2,"QUERY_REFS":9,"QUERY_RELEASED":9,
                    "DELETE_RETURNED":1,"MUTATION_MASK":S.ALL,"APPLY_MASK":S.ALL,"FINAL_MASK":S.ALL,**kw}.items():
            struct.pack_into("<I",b,getattr(S,k),v)
        vp=struct.pack("<6I",0,0,640,480,0,0x3f800000)
        b[S.VIEWPORT:S.VIEWPORT+24]=vp;b[S.READ_VIEWPORT:S.READ_VIEWPORT+24]=vp
        return b
    assert D.summarize(sample(),CFG,binding="state")["selected_final_matched"]
    for b in (sample(FINAL_MASK=3),sample(TOKEN=123),sample(STREAM=123),sample(QUERY_RELEASED=8),sample(APPLY_MASK=0),sample(DELETE_RETURNED=0)):
        with pytest.raises(PatchError):D.summarize(b,CFG,binding="state")
