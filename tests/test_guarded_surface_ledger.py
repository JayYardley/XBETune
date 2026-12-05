import struct
import pytest
from xbetune import guarded_surface_ledger as G,surface_ledger as L
from xbetune.patch import PatchError
from xbetune.xploder_adapter import shared_plan

IDENTITY=(0x10100,0x10110,0x12000,0x12100,0x14000)
ROWS=[[0x10120,0x12200,"Direct3D_CreateDevice"],[0x10130,0x12300,"D3DDevice_Reset"],[0x10140,0x12400,"D3DDevice_Release"]]

def test_layout_and_backward_compatible_cleaning():
    code,hooks=G.payloads(0x15000,0x17000,IDENTITY,ROWS)
    assert len(hooks)==5 and G.SIZE==L.SIZE+4
    assert shared_plan([("ledger-code","code",len(code)),("ledger-state","data",G.SIZE)])["capacity_bytes"]==32768
    assert L.clean(L.summarize(bytes(L.SIZE)))==L.summarize(bytes(L.SIZE))
    raw=bytearray(G.SIZE)
    struct.pack_into("<I",raw,G.BOUNDARY_COUNT,2)
    with pytest.raises(PatchError):G.summarize(raw)
    struct.pack_into("<I",raw,L.FAULT,G.INVALIDATED)
    v=G.summarize(raw)
    assert v["boundary_invalidated"] and v["nominal_live_pixel_bytes"] is None and L.clean(v)==v
    assert L.clean({**v,"boundary_invalidated":False}) is None
    assert L.clean({**v,"generation_coverage_verified":True}) is None
    with pytest.raises(PatchError):G.payloads(0x15000,0x17000,IDENTITY,ROWS[1:])

def test_guest_device_boundary_preserves_original_abi_and_invalidates():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x20000)
    cave,state,sp,stop=0x15000,0x17000,0x28000,0x29000
    code,hooks=G.payloads(cave,state,IDENTITY,ROWS);em.mem_write(cave,code)
    targets=[(IDENTITY[2],4),(IDENTITY[3],1)]+[(t,G.NAMES[name][1]) for _,t,name in ROWS]
    for t,n in targets:em.mem_write(t,b"\xc2"+struct.pack("<H",4*n) if n else b"\xc3")
    args=();result=0;pointer=0x18000
    def hook(m,addr,size,user):
        if addr not in dict(targets):return
        n=dict(targets)[addr];top=m.reg_read(U.UC_X86_REG_ESP)
        if n:assert struct.unpack("<"+"I"*n,bytes(m.mem_read(top+4,4*n)))==args
        if addr==IDENTITY[2]:m.mem_write(IDENTITY[4],struct.pack("<I",pointer))
        m.reg_write(U.UC_X86_REG_EAX,result)
        m.reg_write(U.UC_X86_REG_ECX,0x12345678)
        m.reg_write(U.UC_X86_REG_EFLAGS,0x247)
    em.hook_add(u.UC_HOOK_CODE,hook)
    def invoke(i,values,returned=0):
        nonlocal args,result
        args=values;result=returned
        va,h=hooks[i];stub=va+5+struct.unpack_from("<i",h,1)[0]
        em.mem_write(sp,struct.pack("<"+"I"*(len(args)+1),stop,*args))
        em.reg_write(U.UC_X86_REG_ESP,sp);em.emu_start(stub,stop,count=4000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+4*(len(args)+1)
        assert em.reg_read(U.UC_X86_REG_EAX)==result
        assert em.reg_read(U.UC_X86_REG_ECX)==0x12345678
        assert em.reg_read(U.UC_X86_REG_EFLAGS)&0x8d5==0x247&0x8d5
    def snapshot():return G.summarize(bytes(em.mem_read(state,G.SIZE)))
    invoke(2,(1,2,3,4,5,6))
    assert snapshot()["lifecycle_boundary_entries"]==1 and not snapshot()["coverage_incomplete"]
    invoke(0,(640,480,6,IDENTITY[4]))
    assert snapshot()["nominal_live_pixel_bytes"]==640*480*4
    invoke(3,(0x18100,),0x80004005)
    v=snapshot()
    assert v["lifecycle_boundary_entries"]==2 and v["boundary_invalidated"] and v["nominal_live_pixel_bytes"] is None
    # Original release and later creation still run; old identities cannot be revived.
    invoke(1,(pointer,));invoke(4,());pointer=0x18200
    invoke(0,(1280,720,6,IDENTITY[4]))
    v=snapshot()
    assert v["events"]==1 and v["lifecycle_boundary_entries"]==3 and v["boundary_invalidated"]

def test_overlap_with_resource_call_invalidates():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x10000)
    cave,target,state,sp,stop=0x11000,0x12000,0x13000,0x18000,0x19000
    em.mem_write(cave,G.boundary_blob(cave,target,state,"D3DDevice_Reset"))
    em.mem_write(target,b"\xc2\x04\x00")
    em.mem_write(state+L.ACTIVE,struct.pack("<I",1))
    em.mem_write(sp,struct.pack("<2I",stop,0))
    em.reg_write(U.UC_X86_REG_ESP,sp);em.emu_start(cave,stop,count=1000)
    assert struct.unpack("<I",bytes(em.mem_read(state+L.ACTIVE,4)))[0]==1
    em.mem_write(state+L.ACTIVE,bytes(4))
    v=G.summarize(bytes(em.mem_read(state,G.SIZE)))
    assert v["fault_flags"]==33 and v["boundary_invalidated"] and v["nominal_peak_pixel_bytes"] is None
