import struct
from types import SimpleNamespace as NS
import pytest
from xbetune import deferred_sampler_state as T,runtime_graphics as G,direct_scene_probe as D
from xbetune.patch import PatchError
from xbetune.symbols import SIGS

def fixture(version=3911):
    va,masks,dirty,cache=0x11000,0x20000,0x21000,0x22000
    body=(b"\x8b\x04\x95"+struct.pack("<I",masks)+b"\x09\x05"+struct.pack("<I",dirty)
          +b"\xc1\xe1\x05\x03\xca\x8b\x54\x24\x04\x89\x14\x8d"+struct.pack("<I",cache)+b"\xc2\x04\x00")
    memory={}
    def write(a,raw):memory.update({a+i:v for i,v in enumerate(raw)})
    def read(a,n):return bytes(memory.get(a+i,0) for i in range(n))
    def section(a):
        if va<=a<va+4096:return NS(executable=True,writable=False,flags=6,vaddr=va,vsize=4096,raw_size=4096)
        if masks<=a<cache+4096:return NS(executable=False,writable=True,flags=3,vaddr=masks,vsize=12288,raw_size=12288)
    write(va,body)
    for i,(canonical,*_) in enumerate(T.FIELDS):write(masks+4*T.C.index(version,canonical),struct.pack("<I",1<<i))
    x=NS(libs=[NS(name="D3D8",build=version,debug_build=False)],section_of_va=section,read_va=read,kernel_imports={},sha256=lambda:"a"*64)
    res=NS(xbe=x,symbols={va:NS(base=T.NAME,ltcg=False,sig=SIGS[T.NAME])},funcs={va:NS(size=len(body))})
    return x,res,body

@pytest.mark.parametrize("version",[3911,5933])
def test_complete_setter_contract(version):
    x,r,body=fixture(version);v=T.discover(x,r)
    assert T.decode(body)==(0x20000,0x21000,0x22000)
    assert v["fields"][0]["index"]==(10 if version==3911 else 0)
    assert len(v["fields"])==11
    for b in (body[:-1],body.replace(b"\x09\x05",b"\x89\x05"),body.replace(b"\x03\xca",b"\x03\xc2"),
              body.replace(b"\x54\x24\x04",b"\x54\x24\x08"),body[:-3]+b"\xc3"):
        with pytest.raises(PatchError):T.decode(b)
    x.libs[0].build=4627
    with pytest.raises(PatchError):T.discover(x,r)

@pytest.mark.parametrize("scenario",["ok","unsupported","mask_changed","body_changed","restore_failed"])
def test_actual_mixed_fastcall_setter_transaction(scenario):
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    x,r,body=fixture();v=T.discover(x,r)
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x20000)
    setter,cave,state,sp,stop=0x11000,0x13000,0x24000,0x28000,0x29000
    em.mem_write(setter,body)
    if scenario=="body_changed":em.mem_write(setter,b"\x90")
    old=[1,2,4,1,1,2,2,2,4,4,1]
    if scenario=="unsupported":old[0]=0x7fffffff
    for row,value in zip(v["fields"],old):
        em.mem_write(row["slot"],struct.pack("<I",value))
        em.mem_write(v["mask_base"]+4*row["index"],struct.pack("<I",row["mask"]+(1 if scenario=="mask_changed" else 0)))
    c=G.Code(cave);T.emit(c,state,{"sampler_deferred":setter},{"sampler_contract":v});c.emit(b"\xc3")
    em.mem_write(cave,c.finish());em.mem_write(sp,struct.pack("<I",stop));em.reg_write(U.UC_X86_REG_ESP,sp)
    calls=[]
    def hook(m,va,size,user):
        if va!=setter:return
        top=m.reg_read(U.UC_X86_REG_ESP);value=struct.unpack("<I",bytes(m.mem_read(top+4,4)))[0]
        calls.append((m.reg_read(U.UC_X86_REG_ECX),m.reg_read(U.UC_X86_REG_EDX),value))
        if scenario=="restore_failed" and len(calls)>T.N:m.mem_write(top+4,struct.pack("<I",0))
    em.hook_add(u.UC_HOOK_CODE,hook);em.emu_start(cave,stop,count=10000)
    assert em.reg_read(U.UC_X86_REG_ESP)==sp+4
    result=T.summarize(bytes(em.mem_read(state,T.SIZE)),{})
    assert result["sampler_status"]==T.RESULTS[{"ok":2,"unsupported":1,"mask_changed":5,"body_changed":6,"restore_failed":4}[scenario]]
    actual=[struct.unpack("<I",bytes(em.mem_read(row["slot"],4)))[0] for row in v["fields"]]
    if scenario in ("unsupported","mask_changed","body_changed"):assert not calls and actual==old
    else:
        assert len(calls)==2*T.N and all(a==0 for a,b,c in calls)
        assert actual==(old if scenario=="ok" else [0]*T.N)
        assert struct.unpack("<I",bytes(em.mem_read(v["dirty"],4)))[0]==(1<<T.N)-1
    assert not result["gpu_state_verified"]

def test_sampler_payload_workspace():
    from xbetune.xploder_adapter import shared_plan
    x,r,_=fixture();cfg={"dimensions":[640,480],"color_format":0x12,"depth_format":None,"nominal_pixel_bytes":640*480*4,"sampler_contract":T.discover(x,r)}
    apis={"texture":0x31000,"view":0x32000,"release":0x33000,"sampler_deferred":0x11000}
    code=D.blob(0x13000,0x34000,0x24000,apis,cfg,binding="sampler")
    assert shared_plan([("scene-code","code",len(code)),("scene-state","data",T.SIZE)])["capacity_bytes"]==32768
