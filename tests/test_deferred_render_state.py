import struct
from types import SimpleNamespace as NS
import pytest
from xbetune import deferred_render_state as R,runtime_graphics as G,direct_scene_probe as D
from xbetune.patch import PatchError
from xbetune.symbols import SIGS

def fixture(version=3911):
    setter,masks,dirty,cache=0x11000,0x20000,0x21000,0x22000
    memory={}
    def write(va,raw):memory.update({va+i:v for i,v in enumerate(raw)})
    def read(va,n):return bytes(memory.get(va+i,0) for i in range(n))
    def section(va):
        if setter<=va<setter+4096:return NS(executable=True,writable=False,flags=6,vaddr=setter,vsize=4096,raw_size=4096)
        if masks<=va<cache+4096:return NS(executable=False,writable=True,flags=3,vaddr=masks,vsize=12288,raw_size=12288)
    body=b"\x8b\x04\x8d"+struct.pack("<I",masks)+b"\x09\x05"+struct.pack("<I",dirty)+b"\x89\x14\x8d"+struct.pack("<I",cache)+b"\xc3"
    write(setter,body)
    for i,(_,offset,_) in enumerate(R.FIELDS):write(masks+4*(R.FOG_INDEX[version]+offset),struct.pack("<I",1<<i))
    x=NS(libs=[NS(name="D3D8",build=version,debug_build=False)],section_of_va=section,read_va=read,kernel_imports={},sha256=lambda:"a"*64)
    res=NS(xbe=x,symbols={setter:NS(base=R.NAME,ltcg=False,sig=SIGS[R.NAME])},funcs={setter:NS(size=21)})
    return x,res,write

@pytest.mark.parametrize("version",[3911,5933])
def test_exact_contract_and_version_specific_indexes(version):
    x,r,write=fixture(version)
    c=R.discover(x,r)
    assert [v["index"] for v in c["fields"]]==[R.FOG_INDEX[version]+f[1] for f in R.FIELDS]
    assert c["fields"][0]["slot"]==0x22000+4*R.FOG_INDEX[version]
    write(0x11000,b"\x90")
    with pytest.raises(PatchError):R.discover(x,r)

def test_unknown_build_and_aliased_spans_refused():
    x,r,write=fixture()
    x.libs[0].build=4627
    with pytest.raises(PatchError):R.discover(x,r)
    x.libs[0].build=3911
    write(0x11000+9,struct.pack("<I",0x22000+4*82))
    with pytest.raises(PatchError):R.discover(x,r)

@pytest.mark.parametrize("scenario",["ok","unknown","mask_changed","setter_changed","restore_ignored"])
def test_actual_x86_setter_and_guest_transaction(scenario):
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    x,r,_=fixture();contract=R.discover(x,r)
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x20000)
    setter,cave,state,sp,stop=0x11000,0x13000,0x24000,0x28000,0x29000
    em.mem_write(setter,x.read_va(setter,21))
    if scenario=="setter_changed":em.mem_write(setter,b"\x90")
    original=[1,1,0x1010,1,1]
    if scenario=="unknown":original[0]=0x7fffffff
    for row,v in zip(contract["fields"],original):
        em.mem_write(row["slot"],struct.pack("<I",v))
        em.mem_write(contract["mask_base"]+row["index"]*4,struct.pack("<I",row["mask"]+(1 if scenario=="mask_changed" else 0)))
    c=G.Code(cave);R.emit(c,state,{"render_deferred":setter},{"render_contract":contract});c.emit(b"\xc3")
    em.mem_write(cave,c.finish());em.mem_write(sp,struct.pack("<I",stop));em.reg_write(U.UC_X86_REG_ESP,sp)
    calls=[]
    def hook(m,va,size,user):
        if va==setter:
            calls.append((m.reg_read(U.UC_X86_REG_ECX),m.reg_read(U.UC_X86_REG_EDX)))
            if scenario=="restore_ignored" and len(calls)>R.N:m.reg_write(U.UC_X86_REG_EDX,0)
    em.hook_add(u.UC_HOOK_CODE,hook);em.emu_start(cave,stop,count=5000)
    result=R.summarize(bytes(em.mem_read(state,R.SIZE)),{})
    assert result["deferred_state_status"]==R.RESULTS[{"ok":2,"unknown":1,"mask_changed":5,"setter_changed":6,"restore_ignored":4}[scenario]]
    assert not result["gpu_state_verified"]
    actual=[struct.unpack("<I",bytes(em.mem_read(row["slot"],4)))[0] for row in contract["fields"]]
    if scenario in ("unknown","mask_changed","setter_changed"):assert not calls and actual==original
    else:
        assert len(calls)==10
        assert actual==(original if scenario=="ok" else [0]*5)
        assert struct.unpack("<I",bytes(em.mem_read(contract["dirty"],4)))[0]==31
    assert result["restart_recommended"]==(scenario=="restore_ignored")

def test_stage_payload_workspace_fit():
    from xbetune.xploder_adapter import shared_plan
    x,r,_=fixture();cfg={"dimensions":[640,480],"color_format":0x12,"depth_format":None,"nominal_pixel_bytes":640*480*4,"render_contract":R.discover(x,r)}
    apis={"texture":0x31000,"view":0x32000,"release":0x33000,"render_deferred":0x11000}
    code=D.blob(0x13000,0x34000,0x24000,apis,cfg,binding="render")
    assert shared_plan([("scene-code","code",len(code)),("scene-state","data",R.SIZE)])["capacity_bytes"]==32768
