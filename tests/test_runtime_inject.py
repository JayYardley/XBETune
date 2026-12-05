import struct,sys,shutil
from types import SimpleNamespace
import pytest
from tests.synth import build as synth
from xbetune.xbe import Xbe
from xbetune import runtime_inject as J,runtime_io as I
from xbetune.patch import PatchError

def fixture():
    raw=bytearray(synth())
    raw[0x1000:0x2000]=bytes(0x1000)
    raw[0x1000:0x1005]=b"\xe8"+struct.pack("<i",0x20-5)
    raw[0x1020]=0xc3
    for i,v in enumerate(I.REQUIRED.values()):struct.pack_into("<I",raw,0x2000+4*i,0x80000000|v)
    struct.pack_into("<I",raw,0x2000+4*len(I.REQUIRED),0)
    return Xbe(raw),SimpleNamespace(disasm_function=lambda va:[(0x11000,5,"call","0x11020")],funcs={},xrefs={},branch_destinations=())

def test_requires_review_and_valid_imports():
    x,a=fixture()
    with pytest.raises(PatchError,match="Explicit review"):
        J.build(x,a,path="demos/game.xbe",ini_name="xbetune.ini",call_va=0x11000,cave_va=0x11100)
    x.kernel_imports={}
    with pytest.raises(PatchError,match="kernel import"):
        J.build(x,a,path="demos/game.xbe",ini_name="xbetune.ini",call_va=0x11000,cave_va=0x11100,reviewed=True)

@pytest.mark.skipif(not sys.platform.startswith("linux") or not shutil.which("gcc"),reason="Linux i386 compiler required")
def test_injected_candidate_executes_mock_kernel_and_original_target(tmp_path):
    unicorn=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    x,a=fixture()
    result,m=J.build(x,a,path="demos/game.xbe",ini_name="xbetune.ini",call_va=0x11000,cave_va=0x11100,reviewed=True)
    J.export(tmp_path/"probe",result,m)
    assert (tmp_path/"probe/demos/game.xbe").read_bytes()==result
    ini=(tmp_path/"probe/xbetune.ini").read_bytes()
    assert x.sha256()==m["source_sha256"]
    patched=Xbe(result)
    uc=unicorn.Uc(unicorn.UC_ARCH_X86,unicorn.UC_MODE_32)
    uc.mem_map(0x10000,0x20000)
    for s in patched.sections:uc.mem_write(s.vaddr,patched.section_bytes(s))
    uc.mem_map(0x40000,0x10000);uc.mem_map(0x60000,0x10000)
    slots=I.inspect(x,"demos/game.xbe","xbetune.ini")["kernel_slots"]
    image=b"\\Device\\CdRom0\\demos\\game.xbe"
    uc.mem_write(0x61000,image)
    uc.mem_write(0x60000,struct.pack("<HHI",len(image),len(image)+1,0x61000))
    uc.mem_write(slots["image"],struct.pack("<I",0x60000))
    functions={"irql":(0x62000,0),"open":(0x62100,24),"read":(0x62200,32),"close":(0x62300,4)}
    for name,(va,n) in functions.items():
        uc.mem_write(slots[name],struct.pack("<I",va));uc.mem_write(va,b"\xc2"+struct.pack("<H",n) if n else b"\xc3")
    calls=[]
    def hook(uc,addr,size,user):
        name=next((k for k,(va,n) in functions.items() if addr==va),None)
        if not name:return
        sp=uc.reg_read(U.UC_X86_REG_ESP)
        def arg(i):return struct.unpack("<I",uc.mem_read(sp+4+4*i,4))[0]
        status=0
        if name=="open":
            calls.append(name);uc.mem_write(arg(0),struct.pack("<I",99))
            obj=arg(2);string=struct.unpack("<I",uc.mem_read(obj+4,4))[0]
            n,cap,p=struct.unpack("<HHI",uc.mem_read(string,8))
            assert bytes(uc.mem_read(p,n))==b"\\Device\\CdRom0\\xbetune.ini"
        elif name=="read":
            calls.append(name);offset=struct.unpack("<I",uc.mem_read(arg(7),4))[0]
            part=ini[offset:offset+arg(6)]
            if part:uc.mem_write(arg(5),part);uc.mem_write(arg(4),struct.pack("<II",0,len(part)))
            else:status=0xc0000011
        elif name=="close":calls.append(name)
        uc.reg_write(U.UC_X86_REG_EAX,status)
    uc.hook_add(unicorn.UC_HOOK_CODE,hook)
    for reg in (U.UC_X86_REG_EAX,U.UC_X86_REG_EBX,U.UC_X86_REG_ECX,U.UC_X86_REG_EDX,U.UC_X86_REG_EBP,U.UC_X86_REG_ESI,U.UC_X86_REG_EDI):
        uc.reg_write(reg,0x12345678)
    uc.reg_write(U.UC_X86_REG_ESP,0x4f000)
    # FXSAVE/FXRSTOR are valid on the Xbox's Pentium III-class CPU.
    uc.emu_start(0x11000,0x11005,count=2000000)
    assert uc.reg_read(U.UC_X86_REG_EIP)==0x11005
    assert uc.reg_read(U.UC_X86_REG_ESP)==0x4f000
    assert uc.reg_read(U.UC_X86_REG_EAX)==0x12345678
    assert struct.unpack("<III",uc.mem_read(m["state_va"],12))==(2,1,1)
    assert calls==["open","read","read","close"]
    uc.emu_start(0x11000,0x11005,count=2000000)
    assert calls==["open","read","read","close"]


def test_timing_requires_real_writable_divisor_and_reference():
    x,a=fixture()
    kw=dict(path="default.xbe",ini_name="xbetune.ini",call_va=0x11000,cave_va=0x11100,reviewed=True,timing_va=0x13300,timing_read_va=0x11040)
    with pytest.raises(PatchError,match="semantics"):J.build(x,a,**kw)
    with pytest.raises(PatchError,match="stock integer Hz"):J.build(x,a,**kw,timing_reviewed=True)
    raw=bytearray(x.data);struct.pack_into("<I",raw,0x3300,733333333)
    raw[0x1040:0x1046]=b"\xf7\x35"+struct.pack("<I",0x13300)
    x=Xbe(raw)
    with pytest.raises(PatchError,match="decoded direct reference"):J.build(x,a,**kw,timing_reviewed=True)


@pytest.mark.skipif(not sys.platform.startswith("linux") or not shutil.which("gcc"),reason="Linux i386 compiler required")
def test_runtime_debug_readback_existing_export(tmp_path):
    from xbetune.runtime_readback import load,capture,decode_state
    x,a=fixture()
    result,m=J.build(x,a,path="demos/game.xbe",ini_name="xbetune.ini",call_va=0x11000,cave_va=0x11100,reviewed=True)
    root=tmp_path/"probe";J.export(root,result,m)
    manifest,signatures,size=load(root/"runtime-probe.json")
    assert size==12
    patched=Xbe(result)
    def read(va,n,regions):
        if va==m["state_va"] and n==12:return struct.pack("<III",2,1,1)
        return patched.read_va(va,n)
    monitor=SimpleNamespace(running_image=lambda:r"D:\demos\game.xbe",
        readable_regions=lambda:[],read_probe_bytes=read,
        read_xbetune_ini=lambda name:(root/"xbetune.ini").read_bytes())
    sample=capture(root/"runtime-probe.json",monitor)
    assert sample["observed_runtime"]["diagnostic_enabled"] is True
    assert sample["disk_configuration"]["exported_revision_matches"] is True
    assert sample["loaded_ini_hash_verified"] is False
    monitor.read_xbetune_ini=lambda name:b"changed"
    assert capture(root/"runtime-probe.json",monitor)["disk_configuration"]["exported_revision_matches"] is False
    assert decode_state(struct.pack("<IIIIII",2,0,1,1,16384,2048),memory=True)["kernel_memory_at_initialization"]["available_mib"]==8
    assert decode_state(struct.pack("<III",2,1400000000,1),timing=True,divisor=1400000000)["timing_slot_matches_applied_request"]


def test_standard_debug_decode():
    from xbetune.runtime_readback import decode_state
    raw=struct.pack("<12I",2,123,1,1,16384,4096,1400000000,128,233000000,1,0x12345678,0x31444258)
    v=decode_state(raw,standard=True)
    assert v["parsed_hardware_profile"]["ram_mb"]==128
    assert v["kernel_memory_at_initialization"]["available_mib"]==16
    assert v["ini_crc32"]=="12345678"
    assert v["actual_hardware_measured"] is False

@pytest.mark.skipif(not sys.platform.startswith("linux") or not shutil.which("gcc"),reason="Linux i386 compiler required")
@pytest.mark.parametrize("version",[2,3,4])
def test_standard_debug_candidate(tmp_path,version):
    ini_overlay=version>=3
    from xbetune.runtime_readback import load,capture
    import zlib
    x,a=fixture()
    raw=bytearray(x.data)
    struct.pack_into("<II",raw,0x2000+4*len(I.REQUIRED),0x80000000|181,0)
    # V2's linked size varies across GCC releases and can exceed the
    # original 3840-byte cave. Give this synthetic XBE reviewed header
    # slack and independent code/data sections, not a smaller guessed cave.
    struct.pack_into("<I",raw,0x108,0x500)
    x=Xbe(raw)
    result,m=J.build(x,a,path="demos/game.xbe",ini_name="xbetune.ini",call_va=0x11000,cave_va=None,reviewed=True,standard_debug=True,relocate_headers=True,ini_overlay=ini_overlay,metric_controls=version==4)
    root=tmp_path/"standard";J.export(root,result,m)
    ini=(root/"xbetune.ini").read_bytes()
    manifest,sigs,size=load(root/"runtime-probe.json")
    assert size==48+4*(version-2) and manifest["standard_debug_version"]==version
    assert (b"overlay_enabled=1" in ini)==ini_overlay
    assert manifest["scratch_bytes"]==4608
    assert manifest["diagnostic_budget"]["fits_payload"]
    patched=Xbe(result)
    state=struct.pack("<12I",2,len(ini),1,1,16384,4096,733333333,64,233000000,0,zlib.crc32(ini)&0xffffffff,{2:0x32444258,3:0x33444258,4:0x34444258}[version])
    if ini_overlay:state+=struct.pack("<I",1)
    if version==4:state+=struct.pack("<I",63)
    def read(va,n,regions):
        if va==m["state_va"] and n==size:return state
        return patched.read_va(va,n)
    monitor=SimpleNamespace(running_image=lambda:r"D:\demos\game.xbe",readable_regions=lambda:[],
                            read_probe_bytes=read,read_xbetune_ini=lambda _:ini)
    observed=capture(root/"runtime-probe.json",monitor)
    assert observed["disk_configuration"]["matches_runtime_length_and_crc32"]
    assert not observed["loaded_ini_hash_verified"]
    assert observed["observed_runtime"]["profile_source"]=="ini"
    if ini_overlay:
        assert observed["observed_runtime"]["overlay_enabled_at_startup"] is True
        assert observed["disk_configuration"]["declared_overlay_enabled"]==1
    if version==4:
        assert all(observed["observed_runtime"]["overlay_metrics_at_startup"].values())
        assert all(observed["disk_configuration"]["declared_overlay_metrics"].values())
