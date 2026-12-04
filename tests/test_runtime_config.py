import ctypes
import shutil
import subprocess
from pathlib import Path
import pytest
from xbetune import runtime_config as R,patch_config as C

def test_nested_and_relocated_game_root():
    digest="a"*64
    for path,relative in [("default.xbe","xbetune-1.ini"),
                          ("Engine/gameplay.xbe",r"..\xbetune-1.ini"),
                          ("Extras/Demos/Multiplayer/game.xbe",r"..\..\..\xbetune-1.ini")]:
        d=R.descriptor(path,digest,"resolution","xbetune-1.ini")
        assert d["relative_ini"]==relative
        loaded=path.replace("/","\\")
        assert R.resolve_ini(d,"D:\\"+loaded)=="D:\\xbetune-1.ini"
        assert R.resolve_ini(d,"E:\\Games\\Example\\"+loaded)=="E:\\Games\\Example\\xbetune-1.ini"
        assert R.resolve_ini(d,"\\Device\\Harddisk0\\Partition6\\Games\\Example\\"+loaded)=="\\Device\\Harddisk0\\Partition6\\Games\\Example\\xbetune-1.ini"
        assert R.resolve_ini(d,"\\Device\\CdRom0\\"+loaded)=="\\Device\\CdRom0\\xbetune-1.ini"
        assert R.encode(d).startswith(b"XBTC")
        assert len(R.blob_sha256(d))==64
    with pytest.raises(C.ConfigError):R.resolve_ini(d,r"D:\game.xbe")
    with pytest.raises(C.ConfigError):R.resolve_ini(d,r"Extras\Demos\Multiplayer\game.xbe")
    with pytest.raises(C.ConfigError):R.resolve_ini(d,r"D:\..\Extras\Demos\Multiplayer\game.xbe")

def test_stable_runtime_section_without_output_hash():
    d=R.descriptor("demos/default.xbe","a"*64,"resolution","xbetune.ini")
    assert "b"*64 not in d["section"]
    assert d["section"]!=R.descriptor("default.xbe","a"*64,"resolution","xbetune.ini")["section"]
    assert d["section"]==R.descriptor("demos/default.xbe","a"*64,"resolution","xbetune-1.ini")["section"]

@pytest.fixture(scope="module")
def parser(tmp_path_factory):
    cc=shutil.which("gcc") or shutil.which("clang")
    if not cc:pytest.skip("C compiler unavailable")
    import sys
    if not sys.platform.startswith("linux"):pytest.skip("Freestanding compiler test uses Linux ELF")
    root=Path(__file__).resolve().parents[1]
    temp=tmp_path_factory.mktemp("runtime-reader")
    source=root/"runtime"/"ini_reader.c"
    lib=temp/"reader.so"
    subprocess.run([cc,"-shared","-fPIC","-O2","-Wall","-Wextra","-Werror",str(source),"-o",str(lib)],check=True)
    # Compile exactly the same source to freestanding Xbox-class x86 object.
    obj=temp/"reader.o"
    subprocess.run([cc,"-m32","-ffreestanding","-fno-stack-protector","-fno-pic","-fno-pie","-fno-asynchronous-unwind-tables","-fno-unwind-tables","-Os","-Wall","-Wextra","-Werror","-c",str(source),"-o",str(obj)],check=True)
    assert obj.read_bytes()[:5]==b"\x7fELF\x01"
    f=ctypes.CDLL(str(lib)).xbt_ini_u32
    f.argtypes=[ctypes.c_char_p,ctypes.c_uint,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_uint,ctypes.c_uint,ctypes.POINTER(ctypes.c_uint)]
    f.restype=ctypes.c_int
    return f, lib, obj

def test_native_parser_exact_section_and_defaults(parser):
    parser=parser[0]
    def read(raw,section=b"runtime:one",minimum=0,maximum=1):
        value=ctypes.c_uint(77)
        ok=parser(raw,len(raw),section,b"enabled",minimum,maximum,ctypes.byref(value))
        return ok,value.value
    assert read(b"[runtime:two]\nenabled=0\n[runtime:one]\r\nenabled = 1\r\n")== (1,1)
    for raw in [b"[runtime:two]\nenabled=1\n",b"[runtime:one]\nenabled=1\nenabled=0\n",
                b"[runtime:one]\nenabled=1\n[runtime:one]\n",b"[runtime:one]\nenabled=-1",
                b"[runtime:one]\nenabled=2",b"[runtime:one]\nenabled=4294967296",
                b"[runtime:one]\nenabled=1\x00",b"[runtime:one]\nenabled=1\n"+b"x"*4097]:
        assert read(raw)==(0,77)
    assert read(b"[runtime:one]\nenabled=4294967295",maximum=4294967295)==(1,4294967295)
    assert read(b"x"*(R.MAX_INI_BYTES+1))==(0,77)

def test_native_parser_generated_configuration(tmp_path,parser):
    parser=parser[0]
    meta={"source_sha256":"a"*64,"patched_sha256":"b"*64,"patch_ids":["resolution"]}
    rows=[C.single_row("default.xbe",meta),C.single_row("demos/default.xbe",meta)]
    f=C.write(tmp_path,rows)
    data=C.verify(tmp_path,f,rows)
    d=R.descriptor("demos/default.xbe",meta["source_sha256"],"resolution",f["name"])
    out=ctypes.c_uint(123)
    assert parser(data,len(data),d["section"].encode(),b"enabled",0,1,ctypes.byref(out))==1
    assert out.value==0


def test_native_loaded_image_resolution(parser):
    f=ctypes.CDLL(str(parser[1])).xbt_resolve_ini
    f.argtypes=[ctypes.c_char_p,ctypes.c_uint,ctypes.c_char_p,ctypes.c_uint,ctypes.c_void_p,ctypes.c_uint]
    f.restype=ctypes.c_int
    d=R.descriptor("Extras/Demos/game.xbe","a"*64,"resolution","xbetune-1.ini")
    blob=R.encode(d)
    for prefix in ("D:\\","E:\\Games\\Test\\","\\Device\\CdRom0\\","\\Device\\Harddisk0\\Partition6\\Games\\Test\\"):
        loaded=prefix+"Extras\\Demos\\game.xbe"
        out=ctypes.create_string_buffer(2048)
        assert f(blob,len(blob),loaded.encode(),len(loaded),out,len(out))==1
        assert out.value.decode()==R.resolve_ini(d,loaded)
    for loaded in ("D:\\game.xbe","D:\\..\\Extras\\Demos\\game.xbe","Extras\\Demos\\game.xbe"):
        out=ctypes.create_string_buffer(b"unchanged",128)
        assert f(blob,len(blob),loaded.encode(),len(loaded),out,len(out))==0
        assert out.value==b"unchanged"
    out=ctypes.create_string_buffer(b"unchanged",128)
    assert f(blob,len(blob)-1,b"D:\\Extras\\Demos\\game.xbe",24,out,len(out))==0
    assert out.value==b"unchanged"

def test_freestanding_i386_machine_code_in_unicorn(parser,tmp_path):
    import struct
    unicorn=pytest.importorskip("unicorn")
    from unicorn import x86_const as X
    obj=parser[2]
    objcopy=shutil.which("objcopy")
    nm=shutil.which("nm")
    ld=shutil.which("ld")
    if not objcopy or not nm or not ld:pytest.skip("Binutils unavailable")
    code=tmp_path/"reader.bin"
    elf=tmp_path/"reader.elf"
    base=0x100000;stop=base+0xf000
    # Link local calls and constant-pool relocations before extracting.
    # A raw relocatable .text section would omit the referenced strings.
    script=tmp_path/"reader.ld"
    script.write_text("ENTRY(xbt_ini_u32)\nSECTIONS { . = 0x100000; .text : { *(.text*) } .rodata : { *(.rodata*) } /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) } }\n",encoding="ascii")
    subprocess.run([ld,"-m","elf_i386","-T",str(script),"-o",str(elf),str(obj)],check=True)
    subprocess.run([objcopy,"-O","binary",str(elf),str(code)],check=True)
    symbols={}
    for line in subprocess.check_output([nm,"-n",str(elf)],text=True).splitlines():
        parts=line.split()
        if len(parts)==3 and parts[2] in ("xbt_ini_u32","xbt_resolve_ini"):
            symbols[parts[2]]=int(parts[0],16)
    raw=code.read_bytes()
    assert len(raw)<0xf000
    uc=unicorn.Uc(unicorn.UC_ARCH_X86,unicorn.UC_MODE_32)
    uc.mem_map(base,0x10000);uc.mem_write(base,raw)
    uc.mem_map(0x200000,0x10000);uc.mem_map(0x300000,0x10000)
    def invoke(symbol,args):
        sp=0x30f000
        uc.mem_write(sp,struct.pack("<"+"I"*(1+len(args)),stop,*args))
        uc.reg_write(X.UC_X86_REG_ESP,sp)
        for r in (X.UC_X86_REG_EBX,X.UC_X86_REG_ESI,X.UC_X86_REG_EDI,X.UC_X86_REG_EBP):
            uc.reg_write(r,0x12345678)
        uc.emu_start(symbols[symbol],stop,count=1000000)
        assert uc.reg_read(X.UC_X86_REG_EIP)==stop
        assert uc.reg_read(X.UC_X86_REG_ESP)==sp+4
        for r in (X.UC_X86_REG_EBX,X.UC_X86_REG_ESI,X.UC_X86_REG_EDI,X.UC_X86_REG_EBP):
            assert uc.reg_read(r)==0x12345678
        return uc.reg_read(X.UC_X86_REG_EAX)
    data=b"[runtime:one]\nenabled=1\n"
    uc.mem_write(0x200000,data);uc.mem_write(0x201000,b"runtime:one\0")
    uc.mem_write(0x202000,b"enabled\0");uc.mem_write(0x203000,struct.pack("<I",77))
    assert invoke("xbt_ini_u32",[0x200000,len(data),0x201000,0x202000,0,1,0x203000])==1
    assert struct.unpack("<I",uc.mem_read(0x203000,4))[0]==1
    uc.mem_write(0x201000,b"runtime:two\0");uc.mem_write(0x203000,struct.pack("<I",77))
    assert invoke("xbt_ini_u32",[0x200000,len(data),0x201000,0x202000,0,1,0x203000])==0
    assert struct.unpack("<I",uc.mem_read(0x203000,4))[0]==77
    d=R.descriptor("Extras/Demos/game.xbe","a"*64,"resolution","xbetune.ini")
    blob=R.encode(d);loaded=b"E:\\Games\\Example\\Extras\\Demos\\game.xbe"
    uc.mem_write(0x200000,blob);uc.mem_write(0x201000,loaded)
    assert invoke("xbt_resolve_ini",[0x200000,len(blob),0x201000,len(loaded),0x203000,1024])==1
    assert bytes(uc.mem_read(0x203000,64)).split(b"\0",1)[0]==b"E:\\Games\\Example\\xbetune.ini"


def test_runtime_descriptor_ascii_and_invalid_loaded_path():
    d=R.descriptor("Engine/game.xbe","a"*64,"hardware-profile","xbetune.ini")
    with pytest.raises(C.ConfigError):R.encode(R.descriptor("Engine/café.xbe","a"*64,"hardware-profile","xbetune.ini"))
    for path in (r"D:\bad:folder\Engine\game.xbe",r"D:\bad?folder\Engine\game.xbe",r"D:\café\Engine\game.xbe"):
        with pytest.raises(C.ConfigError):R.resolve_ini(d,path)
