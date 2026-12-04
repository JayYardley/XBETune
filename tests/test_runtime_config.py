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
    subprocess.run([cc,"-m32","-ffreestanding","-fno-stack-protector","-fno-pic","-fno-pie","-Os","-Wall","-Wextra","-Werror","-c",str(source),"-o",str(obj)],check=True)
    assert obj.read_bytes()[:5]==b"\x7fELF\x01"
    f=ctypes.CDLL(str(lib)).xbt_ini_u32
    f.argtypes=[ctypes.c_char_p,ctypes.c_uint,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_uint,ctypes.c_uint,ctypes.POINTER(ctypes.c_uint)]
    f.restype=ctypes.c_int
    return f

def test_native_parser_exact_section_and_defaults(parser):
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
    meta={"source_sha256":"a"*64,"patched_sha256":"b"*64,"patch_ids":["resolution"]}
    rows=[C.single_row("default.xbe",meta),C.single_row("demos/default.xbe",meta)]
    f=C.write(tmp_path,rows)
    data=C.verify(tmp_path,f,rows)
    d=R.descriptor("demos/default.xbe",meta["source_sha256"],"resolution",f["name"])
    out=ctypes.c_uint(123)
    assert parser(data,len(data),d["section"].encode(),b"enabled",0,1,ctypes.byref(out))==1
    assert out.value==0
