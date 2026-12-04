import ctypes
from pathlib import Path
from types import SimpleNamespace
import shutil,subprocess,sys
import pytest
from xbetune import runtime_io as I,runtime_config as R

def test_import_preflight_is_not_injection():
    x=SimpleNamespace(sha256=lambda:"a"*64,kernel_imports={0x2000+i*4:v for i,v in enumerate(I.REQUIRED.values())},va_to_off=lambda va:va)
    r=I.inspect(x,"demos/game.xbe","xbetune.ini")
    assert r["existing_imports_eligible"] and not r["injected"]
    assert r["descriptor"]["relative_ini"]==r"..\xbetune.ini"
    x.kernel_imports[0x3000]=202
    assert not I.inspect(x,"demos/game.xbe","xbetune.ini")["existing_imports_eligible"]

@pytest.fixture(scope="module")
def library(tmp_path_factory):
    if not sys.platform.startswith("linux") or not shutil.which("gcc"):pytest.skip("Linux C compiler required")
    root=Path(__file__).resolve().parents[1]
    so=tmp_path_factory.mktemp("runtime-io")/"reader.so"
    subprocess.run(["gcc","-shared","-fPIC","-O2","-Wall","-Wextra","-Werror",str(root/"runtime/ini_reader.c"),"-o",str(so)],check=True)
    return ctypes.CDLL(str(so))

def test_native_adapter_read_only_and_fallback(library):
    U=ctypes.c_uint; V=ctypes.c_void_p
    class String(ctypes.Structure):
        _fields_=[("len",ctypes.c_ushort),("capacity",ctypes.c_ushort),("buffer",ctypes.c_char_p)]
    class Obj(ctypes.Structure):
        _fields_=[("root",V),("name",ctypes.POINTER(String)),("attributes",U)]
    class Io(ctypes.Structure):
        _fields_=[("status",U),("information",ctypes.c_ulong)]
    class Pos(ctypes.Structure):
        _fields_=[("lo",U),("hi",U)]
    Open=ctypes.CFUNCTYPE(U,ctypes.POINTER(V),U,ctypes.POINTER(Obj),ctypes.POINTER(Io),U,U)
    Read=ctypes.CFUNCTYPE(U,V,V,V,V,ctypes.POINTER(Io),V,U,ctypes.POINTER(Pos))
    Close=ctypes.CFUNCTYPE(U,V)
    Irql=ctypes.CFUNCTYPE(ctypes.c_ubyte)
    class K(ctypes.Structure):
        _fields_=[("image",ctypes.POINTER(String)),("open",Open),("read",Read),("close",Close),("irql",Irql)]
    d=R.descriptor("demos/game.xbe","a"*64,"diagnostic-config","xbetune.ini")
    blob=R.encode(d)
    image=b"\\Device\\CdRom0\\demos\\game.xbe"
    string=String(len(image),len(image)+1,image)
    state={"raw":("["+d["section"]+"]\nenabled=1\n").encode(),"events":[],"irql":0,"open_status":0,"close_status":0}
    @Open
    def op(handle,access,obj,io,share,options):
        state["events"].append(("open",obj.contents.name.contents.buffer,access,share,options))
        if state["open_status"]:return state["open_status"]
        handle[0]=99
        return 0
    @Read
    def rd(handle,event,apc,ctx,io,buf,n,pos):
        state["events"].append(("read",pos.contents.lo))
        part=state["raw"][pos.contents.lo:pos.contents.lo+min(n,17)]
        if not part:return 0xc0000011
        ctypes.memmove(buf,part,len(part));io.contents.status=0;io.contents.information=len(part)
        return 0
    @Close
    def cl(handle):
        state["events"].append(("close",handle));return state["close_status"]
    @Irql
    def irql():return state["irql"]
    k=K(ctypes.pointer(string),op,rd,cl,irql)
    f=library.xbt_load_enabled
    f.argtypes=[ctypes.POINTER(K),ctypes.c_char_p,U,V,U,V,U,ctypes.POINTER(U)]
    f.restype=ctypes.c_int
    path=ctypes.create_string_buffer(2049);scratch=ctypes.create_string_buffer(4096)
    def run():
        state["events"].clear()
        value=U(77)
        return f(ctypes.byref(k),blob,len(blob),path,len(path),scratch,len(scratch),ctypes.byref(value)),value.value
    assert run()==(1,1)
    assert state["events"][0]==("open",b"\\Device\\CdRom0\\xbetune.ini",0x100001,1,0x60)
    assert state["events"][-1]==("close",99)
    state["raw"]=b"[runtime:wrong]\nenabled=1\n"
    assert run()==(0,77) and state["events"][-1][0]=="close"
    state["raw"]=b"x"*4096
    assert run()==(0,77) and state["events"][-1][0]=="close"
    state["irql"]=2
    assert run()==(0,77) and state["events"]==[]
    state["irql"]=0;state["open_status"]=0xc0000034
    assert run()==(0,77) and len(state["events"])==1
    state["open_status"]=0;state["raw"]=("["+d["section"]+"]\nenabled=1\n").encode();state["close_status"]=1
    assert run()==(0,77)
    class HW(ctypes.Structure):
        _fields_=[(name,U) for name in ("cpu_hz","ram_mb","gpu_hz","timing_mode")]
    load=library.xbt_load_hardware
    load.argtypes=[ctypes.POINTER(K),ctypes.c_char_p,U,V,U,V,U,ctypes.POINTER(HW)]
    load.restype=ctypes.c_int
    state["close_status"]=0
    state["raw"]=("["+d["section"]+"]\ncpu_hz=1400000000\nram_mb=128\ngpu_hz=0\ntiming_mode=1\n").encode()
    out=HW(733333333,64,0,0)
    assert load(ctypes.byref(k),blob,len(blob),path,len(path),scratch,len(scratch),ctypes.byref(out))==1
    assert (out.cpu_hz,out.ram_mb,out.gpu_hz,out.timing_mode)==(1400000000,128,233000000,1)
    state["close_status"]=1
    out=HW(1400000000,128,250000000,1)
    assert load(ctypes.byref(k),blob,len(blob),path,len(path),scratch,len(scratch),ctypes.byref(out))==0
    assert (out.cpu_hz,out.ram_mb,out.gpu_hz,out.timing_mode)==(733333333,64,233000000,0)
    state["close_status"]=0
    for bad in (b"",b"[runtime:wrong]\ncpu_hz=1400000000\n",b"x"*4096):
        state["raw"]=bad
        out=HW(1400000000,128,250000000,1)
        assert load(ctypes.byref(k),blob,len(blob),path,len(path),scratch,len(scratch),ctypes.byref(out))==0
        assert (out.cpu_hz,out.ram_mb,out.gpu_hz,out.timing_mode)==(733333333,64,233000000,0)
    state["open_status"]=0xc0000034
    out=HW(1400000000,128,250000000,1)
    assert load(ctypes.byref(k),blob,len(blob),path,len(path),scratch,len(scratch),ctypes.byref(out))==0
    assert (out.cpu_hz,out.ram_mb,out.gpu_hz,out.timing_mode)==(733333333,64,233000000,0)

    # Exercise streaming with short reads, CRLF split across chunks, late
    # duplicate keys, full file fingerprint and strict EOF/size bounds.
    import zlib
    Query=ctypes.CFUNCTYPE(U,V)
    @Query
    def query(buf):
        stats=(U*9).from_address(buf)
        stats[1]=16384;stats[2]=4096
        return 0
    class KM(ctypes.Structure):
        _fields_=[("core",K),("query",Query)]
    km=KM(k,query)
    stream=library.xbt_load_standard_debug_stream
    stream.argtypes=[ctypes.POINTER(KM),ctypes.c_char_p,U,V,U,V,U,ctypes.POINTER(U)]
    stream.restype=ctypes.c_int
    stream_scratch=ctypes.create_string_buffer(R.STANDARD_STREAM_SCRATCH)
    profile=("["+d["section"]+"]\r\ncpu_hz=1400000000\r\nram_mb=128\r\ngpu_hz=0\r\ntiming_mode=1").encode()
    state["open_status"]=0
    def streaming(raw,expected,read_ok=True):
        state["raw"]=raw;state["events"].clear()
        words=(U*11)()
        assert stream(ctypes.byref(km),blob,len(blob),path,len(path),stream_scratch,len(stream_scratch),words)==expected
        assert words[10]==0x32444258
        assert words[2:5]==[1,16384,4096]
        assert words[5:9]==([1400000000,128,233000000,1] if expected else [733333333,64,233000000,0])
        assert words[0]==(len(raw) if read_ok else 0)
        assert words[9]==((zlib.crc32(raw)&0xffffffff) if read_ok else 0)
        assert state["events"][-1][0]=="close"
    large=b"; comment\r\n"*3000+profile
    streaming(large,1)
    streaming(large+b"\r\nram_mb=64\n",0)
    streaming(large+b"\r",0)
    streaming(large+b"\n"+b";"+b"x"*4096+b"\n",0)
    streaming(large+b"\n["+d["section"].encode()+b"]\n",0)
    streaming(large+b"\n\x00",0)
    full=profile+b"\n"
    full+=b";"+b"x"*(R.MAX_INI_BYTES-len(full)-1) # malformed long line, full bounded read
    streaming(full,0)
    streaming(full+b"x",0,False)
    state["close_status"]=1
    streaming(large,0,False)


def test_atomic_hardware_profile_parser(library):
    U=ctypes.c_uint
    class HW(ctypes.Structure):
        _fields_=[(k,U) for k in ("cpu_hz","ram_mb","gpu_hz","timing_mode")]
    f=library.xbt_parse_hardware
    f.argtypes=[ctypes.c_char_p,U,ctypes.c_char_p,ctypes.POINTER(HW)]
    f.restype=ctypes.c_int
    section=b"runtime:hardware"
    valid=b"[runtime:hardware]\ncpu_hz=1400000000\nram_mb=128\ngpu_hz=0\ntiming_mode=1\n"
    def check(raw,expected,values):
        out=HW(733333333,64,0,0)
        assert f(raw,len(raw),section,ctypes.byref(out))==expected
        assert (out.cpu_hz,out.ram_mb,out.gpu_hz,out.timing_mode)==values
    check(valid,1,(1400000000,128,0,1))
    check(valid.replace(b"timing_mode=1",b"timing_mode=2"),1,(1400000000,128,0,2))
    for raw in (valid.replace(b"ram_mb=128",b"ram_mb=96"),valid.replace(b"1400000000",b"0"),
                valid.replace(b"gpu_hz=0\n",b""),valid+b"cpu_hz=733333333\n",
                valid.replace(b"runtime:hardware",b"runtime:wrong")):
        check(raw,0,(733333333,64,0,0))


def test_memory_budget_never_trusts_upgrade_declaration(library):
    U=ctypes.c_uint
    class Stats(ctypes.Structure):
        _fields_=[(k,U) for k in ("length","total","available","committed","reserved","cache","pool","stack","image")]
    class Budget(ctypes.Structure):
        _fields_=[(k,U) for k in ("total","available","budget")]
    Query=ctypes.CFUNCTYPE(U,ctypes.POINTER(Stats))
    Irql=ctypes.CFUNCTYPE(ctypes.c_ubyte)
    state={"total":16384,"available":9000,"status":0,"irql":0}
    @Query
    def query(s):
        assert s.contents.length==36
        s.contents.total=state["total"];s.contents.available=state["available"];return state["status"]
    @Irql
    def irql():return state["irql"]
    f=library.xbt_memory_budget;f.argtypes=[Query,Irql,U,U,ctypes.POINTER(Budget)];f.restype=ctypes.c_int
    def run(mb,reserve):
        out=Budget(1,2,3);ok=f(query,irql,mb,reserve,ctypes.byref(out));return ok,(out.total,out.available,out.budget)
    assert run(128,1000)==(1,(16384,9000,8000))
    state.update(total=32768,available=24000)
    assert run(64,1000)==(1,(32768,24000,15384))
    assert run(128,1000)==(1,(32768,24000,23000))
    assert run(128,30000)==(1,(32768,24000,0))
    assert run(96,0)==(0,(0,0,0))
    state["irql"]=2;assert run(128,0)==(0,(0,0,0))
    state["irql"]=0;state["available"]=40000;assert run(128,0)==(0,(0,0,0))
