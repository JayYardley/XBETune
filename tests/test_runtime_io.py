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
