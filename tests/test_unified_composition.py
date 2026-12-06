"""Exercise the real shared tail chain against a synthetic XBE, not a game boot."""
import struct
from types import SimpleNamespace
from xbetune import unified_diagnostics as U, xploder_adapter as X, overlay_hooks
from xbetune.xbe import Xbe
from xbetune.patch import Recipe
from xbetune.runtime_graphics import checked_session
from tests.test_xploder_adapter import fixture,fake

def test_unified_overlay_presentation_chain(tmp_path,monkeypatch):
    raw=fixture()
    call,target,av=0x11000,0x11020,0x11040
    raw[0x1000:0x1005]=b"\xe8"+struct.pack("<i",target-call-5)
    raw[0x1020]=0xc3
    for i,o in enumerate((125,181,103,3,0)):
        struct.pack_into("<I",raw,0x2000+i*4,0x80000000|o if o else 0)
    raw[0x1040:0x1046]=b"\xff\x15"+struct.pack("<I",0x1200c)
    p=tmp_path/"original.xbe";p.write_bytes(raw)
    helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    expanded,_,_=X.shared_workspace(p,[("code","code",24576),("data","data",4096)],helper,runner=fake,capacity=65536)
    x=Xbe(expanded);code,data=x.sections[-2:]
    old=x.read_va(call,5);avold=x.read_va(av,6)
    res=SimpleNamespace(xbe=x,funcs={},symbols={},xrefs={},branch_destinations=set())
    monkeypatch.setattr(overlay_hooks,"presentation_group",lambda *a,**k:[(call,old,target)])
    monkeypatch.setattr(U.B,"av_sites",lambda *a:[(av,avold,0x1200c)])
    monkeypatch.setattr(U.M,"specs",lambda *a:[])
    monkeypatch.setattr(U.A,"candidates",lambda *a:[])
    monkeypatch.setattr(U.R,"arena_specs",lambda *a:[])
    monkeypatch.setattr(U.R,"surface_sites",lambda *a:[])
    monkeypatch.setattr(U.I,"sites",lambda *a:[])
    # Stub only the C body compiler; the actual x86 wrappers and linking run.
    monkeypatch.setattr(U.L,"compile_payload",lambda va,**kw:(b"\xc3",va))
    overlay=code.vaddr
    base=checked_session(x,[Recipe("overlay","synthetic overlay",overlay,b"\x00",b"\xc3",category="diagnostics"),Recipe("hook","overlay call",call,old,b"\xe8"+struct.pack("<i",overlay-call-5),category="diagnostics")]).xbe
    session,_,hooks,parts,_=U.build(x,res,start=(overlay+4096,data.vaddr+4096),protected=base,overlay_entry=overlay,overlay_calls=[call])
    assert [v["kind"] for v in parts]==["memory_timing_observation","scanout_observation"]
    metrics,scan=parts
    assert len([v for v,b in hooks if v==call])==1
    def dest(va,raw):return va+5+struct.unpack_from("<i",raw,1)[0]
    assert dest(call,session.xbe.read_va(call,5))==scan["code_va"]+U.S.WRAP
    def tail(part):
        body=session.xbe.read_va(part["code_va"],part["code_bytes"])
        i=body.rfind(b"\x61\x9d\xe9")+2
        assert i>=2
        return dest(part["code_va"]+i,body[i:i+5])
    assert tail(scan)==metrics["code_va"]
    assert tail(metrics)==overlay
    assert session.xbe.read_va(overlay,1)==b"\xc3"
    assert p.read_bytes()==raw
