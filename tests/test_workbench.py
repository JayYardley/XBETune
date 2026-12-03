import struct,zlib
from types import SimpleNamespace as NS
import pytest
from xbetune import workbench as w
from xbetune.xbe import Xbe
from xbetune.patch import Recipe,PatchSession
from tests.synth import build,RDATA

def decode_bps(data,source):
    pos=4
    def number():
        nonlocal pos
        result=0;shift=1
        while True:
            v=data[pos];pos+=1;result+=(v&127)*shift
            if v&128:return result
            shift<<=7;result+=shift
    assert number()==len(source);size=number();meta=number();pos+=meta
    out=bytearray()
    while len(out)<size:
        cmd=number();n=(cmd>>2)+1
        if cmd&3==0:out.extend(source[len(out):len(out)+n])
        else:
            assert cmd&3==1;out.extend(data[pos:pos+n]);pos+=n
    assert zlib.crc32(data[:-4])&0xffffffff==struct.unpack_from("<I",data,len(data)-4)[0]
    return bytes(out)

def test_portable_formats_roundtrip(tmp_path):
    s=bytes(build());t=bytearray(s);t[0x3000:0x3008]=b"abcdefgh"
    assert decode_bps(w.bps_bytes(s,t),s)==t
    ips=w.ips_bytes(s,t);assert ips[:5]==b"PATCH" and ips[-3:]==b"EOF"
    n=int.from_bytes(ips[8:10],"big");assert ips[10:10+n]==b"abcdefgh"
    a=tmp_path/"a.xbe";b=tmp_path/"b.xbe";out=tmp_path/"patch.bps";a.write_bytes(s);b.write_bytes(t)
    assert w.export_patch(a,b,out,"BPS")["format"]=="BPS"
    with pytest.raises(FileExistsError):w.export_patch(a,b,out,"BPS")
    assert decode_bps(out.read_bytes(),s)==t

def test_engine_and_profile_and_pipeline():
    x=Xbe(build());x.data[0x3000:0x3010]=b"RenderWare"+bytes(6)
    r=NS(xbe=x,findings=[NS(id="a",va=1,func_va=2,title="Viewport",category="viewport_setup",confidence="probable")])
    assert any(v["engine"]=="RenderWare" for v in w.engine_leads(r))
    assert len(w.pipeline(r)["Viewport and screen space"])==1
    assert w.HardwareProfile(ram_mb=256).estimate(1280,720)["systems"][256]["free_for_assets_MB"]>0
    assert w.outcome_summary({"launch_succeeded":True})=="unverified telemetry"

def test_dependency_cycles_and_duplicates():
    x=Xbe(build());a=Recipe("a","A",RDATA+0x200,x.read_va(RDATA+0x200,4),b"aaaa",depends_on=["b"])
    b=Recipe("b","B",RDATA+0x204,x.read_va(RDATA+0x204,4),b"bbbb",depends_on=["a"])
    assert any("cyclic" in x for x in PatchSession(x).plan([a,b]))
    assert any("duplicate" in x for x in PatchSession(x).plan([a,a]))


def test_atomic_group_is_not_a_dependency_cycle():
    x=Xbe(build());a=Recipe("a","Width",RDATA+0x200,x.read_va(RDATA+0x200,4),b"aaaa",group="display-mode",depends_on=["b"])
    b=Recipe("b","Height",RDATA+0x204,x.read_va(RDATA+0x204,4),b"bbbb",group="display-mode",depends_on=["a"])
    session=PatchSession(x)
    assert session.plan([a,b])==[]
    assert any("requires" in s for s in session.plan([a]))
    session.apply([a,b])
    session.rollback_all()
    assert x.read_va(a.va,4)==a.expected
