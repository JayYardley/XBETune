import struct
import pytest
from xbetune import adaptive_graphics as ag
from xbetune.xbe import Xbe
from xbetune.patch import PatchSession, PatchError
from tests.synth import build, TEXT, DATA
from types import SimpleNamespace

def test_budget_modes_and_headroom():
    rows=ag.fallback_matrix(64, 0, 32, [(1280,720),(640,480)], msaa=4)
    assert rows[0]["width"]==1280 and rows[0]["total_buffers"]==3
    assert all(r["width"]!=1920 for r in rows)
    assert rows[0]["video_mib"]>rows[-1]["video_mib"]
    assert any(r["fits"] for r in rows)

def test_timing_wrap():
    assert ag.timing_sample(0xffffffff, 59, 1)["calls_per_second"]==60
    assert ag.timing_sample(0, 1, 1, 1466000000)["clock_ratio"]==2
    with pytest.raises(ValueError): ag.timing_sample(0, 1, 0)

def test_counter_roundtrip():
    x=Xbe(build())
    call=TEXT+0xf00
    cave=TEXT+0xf20
    count=DATA+0xf00
    target=TEXT+0x100
    off=x.va_to_off(call)
    x.data[off:off+5]=b"\xe8"+struct.pack("<i",target-call-5)
    co=x.va_to_off(cave)
    x.data[co:co+14]=bytes(14)
    d=x.va_to_off(count); x.data[d:d+4]=bytes(4)
    original=bytes(x.data)
    result=SimpleNamespace(funcs={}, xrefs={}, disasm_function=lambda va:[(call,5,"call","")])
    recipes=ag.counter_recipes(x,result,call,cave,count)
    p=PatchSession(x); p.apply(recipes)
    assert x.read_va(call,5)==b"\xe8"+struct.pack("<i",cave-call-5)
    assert x.read_va(cave,9)==b"\x9c\xf0\xff\x05"+struct.pack("<I",count)+b"\x9d"
    assert cave+14+struct.unpack("<i",x.read_va(cave+10,4))[0]==target
    p.rollback_all(); assert bytes(x.data)==original
    with pytest.raises(PatchError): ag.counter_recipes(x,result,call,cave,count+1)
    result.xrefs={cave:[call]}
    with pytest.raises(PatchError): ag.counter_recipes(x,result,call,cave,count)


def test_memory_watermarks():
    assert ag.memory_watermarks([{"system_free_mib":"4","graphics_free_mib":"2"},
                                 {"system_free_mib":"3","graphics_free_mib":""}]) == {"system_free_mib":3,"graphics_free_mib":2}
    with pytest.raises(ValueError): ag.memory_watermarks([{"system_free_mib":"nan"}])

def test_revision_matching():
    result=SimpleNamespace(funcs={1:SimpleNamespace(va=1,name="test",fp=SimpleNamespace(exact="x")),
                                  2:SimpleNamespace(va=2,name=None,fp=SimpleNamespace(exact="x"))},
                           xbe=Xbe(build()))
    manifest=ag.fingerprint_manifest(result)
    assert ag.compare_manifest(manifest,result)[0]==(1,"test",[1,2])
