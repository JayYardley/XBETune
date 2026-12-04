import struct
from types import SimpleNamespace
import pytest
from xbetune import cpu_compat as C

@pytest.mark.parametrize("text,value",[("733 MHz",733),("1.4 GHz",1400),("1,4 GHz",1400),("925",925),("1.025GHz",1025),("I don't know",None)])
def test_frequency_input(text,value):
    assert C.parse_mhz(text)==value

@pytest.mark.parametrize("text",["","abc","3 GHz","0","925.5 MHz","-733","1.4","nan","1400000000"])
def test_invalid_input(text):
    with pytest.raises(ValueError):C.parse_mhz(text)

def test_cpu_compatibility_not_hardware_overclock():
    p=C.plan({"cpu_mhz":1400,"environment":"original_xbox"})
    assert p["timing_correction_recommended"] and p["target_timing_hz"]==1400000000
    assert not p["hardware_clock_change_requested"] and not p["fps_unlock_requested"] and not p["timing_patch_applied"]
    assert C.plan({"cpu_mhz":733})["target_timing_hz"]==733333333
    assert C.plan({"cpu_mhz":700})["timing_correction_recommended"]
    assert C.plan({"cpu_mhz":None})["target_timing_hz"] is None

def test_multiple_representations_are_only_leads():
    data=struct.pack("<I",733333333)+b"\xff"+struct.pack("<I",733333)+b"\xff"+struct.pack("<d",733333333/1000000)
    sec=SimpleNamespace(vsize=len(data),raw_size=len(data),vaddr=0x11000,name=".rdata",executable=False)
    x=SimpleNamespace(sections=[sec],section_bytes=lambda _:data)
    p=C.inspect(x,{"cpu_mhz":1400})
    assert len(p["leads"])==3 and all(not v["semantic_use_verified"] for v in p["leads"])
    assert not p["timing_patch_applied"] and p["bytes_scanned"]==len(data)
    assert C.inspect(x,{"cpu_mhz":733})["leads"]==[]

def test_custom_cpu_control_restores_nonpreset(qt_app=None):
    from PySide6 import QtWidgets as W
    from xbetune.report_ui import CpuFrequency
    app=W.QApplication.instance() or W.QApplication([])
    w=CpuFrequency();w.restore(925);assert w.currentData()==925
    w.setEditText("1.4 GHz");assert w.currentData()==1400
    w.setEditText("nonsense")
    with pytest.raises(ValueError):w.currentData()
    w.restore(None);assert w.currentData() is None


def test_frequency_helper_requires_exact_leaf_and_decoded_caller():
    from tests.synth import build
    from xbetune.xbe import Xbe
    from xbetune.disasm import disasm
    raw=bytearray(build())
    va=0x11100;site=0x11000
    body=bytes.fromhex("8b44240483600400c700")+struct.pack("<I",C.STOCK_HZ)+bytes.fromhex("33c040c20400")
    raw[0x1100:0x1100+len(body)]=body
    raw[0x1000:0x1005]=b"\xe8"+struct.pack("<i",va-site-5)
    x=Xbe(raw)
    a=SimpleNamespace(funcs={va:SimpleNamespace(size=len(body)),site:SimpleNamespace(calls=[(site,va)])},
                      callers={va:{site}},disasm_function=lambda p:disasm(x.read_va(p,len(body) if p==va else 5),p))
    r=C.frequency_helpers(x,a)
    assert len(r["helpers"])==1
    h=r["helpers"][0]
    assert h["returned_hz"]==C.STOCK_HZ and h["decoded_direct_callers"]==[site]
    assert not h["runtime_patch_eligible"]
    a.callers={}
    assert C.frequency_helpers(x,a)["helpers"]==[]
