from types import SimpleNamespace as NS
import struct
from xbetune.xbe import Xbe
from xbetune.engine_discovery import scan,PlacementIndex,suggest_placement
from tests.synth import build,TEXT,DATA

def fixture():
    x=Xbe(build())
    call=TEXT+0xe10;target=TEXT+0x100;start=TEXT+0xe40;data=DATA+0xe00;heap=DATA+0xf00
    off=x.va_to_off(call);x.data[off:off+5]=b"\xe8"+struct.pack("<i",target-call-5)
    for va,n in ((start,200),(data,100),(heap,4)):
        off=x.va_to_off(va);x.data[off:off+n]=bytes(n)
    f=NS(va=target,size=16,name=None,calls=[],kernel_calls=[])
    caller=NS(va=call,size=5,name=None,calls=[(call,target)],kernel_calls=[])
    h=NS(va=TEXT+0x200,size=16,name=None,calls=[],kernel_calls=[])
    def dis(va):
        if va==target:return [(target,2,"rdtsc",""),(target+2,2,"sub","eax, ecx"),(target+4,1,"ret","")]
        if va==call:return [(call,5,"call",hex(target))]
        return [(va,6,"add",f"dword ptr [{heap:#x}], eax"),(va+6,6,"sub",f"dword ptr [{heap:#x}], ecx")]
    caves=[NS(va=start,size=200,exec_flag=True,writable=False,fill=0),NS(va=data,size=100,exec_flag=False,writable=True,fill=0)]
    return NS(xbe=x,funcs={v.va:v for v in (f,caller,h)},findings=[],caves=caves,xrefs={start+8:[call]},disasm_function=dis),call,start,data,heap

def test_structural_timing_and_heap_leads():
    a,call,start,data,heap=fixture()
    leads,stats=scan(a)
    assert any(l.kind=="clock correction" and l.address==call for l in leads)
    assert any(l.kind=="heap counter" and l.address==heap for l in leads)
    assert stats["functions"]==3 and not stats["truncated"]
    assert scan(a,max_functions=1)[1]["truncated"]

def test_full_span_placement_avoids_xrefs():
    a,call,start,data,heap=fixture()
    idx=PlacementIndex(a)
    assert idx.find(40,executable=True)[0]>start+8
    cave,storage,n,d=suggest_placement(a,"clock correction",call)
    assert cave>start+8 and storage is None and n>0 and d==0
    cave,storage,n,d=suggest_placement(a,"heap telemetry",call,[heap])
    assert cave>start+8 and storage==data and d==8


def test_branch_destination_excluded_and_decode_reused():
    a,call,start,data,heap=fixture()
    a.branch_destinations={start+40}
    assert PlacementIndex(a).find(48,executable=True)[0]>start+40
    # Multiple call leads to the same timing target must share one ABI decode.
    a.funcs[call].calls*=20
    _,stats=scan(a)
    assert stats["decode_calls"]<=3
    assert stats["cache_hits"]>=1

def test_large_function_skipped_not_terminating_scan():
    a,call,start,data,heap=fixture()
    a.funcs[TEXT+0x100].size=2*1024*1024
    leads,stats=scan(a)
    assert stats["skipped_large_functions"]==1
    assert any(l.kind=="heap counter" for l in leads)
