import struct
from types import SimpleNamespace as NS
from xbetune import frame_lifecycle_probe as P,reports as R,diagnostic_retest as D,failure_diagnosis as F,graphics_retest as G

ROWS=[[0x10000,0x11000,"D3DDevice_SetRenderTarget"],[0x10005,0x11100,"D3DDevice_Swap"]]

def sample():
    return P.summarize(struct.pack("<12I",0,0,3,2,1,1,0,1,0,0,2,1),ROWS)

def test_frame_report_counters_and_scope():
    v=sample()
    assert P.clean(v)==v
    assert P.clean({**v,"completed_frames_verified":True}) is None
    assert P.clean({**v,"entries":4}) is None
    assert P.clean({**v,"fault_flags":1}) is None
    report={"source_sha256":"a"*64,"patched_sha256":"b"*64}
    s={**v,"schema":"xbetune-stage-sample-v1","source_sha256":"a"*64,"patched_sha256":"b"*64,"raw_pointer":0x12345}
    assert R.add_probe_sample(report,s)
    assert report["stage_probe"]==v
    assert not R.add_probe_sample(report,{**s,"source_sha256":"c"*64})
    assert F.classify({**report,"baseline":"yes","outcome":"black_screen"})["code"]=="selected_present_entry"

def test_failed_parent_capture_identity_not_original():
    t=D.Retest.__new__(D.Retest)
    t.parent=NS(sha256=lambda:"c"*64);t.mode="frame_lifecycle"
    r={"source_sha256":"a"*64,"patched_sha256":"b"*64}
    s={**sample(),"schema":"xbetune-stage-sample-v1","source_sha256":"c"*64,"patched_sha256":"b"*64}
    assert t.add_sample(r,s) and r["source_sha256"]=="a"*64
    assert not t.add_sample(r,{**s,"source_sha256":"a"*64})

def test_observer_storage_never_overlaps_parent():
    sec=NS(flags=2,vaddr=0x10000,vsize=0x1000,raw_size=0x1000)
    x=NS(section_of_va=lambda _:sec,read_va=lambda va,n:bytes(n))
    assert G.unchanged(x,x,[(0x10030,b"X")],[(0x10000,16)])
    assert not G.unchanged(x,x,[(0x10030,b"X")],[(0x10020,32)])
    assert not G.unchanged(x,x,[],[(0x10ff0,32)])
    y=NS(section_of_va=lambda _:sec,read_va=lambda va,n:None)
    assert not G.unchanged(x,y,[],[(0x10000,16)])
