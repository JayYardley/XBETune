import struct
from types import SimpleNamespace as NS
from dataclasses import replace
import pytest
from xbetune import tagged_pool as T,tagged_pool_recovery as P

def test_tracker_retains_peak_and_rejects_reset():
    tr=T.Tracker()
    def row(peak,free):
        return {"head_va":0x20000,"root_pool":{"configured_extent_bytes":32*P.MIB,"peak_accounted_bytes":peak,"internal_free_bytes":free}}
    for t,peak,free in ((0,10,20),(30,12,18),(60,12,22)):
        tr.observe(t,[row(peak*P.MIB,free*P.MIB)])
    r=tr.results(62)[0]
    assert r["root_sample_count"]==3 and r["root_sample_span_seconds"]==60
    assert r["root_min_free_bytes"]==18*P.MIB and r["root_sample_age_seconds"]==2
    tr.observe(63,[row(8*P.MIB,22*P.MIB)])
    assert tr.results(63)[0]["root_sample_invalid"]

def test_pool_trial_uses_measured_slack_and_preserves_other_mode(monkeypatch):
    cap=30*P.MIB;g=0x30000;site=0x10000;h=0x31000
    d={"head_va":h,"capacity_global_va":g,"capacity_bytes":cap,"writer_va":site}
    original=b"\xc7\x05"+P.u(g)+P.u(cap)
    x=NS(read_va=lambda va,n:original,sha256=lambda:"a"*64)
    monkeypatch.setattr(P,"discover",lambda *a:[d])
    root={"configured_extent_bytes":cap,"peak_accounted_bytes":18*P.MIB,
          "current_accounted_bytes":16*P.MIB,"internal_free_bytes":14*P.MIB}
    row={"head_va":h,"root_pool":root,"root_max_peak_bytes":19*P.MIB,"root_min_free_bytes":10*P.MIB,
         "root_sample_count":3,"root_sample_span_seconds":90,"root_sample_age_seconds":0}
    r={"kind":"unified_observation","original_game_sha256":x.sha256(),"environment":"xemu","ram_profile_mib":64,
       "disc_readback_verified":True,"live_hook_and_payload_verified":True,"tagged_pool_observations":[row]}
    s={"hardware":{"ram_mb":64},"native_continuation":{"emulator_trials":[{"verified_observation":True,"result":r}]}}
    out=P.candidates(x,None,s)
    assert out and P.n(out[0].recipes[0].new[-4:])<cap
    assert P.split(x,None,out[0])==out[0]
    with pytest.raises(ValueError):P.split(x,None,replace(out[0],recipes=(replace(out[0].recipes[0],new=original[:6]+P.u(P.MIB)),)))
    row["root_sample_invalid"]=True
    assert not P.candidates(x,None,s)

def test_capacity_reduction_is_bounded():
    assert not P.trial_capacities(30*P.MIB,29*P.MIB,P.MIB)
    caps=P.trial_capacities(30*P.MIB,10*P.MIB,15*P.MIB)
    assert caps and 30*P.MIB-caps[0]<=30*P.MIB//8
    assert 30*P.MIB-P.trial_capacities(30*P.MIB,10*P.MIB,15*P.MIB,True)[0]<=P.MIB


def test_relocated_root_backing_pattern(monkeypatch):
    # Synthetic, relocated address space and instruction fragments, not a
    # proprietary executable fixture. Test the whole discovery relationship.
    cap,cb,head=0x70000,0x70004,0x70008
    init,fac,ctor1,ctor2,callback,forward=0x30000,0x31000,0x32000,0x33000,0x34000,0x35000
    writer1,writer2,cbwriter=0x36000,0x36010,0x36020
    blob=bytearray(0x10000);base=0x30000
    def rel(at,target):return struct.pack("<i",target-at-5)
    def put(at,data):blob[at-base:at-base+len(data)]=data
    start=b"\xa1"+P.u(cap)+b"\x89\x04\x24\xa1"+P.u(cb)+b"\x85\xc0"
    mid=b"\x90"*8+P.ALLOC+b"\x90"*8
    tail=b"\x8b\x5c\x24\x0c\x8b\x4c\x24\x10\x56\x33\xc0"
    fcall=init+len(start+mid+tail)
    put(init,start+mid+tail+b"\xe8"+rel(fcall,fac)+b"\x83\xc4\x04\xbe"+P.u(0x71000)+b"\xa3"+P.u(head))
    fprefix=b"\xf7\xc5\x00\x00\x00\x02\x57\x8b\xc5\x53\x74\x0b\x56"
    put(fac,fprefix+b"\xe8"+rel(fac+13,ctor1)+b"\x83\xc4\x0c\xeb\x0a\x8b\xce\xe8"+rel(fac+25,ctor2)+b"\x83\xc4\x08\x8b\xf0")
    put(callback,b"\x8b\x44\x24\x04\x50\x6a\x00\xe8"+rel(callback+7,forward)+b"\xc3")
    put(forward,bytes.fromhex("8b442404ff742408c1e80383e00850ff35")+P.u(0x72000)+b"\xe8"+rel(forward+21,0x37000)+b"\xc2\x08\x00")
    for at,n in ((writer1,30*P.MIB),(writer2,16*P.MIB)):
        put(at,b"\xc7\x05"+P.u(cap)+P.u(n))
    put(cbwriter,b"\xc7\x05"+P.u(cb)+P.u(callback))
    sec=NS(vaddr=base,vsize=len(blob),raw_size=len(blob),flags=6,executable=True,writable=False)
    data=NS(vaddr=0x70000,vsize=0x10000,flags=3,writable=True)
    def read(va,n):return bytes(blob[va-base:va-base+n])
    x=NS(sections=[sec],read_va=read,section_of_va=lambda va:data if va>=0x70000 else sec)
    call=init+len(start)+8+5
    decoded={init:(5,"mov"),call:(2,"call"),fcall:(5,"call"),callback+7:(5,"call"),forward:(4,"mov"),
             writer1:(10,"mov"),writer2:(10,"mov"),cbwriter:(10,"mov")}
    res=NS(funcs={v:NS(va=v,size=128) for v in (init,fac)},branch_destinations=set(),xrefs={},
           disasm_function=lambda va:[(va,*decoded[va],"")] if va in decoded else [])
    monkeypatch.setattr(T,"discover",lambda *a:[{"head_va":head,"constructors":[ctor1,ctor2]}])
    result=P.discover(x,res)
    assert {d["capacity_bytes"] for d in result}=={30*P.MIB,16*P.MIB}
    assert all(d["factory_va"]==fac and d["forwarder_va"]==forward for d in result)
    put(0x38000,b"\x68"+P.u(cap))
    assert not P.discover(x,res)

def test_measured_ladder_escalates_only_after_working_and_preserves_headroom():
    m=P.MIB;cap=30*m
    initial=P.measured_ladder(cap,10*m,20*m)
    assert cap-min(initial)<=cap//8
    first=cap-min(initial)
    next_sizes=P.measured_ladder(cap,10*m,20*m,working=first)
    assert cap-min(next_sizes)>first
    assert cap-min(next_sizes)<=first+2*m
    second=cap-min(next_sizes)
    final=P.measured_ladder(cap,10*m,20*m,working=second)
    assert cap-min(final)<=cap//4
    assert cap-min(final)>=6*m
    assert P.measured_ladder(cap,10*m,20*m,working=first,physical_single=True)==P.trial_capacities(cap,10*m,20*m,True)
    assert not P.measured_ladder(cap,29*m,m,working=first)
