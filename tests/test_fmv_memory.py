import struct
from types import SimpleNamespace as NS
from xbetune import fmv_memory as F
def test_coarse_zero_is_critical_but_not_exact():
    r=F.coarse_headroom(0,2)
    assert r["status"]=="critical_fmv_headroom" and not r["qualified"]
    assert r["display_difference_mib"]==2

def test_unrecognized_decoder_is_inventory_only():
    sec=NS(name="XMV",vaddr=0x20000,vsize=128,raw_size=128,flags=6,executable=True)
    x=NS(sections=[sec],read_va=lambda a,n:bytes(n))
    r=F.summary(x,None)
    assert len(r["decoder_sections"])==1 and not r["allocation_leads"] and not r["patch_eligible"]

def test_first_request_pair_not_physical_bytes():
    sites=[{"kind":"allocation","argument":0,"return_type":"pointer","label":"stream"}]
    entry={"site":0,"phase":"entry","sequence":0,"entered":1,"stack_words":[1048576,0x648c4000]}
    returned={**entry,"phase":"return","sequence":1,"eax":0x20000}
    out=F.trace_requests({"events":[entry,returned]},sites)
    assert out["observations"][0]["requested_bytes"]==1048576
    assert out["observations"][0]["returned_nonnull"]
    assert not out["physical_bytes_verified"] and not out["lifetime_complete"]
    assert not F.trace_requests({"events":[returned]},sites)["observations"]
    assert not F.trace_requests({"events":[entry,{**returned,"entered":2}]},sites)["observations"]

def test_relocated_paired_xmv_streaming_inventory():
    # Synthetic instruction windows, never a commercial XBE fixture.
    base,alloc,release=0x20000,0x30000,0x31000
    blob=bytearray(0x1000)
    def write(at,raw):blob[at-base:at-base+len(raw)]=raw
    flags=bytes.fromhex("00408c64")
    def call(at,target):return b"\xe8"+struct.pack("<i",target-at-5)
    a=base+0x100
    prefix=bytes.fromhex("8b45f8c1e01f0d")+flags+bytes.fromhex("508d043f50")
    ac=a+len(prefix)
    write(a,prefix+call(ac,alloc)+bytes.fromhex("8bf03bf3747c"))
    write(a+64,F.LAYOUT)
    r=base+0x300
    prefix=bytes.fromhex("8b46103bc3bf")+flags+bytes.fromhex("740f8b4e14c1e11f0bcf5150")
    rc=r+len(prefix);write(r,prefix+call(rc,release))
    h=base+0x500
    prefix=b"\x68"+flags+bytes.fromhex("bf0010000057")
    hc=h+len(prefix);write(h,prefix+call(hc,alloc)+bytes.fromhex("8bf03bf3"))
    w=base+0x700
    prefix=bytes.fromhex("8d3440c1e60868")+flags+bytes.fromhex("8d040e50894df8")
    wc=w+len(prefix);write(w,prefix+call(wc,alloc)+bytes.fromhex("85c0"))
    aa=bytearray(160)
    aa[:10]=bytes.fromhex("558bec568b750c85f679")
    aa[100:111]=bytes.fromhex("ff7508c1ee1883e64056e8")
    aa[-7:]=bytes.fromhex("8bc25e5dc20800")
    bb=bytearray(26);bb[:12]=bytes.fromhex("f644240b80ff7424047407e8");bb[23:]=bytes.fromhex("c20800")
    ranges={base:blob,alloc:aa,release:bb}
    def read(va,n):
        for start,raw in ranges.items():
            if start<=va and va+n<=start+len(raw):return bytes(raw[va-start:va-start+n])
        return None
    sec=NS(name="XMV",vaddr=base,vsize=len(blob),raw_size=len(blob),flags=6,executable=True)
    x=NS(sections=[sec],read_va=read,section_of_va=lambda va:sec)
    res=NS(disasm_function=lambda va:[(va,5,"call","")] if va in (ac,rc,hc,wc) else [])
    out=F.summary(x,res)
    assert {v["allocation_call_va"] for v in out["allocation_leads"]}=={ac,hc,wc}
    assert all(not v["patch_eligible"] for v in out["allocation_leads"])
    write(a+64,b"\x90"*len(F.LAYOUT))
    assert not F.summary(x,res)["allocation_leads"]

def test_first_release_matches_pointer_and_flags_not_a_live_ledger():
    sites=[{"kind":"allocation","argument":0,"flags_argument":1,"return_type":"pointer"},
           {"kind":"release","argument":0,"flags_argument":1}]
    events=[dict(site=0,phase="entry",sequence=0,entered=1,stack_words=[65536,12]),
            dict(site=0,phase="return",sequence=1,entered=1,stack_words=[65536,12],eax=0x40000),
            dict(site=1,phase="entry",sequence=2,entered=1,stack_words=[0x40000,12]),
            dict(site=1,phase="return",sequence=3,entered=1,stack_words=[0x40000,12])]
    out=F.trace_requests({"events":events},sites)
    assert out["matched_first_release_count"]==1
    assert out["observations"][-1]["matched_requested_bytes"]==65536
    assert not out["physical_bytes_verified"]
    for e in events[2:]:e["stack_words"]=[0x40000,13]
    assert F.trace_requests({"events":events},sites)["matched_first_release_count"]==0

def test_first_request_totals_are_not_live_bytes():
    sites=[{"kind":"allocation","argument":0,"flags_argument":1,"return_type":"pointer"},
           {"kind":"release","argument":0,"flags_argument":1},
           {"kind":"allocation","argument":0,"flags_argument":1,"return_type":"pointer"}]
    rows=[]
    for i,args,ptr in [(0,[4096,12],0x10000),(1,[0x10000,12],0),(2,[65536,12],0x10000)]:
        row=dict(site=i,phase="entry",sequence=len(rows),entered=1,stack_words=args)
        rows.extend((row,{**row,"phase":"return","sequence":len(rows)+1,"eax":ptr}))
    out=F.trace_requests({"events":rows},sites)
    assert out["first_requested_bytes_sum"]==69632
    assert out["first_nonnull_requested_bytes_sum"]==69632
    assert out["first_matched_release_requested_bytes_sum"]==4096
    assert not out["lifetime_complete"] and not out["physical_bytes_verified"]
