import struct
import pytest
from xbetune.analysis import Analyzer
from xbetune.xbe import Xbe
from xbetune import heap_inventory as H,reports
from tests.synth import TEXT,RDATA,DATA
from tests.test_allocation_lifetime import fixture as base

def image(alloc=15,free=17,duplicate=False,intervene=b"",second_tag=False,forward=False,release_prefix=b""):
    x,_,_,_=base(alloc,free)
    raw=bytearray(x.data)
    slot=DATA+0xc00
    tag=0x41424344
    pack=lambda n:struct.pack("<I",n)
    args=(b"\x68"+pack(tag) if alloc==15 else b"")+b"\x68"+pack(4096)
    call=b"\xff\x15"+pack(RDATA+8)
    store=(b"\x89\xc1\x89\xca\x89\x15"+pack(slot)) if forward else b"\xa3"+pack(slot)
    release=(b"\x8b\x0d"+pack(slot)+b"\x89\xca"+release_prefix+b"\x52" if forward else b"\xff\x35"+pack(slot))+b"\xff\x15"+pack(RDATA+12)
    code=b"\x55\x8b\xec"+args+call+intervene+store
    if duplicate:code+=args+call+store
    elif second_tag:code+=args+call
    code+=release+b"\x5d\xc3"
    raw[0x1000:0x1100]=code+b"\xcc"*(0x100-len(code))
    x=Xbe(bytes(raw))
    return x,Analyzer(x,symbols=False).run(),slot,tag

def test_exact_anchor_and_tag():
    x,res,slot,tag=image()
    anchors,tags,truncated=H.scan(x,res)
    a=next(a for a in anchors if a.slot==slot)
    assert len(a.allocation_sites)==1 and len(a.release_sites)==1
    assert a.matched_release and not a.ambiguous
    assert any(t.tag==tag and len(t.sites)==1 for t in tags)
    assert not truncated
    summary=H.summarize(anchors,tags,truncated)
    assert reports.clean_heap_inventory(summary)==summary
    report=reports.manifest_report({"source_sha256":x.sha256(),"patched_sha256":"a"*64,"heap_inventory":{**summary,"slot":slot,"tag":tag}},{"outcome":"black_screen","baseline":"yes","environment":"xemu"},{})
    assert report["heap_inventory"]==summary
    assert "slot" not in report["heap_inventory"] and "tag" not in report["heap_inventory"]
    assert not reports.clean_heap_inventory({**summary,"counts":{**summary["counts"],"anchor_slots":H.LIMIT+1}})

def test_reuse_mismatch_and_repeated_tags():
    for opts in ({"duplicate":True},{"free":171}):
        x,res,slot,tag=image(**opts)
        a=next(a for a in H.scan(x,res)[0] if a.slot==slot)
        assert a.ambiguous and not a.matched_release
    x,res,slot,tag=image(second_tag=True)
    assert any(t.tag==tag and len(t.sites)==2 for t in H.scan(x,res)[1])

def test_refuses_nonadjacent_store_and_branch_target():
    x,res,slot,tag=image(intervene=b"\x31\xc0")
    assert not any(a.slot==slot for a in H.scan(x,res)[0])
    x,res,slot,tag=image()
    a=next(a for a in H.scan(x,res)[0] if a.slot==slot)
    res.branch_destinations.add(a.allocation_sites[0]+6)
    assert not any(a.slot==slot for a in H.scan(x,res)[0])

def test_context_and_cleaner():
    assert H._combined(["graphics_context","unclassified"])=="mixed_context"
    assert H._combined(["fmv_context"])=="fmv_context"
    assert H._context(1,2,{2},{1},{1})=="surface_link"
    assert H._context(1,3,set(),{1},{1})=="mixed_context"
    counts=dict.fromkeys(H.COUNT_KEYS,0)
    counts["anchor_slots"]=1
    assert reports.clean_heap_inventory({"counts":counts,"truncated":False}) is None


def test_forwarded_slot_pointer_flow_and_release():
    x,res,slot,tag=image(forward=True)
    anchors,tags,truncated=H.scan(x,res)
    a=next(a for a in anchors if a.slot==slot)
    assert a.matched_release and a.forwarded_store and a.forwarded_release
    v=H.summarize(anchors,tags,truncated)
    assert v["pointer_flow"]=={"forwarded_store_slots":1,"forwarded_release_slots":1,"matched_forwarded_slots":1}
    assert reports.clean_heap_inventory(v)==v
    assert reports.clean_heap_inventory({k:v[k] for k in ("counts","truncated")})=={k:v[k] for k in ("counts","truncated")}
    assert reports.clean_heap_inventory({**v,"pointer_flow":{**v["pointer_flow"],"matched_forwarded_slots":2}}) is None

def test_forwarded_flow_rejects_clobbers_and_branch_entries():
    x,res,slot,tag=image(forward=True,intervene=b"\x31\xc0")
    assert not any(a.slot==slot for a in H.scan(x,res)[0])
    x,res,slot,tag=image(forward=True,release_prefix=b"\x31\xd2")
    a=next(a for a in H.scan(x,res)[0] if a.slot==slot)
    assert a.forwarded_store and not a.matched_release
    x,res,slot,tag=image(forward=True)
    a=next(a for a in H.scan(x,res)[0] if a.slot==slot)
    res.branch_destinations.add(a.allocation_sites[0]+8)
    assert not any(a.slot==slot for a in H.scan(x,res)[0])
