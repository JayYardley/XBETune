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
