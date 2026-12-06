import struct
from types import SimpleNamespace
from xbetune import native_allocations as A
from xbetune.game_scope import role_evidence
from xbetune.research_patch import weak_automatic_candidate

def test_allocation_counters_do_not_claim_ram_savings():
    x=SimpleNamespace(read_va=lambda va,n:b"\xff\x15"+struct.pack("<I",0x1234),kernel_imports={0x1234:165})
    a=struct.pack("<8I",4,8192,4,1,1,4096,1,0)
    b=struct.pack("<8I",4,8192,4,1,2,4096,2,0)
    result=A.decode(x,[0x2000,0x3000],a,b)
    assert result["observed_site_count"]==1
    assert result["allocation_sites"][0]["null_returns"]==1
    assert result["allocation_sites"][1]["entries"] is None
    assert "reclaimed_bytes" not in result

def test_table_absence_is_not_launcher():
    x=SimpleNamespace(libs=[])
    r=SimpleNamespace(findings=[],symbols={},stats={})
    assert role_evidence(x,r)["role"]=="unresolved"
    r.findings=[SimpleNamespace(category="launcher")]
    r.symbols={1:SimpleNamespace(base="XLaunchNewImage")}
    assert role_evidence(x,r)["role"]=="probable_launcher"
    r.symbols[2]=SimpleNamespace(base="D3DDevice_Present")
    assert role_evidence(x,r)["role"]=="graphics_engine_lead"

def test_unsupported_size_pair_is_research_only():
    c=SimpleNamespace(kind="generated",value=SimpleNamespace(recipes=[SimpleNamespace(category="size-arguments",rationale="Width/height immediates close together")]))
    assert weak_automatic_candidate(c)


def test_combined_sample_preserves_display_evidence_without_pointer():
    x=SimpleNamespace(read_va=lambda va,n:b"\xff\x15"+struct.pack("<I",0x1234),kernel_imports={0x1234:165})
    counters=struct.pack("<4I",4,8192,4,0)
    av=struct.pack("<10I",2,0,2,0,0,0,0x880B0A02,0,5120,0x12345678)
    result=A.decode(x,[0x2000],counters+av,counters+av,av_calls=[0x3000])
    assert result["observed_site_count"]==1
    request=result["display_mode_observations"][0]["last_completed_request"]
    assert request["mode"]==0x880B0A02 and request["pitch"]==5120
    assert "framebuffer_value" not in request

def test_direct_call_to_known_allocator_stub():
    stub=0x3000;slot=0x4000
    class X:
        kernel_imports={slot:166}
        def read_va(self,va,n):return b"\xe8"+struct.pack("<i",stub-0x2005)+b"\x90" if va==0x2000 else b"\xff\x25"+struct.pack("<I",slot)
        def section_of_va(self,va):return SimpleNamespace(executable=True,flags=2)
    old,actual,ordinal=A.call_identity(X(),0x2000)
    assert len(old)==5 and actual==slot and ordinal==166
