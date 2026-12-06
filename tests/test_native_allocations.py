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
