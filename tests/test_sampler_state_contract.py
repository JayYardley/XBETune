import struct
from types import SimpleNamespace as NS
import pytest
from xbetune import sampler_state_contract as S
from xbetune.patch import PatchError

def test_build_specific_order_and_values():
    early=S.requirements(3911);late=S.requirements(5933)
    assert {v["sdk_index"] for v in early}=={S.index(3911,v["canonical_index"]) for v in late}
    assert S.index(3911,0)==10 and S.index(3911,11)==21 and S.index(3911,12)==0
    assert S.index(5933,0)==0 and S.index(5933,12)==12
    assert {v["name"]:v["desired_value"] for v in early}["min_filter"]==2
    with pytest.raises(PatchError):S.requirements(4627)

def test_read_only_cache_lead_refuses_ambiguous_or_changed_bytes():
    va,cache,masks=0x11000,0x20000,0x21000
    raw=bytearray(41)
    raw[:7]=b"\x8b\x04\x95"+struct.pack("<I",masks)
    raw[14:17]=b"\xc1\xe1\x05";raw[19:25]=b"\x03\xca\x8b\x54\x24\x08"
    raw[31:38]=b"\x89\x14\x8d"+struct.pack("<I",cache);raw[-3:]=b"\xc2\x04\x00"
    def section(a):
        if va<=a<va+4096:return NS(executable=True,writable=False,flags=6,vaddr=va,vsize=4096,raw_size=4096)
        if cache<=a<masks+4096:return NS(executable=False,writable=True,flags=3,vaddr=cache,vsize=8192,raw_size=8192)
    x=NS(libs=[NS(name="D3D8",build=3911,debug_build=False)],sha256=lambda:"a"*64,section_of_va=section,kernel_imports={},
         read_va=lambda a,n:bytes(raw) if a==va and n==41 else bytes(n))
    r=NS(xbe=x,symbols={va:NS(base=S.NAME,ltcg=False)},funcs={va:NS(size=41)})
    result=S.inventory(x,r)
    assert len(result["cache_leads"])==1
    assert result["cache_leads"][0]["stage_zero_slots"][0]["va"]==cache+40
    assert not result["setter_invocation_authorized"] and not result["draw_authorized"]
    assert "blend_disable" in result["unresolved_requirements"]
    raw[31]=0x90
    assert not S.inventory(x,r)["cache_leads"]
    x.libs[0].build=4627
    assert not S.inventory(x,r)["requirements"]
