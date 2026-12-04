import struct
import pytest
from xbetune import overlay_sections as S,diag_overlay_patcher as D
from xbetune.xbe import Xbe
from tests.synth import build

def image():
    raw=bytearray(build())
    struct.pack_into("<I",raw,0x108,0x500)
    struct.pack_into("<I",raw,0x10c,0x5000)
    return raw

@pytest.mark.parametrize("pages",[1,2])
def test_independent_sections_exact_rollback(tmp_path,pages):
    raw=image();x=Xbe(raw);y,e,j=S.plan(raw,pages,pages);expanded=Xbe(y)
    assert len(expanded.sections)==len(x.sections)+2
    assert expanded.entry_point==x.entry_point and expanded.kernel_imports==x.kernel_imports
    for a,b in zip(x.sections,expanded.sections):
        assert (a.name,a.flags,a.vaddr,a.vsize,a.raw_addr,a.raw_size)==(b.name,b.flags,b.vaddr,b.vsize,b.raw_addr,b.raw_size)
        assert x.section_bytes(a)==expanded.section_bytes(b)
    c,d=expanded.sections[-2:]
    assert c.flags==6 and d.flags==3 and c.vsize==d.vsize==pages*4096
    assert e["nominal_added_page_bytes"]==pages*8192
    assert S.restore(y,j)==bytes(raw)
    with pytest.raises(S.SectionError):S.plan(y)
    with pytest.raises(S.SectionError):S.restore(y,{**j,"original_count":2})
    with pytest.raises(S.SectionError):S.restore(y[:-1]+b"\x01",j)
    p=tmp_path/"source.xbe";p.write_bytes(raw);out=tmp_path/"control.xbe"
    import json
    out.write_bytes(y)
    out.with_name(out.name+".xbetune-patch.json").write_text(json.dumps(j))
    assert out.read_bytes()==y
    restored=tmp_path/"restored.xbe";D.restore(out,restored)
    assert restored.read_bytes()==p.read_bytes()==bytes(raw)

def test_refuse_insufficient_or_nonzero_header_slack():
    raw=image();raw[0x500]=1
    with pytest.raises(S.SectionError):S.plan(raw)
    raw=image();struct.pack_into("<I",raw,0x108,0x1000)
    with pytest.raises(S.SectionError):S.plan(raw)
