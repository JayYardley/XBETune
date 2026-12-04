import struct
from types import SimpleNamespace
import pytest
from tests.synth import build
from xbetune.xbe import Xbe
from xbetune.patch import PatchError
from xbetune import runtime_structure as S

def analysis():return SimpleNamespace(xrefs={},funcs={},branch_destinations=())

def test_append_kernel_imports_without_relocating_existing_slots():
    x=Xbe(build());old=x.sha256()
    y=S.extend_imports(x,analysis(),[103,326],reviewed=True)
    assert x.sha256()==old
    assert y.thunk_addr==x.thunk_addr
    assert all(y.kernel_imports[va]==v for va,v in x.kernel_imports.items())
    assert y.kernel_imports[x.thunk_addr+12]==103
    assert y.kernel_imports[x.thunk_addr+16]==326
    assert y.read_va(x.thunk_addr+20,4)==bytes(4)
    with pytest.raises(PatchError,match="Review"):S.extend_imports(x,analysis(),[103])
    raw=bytearray(x.data);raw[0x2010:0x2014]=b"DATA"
    z=Xbe(raw)
    assert S.inspect(z)["possible_extra_thunks"]==0
    with pytest.raises(PatchError,match="No contiguous"):S.extend_imports(z,analysis(),[103],reviewed=True)
    a=analysis();a.xrefs[x.thunk_addr+16]=[]
    with pytest.raises(PatchError,match="references"):S.extend_imports(x,a,[103],reviewed=True)

def test_append_independent_section_preserves_original_addresses():
    raw=bytearray(build())
    # Synthetic fixture deliberately provides reviewed table and metadata
    # slack. The existing section headers' name pointers remain unchanged.
    raw[0x600:0x600+3*56]=raw[0x280:0x280+3*56]
    struct.pack_into("<I",raw,0x120,0x10600)
    x=Xbe(raw)
    y,va=S.append_section(x,".xbtdata",0x4100,0x10800,writable=True,reviewed=True)
    assert y.sections[:-1]==x.sections
    assert y.sections[-1].name==".xbtdata"
    assert y.sections[-1].vsize==0x5000
    assert va%4096==0 and y.sections[-1].raw_addr%4096==0
    assert y.read_va(va,0x5000)==bytes(0x5000)
    assert y.kernel_imports==x.kernel_imports and y.entry_point==x.entry_point
    assert x.data==raw
    with pytest.raises(PatchError,match="Review"):S.append_section(x,".xbtdata",4096,0x10800,writable=True)
    with pytest.raises(PatchError,match="No contiguous"):S.append_section(Xbe(build()),".xbtdata",4096,0x10800,writable=True,reviewed=True)
    with pytest.raises(PatchError,match="overlaps certificate"):S.append_section(x,".xbtdata",4096,0x10200,writable=True,reviewed=True)


def test_reviewed_header_copy_and_two_new_sections():
    raw=bytearray(build())
    # Existing metadata ends before 0x600; first section at 0x1000.
    struct.pack_into("<I",raw,0x108,0x600)
    x=Xbe(raw);old=x.sha256()
    plan=S.header_copy_plan(x,2)
    assert plan["table_va"]==0x10600 and plan["new_header_size"]<0x1000
    with pytest.raises(PatchError,match="review"):S.relocate_section_table(x,analysis())
    a=analysis();a.xrefs[x.sections_addr]=[0x11000]
    with pytest.raises(PatchError,match="reference"):S.relocate_section_table(x,a,reviewed=True)
    y,plan=S.relocate_section_table(x,analysis(),reviewed=True)
    assert x.sha256()==old and y.read_va(x.sections_addr,168)==x.read_va(x.sections_addr,168)
    assert y.sections_addr==plan["table_va"]
    assert [y.section_bytes(s) for s in y.sections]==[x.section_bytes(s) for s in x.sections]
    z,c=S.append_section(y,".xbtcode",8192,plan["metadata_vas"][0],executable=True,reviewed=True)
    z,d=S.append_section(z,".xbtdata",20480,plan["metadata_vas"][1],writable=True,reviewed=True)
    assert z.read_va(c,8192)==bytes(8192) and z.read_va(d,20480)==bytes(20480)
    assert z.kernel_imports==x.kernel_imports and z.entry_point==x.entry_point
    raw[0x600]=1
    with pytest.raises(PatchError,match="zero-filled"):S.header_copy_plan(Xbe(raw),2)


def test_inplace_table_metadata_extension():
    raw=bytearray(build())
    raw[0x600:0x600+3*56]=raw[0x280:0x280+3*56]
    struct.pack_into("<I",raw,0x120,0x10600)
    struct.pack_into("<I",raw,0x108,0x800)
    x=Xbe(raw)
    y,p=S.reserve_inplace_headers(x,analysis(),2,reviewed=True)
    assert y.sections==x.sections and y.sections_addr==x.sections_addr and p["new_header_size"]==0x820
    z,c=S.append_section(y,".xbtcode",4096,p["metadata_vas"][0],executable=True,reviewed=True)
    z,d=S.append_section(z,".xbtdata",20480,p["metadata_vas"][1],writable=True,reviewed=True)
    assert z.sections[:3]==x.sections and z.kernel_imports==x.kernel_imports
    a=analysis();a.xrefs[0x10800]=[]
    with pytest.raises(PatchError,match="references"):S.reserve_inplace_headers(x,a,2,reviewed=True)
    raw[0x800]=1
    with pytest.raises(PatchError,match="metadata slack"):S.inplace_section_plan(Xbe(raw),2)
