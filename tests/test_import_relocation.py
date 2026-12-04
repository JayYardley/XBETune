import struct
from types import SimpleNamespace
import pytest
from tests.synth import build
from xbetune.xbe import Xbe
from xbetune.patch import PatchError
from xbetune import import_relocation as R,runtime_structure as S

def fixture():
    raw=bytearray(build())
    struct.pack_into("<I",raw,0x108,0x600)
    # Deliberately use controlled direct references; remove unrelated
    # fixture instructions that could contain ambiguous bytes.
    raw[0x1000:0x2000]=b"\xcc"*4096
    raw[0x1000:0x100d]=b"\xff\x15"+struct.pack("<I",0x12000)+b"\x8b\x35"+struct.pack("<I",0x12004)+b"\xc3"
    return Xbe(raw)
def analysis():return SimpleNamespace(xrefs={},funcs={},branch_destinations=())
def test_relocate_reviewed_operands_and_preserve_original_thunks():
    x=fixture();a=analysis();report=R.inventory(x)
    assert report["ambiguous_count"]==0 and len(report["references"])==2
    assert report["structural_header_matches"]==[{"header_va":0x10280+56+4,"section_start_va":0x12000}]
    approval={"source_sha256":x.sha256(),"all_consumers_reviewed":True,"operand_vas":[r["operand_va"] for r in report["references"]]}
    y,plan=S.relocate_section_table(x,a,3,reviewed=True)
    z,m=R.relocate(x,y,[103,326],plan["metadata_vas"][0],approval,a,reviewed=True)
    assert list(z.kernel_imports.values())==[3,24,166,103,326]
    assert z.read_va(0x12000,16)==x.read_va(0x12000,16)
    assert struct.unpack("<I",z.read_va(0x11002,4))[0]==z.thunk_addr
    assert struct.unpack("<I",z.read_va(0x11008,4))[0]==z.thunk_addr+4
    assert m["rewritten_operands"]==2 and not m["runtime_verified"]
    assert x.sha256()==approval["source_sha256"]
    for bad in ({**approval,"operand_vas":[]},{**approval,"source_sha256":"a"*64},{**approval,"all_consumers_reviewed":False}):
        with pytest.raises(PatchError):R.relocate(x,y,[103],plan["metadata_vas"][0],bad,a,reviewed=True)
    a.xrefs[x.thunk_addr]=[0x11080]
    with pytest.raises(PatchError,match="unapproved"):R.relocate(x,y,[103],plan["metadata_vas"][0],approval,a,reviewed=True)

def test_ambiguous_literal_blocks_relocation():
    x=fixture();raw=bytearray(x.data);struct.pack_into("<I",raw,0x3100,x.thunk_addr)
    z=Xbe(raw);report=R.inventory(z)
    assert report["ambiguous_count"]==1
    with pytest.raises(PatchError,match="Ambiguous"):R.review(z,{"source_sha256":z.sha256(),"all_consumers_reviewed":True,"operand_vas":[r["operand_va"] for r in report["references"]]})
