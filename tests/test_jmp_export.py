import struct
import pytest
from tests.synth import build as fixture
from xbetune.xbe import Xbe
from xbetune.patch import PatchError
from xbetune.runtime_graphics import section_digest
from xbetune.jmp_export import build,export,replay

def pair(append=b""):
    x=Xbe(fixture());a=bytearray(x.data);a[x.sections[0].raw_addr+8]^=1
    for s in x.sections:
        if s.raw_size:a[s.header_off+36:s.header_off+56]=section_digest(bytes(a[s.raw_addr:s.raw_addr+s.raw_size]))
    return x,Xbe(a+append)
def test_export_preserves_tail_and_exact_bytes(tmp_path):
    a,b=pair(b"\x01\x02"+bytes(4094))
    p=tmp_path/"out.JMP";result=export(a,b,p)
    assert result["byte_identical"] and result["appended_bytes"]==4096
    text=p.read_text()
    assert text.splitlines()[-1]=="APPEND:0102"+"00"*4094
    assert replay(bytes(a.data),text)==bytes(b.data)
    with pytest.raises(FileExistsError):export(a,b,p)
def test_ambiguous_search_and_bounds():
    with pytest.raises(PatchError,match="Ambiguous"):replay(b"AAAA","AA\nBB\n")
    with pytest.raises(PatchError,match="overlaps"):replay(b"ABC","0x0:3132\n0x1:33\n")
def test_section_damage_and_truncation_rejected():
    a,b=pair()
    b.data[b.sections[0].raw_addr]^=1
    with pytest.raises(PatchError,match="checksum"):build(a,b)
    a,b=pair(b"\x00"*8)
    with pytest.raises(PatchError,match="truncation"):build(b,a)
def test_search_replay_unique():
    # Unique padded source bytes within a deterministic synthetic image.
    a=Xbe(fixture());raw=bytearray(a.data);s=a.sections[0]
    raw[s.raw_addr:s.raw_addr+48]=bytes(range(48))
    for sec in a.sections:
        if sec.raw_size:raw[sec.header_off+36:sec.header_off+56]=section_digest(bytes(raw[sec.raw_addr:sec.raw_addr+sec.raw_size]))
    a=Xbe(raw);raw[s.raw_addr+20]=0xFE
    raw[s.header_off+36:s.header_off+56]=section_digest(bytes(raw[s.raw_addr:s.raw_addr+s.raw_size]))
    b=Xbe(raw)
    text,info=build(a,b,mode="search")
    assert info["byte_identical"] and replay(bytes(a.data),text)==bytes(b.data)
