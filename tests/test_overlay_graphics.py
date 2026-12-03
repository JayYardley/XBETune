import struct
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from xbetune.overlay_graphics import overlay_blob, glyph_rects, glyph_entry, ENTRY

def test_generated_glyph_geometry():
    assert len(glyph_rects(8,10,20,2))==7
    assert len(glyph_rects(1,10,20,2))==2
    assert len(glyph_rects(10,10,20,2))==1
    assert len(glyph_entry(8,10,20,2))==ENTRY
    assert struct.unpack_from("<I",glyph_entry(8,10,20,2))[0]==7

def test_overlay_code_and_geometry_layout():
    base=0x100000; target=0x110000; clear=0x120000
    data,n=overlay_blob(base,target,clear,0x130000,0x130004,0x140000,0x140100,16,16,2,0xf0)
    from xbetune.overlay_graphics import label_rects
    count=1+sum(len(label_rects(s,0,0,2)) for s in ("XBT","FPS","MINRAM"))
    assert len(data)==n+6*11*ENTRY+count*16
    ins=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(data[:n],base))
    assert sum(i.size for i in ins)==n
    assert ins[-1].mnemonic=="jmp" and int(ins[-1].op_str,16)==target
    addresses={i.address for i in ins}
    assert all(int(i.op_str,16) in addresses for i in ins[:-1] if i.mnemonic.startswith("j"))
    assert sum(i.mnemonic=="call" and i.op_str==hex(clear) for i in ins)==8
    assert struct.unpack_from("<I",data,n)[0]==6


def test_frequency_query_is_cached_in_state():
    data,n=overlay_blob(0x100000,0x110000,0x120000,0x130000,0x130004,0x140000,0x140100,16,16,2,0xf0)
    # mov ebx,[frequency]; test ebx,ebx; jne cached path
    assert data[2:10]==b"\x8b\x1d"+struct.pack("<I",0x14000c)+b"\x85\xdb"
    assert data[:n].count(b"\xff\x15"+struct.pack("<I",0x130004))==1
    assert b"\x89\x1d"+struct.pack("<I",0x14000c) in data[:n]
