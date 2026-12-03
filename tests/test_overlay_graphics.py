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
    from xbetune.overlay_graphics import strip_labels
    count=len(strip_labels(16,16,2))
    assert len(data)==n+6*11*ENTRY+count*16
    ins=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(data[:n],base))
    assert sum(i.size for i in ins)==n
    assert ins[-1].mnemonic=="jmp" and int(ins[-1].op_str,16)==target
    addresses={i.address for i in ins}
    assert all(int(i.op_str,16) in addresses for i in ins[:-1] if i.mnemonic.startswith("j"))
    assert sum(i.mnemonic=="call" and i.op_str==hex(clear) for i in ins)==7
    assert struct.unpack_from("<I",data,n)[0]==6


def test_frequency_query_is_cached_in_state():
    data,n=overlay_blob(0x100000,0x110000,0x120000,0x130000,0x130004,0x140000,0x140100,16,16,2,0xf0)
    # mov ebx,[frequency]; test ebx,ebx; jne cached path
    assert data[2:10]==b"\x8b\x1d"+struct.pack("<I",0x14000c)+b"\x85\xdb"
    assert data[:n].count(b"\xff\x15"+struct.pack("<I",0x130004))==1
    assert b"\x89\x1d"+struct.pack("<I",0x14000c) in data[:n]


def test_transparent_strip_geometry_and_brand():
    from xbetune.overlay_graphics import strip_labels, label_rects, digit_origin, STRIP_WIDTH, STRIP_HEIGHT
    scale=2;x=16;y=16
    rects=strip_labels(x,y,scale)
    assert rects[:len(label_rects("XBETUNE",x+2*scale,y+9*scale,scale))]==label_rects("XBETUNE",x+2*scale,y+9*scale,scale)
    for row in range(2):
        for col in range(3):
            rects+=glyph_rects(8,*digit_origin(x,y,scale,row,col),scale)
    assert all(x<=a<c<=x+STRIP_WIDTH*scale and y<=b<d<=y+STRIP_HEIGHT*scale for a,b,c,d in rects)
    pixels={(xx,yy) for a,b,c,d in rects for xx in range(a,c) for yy in range(b,d)}
    assert len(pixels)<STRIP_WIDTH*STRIP_HEIGHT*scale**2/2
    data,n=overlay_blob(0x100000,0x110000,0x120000,0x130000,0x130004,0x140000,0x140100,x,y,scale,0xf0)
    # No full-width opaque backing Clear call; only text and six digits.
    assert b"\x68"+struct.pack("<I",0xff17212c) not in data[:n]
