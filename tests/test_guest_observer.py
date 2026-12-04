import struct
import pytest
from xbetune import guest_observer as G

def fixture():
    segments={0x10000:bytearray(b"XBEH"),G.KBASE:bytearray(0x20000),0x80040000:bytearray(b"\\Device\\CdRom0\\Extras\\Demos\\game.xbe")}
    k=segments[G.KBASE]
    k[:2]=b"MZ";struct.pack_into("<I",k,60,0x80)
    k[0x80:0x86]=b"PE\0\0\x4c\x01";k[0x98:0x9a]=b"\x0b\x01"
    struct.pack_into("<I",k,0x98+56,len(k))
    struct.pack_into("<II",k,0x98+96,0x1000,0x100)
    struct.pack_into("<II",k,0x1000+16,1,378)
    struct.pack_into("<I",k,0x1000+28,0x2000)
    struct.pack_into("<I",k,0x2000+325*4,0x4000)
    n=len(segments[0x80040000]);struct.pack_into("<HHI",k,0x4000,n,n,0x80040000)
    def read(va,n):
        for address,data in segments.items():
            if address<=va and va+n<=address+len(data):return bytes(data[va-address:va-address+n])
        raise ValueError("unmapped")
    return segments,read

def test_export_resolution_and_private_path_redaction():
    segments,read=fixture()
    assert G.observe(read)==r"\Device\CdRom0\Extras\Demos\game.xbe"
    assert G.summarize_path(G.observe(read))=={"device":"disc","path":"Extras/Demos/game.xbe"}
    assert G.summarize_path(r"\Device\CdRom0;Engine\game.xbe")["path"]=="Engine/game.xbe"
    result=G.summarize_path(r"\Device\Harddisk0\Partition6\Private\default.xbe")
    assert result["device"]=="other" and len(result["path_sha256"])==64 and "Private" not in str(result)
    segments[G.KBASE][0]=0
    with pytest.raises(ValueError):G.observe(read)

def test_hmp_strict_address_validation():
    assert G.parse_hmp_bytes("80010000: 0x4d 0x5a\r\n80010002: 0x01\r\n",0x80010000,3)==b"MZ\x01"
    with pytest.raises(ValueError):G.parse_hmp_bytes("80010001: 0x4d",0x80010000,1)
    with pytest.raises(ValueError):G.parse_hmp_bytes("Cannot access memory",0x80010000,1)
