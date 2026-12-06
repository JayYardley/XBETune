import struct
from types import SimpleNamespace as NS
from xbetune import depth_format_leads as D
def test_depth_saving_and_stencil_risk():
    r=D.estimate(1280,720,0x2a,0x2c)
    assert r["nominal_saving_bytes"]==1843200 and r["stencil_removed"] and not r["qualified"]
    assert D.estimate(640,480,0x2a,0x2c)["nominal_saving_bytes"]==614400

def test_relocated_format_writers_and_unknown_refs():
    base=0x10000;glob=0x40000;out=glob+4;dest=base+0x200
    u=lambda v:struct.pack("<I",v)
    code=bytearray(0x300)
    raw=b"\x8b\x0d"+u(glob)+bytes.fromhex("894c244852b9")+u(out)+bytes.fromhex("b840000000c744243811000000")
    call=base+len(raw)
    code[:len(raw)+5]=raw+b"\xe8"+struct.pack("<i",dest-call-5)
    code[0x100:0x10a]=b"\xc7\x05"+u(glob)+u(0x2a)
    code[0x110:0x115]=b"\xa3"+u(glob)
    code[0x120:0x124]=u(glob)
    cs=NS(vaddr=base,vsize=len(code),raw_size=len(code),flags=6,executable=True,writable=False)
    ds=NS(vaddr=glob,vsize=4096,raw_size=4096,flags=3,executable=False,writable=True)
    x=NS(sections=[cs,ds],section_of_va=lambda v:cs if base<=v<base+len(code) else ds if glob<=v<glob+4096 else None,
         read_va=lambda v,n:bytes(code[v-base:v-base+n]) if base<=v<base+len(code) else None)
    rows=[(base,6,"mov",""),(base+6,4,"mov",""),(call,5,"call",""),(base+0x100,10,"mov",""),(base+0x110,5,"mov","")]
    res=NS(findings=[],disasm_function=lambda v:[(dest,3,"ret","4")] if v==dest else rows)
    r=D.inspect(x,res)
    assert len(r["leads"])==1
    lead=r["leads"][0]
    assert lead["explicit_writers"][0]["format"]==0x2a
    assert lead["readback_store_vas"]==[base+0x110]
    assert lead["unclassified_literal_reference_vas"]==[base+0x120]
    assert not lead["patch_eligible"] and not lead["stencil_absence_verified"]
