import struct
from types import SimpleNamespace as NS
from xbetune import pixel_quad as P
def test_geometry_and_independent_position_and_size():
    box=P.geometry([(81,369),(127,369),(81,415),(127,415)])
    assert box==[81,369,127,415]
    p=P.proposals(box,(640,480),(1280,720))
    assert p["canvas_scaled"]==[162,553.5,254,622.5]
    assert p["height_scaled_about_mapped_center"]==[173.5,553.5,242.5,622.5]
    assert p["position_only"]==[185,565,231,611]
    assert not p["patch_eligible"]
    assert P.geometry([(1,2),(8,2),(2,9),(8,9)]) is None

def test_relocated_fixed_quad_inventory_and_reject_changed_z():
    base=0x30000;code=bytearray();ins=[]
    def add(raw,mn,ops=""):
        at=base+len(code);code.extend(raw);ins.append((at,len(raw),mn,ops))
    add(b"\x6a\x18","push");add(b"\x8d\x4c\x24\x08","lea");add(b"\x51","push")
    for i,(x,y) in enumerate(((81,369),(127,369),(81,415),(127,415))):
        for j,v in enumerate((x,y,1,1)):
            slot=0x0c+i*24+j*4
            add(bytes((0xc7,0x44,0x24,slot))+struct.pack("<f",v),"mov",f"dword ptr [esp + {slot:#x}], 0")
    add(b"\x8b\x42\x04","mov");add(b"\x50","push");add(b"\x6a\x04","push");add(b"\x6a\x06","push")
    dest=base+0x200
    add(b"\xe8"+struct.pack("<i",dest-(base+len(code)+5)),"call")
    code.extend(bytes(0x300-len(code)))
    sec=NS(vaddr=base,vsize=len(code),raw_size=len(code),flags=6,executable=True)
    x=NS(sections=[sec],section_of_va=lambda va:sec if base<=va<base+len(code) else None,
         read_va=lambda va,n:bytes(code[va-base:va-base+n]))
    res=NS(disasm_function=lambda va:ins)
    out=P.inspect(x,res)
    assert len(out["leads"])==1
    assert out["leads"][0]["rect_xyxy"]==[81,369,127,415]
    assert not out["leads"][0]["patch_eligible"]
    code[7+2*8+4:7+2*8+8]=struct.pack("<f",0.5)
    assert not P.inspect(x,res)["leads"]
