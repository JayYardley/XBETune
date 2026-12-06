import struct
from types import SimpleNamespace as NS
from xbetune import float_extent as F

def test_literal_extent_requires_local_constructor_transfer():
    base=0x30000;dest=base+0x100
    code=bytearray(0x300)
    raw=b"\x68"+struct.pack("<f",480)+b"\x68"+struct.pack("<f",640)+bytes.fromhex("5757578bf0a300000400")
    call=base+len(raw)
    code[:len(raw)+5]=raw+b"\xe8"+struct.pack("<i",dest-call-5)
    code[0x100:0x103]=F.PROLOGUE
    code[0x120:0x120+len(F.TRANSFER)]=F.TRANSFER
    sec=NS(vaddr=base,vsize=len(code),raw_size=len(code),flags=6,executable=True)
    x=NS(sections=[sec],section_of_va=lambda va:sec if base<=va<base+len(code) else None,
         read_va=lambda va,n:bytes(code[va-base:va-base+n]))
    res=NS(disasm_function=lambda va:[(base,5,"push",""),(base+5,5,"push",""),(call,5,"call",""),(dest+32,4,"mov","")])
    out=F.inspect(x,res)
    assert len(out["leads"])==1
    row=out["leads"][0]
    assert (row["width"],row["height"])==(640,480)
    assert row["width_immediate_va"]==base+6 and row["height_immediate_va"]==base+1
    assert not row["gpu_allocation_verified"] and not row["patch_eligible"]
    code[0x120]=0x90
    assert not F.inspect(x,res)["leads"]

def test_cancel_bounded():
    assert F.inspect(NS(sections=[None]),None,cancel=lambda:True)["truncated"]
