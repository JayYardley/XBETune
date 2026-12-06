import struct
from types import SimpleNamespace as NS
from xbetune import ui_layout_assets as U

def test_relocated_indexed_layout_table():
    start,base,loader=0x10000,0x21000,0x10100
    code=bytearray(0x200);data=bytearray(0x200)
    def d(v):return struct.pack("<I",v)
    prefix=b"\xb8"+d(2)+bytes.fromhex("998bf033f22bf233d28bc146f7f66a018d3c528b542410c1e7028b87")+d(base)+b"\x52"
    call=start+len(prefix)
    code[:len(prefix)+5]=prefix+b"\xe8"+struct.pack("<i",loader-call-5)
    body=bytes.fromhex("566a006a00680000010050e8000000008bf083c41085f6")
    code[loader-start:loader-start+len(body)]=body
    for i in range(3):
        ptr=base+0x40+i*0x30
        data[i*12:i*12+12]=struct.pack("<3I",ptr,10+i,20+i)
        path=("$"+"(UI)/layouts/loading"+str(i)+".slf").encode()+b"\0"
        data[ptr-base:ptr-base+len(path)]=path
    sections=[NS(vaddr=start,vsize=len(code),raw_size=len(code),flags=6,executable=True,writable=False),
              NS(vaddr=base,vsize=len(data),raw_size=len(data),flags=2,executable=False,writable=False)]
    def section(va):return next((s for s in sections if s.vaddr<=va<s.vaddr+s.vsize),None)
    def read(va,n):
        s=section(va)
        if not s:return None
        raw=code if s is sections[0] else data
        return bytes(raw[va-s.vaddr:va-s.vaddr+n])
    x=NS(sections=sections,section_of_va=section,read_va=read)
    ins=[(call-7,6,"mov",""),(call,5,"call","")]
    res=NS(disasm_function=lambda va:ins)
    out=U.inspect(x,res)
    assert len(out["indexed_layout_tables"])==1
    assert len(out["indexed_layout_tables"][0]["rows"])==3
    assert all(not v["required_loose_file"] for v in out["external_layout_paths"])
    assert not out["patch_eligible"]
    data[0:4]=d(0)
    assert not U.inspect(x,res)["indexed_layout_tables"]

def test_inventory_cancel_is_bounded():
    out=U.inspect(NS(sections=[None]),None,cancel=lambda:True)
    assert out["truncated"] and not out["patch_eligible"]
