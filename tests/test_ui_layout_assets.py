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

def test_full_suffix_locator_not_basename(tmp_path):
    path=tmp_path/"data"/"ui"/"layouts"/"loading1.slf"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"synthetic")
    (tmp_path/"loading1.slf").write_bytes(b"unrelated")
    out=U.locate_layouts(tmp_path,["$(UI)/layouts/loading1.slf","$(UI)/layouts/loading2.slf"])
    assert out["paths"][0]["matches"]==["data/ui/layouts/loading1.slf"]
    assert out["paths"][1]["status"]=="unresolved_or_archived"
    assert not out["patch_eligible"]

def test_declared_canvas_fields_are_not_runtime_source():
    start,base=0x10000,0x20000
    code=bytearray(0x100);data=bytearray(0x200)
    def d(v):return struct.pack("<I",v)
    for i,key in enumerate((b"screenheight\0",b"screenwidth\0")):
        ptr=base+i*32;g=base+0x100+i*4
        data[ptr-base:ptr-base+len(key)]=key
        va=start+i*40
        raw=b"\x68"+d(ptr)+b"\x56\xe8"+struct.pack("<i",0x10200-va-11)+bytes.fromhex("83c40885c0751681c68400000056e8")+struct.pack("<i",0x10300-va-30)+bytes.fromhex("83c404a3")+d(g)+b"\x5e\xc3"
        assert len(raw)==40
        code[i*40:i*40+40]=raw
    s=NS(vaddr=start,vsize=len(code),raw_size=len(code),flags=6,executable=True,writable=False)
    ds=NS(vaddr=base,vsize=len(data),raw_size=len(data),flags=3,executable=False,writable=True)
    x=NS(sections=[s,ds],section_of_va=lambda v:s if start<=v<start+len(code) else ds if base<=v<base+len(data) else None,
         read_va=lambda v,n:bytes(code[v-start:v-start+n]) if v<base else bytes(data[v-base:v-base+n]))
    res=NS(disasm_function=lambda v:[(start+i*40+j,n,m,"") for i in range(2) for j,n,m in [(6,5,"call"),(25,5,"call"),(33,5,"mov")]])
    out=U.inspect(x,res)
    assert len(out["declared_canvas_leads"])==1
    assert all(f["other_literal_reference_count"]==0 for f in out["declared_canvas_leads"][0]["fields"])
    assert not out["declared_canvas_leads"][0]["active_canvas_verified"]

def test_full_canvas_quad_requires_all_four_corners_and_decoded_stores():
    start=0x30000
    prefix=b"\xdb\x05"+struct.pack("<I",0x40000)+b"\x53\xdb\x05"+struct.pack("<I",0x40004)+b"\x33\xdb"
    init=b"".join(bytes((0xc7,0x44,0x24,4+4*i))+struct.pack("<f",float(v)) for i,v in enumerate((0,1,0,0,1,1,1,0)))
    raw=prefix+init+b"\x33\xc0"
    res=NS(disasm_function=lambda v:[(start+15+8*i,8,"mov","") for i in range(8)])
    assert U.full_canvas_corners(raw,start,res)==[[0,1],[0,0],[1,1],[1,0]]
    assert U.full_canvas_corners(raw,start,NS(disasm_function=lambda v:[])) is None
    bad=bytearray(raw);bad[15+4:15+8]=struct.pack("<f",0.5)
    assert U.full_canvas_corners(bytes(bad),start,res) is None
