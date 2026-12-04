import struct
from types import SimpleNamespace as S
from xbetune.float_layout_records import inspect,geometry
from xbetune.xbe import Xbe
from tests.synth import build

def fixture(indexed=False):
    raw=bytearray(build());base=0x13700
    records=[(20.,40.,120.,60.),(24.,110.,122.,64.),(28.,180.,124.,68.)]
    for i,values in enumerate(records):
        struct.pack_into("<4f",raw,0x3700+i*32,*values)
    x=Xbe(raw)
    refs={};ins=[]
    for i in range(1 if indexed else 3):
        for field in range(4):
            addr=base+i*32+field*4
            pc=0x11000+len(ins)*6
            refs[addr]=[pc]
            mem=f"[eax + {addr:#x}]" if indexed else f"[{addr:#x}]"
            ins.append((pc,6,"fld","dword ptr "+mem))
    fn=S(va=0x11000,size=6*len(ins))
    f=S(category="resolution_setup",data={"linked":True,"width":640,"height":480})
    res=S(xbe=x,findings=[f],xrefs=refs,func_at=lambda va:fn,disasm_function=lambda va:ins)
    return res,base

def test_float_layout_records_detect_repeated_typed_structures():
    res,base=fixture();v=inspect(res)
    table=next(t for t in v["tables"] if t["start_va"]==base)
    assert table["stride_bytes"]==32 and len(table["records"])==3
    assert table["directly_linked_records"]==3 and not table["indexed_consumer_lead"]
    assert table["records"][1]["values"]==[24.,110.,122.,64.]
    assert not table["patch_eligible"] and not table["coordinate_role_verified"]
    assert not v["runtime_verified"]
    assert inspect(res,cancel=lambda:True)["truncated"]

def test_indexed_float_table_is_only_a_hypothesis():
    res,base=fixture(indexed=True);v=inspect(res)
    table=next(t for t in v["tables"] if t["start_va"]==base)
    assert table["indexed_consumer_lead"] and table["directly_linked_records"]==1
    assert not table["record_boundary_verified"]
    res.findings=[]
    assert not inspect(res)["tables"]

def test_float_stores_integer_references_and_unlinked_records_are_not_layout_evidence():
    res,base=fixture()
    original=res.disasm_function
    res.disasm_function=lambda va:[(a,n,"fstp",op) for a,n,_,op in original(va)]
    assert not inspect(res)["tables"]
    res.disasm_function=lambda va:[(a,n,"mov","eax, "+op) for a,n,_,op in original(va)]
    assert not inspect(res)["tables"]
    assert not geometry([0.,0.,1.,1.],(640,480))
    assert set(geometry([10.,20.,100.,100.],(640,480)))=={"xywh","ltrb"}
