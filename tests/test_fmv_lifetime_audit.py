from types import SimpleNamespace as N
import struct
from xbetune import fmv_lifetime_audit as A

S=0x60000
R=0x40000

def fixture():
    # Synthetic bytes, with one exact address literal per instruction.
    base=0x20000
    lit=struct.pack("<I",S)
    p=b"\xff\x35"+lit
    call=b"\xe8"+struct.pack("<i",R-(base+6)-5)
    write=b"\xc7\x05"+lit+b"\x00"*4
    alias=b"\xa1"+lit
    escape=b"\x68"+lit
    raw=p+call+write+alias+escape
    ins=[(base,6,"push",f"dword ptr [{S:#x}]"),(base+6,5,"call",hex(R)),
        (base+11,10,"mov",f"dword ptr [{S:#x}], 0"),
        (base+21,5,"mov",f"eax, dword ptr [{S:#x}]"),
        (base+26,5,"push",hex(S))]
    code=N(executable=True,writable=False,flags=6,vaddr=base,vsize=len(raw),raw_size=len(raw))
    data=N(executable=False,writable=True,flags=3,vaddr=S,vsize=8,raw_size=8)
    def read(va,n):
        if base<=va and va+n<=base+len(raw):return raw[va-base:va-base+n]
        if S<=va and va+n<=S+8:return bytes(n)
    x=N(sha256=lambda:"a"*64,sections=[code,data],read_va=read,kernel_imports={},
        section_of_va=lambda va:data if S<=va<S+8 else code if base<=va<base+len(raw) else None)
    f=N(va=base,size=len(raw))
    sym=N(base="D3DResource_Release",ltcg=False,sig={"conv":"stdcall","params":[{"name":"pThis"}]})
    res=N(xbe=x,funcs={base:f},func_at=lambda va:f if base<=va<base+len(raw) else None,
        disasm_function=lambda va:ins,symbols={R:sym})
    l={"links":[{"texture_slot_va":S,"surface_slot_va":S+4,"selector_function_va":0,
        "creation_call_va":0,"function_va":0,"accessor_call_va":0,
        "surface_store_va":0,"copy_function_va":0,"copy_call_va":0}]}
    return x,res,l

def test_release_clear_alias_and_escape_are_distinct():
    x,r,l=fixture()
    a=A.inspect(x,r,l)
    s=a["slots"][0]
    assert s["counts"]=={"release_call_lead":1,"slot_clear":1,"pointer_read_or_alias":1,"address_escape":1}
    assert s["unresolved_reference_leads"]==2
    assert not s["reference_count_zero_verified"] and not a["patch_eligible"]

def test_release_not_inferred_from_unrecognized_abi():
    x,r,l=fixture()
    r.symbols[R].ltcg=True
    assert A.inspect(x,r,l)["slots"][0]["counts"]["unclassified_pointer_argument"]==1

def test_branch_entry_refuses_release_classification():
    x,r,l=fixture()
    r.branch_destinations={0x20006}
    assert A.inspect(x,r,l)["slots"][0]["counts"]["unclassified_pointer_argument"]==1

def test_bounded_scan_and_identity(monkeypatch):
    x,r,l=fixture()
    monkeypatch.setattr(A,"MAX_MATCHES",1)
    a=A.inspect(x,r,l)
    assert a["truncated"] and a["literal_matches"]==1
    assert not a["alias_closure_verified"]
    assert A.inspect(x,r,l,stopped=lambda:True)["truncated"]
    r.xbe=N(sha256=lambda:"b"*64)
    assert A.inspect(x,r,l)["status"]=="analysis_identity_unavailable"

def test_no_resource_chain_skips_scan():
    x,r,l=fixture()
    a=A.inspect(x,r,{"links":[]})
    assert a["status"]=="no_linked_slots" and a["scan_bytes"]==0
