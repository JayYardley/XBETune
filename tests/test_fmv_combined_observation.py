import struct
from types import SimpleNamespace as N
import pytest
from xbetune import fmv_combined_observation as F
from xbetune.patch import PatchError

def raw(fmt=0x1e,flags=3,pitch=2560,height=480,created=1,copies=3,changes=0,fault=0,fail=0,dest=1):
    a=struct.pack("<10I",0,created+fail,created,fault,640 if created else 0,480 if created else 0,
                  fmt if created else 0,0x80004005 if fail else 0,int(bool(created+fail)),0)
    b=struct.pack("<8I",0,copies,changes,0,pitch if copies else 0,height if copies else 0,
                  flags if copies else 0,dest if copies else 0)
    return a+b

def test_review_is_recomputed_and_not_qualification():
    r=F.summarize(raw())
    assert r["review"]["status"]=="locally_compatible_arguments"
    assert r["review"]["nominal_unpadded_request_bytes"]==1200*1024
    r["review"]["patch_eligible"]=True
    r["creation"]["arbitrary_pointer"]=123
    cleaned=F.clean(r)
    assert not cleaned["review"]["patch_eligible"]
    assert "arbitrary_pointer" not in cleaned["creation"]
    assert not cleaned["review"]["runtime_resource_identity_verified"]
    r["copy"]["copy_completed_verified"]=True
    assert F.clean(r) is None

@pytest.mark.parametrize("kw,status",[
    (dict(fmt=0x11,flags=10,pitch=1280),"locally_compatible_arguments"),
    (dict(fmt=0x11),"possible_conversion_mismatch"),
    (dict(pitch=1280),"possible_destination_layout_mismatch"),
    (dict(height=720),"possible_destination_layout_mismatch"),
    (dict(dest=0),"possible_destination_layout_mismatch"),
    (dict(created=2),"configuration_or_generation_ambiguous"),
    (dict(changes=1),"configuration_or_generation_ambiguous"),
    (dict(fault=1),"coverage_fault"),
    (dict(fail=1),"texture_request_failure_observed"),
    (dict(copies=0),"insufficient_observations")])
def test_review_conditions(kw,status):
    r=F.summarize(raw(**kw))
    assert r["review"]["status"]==status
    assert not r["review"]["physical_memory_verified"]
    if status!="locally_compatible_arguments":assert r["review"]["nominal_unpadded_request_bytes"] is None

def test_capture_requires_stable_both_rows():
    samples=iter([raw(),raw(copies=4)])
    with pytest.raises(PatchError):F.capture(lambda *_:next(samples),0x30000)

def test_payload_descriptor_both_hooks_and_disjoint_storage():
    d=dict(call=0x11000,copy_call=0x11100,cave=0x12000,storage=0x30000,
           creation_target=0x14000,copy_target=0x15000)
    a,b=F.payload(d["cave"],d["storage"],d["creation_target"],d["copy_target"])
    from xbetune.runtime_graphics import _rel32
    mapped={d["call"]:b"\xe8"+_rel32(d["call"],d["cave"]),
        d["copy_call"]:b"\xe8"+_rel32(d["copy_call"],d["cave"]+len(a)),
        d["cave"]:a+b,d["storage"]:bytes(F.SIZE)}
    code=N(flags=2,executable=True,writable=False,vaddr=0x10000,vsize=0x10000,raw_size=0x10000)
    data=N(flags=2,executable=False,writable=True,vaddr=0x30000,vsize=0x1000,raw_size=0x1000)
    x=N(section_of_va=lambda va:code if va<0x20000 else data,read_va=lambda va,n:mapped.get(va))
    assert F.validate(x,d)[1]==a+b
    mapped[d["copy_call"]]=bytes(5)
    with pytest.raises(PatchError):F.validate(x,d)
    with pytest.raises(PatchError):F.validate(x,{**d,"copy_call":d["call"]})

def test_link_refuses_ambiguous_or_truncated(monkeypatch):
    a=N(sha256=lambda:"a"*64);res=N(xbe=a)
    monkeypatch.setattr(F.fmv_selector,"inspect",lambda *a,**k:{"truncated":False})
    monkeypatch.setattr(F.fmv_copy_flow,"inspect",lambda *a,**k:{"truncated":False,"leads":[]})
    monkeypatch.setattr(F.fmv_resource_link,"inspect",lambda *a,**k:{"links":[{},{}]})
    with pytest.raises(PatchError,match="one non-truncated"):F.linked_calls(a,res)
