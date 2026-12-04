import struct
from types import SimpleNamespace as S
import pytest
from tests.synth import build,TEXT
from xbetune.xbe import Xbe
from xbetune.disasm import disasm
from xbetune.symbols import SIGS
from xbetune import scale_experiment as E,scale_paths as P
from xbetune.patch import PatchError
from xbetune.runtime_graphics import checked_session

def fixture():
    x=Xbe(build(width=1280,height=720))
    fn=TEXT+0xd00;target=TEXT+0xe00
    raw=b"\x68"+struct.pack("<f",1.)+b"\x68"+struct.pack("<f",1.)+b"\xe8"+struct.pack("<i",target-(fn+15))+b"\xc3"
    off=x.va_to_off(fn);x.data[off:off+len(raw)]=raw
    off=x.va_to_off(target);x.data[off:off+3]=b"\xc2\x08\x00"
    f=S(va=fn,size=len(raw),calls=[(fn+10,target)])
    g=S(va=target,size=3,calls=[])
    # Known synthetic entry stores are exact imm32 instructions.
    ins=disasm(x.read_va(TEXT,30),TEXT)
    sites=[]
    for role,imm in (("width",1280),("height",720)):
        va,n,m,o=next(v for v in ins if v[2]=="mov" and x.read_va(v[0]+v[1]-4,4)==struct.pack("<I",imm))
        sites.append({"role":role,"imm":imm,"imm_va":va+n-4,"insn_va":va,"insn_len":n})
    display=S(category="resolution_setup",data={"linked":"Direct3D_CreateDevice","width":1280,"height":720,"sites":sites})
    res=S(xbe=x,funcs={fn:f,target:g},symbols={target:S(base=P.SCALE,ltcg=False,sig=SIGS[P.SCALE])},
          findings=[display],branch_destinations=set(),xrefs={})
    res.disasm_function=lambda va:disasm(x.read_va(fn,len(raw)),fn) if fn<=va<fn+len(raw) else disasm(x.read_va(target,3),target)
    return x,res,fn,target

def test_scale_experiment_changes_only_two_immediates():
    x,r,fn,_=fixture();old=bytes(x.data)
    exp=E.experiment(x,r,.875)
    assert len(exp.recipes)==2
    assert {v.va for v in exp.recipes}=={fn+1,fn+6}
    s=checked_session(x,list(exp.recipes))
    assert s.xbe.read_va(fn+1,4)==s.xbe.read_va(fn+6,4)==struct.pack("<f",.875)
    assert s.xbe.read_va(TEXT,30)==x.read_va(TEXT,30)
    assert bytes(x.data)==old
    s.rollback_all()
    assert bytes(s.xbe.data)==old

def test_scale_refusals():
    x,r,fn,target=fixture()
    with pytest.raises(PatchError):E.experiment(x,r,.5)
    r.branch_destinations.add(fn+5)
    with pytest.raises(PatchError):E.experiment(x,r,.75)
    r.branch_destinations.clear()
    r.findings[0].data["width"]=640
    with pytest.raises(PatchError):E.experiment(x,r,.75)
    r.findings[0].data["width"]=1280
    r.xrefs[fn+2]=[fn]
    with pytest.raises(PatchError):E.experiment(x,r,.75)
