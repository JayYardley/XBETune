import struct
from types import SimpleNamespace as NS
from xbetune import pushbuffer_recovery as P
from xbetune.test_lab import Experiment
from dataclasses import replace
import pytest

def test_only_checked_group_can_be_combined(monkeypatch):
    cap=0x80000;g=0x30000
    row={"capacity_global_va":g,"capacity_bytes":cap,"segment_bytes":0x8000,"writer_vas":[0x10000,0x20000]}
    raw=b"\xc7\x05"+struct.pack("<2I",g,cap)
    x=NS(read_va=lambda va,n:raw)
    monkeypatch.setattr(P,"discover",lambda *a:[row])
    mem=P.candidates(x,None)[0]
    assert len(mem.recipes)==2
    assert all(r.new[-4:]==struct.pack("<I",cap//2) for r in mem.recipes)
    assert P.split(x,None,mem)==mem
    with pytest.raises(ValueError):P.split(x,None,replace(mem,recipes=mem.recipes[:1]))
    assert all(len(r.expected)==len(r.new)==10 for r in mem.recipes)

def test_no_unrecognized_layout():
    assert not P.discover(NS(),None)
