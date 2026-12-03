import struct
import pytest
from xbetune import arena_sampler as S,reports
from xbetune.xbdm_reader import DebugError
from tests.test_arena_capacity import image

def test_sampled_peak_and_privacy():
    x,res=image()
    a=S.candidates(x,res)[0][0]
    base=0x200000
    def raw(n):return struct.pack("<III",base,base+n,base+a.capacity)
    readings=iter([raw(256),raw(256),raw(768),raw(1024),raw(2048),raw(2048),raw(512),raw(512)])
    class Fake:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):
            if va==a.base:
                assert n==12
                return next(readings)
            return x.read_va(va,n)
    s=S.capture(x,res,Fake(),attempts=4,pause=lambda _:None)
    assert s["valid_samples"]==3 and s["skipped_samples"]==1
    assert s["current_observed_bytes"]==512 and s["peak_observed_bytes"]==2048
    assert s["cursor_decreases"]==1 and s["minimum_observed_remaining_bytes"]==2048
    report={"patched_sha256":x.sha256(),"baseline":"yes","outcome":"black_screen"}
    assert reports.add_probe_sample(report,{**s,"pointer":base})
    assert "pointer" not in report["stage_probe"]
    assert "Unobserved peaks" in reports.advice(report)[0]
    assert not reports.add_probe_sample(report,{**s,"peak_observed_bytes":4097})
    assert not reports.add_probe_sample(report,{**s,"patched_sha256":"b"*64})

def test_remote_mismatch_and_moved_arena():
    x,res=image();a=S.candidates(x,res)[0][0]
    class Wrong:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):return bytes(n)
    with pytest.raises(DebugError,match="code signature"):S.capture(x,res,Wrong(),attempts=1)
    vals=iter([0x200000,0x200000,0x300000,0x300000])
    class Moved(Wrong):
        def read_probe_bytes(self,va,n,regions):
            if va==a.base:
                b=next(vals);return struct.pack("<III",b,b+256,b+a.capacity)
            return x.read_va(va,n)
    with pytest.raises(DebugError,match="backing address changed"):S.capture(x,res,Moved(),attempts=2,pause=lambda _:None)

def test_uninitialized_and_invalid_selection():
    x,res=image();a=S.candidates(x,res)[0][0]
    class Uninitialized:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):
            return bytes(n) if va==a.base else x.read_va(va,n)
    with pytest.raises(DebugError,match="No stable"):S.capture(x,res,Uninitialized(),attempts=1)
    with pytest.raises(DebugError,match="rank"):S.capture(x,res,Uninitialized(),rank=128,attempts=1)
    with pytest.raises(DebugError,match="settings"):S.capture(x,res,Uninitialized(),attempts=121)
