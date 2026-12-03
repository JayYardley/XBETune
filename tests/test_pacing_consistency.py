import struct
from types import SimpleNamespace
import pytest
from xbetune import pacing_consistency as C,frame_experiment as F
from xbetune.patch import PatchError

def windows(counts):
    return [F.rate_window((i*.6,i*.6+.02,0),((i+1)*.6,(i+1)*.6+.02,n),min_gap=C.MIN_GAP,max_gap=C.MAX_GAP) for i,n in enumerate(counts)]

def test_consistency_separates_zero_windows_and_variation():
    a=windows([18]*20);b=windows([36]*16+[0,0,1,36])
    s=C.summarize(b)
    assert s["zero_call_windows"]==2 and s["longest_zero_window_run"]==2 and s["low_activity_windows"]==3
    assert "more_zero_call_windows" in C.compare(a,b)["flags"]
    assert C.compare(a,a)["flags"]==[]
    with pytest.raises(PatchError):C.summarize(a[:-1])
    with pytest.raises(PatchError):C.summarize([{**a[0],"calls":9}]+a[1:])
    with pytest.raises(PatchError):C.summarize([{**a[0],"upper_calls_per_second":10000}]+a[1:])

def test_live_consistency_uses_verified_counter(monkeypatch):
    d={"call":0x20000,"cave":0x21000,"storage":0x30000,"patched_sha256":"b"*64}
    monkeypatch.setattr(F.stage_probe,"validate_descriptor",lambda p:(d,b"hook",b"stub"))
    pair=object.__new__(F.Pair)
    pair.x=SimpleNamespace(sha256=lambda:"a"*64)
    pair.descriptors={"baseline-counter":("unused",d)};pair.simulation=None
    pair.interval=SimpleNamespace(va=0x22000,expected=b"old!",new=b"new!")
    t=[0.0];n=[0];bad=[False]
    class Monitor:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,size,regions):
            if va==d["storage"]:
                t[0]+=.01
                return struct.pack("<I",n[0])
            return {d["call"]:b"hook",d["cave"]:b"stub",pair.interval.va:b"bad!" if bad[0] else b"old!"}[va]
    def pause(dt):t[0]+=dt;n[0]+=15
    result=pair.measure("baseline-counter",Monitor(),clock=lambda:t[0],pause=pause,consistency=True)
    assert result["schema"]=="xbetune-pacing-consistency-v1"
    assert len(result["windows"])==20 and result["consistency"]["zero_call_windows"]==0
    assert result["median_calls_per_second"]==pytest.approx(15/.51)
    bad[0]=True
    with pytest.raises(PatchError,match="Running build"):pair.measure("baseline-counter",Monitor(),clock=lambda:t[0],pause=pause,consistency=True)
    bad[0]=False
    with pytest.raises(PatchError,match="cancelled"):pair.measure("baseline-counter",Monitor(),clock=lambda:t[0],pause=pause,consistency=True,stopped=lambda:True)
