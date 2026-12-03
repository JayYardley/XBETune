from types import SimpleNamespace
import pytest
from xbetune import frame_topology as T,frame_experiment as F
from xbetune.patch import PatchError

def test_clock_must_be_inside_loop():
    fn=SimpleNamespace(kernel_calls=[],va=0x10000)
    ins=[(0x10000,2,"rdtsc",""),(0x10002,1,"nop",""),(0x10003,2,"cmp","eax, eax"),(0x10005,2,"jne","0x10002")]
    assert T.loop_regions(fn,ins)[0]["clock_inside"] is False
    ins[-1]=(0x10005,2,"jne","0x10000")
    assert T.loop_regions(fn,ins)[0]["clock_inside"] is True
    ins[-1]=(0x10005,2,"jne","0x10001")
    assert T.loop_regions(fn,ins)==[]

def test_simulation_same_loop_named_lead():
    f=SimpleNamespace(va=0x10000,kernel_calls=[],calls=[(0x10000,0x20000),(0x10005,0x30000),(0x1000c,0x30000)])
    ins=[(0x10000,5,"call","0x20000"),(0x10005,5,"call","0x30000"),(0x1000a,2,"jmp","0x10000"),(0x1000c,5,"call","0x30000")]
    res=SimpleNamespace(func_at=lambda a:f,disasm_function=lambda a:ins,funcs={0x30000:SimpleNamespace(name="UpdatePhysics")})
    assert T.simulation_sites(res,0x10000)==[(0x10005,0x30000,"UpdatePhysics")]
    res.funcs[0x30000].name="Update"
    assert T.simulation_sites(res,0x10000)==[]

def test_simulation_gate():
    def windows(rate,spread=.1):
        return [{"calls_per_second":rate,"lower_calls_per_second":rate-spread,"upper_calls_per_second":rate+spread} for _ in range(3)]
    assert F.simulation_comparison(windows(30),windows(30))=="within_tolerance"
    assert F.simulation_comparison(windows(30),windows(60))=="changed"
    assert F.simulation_comparison(windows(30,2),windows(31,2))=="inconclusive"
    with pytest.raises(PatchError):F.simulation_comparison([],windows(30))
