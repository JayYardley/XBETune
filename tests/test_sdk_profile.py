from types import SimpleNamespace as N
from xbetune.sdk_profile import profile,timing_slots
def test_sdk_builds_and_kernel_capability_are_independent():
    x=N(libs=[N(name="D3D8LTCG",build=5558),N(name="XAPI",build=5849)],
        kernel_imports={0x10000:125,0x10004:181},
        section_of_va=lambda a:N(flags=2),read_va=lambda a,n:bytes(n))
    p=profile(x)
    assert p["graphics_builds"]==[5558] and p["xapi_builds"]==[5849]
    assert p["graphics_abi_family"]=="ltcg" and p["timing"]=="interrupt_time"
    assert p["runtime_kernel_build"] is None and not p["calling_convention_verified"]
    assert timing_slots(x)==[0x10000,None,0x10004]
    x.kernel_imports[0x10008]=125
    assert profile(x)["timing"]=="unavailable"
