from xbetune.online_safety import WARNING,HARDWARE_WARNING,notice
from xbetune.test_guidance import pacing_test

def test_offline_warning_not_a_compatibility_claim():
    n=notice()
    assert n["recommended_use"]=="offline_only"
    assert n["online_compatibility"]=="unverified"
    assert n["network_blocking_implemented"] is False
    assert "Insignia" in WARNING and "everyone" in WARNING and "Halo 2 at 60 FPS" in WARNING
    assert "original, unmodified game and stock clocks" in WARNING
    assert WARNING in pacing_test()
    assert "hardware damage" in HARDWARE_WARNING
