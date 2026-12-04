from xbetune.diagnostic_budget import estimate
import pytest

def test_aligned_budget_and_overlay_reserve():
    a=estimate(3001,7001)
    assert a["aligned_payload_bytes"]==10016
    assert a["overlay_limits"]["advanced"]["fits_byte_budget"]
    assert not a["section_placement_verified"]
    assert not estimate(8192,24577)["fits_payload"]
    assert not estimate(4096,18432)["overlay_limits"]["advanced"]["fits_byte_budget"]
    with pytest.raises(ValueError):estimate(0,100)
