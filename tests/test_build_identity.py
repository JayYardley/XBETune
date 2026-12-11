import pytest
from xbetune.build_identity import metadata
from xbetune.auto_pipeline import DEVELOPMENT_REVISION

def test_exact_build_identity_is_not_hardware_evidence():
    d=metadata("a"*40)
    assert d["product_name"]=="XBETune Suite"
    assert d["development_revision"]==DEVELOPMENT_REVISION and d["commit"]=="a"*40
    assert d["build_origin"]=="ci_checkout"
    assert all(d[k] is False for k in ("physical_xbox_verified","live_adaptive_verified","feature_complete"))
    assert metadata("unknown",local=True)["build_origin"]=="local_unverified_source"
    for v in ("unknown","a"*39,"not a commit"):
        with pytest.raises(ValueError):metadata(v)
