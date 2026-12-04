from xbetune import gameplay_integrity as G,reports as R
from xbetune.failure_diagnosis import classify

def test_specific_regressions_preserved_and_routed():
    for k,(outcome,label,advice) in G.SYMPTOMS.items():
        r=R.manifest_report({"source_sha256":"a"*64,"patched_sha256":"b"*64},
                            {"outcome":outcome,"baseline":"yes","gameplay_symptom":k},{})
        assert r["gameplay_symptom"]==k
        assert R.valid(r)
        got=classify(r)
        assert got["code"]=="gameplay_"+k and got["next_action"]==advice
        assert not got["memory_priority"]
    assert G.clean("animation","works") is None
    assert G.clean("random report text") is None

def test_partial_success_is_not_full_compatibility():
    r=G.coverage({"boot_menu":"pass","gameplay_controls_animation":"fail"})
    assert r["failed"]==["gameplay_controls_animation"]
    assert "native_resolution" in r["unverified"]
    assert not r["all_checks_reported_pass"] and not r["automatic_promotion_allowed"]
    assert not G.coverage({k:"pass" for k in G.CHECKS})["automatic_promotion_allowed"]
