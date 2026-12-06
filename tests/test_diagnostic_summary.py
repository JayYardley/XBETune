from xbetune.diagnostic_summary import summary
from xbetune.native_continuation import resume_fixed_validation
def test_partial_suite_keeps_observations():
    s={"source_sha256":"a","hardware":{"ram_mb":64},"native_continuation":{"suite_revision":172,"emulator_paused":True,"suite_status":"interrupted","emulator_result":{"status":"unavailable","reason":"Storage intersects a discovered function"},"emulator_trials":[{"kind":"memory_timing_observation","verified_observation":True,"result":{"original_game_sha256":"a","sample_count":115,"memory_sample_valid":True,"total_physical_pages":16384,"available_pages":2188,"minimum_available_pages":1374}}]}}
    assert summary(s)["minimum_mib"]==1374/256
    assert resume_fixed_validation(s)
    assert not s["native_continuation"].get("emulator_paused")
    assert summary(s)["verified"]==1
    assert not resume_fixed_validation(s)
def test_no_unverified_memory_claim():
    s={"source_sha256":"a","hardware":{"ram_mb":64},"native_continuation":{"emulator_trials":[{"verified_observation":True,"result":{"original_game_sha256":"different","memory_sample_valid":True,"total_physical_pages":16384,"available_pages":2188,"minimum_available_pages":1374}}]}}
    assert "minimum_mib" not in summary(s)
    assert summary(s)["verified"]==0
