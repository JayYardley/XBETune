from xbetune.debug_coverage import coverage

def test_candidate_coverage_is_not_injection():
    m={"source_sha256":"a"*64,"patched_sha256":"b"*64}
    result=coverage("Engine/game.xbe",m,"xbetune-2.ini",{"existing_imports_eligible":True})
    assert result["instrumentation"]=="not_installed"
    assert not result["automatic_injection_authorized"]
    assert result["path"]=="Engine/game.xbe"
    assert "engine/game.xbe" in result["hardware_section"]
    assert result["hardware_section"]!=coverage("Extras/game.xbe",m,"xbetune-2.ini")["hardware_section"]
