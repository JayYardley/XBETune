
import pytest
from xbetune import auto_pipeline as A

def test_fallback_is_per_session_and_explicit(tmp_path):
    s={"phase":"baseline"}
    A.set_scaled_fallback(tmp_path,s,True)
    assert s["allow_scaled_output"] is True and s["phase"]=="baseline"
    A.set_scaled_fallback(tmp_path,s,False)
    assert s["allow_scaled_output"] is False
    s["phase"]="test"
    with pytest.raises(A.PipelineError):A.set_scaled_fallback(tmp_path,s,True)
    assert s["allow_scaled_output"] is False

def test_exhausted_fallback_only_after_working_baseline_and_within_budget(tmp_path):
    baseline={"key":"baseline","outcome":"works"}
    failed={"key":"plan:one","outcome":"black_screen"}
    s={"phase":"exhausted","history":[baseline,failed],"hardware_confirmed":True,"current":{"directory":"test-1"}}
    A.set_scaled_fallback(tmp_path,s,True)
    assert s["phase"]=="prepare" and s["current"] is None and s["history"]==[baseline,failed]
    for history in ([{"key":"baseline","outcome":"crash"}],[baseline,{"key":"plan:one","outcome":"works"}],[baseline]+[failed]*A.MAX_TESTS):
        t={"phase":"exhausted","history":history,"hardware_confirmed":True}
        with pytest.raises(A.PipelineError):A.set_scaled_fallback(tmp_path,t,True)
    t={"phase":"blocked","history":[baseline],"hardware_confirmed":True,"multi_summary":{"found":2}}
    with pytest.raises(A.PipelineError):A.set_scaled_fallback(tmp_path,t,True)
