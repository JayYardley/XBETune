from xbetune.diagnostic_coverage import Coverage,projected
def useful(row,kind):return row.get("observed",False)
def test_new_peak_extends_collection():
    c=Coverage([{"kind":"arena_highwater_observation"}],0)
    row={"component":0,"kind":"arena_highwater_observation","observed":True,"peak_observed_bytes":100}
    for n in (1,100,121):c.observe(n,[row],useful)
    assert c.ready(121)
    c.observe(122,[{**row,"peak_observed_bytes":200}],useful)
    assert not c.ready(122)
    c.observe(153,[{**row,"peak_observed_bytes":200}],useful)
    assert c.ready(153)
    assert c.results(153,True)[0]["sample_window_complete"]
def test_missing_component_is_not_verified():
    c=Coverage([{"kind":"memory_timing_observation"},{"kind":"surface_graph_observation"}],0)
    for n in (1,120,130):c.observe(n,[{"component":0,"kind":"memory_timing_observation","observed":True}],useful)
    assert not c.ready(130)
    assert c.expired(360)
    assert c.report(130)["missing_components"]==["surface_graph_observation"]
    assert not c.results(130,False)[0]["sample_window_complete"]
def test_projection_does_not_inherit_run_sample_count():
    r={"kind":"unified_observation","patched_sha256":"same","sample_count":99,"sample_window_complete":True,"components":[{"kind":"memory_timing_observation","sample_count":4,"sample_window_complete":False}]}
    row=projected(r)[0]
    assert row["patched_sha256"]=="same" and row["sample_count"]==4 and not row["sample_window_complete"]

def test_independent_component_can_complete_at_deadline():
    c=Coverage([{"kind":"memory_timing_observation"},{"kind":"surface_graph_observation"}],0)
    row={"component":0,"kind":"memory_timing_observation","observed":True,"panel_updates":1}
    for now in (1,140,355):c.observe(now,[row],useful)
    assert not c.ready(360)
    assert c.results(360,True)[0]["sample_window_complete"]
    c.observe(361,[{**row,"panel_updates":0}],useful)
    assert not c.results(361,True)[0]["sample_window_complete"]


def test_optional_fmv_does_not_hold_up_normal_window_or_claim_coverage():
    c=Coverage([{"kind":"memory_timing_observation"},{"kind":"fmv_resource_trace"}],0)
    mem={"component":0,"kind":"memory_timing_observation","observed":True}
    for t in (1,120,130):c.observe(t,[mem],useful)
    assert c.ready(130)
    assert c.report(130)["missing_components"]==["fmv_resource_trace"]
    assert c.report(130)["optional_components"]==["fmv_resource_trace"]
    movie={"component":1,"kind":"fmv_resource_trace","observed":True,"fmv_trace_events":32}
    for t in (131,132,133):c.observe(t,[movie,mem],useful)
    assert c.ready(133)
    assert not c.results(133,True)[1]["sample_window_complete"]
    c.observe(134,[{**movie,"fmv_trace_events":1}],useful)
    assert c.reset and not c.ready(134)
