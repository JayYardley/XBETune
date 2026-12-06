from xbetune.surface_sample_consensus import Consensus
def test_requires_repeated_matching_graph():
    c=Consensus()
    sample={"render_targets":[{"role":"color","dimensions":[640,480]},{"role":"depth","dimensions":[640,480]}],"runtime_viewports":[{"dimensions":[640,480]}]}
    assert c.observe(sample)==1
    assert c.observe({**sample,"render_targets":list(reversed(sample["render_targets"]))})==2
    assert c.observe({**sample,"runtime_viewports":[{"dimensions":[320,240]}]})==1
    assert c.observe({**sample,"fault_flags":1})==0
    assert c.observe(sample)==1
    assert c.observe({"render_targets":[]})==0
def test_ambiguity_resets_graph():
    c=Consensus();v={"render_targets":[{"role":"backbuffer"}]}
    assert c.observe(v)==1
    assert c.observe({**v,"surface_graph_ambiguities":1})==0
    assert c.observe(v)==1
