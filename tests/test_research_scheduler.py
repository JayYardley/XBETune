from types import SimpleNamespace
from xbetune import research_scheduler as S
from xbetune.memory_trial_policy import eligible

def row(key,family,kind,rank=0,cut=None):
    r={"experiment":SimpleNamespace(recipes=key,touched=(kind,)),
       "family":family,"retry_rank":rank}
    if cut is not None:r.update(capacity_cut_bytes=cut,measured_capacity_ladder=True)
    return r

def order(rows,tried,prefs):
    return [r["experiment"].recipes for r in eligible(rows,tried,lambda x:x,
        family_preferences=prefs)]

def test_probe_routing_preserves_default_and_prioritizes_failure(monkeypatch):
    monkeypatch.setattr(S,"signals",lambda s:frozenset())
    assert S.probe_order({})["arena_highwater_observation"]==0
    monkeypatch.setattr(S,"signals",lambda s:{"allocation_failure","memory_pressure"})
    assert S.probe_order({})["allocation_lifetime_observation"]==0
    monkeypatch.setattr(S,"signals",lambda s:{"surface_unknown"})
    assert S.probe_order({})["surface_graph_observation"]==0
    monkeypatch.setattr(S,"signals",lambda s:{"surface_unknown","memory_pressure"})
    assert S.probe_order({})["arena_highwater_observation"]==0

def test_preferences_do_not_reorder_capacity_ladder_or_bypass_failure(monkeypatch):
    m=1024*1024
    rows=[row("a","A","arena_capacity",cut=m),row("b","A","arena_capacity",cut=2*m),
          row("p","P","tagged_pool_capacity",cut=m//2)]
    monkeypatch.setattr(S,"signals",lambda s:{"arena"})
    p=S.memory_family_preferences(rows,{})
    assert p=={"A":2}
    assert order(rows,[],p)==["a","b","p"]
    tried=[{"family":"A","plan_sha256":"a","capacity_cut_bytes":m,"outcome":"freeze"}]
    assert order(rows,tried,p)==["p"]

def test_independent_family_and_measured_heap_priority_preserved(monkeypatch):
    rows=[row("a","A","arena_capacity",-2),row("b","A","arena_capacity",-1),
          row("p","P","tagged_pool_capacity"),row("g","G","BackBufferCount")]
    monkeypatch.setattr(S,"signals",lambda s:{"arena","memory_pressure"})
    prefs=S.memory_family_preferences(rows,{})
    tried=[{"family":"A","plan_sha256":"a","outcome":"crash"}]
    assert order(rows,tried,prefs)==["p","g","b"]

def test_memory_pressure_prefers_recognized_graphics_not_ring(monkeypatch):
    rows=[row("ring","R","pushbuffer_capacity"),row("buf","B","BackBufferCount")]
    monkeypatch.setattr(S,"signals",lambda s:{"memory_pressure"})
    assert order(rows,[],S.memory_family_preferences(rows,{}))==["buf","ring"]

def test_imported_research_flags_do_not_supply_signals():
    s={"source_sha256":"a"*64,"hardware":{"ram_mb":64},
       "memory_preparation":{"native_research":{"actions":[{"key":"arena"}]}},
       "companion_report":{"actions":[{"key":"allocation_failure"}]}}
    assert not S.signals(s)

def test_hd_hint_cannot_select_known_or_unrelated_candidate():
    c=SimpleNamespace(kind="generated",stage="research-runtime-targets")
    assert S.hd_hint(c,{"surface_graph"})==1
    assert S.hd_hint(c,{"memory_pressure"})==0
    c.kind="known"
    assert not S.hd_hint(c,{"surface_graph"})

def test_no_preference_for_mixed_family(monkeypatch):
    monkeypatch.setattr(S,"signals",lambda s:{"arena"})
    assert not S.memory_family_preferences([row("a","A","arena_capacity"),row("b","A","BackBufferCount")],{})


def test_eligible_fmv_gets_priority_over_unrelated_graphics_not_heaps(monkeypatch):
    rows=[row("ring","R","pushbuffer_capacity"),row("buf","B","BackBufferCount"),
          row("movie","F","fmv_native_format"),row("heap","H","arena_capacity")]
    monkeypatch.setattr(S,"signals",lambda s:{"fmv_resource_chain","memory_pressure"})
    prefs=S.memory_family_preferences(rows,{})
    assert prefs=={"B":1,"F":2}
    assert order(rows,[],prefs)==["heap","movie","buf","ring"]
    assert order(rows,[{"plan_sha256":"movie","family":"F","outcome":"works"}],prefs)==["heap","buf","ring"]
