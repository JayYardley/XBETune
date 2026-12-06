from types import SimpleNamespace
from xbetune.memory_trial_policy import capacities,eligible,terminal,MAX_TRIALS
def row(key,family,kind,rank=0):
    return {"experiment":SimpleNamespace(recipes=key,touched=(kind,)),"family":family,"retry_rank":rank}
def test_smaller_page_aligned_trials():
    m=1024*1024
    assert capacities(16*m,14*m)==(14*m,15*m,15*m+m//2)
    assert capacities(16*m,16*m-4096)==()
def test_independent_families_before_retry():
    rows=[row("a","A","arena_capacity",-2),row("b","A","arena_capacity",-1),row("c","B","arena_capacity"),row("d","D","MSAA")]
    tried=[{"plan_sha256":"a","family":"A","outcome":"black_screen"}]
    assert [r["experiment"].recipes for r in eligible(rows,tried,lambda x:x)]==["c","d","b"]
    tried.append({"plan_sha256":"c","family":"B","outcome":"works"})
    assert [r["experiment"].recipes for r in eligible(rows,tried,lambda x:x)]==["d","b"]
    assert terminal(tried)=="tested_working"
def test_working_family_suppresses_smaller_trials():
    rows=[row("a","A","arena_capacity"),row("b","A","arena_capacity")]
    assert eligible(rows,[{"plan_sha256":"a","family":"A","outcome":"works"}],lambda x:x)==[]
