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

def test_measured_heap_ladder_keeps_working_cut_and_respects_failure_ceiling():
    m=1024*1024
    rows=[{**row(str(c),"P","tagged_pool_capacity"),"capacity_cut_bytes":c*m,"measured_capacity_ladder":True} for c in (1,2,3)]
    assert [r["experiment"].recipes for r in eligible(rows,[],lambda x:x)]==["1","2","3"]
    tried=[{"plan_sha256":"1","family":"P","outcome":"works","capacity_cut_bytes":m}]
    assert [r["experiment"].recipes for r in eligible(rows,tried,lambda x:x)]==["2","3"]
    tried.append({"plan_sha256":"3","family":"P","outcome":"freeze","capacity_cut_bytes":3*m})
    assert [r["experiment"].recipes for r in eligible(rows,tried,lambda x:x)]==["2"]
    tried.append({"plan_sha256":"2","family":"P","outcome":"works","capacity_cut_bytes":2*m})
    assert not eligible(rows,tried,lambda x:x)
    assert terminal(tried)=="tested_working"

def test_legacy_working_pool_does_not_authorize_larger_unmeasured_trial():
    rows=[{**row("new","P","tagged_pool_capacity"),"capacity_cut_bytes":2*1024*1024,"measured_capacity_ladder":True}]
    assert not eligible(rows,[{"plan_sha256":"old","family":"P","outcome":"works"}],lambda x:x)

def test_root_pool_budget_is_bounded_and_independent():
    from xbetune.memory_trial_policy import budget
    assert budget({})==4
    assert budget({"runtime_tagged_pool_trial_count":3})==8
    assert budget({"runtime_tagged_pool_trial_count":3,"optimization_generation_start":9})==12

def test_later_exact_failure_revokes_working_capacity_and_larger_cuts():
    from xbetune.memory_trial_policy import effective_trials,retained_working
    m=1024*1024
    trials=[{"family":"P","capacity_cut_bytes":n*m,"plan_sha256":str(n),"patched_sha256":str(n)*64,"outcome":"works"} for n in (2,4,6,7)]
    history=[{"sha256":"6"*64,"outcome":"freeze"},{"sha256":"f"*64,"outcome":"crash"}]
    effective=effective_trials({"optimization_trials":trials},history)
    assert trials[2]["outcome"]=="works"
    assert effective[2]["revoked_by_exact_retest"]
    assert [v["capacity_cut_bytes"] for v in retained_working(effective)]==[2*m,4*m]
    assert effective_trials({"optimization_trials":trials},[{"sha256":"a"*64,"outcome":"crash"}])==trials

def test_conflicting_working_and_failed_plan_not_retained():
    from xbetune.memory_trial_policy import retained_working
    assert retained_working([{"plan_sha256":"a","outcome":"works"},{"plan_sha256":"a","outcome":"freeze"}])==[]
