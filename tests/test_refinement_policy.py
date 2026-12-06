from types import SimpleNamespace as NS
import struct
from xbetune.patch import Recipe
from xbetune.reports import plan_hash
from xbetune.refinement_policy import rejection,retained_parent,retention,working_hashes,audit

def pool(cut):
    old=b"\xc7\x05"+struct.pack("<I",0x20000)
    return Recipe("pool","Pool capacity",0x12340,old+struct.pack("<I",30<<20),old+struct.pack("<I",(30-cut)<<20),
                  category="original-mode tagged pool capacity",group="pool")
def candidate(key,*recipes):
    return NS(key=key,kind="generated",value=NS(recipes=recipes))
def test_failed_standalone_capacity_blocks_combinations_but_not_smaller_cut():
    a,b,c=pool(4),pool(6),pool(8)
    display=Recipe("display","Display",0x13500,b"0",b"1")
    s={"memory_preparation":{"optimization_trials":[
        {"plan_sha256":plan_hash([a]),"family":"sites:12340:10","capacity_cut_bytes":4<<20,"outcome":"works"},
        {"plan_sha256":plan_hash([b]),"family":"sites:12340:10","capacity_cut_bytes":6<<20,"outcome":"crash"}]}}
    assert rejection(candidate("a",a,display),s) is None
    assert rejection(candidate("b",b,display),s)
    assert rejection(candidate("c",c,display),s)
    assert working_hashes(s)=={plan_hash([a])}
    assert audit([candidate("a",a,display),candidate("b",b,display)],s)["rejected_count"]==1
def test_hd_failure_does_not_condemn_standalone_group():
    a=pool(4);sha="a"*64
    s={"history":[{"key":"hd","sha256":"b"*64,"outcome":"crash"}],"memory_preparation":{"optimization_trials":[{"plan_sha256":plan_hash([a]),"patched_sha256":sha,"outcome":"works"}]}}
    assert working_hashes(s)=={plan_hash([a])}
    s["history"].append({"key":"retest","sha256":sha,"outcome":"crash"})
    assert not working_hashes(s)
def test_retention_is_exact_and_revokes_failed_parent():
    a,b=pool(4),pool(6);display=Recipe("display","Display",0x13500,b"0",b"1")
    prev=candidate("old",a,display);new=candidate("new",b,display)
    s={"history":[{"key":"old","outcome":"works","sha256":"a"*64}]}
    assert retained_parent([prev,new],s) is prev
    assert retention(new,prev)==500
    s["history"].append({"key":"retest","outcome":"freeze","sha256":"a"*64})
    assert retained_parent([prev,new],s) is None

def test_pool_pressure_ranks_only_related_capacity_backoff():
    from xbetune.refinement_policy import pool_backoff
    d=Recipe("display","Display",0x13500,b"0",b"1")
    a,b=pool(4),pool(6)
    parent=candidate("old",b,d);new=candidate("smaller",a,d)
    hint={"code":"offline_pool_pressure"}
    assert pool_backoff(new,parent,hint)==2
    assert pool_backoff(candidate("stock-heap",d),parent,hint)==1
    assert pool_backoff(candidate("unrelated",a),parent,hint)==0
    assert pool_backoff(new,parent,{"code":"graphics_call_error"})==0

def test_legacy_trial_rows_without_plan_hash_remain_distinct():
    from xbetune.memory_trial_policy import retained_working
    a={"outcome":"works","matching_hd_plans":["a"*64]}
    b={"outcome":"freeze","matching_hd_plans":["b"*64]}
    assert retained_working([a,b])==[a]
