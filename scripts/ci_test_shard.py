"""Deterministic whole-file test partition for independent CI runners.

Each runner collects the normal pytest suite, then selects its assigned
files. Keep each file together to avoid splitting module fixtures. Greedy
balancing uses collected test counts, not assumed execution durations.
"""
import os
from collections import Counter
import pytest

def partition(nodeids, count):
    if type(count) is not int or count<1:raise ValueError("Invalid shard count")
    weights=Counter(v.split("::",1)[0] for v in nodeids)
    buckets=[set() for _ in range(count)]
    totals=[0]*count
    for path,weight in sorted(weights.items(),key=lambda v:(-v[1],v[0])):
        i=min(range(count),key=lambda j:(totals[j],j))
        buckets[i].add(path);totals[i]+=weight
    return buckets

@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config,items):
    try:
        count=int(os.environ["XBETUNE_CI_SHARDS"])
        shard=int(os.environ["XBETUNE_CI_SHARD"])
    except (KeyError,ValueError) as exc:raise pytest.UsageError("Set CI shard and shard count") from exc
    if not 1<=shard<=count<=16:raise pytest.UsageError("Invalid CI shard")
    buckets=partition([v.nodeid for v in items],count)
    chosen=buckets[shard-1]
    selected=[v for v in items if v.nodeid.split("::",1)[0] in chosen]
    deselected=[v for v in items if v.nodeid.split("::",1)[0] not in chosen]
    if not selected:raise pytest.UsageError("Empty CI shard")
    reporter=config.pluginmanager.get_plugin("terminalreporter")
    if reporter:reporter.write_line(f"CI shard {shard}/{count}: {len(selected)} of {len(items)} collected tests in {len(chosen)} files")
    config.hook.pytest_deselected(items=deselected)
    items[:]=selected
