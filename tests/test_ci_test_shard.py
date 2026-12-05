from scripts.ci_test_shard import partition

def test_whole_file_partition_complete_deterministic_and_disjoint():
    items=["a.py::"+str(i) for i in range(7)]+["b.py::"+str(i) for i in range(4)]+["c.py::x","d.py::x"]
    buckets=partition(items,2)
    assert buckets==partition(list(reversed(items)),2)
    assert not buckets[0]&buckets[1]
    assert buckets[0]|buckets[1]=={"a.py","b.py","c.py","d.py"}
    assert abs(sum(i.split("::")[0] in buckets[0] for i in items)-sum(i.split("::")[0] in buckets[1] for i in items))<=1
