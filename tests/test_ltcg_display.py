from types import SimpleNamespace
from xbetune import ltcg_display as L

class Fake:
    def __init__(self):
        self.sha=L.SHA
        self.data={0x117215:L.u32(640),0x11721d:L.u32(480),
            0x119e17:bytes.fromhex("a160452400"),0x119e1c:bytes.fromhex("8b0d64452400"),
            0x17658:L.u32(480),0x17673:L.u32(640),0xaac31:L.u32(640),0xaac3b:L.u32(480),
            0x117231:bytes.fromhex("896c2450896c2454"),0x119e84:bytes.fromhex("896c2450896c2454")}
    def sha256(self):return self.sha
    def section_of_va(self,va):return SimpleNamespace(executable=True,flags=6,vaddr=0,vsize=0x200000,raw_size=0x200000)
    def read_va(self,va,n):return self.data.get(va)

def test_complete_group_and_wrong_revision():
    x=Fake();e=L.exact_experiment(x,L.TARGET)
    assert len(e.recipes)==10 and not L.preflight(x,e)
    e.recipes=e.recipes[:-1]
    assert L.preflight(x,e)
    x.data[0x117215]=b"bad!"
    assert L.exact_experiment(x,L.TARGET) is None
    x=Fake();x.sha="0"*64
    assert L.exact_experiment(x,L.TARGET) is None


def test_exact_request_requires_identical_replay(monkeypatch):
    from xbetune import runtime_graphics
    original=Fake();original.data[0x117215]=L.u32(640)
    exp=L.exact_experiment(original,L.TARGET)
    class Candidate:
        data=b"candidate"
        def sha256(self):return "c"*64
    c=Candidate()
    m={"source_sha256":L.SHA,"patched_sha256":c.sha256(),"stage":exp.key,
       "target_resolution":list(L.TARGET),"patch_ids":[r.id for r in exp.recipes]}
    monkeypatch.setattr(runtime_graphics,"checked_session",lambda *a:SimpleNamespace(xbe=SimpleNamespace(data=b"candidate")))
    assert L.reviewed_request(original,c,m)==L.TARGET
    assert L.reviewed_request(original,c,{**m,"patch_ids":m["patch_ids"][:-1]}) is None
    assert L.reviewed_request(original,c,{**m,"stage":"unrelated"}) is None
    assert L.reviewed_request(original,c,{**m,"target_resolution":[640,480]}) is None
    c.data=b"altered"
    assert L.reviewed_request(original,c,m) is None

def test_isolated_ltcg_groups_reconstruct_exactly():
    x=Fake()
    a,b=L.isolation_experiments(x,L.TARGET)
    assert len(a.recipes)==3 and len(b.recipes)==7
    assert {r.va for r in a.recipes}=={0x119e17,0x119e1c,0x119e84}
    assert {r.va for r in a.recipes} < {r.va for r in b.recipes}
    assert not L.preflight(x,a) and not L.preflight(x,b)
    a.recipes=a.recipes[:-1]
    assert L.preflight(x,a)

def test_conditional_caller_annotation_is_not_order():
    fn=0x4000
    ins=[(0x1000,2,"jne","0x1007"),(0x1002,5,"call","0x4000"),(0x1007,1,"ret","")]
    res=SimpleNamespace(xrefs={fn:[0x1002]},disasm_function=lambda va:ins)
    assert L.caller_roles(res,fn)==[{"caller_va":0x1002,"locally_bypassed_by_branch":True}]

def test_reviewed_720p_requests_match_mode_row_flags():
    from xbetune.video_table import selector_flag_contract
    for selector in (0x00430104,0x00430204):
        c=selector_flag_contract({"selector":selector})
        assert c["required_flags"]==0x50 and c["capability_mask"]==0x20000
        assert not c["verified_selector"]
    e=L.exact_experiment(Fake(),L.TARGET)
    assert all(r.new==bytes.fromhex("c744245050000000") for r in e.recipes if "flags" in r.description)
