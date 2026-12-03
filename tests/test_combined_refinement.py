from types import SimpleNamespace
from xbetune import combined_refinement as F
from xbetune.patch import Recipe
from xbetune.reports import plan_hash

def candidate(va,savings):
    return SimpleNamespace(recipes=(Recipe(str(va),"test",va,b"\x02",b"\x01"),),estimated_color_savings_bytes=savings)
def history(e,outcome):
    return {"key":"plan:"+plan_hash(e.recipes),"outcome":outcome}
def test_refinement_order():
    a,b,c=candidate(0x10000,1),candidate(0x10001,2),candidate(0x10002,3)
    options=[(1,a),(1,b),(2,c)]
    assert F.choose(options,[]) is b
    assert F.choose(options,[history(b,"freeze")]) is a
    assert F.choose(options,[history(b,"freeze"),history(a,"black_screen")]) is c
    assert F.choose(options,[history(b,"freeze"),history(a,"works")]) is None
    assert F.choose(options,[history(b,"freeze"),history(a,"black_screen"),history(c,"freeze")]) is None
def test_requires_failed_combined_parent():
    s={"phase":"exhausted","hardware_confirmed":True,"hardware":{"environment":"original_xbox"},"history":[{"stage":F.BASE,"outcome":"black_screen"}]}
    assert F.eligible(s)
    assert not F.eligible({**s,"phase":"test"})
    assert not F.eligible({**s,"history":[{"stage":F.BASE,"outcome":"works"}]})
    assert not F.eligible({**s,"history":[{"stage":F.PREFIX+str(i),"outcome":"freeze"} for i in range(3)]})
