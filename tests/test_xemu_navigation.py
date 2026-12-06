from xbetune.xemu_navigation import Navigation

class Pad:
    name="fake"
    def __init__(self):self.events=[]
    def send(self,a):self.events.append(a)
    def close(self):self.send(None)

def test_navigation_starts_after_identity_and_releases():
    pad=Pad();nav=Navigation(lambda:pad)
    for t in (10,12,13,14,15,16):nav.tick(t)
    assert pad.events==["start",None,"a",None]
    nav.close();assert pad.events[-1] is None
    assert nav.report()["gameplay_verified"] is False
    assert len(nav.report()["actions_sent"])==2

def test_missing_virtual_pad_does_not_fail_diagnostics():
    def fail():raise OSError("driver absent")
    n=Navigation(fail);n.tick(5);n.close()
    assert n.report()["actions_sent"]==[]
    assert n.report()["reason"]
