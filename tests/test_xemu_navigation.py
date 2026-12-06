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

def test_matching_input_after_action_is_recorded_without_gameplay_claim():
    p=Pad();n=Navigation(lambda:p,keyboard=True)
    n.observe({"successful_polls":10,"start_polls":0})
    n.tick(0);n.tick(3)
    n.observe({"successful_polls":14,"start_polls":1})
    assert n.report()["action_feedback"][0]["action"]=="start"
    assert not n.report()["gameplay_verified"]
def test_black_frames_are_not_navigation_feedback():
    n=Navigation(lambda:Pad(),keyboard=True)
    n.observe_frame({"near_black":True,"luma_grid":[0]*144})
    assert n.frame_last is None
    n.observe_frame({"near_black":False,"luma_grid":[30]*144})
    n.observe_frame({"near_black":False,"luma_grid":[80]*144})
    assert n.report()["visual_change_count"]==1
