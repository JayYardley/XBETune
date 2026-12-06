from xbetune.sampling_policy import SamplingPolicy

def test_manual_never_expires_or_auto_completes():
    p=SamplingPolicy(True)
    assert not p.expired(1000,70)
    assert not p.auto_complete(True)

def test_foreground_takeover_requires_verified_guest():
    p=SamplingPolicy()
    assert not p.observe(1,True,False)
    assert not p.observe(10,True,True)
    assert not p.observe(11,False,True)
    assert not p.observe(20,True,True)
    assert p.observe(22,True,True)
    assert not p.expired(1000,70) and not p.auto_complete(True)

def test_automatic_keeps_deadline():
    p=SamplingPolicy()
    assert p.expired(70,70) and p.auto_complete(True)
