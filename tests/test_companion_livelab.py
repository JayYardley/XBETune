import hashlib,hmac,struct
import pytest
from xbetune import companion_live_wire as c
from xbetune import companion_livelab as lab

KEY=bytes(range(1,33))
KEY2=bytes(range(33,65))
KEY3=bytes(range(65,97))
TITLE=0x4b550001
ROOT=c.Member(TITLE,hashlib.sha256(b"root").digest(),c.relative_path_sha256("default.xbe"))
CHILD=c.Member(TITLE,hashlib.sha256(b"child").digest(),c.relative_path_sha256("nested/game.xbe"))


class Clock:
    now=0
    def __call__(self):return self.now


def sign(domain,body,key=KEY):
    return body+hmac.digest(key,domain+body,"sha256")


def boot(sid=42,member=ROOT,epoch=7,nonce=b"a"*16,*,key=KEY):
    return sign(b"XBETune Companion XBI1 boot identity v1",
        struct.pack("<4sHHIQII16s32s32s32sI16s",b"XBI1",1,1,160,sid,
        member.title_id,epoch,nonce,member.xbe_sha256,member.path_sha256,
        member.ini_sha256,int(any(member.ini_sha256)),bytes(16)),key)


def telem(sid=42,seq=1,title=TITLE,clock=100,*,key=KEY):
    sample=struct.pack("<4sHH14I",b"XBT1",1,64,seq,title,3,clock,16384,15000,
                       14900,0,0,0,0,0,0,0)
    return sign(b"XBETune Companion XBC1 auth v1",
        struct.pack("<4sHHIQIII",b"XBC1",1,1,96,sid,seq,0,0)+sample,key)



def start():
    clock=Clock()
    h=c.Handover()
    s=h.begin(42,KEY,[ROOT,CHILD],clock=clock)
    s.accept(boot());s.accept(telem())
    return h,s,clock


def trial(s,clock,target=CHILD,request=99):
    return lab.RestartTrial(s,target,request,local_approved=True,clock=clock)


def test_wire_exact_and_confirm_only_new_heartbeat():
    h,s,clock=start()
    t=trial(s,clock)
    wire=t.prepare()
    raw=struct.pack("<4sHHIQIII16sI32s32s32sI8s",b"XBR1",1,1,160,42,99,7,0,b"a"*16,
                    TITLE,CHILD.xbe_sha256,CHILD.path_sha256,CHILD.ini_sha256,8,bytes(8))
    assert len(wire)==192 and wire==raw+hmac.digest(KEY,b"XBETune Companion XBR1 restart request v1"+raw,"sha256")
    assert t.state=="prepared" and not t.snapshot()["restart_verified"]
    with pytest.raises(c.CompanionError):t.prepare()
    assert t.mark_dispatched(complete=True)
    assert not s.snapshot()["authenticated_telemetry"] and not t.snapshot()["restart_verified"]
    assert t.observe(s)=="awaiting_boot"
    n=h.begin(43,KEY2,[CHILD],clock=clock)
    assert t.observe(n)=="awaiting_boot"
    n.accept(boot(sid=43,member=CHILD,epoch=8,nonce=b"b"*16,key=KEY2))
    assert t.observe(n)=="awaiting_boot"
    n.accept(telem(sid=43,key=KEY2))
    assert t.observe(n)=="verified" and t.snapshot()["restart_verified"]
    assert not t.snapshot()["gameplay_verified"]


def test_local_approval_same_title_and_once():
    _,s,clock=start()
    with pytest.raises(c.CompanionError):lab.RestartTrial(s,CHILD,99,clock=clock)
    stranger=c.Member(TITLE,hashlib.sha256(b"unapproved").digest(),ROOT.path_sha256)
    with pytest.raises(c.CompanionError):trial(s,clock,stranger)
    t=trial(s,clock)
    t.cancel()
    with pytest.raises(c.CompanionError):trial(s,clock)
    assert t.state=="cancelled"


def test_expiry_disconnect_partial_write():
    _,s,clock=start()
    t=trial(s,clock);clock.now=2
    assert t.state=="expired"
    with pytest.raises(c.CompanionError):t.prepare()
    _,s,clock=start()
    t=trial(s,clock);s.close()
    with pytest.raises(c.CompanionError):t.prepare()
    assert t.state=="refused"
    _,s,clock=start()
    t=trial(s,clock);t.prepare()
    assert not t.mark_dispatched(complete=False)
    assert t.state=="refused"


@pytest.mark.parametrize("member,epoch",[(ROOT,8),(CHILD,9)])
def test_wrong_revision_or_epoch_refused(member,epoch):
    h,s,clock=start()
    t=trial(s,clock);t.prepare();t.mark_dispatched(complete=True)
    n=h.begin(43,KEY2,[ROOT,CHILD],clock=clock)
    n.accept(boot(sid=43,member=member,epoch=epoch,nonce=b"b"*16,key=KEY2))
    assert t.observe(n)=="wrong_boot"
    assert t.snapshot()["rollback_recommended"] and not t.snapshot()["rollback_executed"]


def test_timeout_and_independent_ledger():
    h,s,clock=start()
    t=trial(s,clock);t.prepare();t.mark_dispatched(complete=True)
    clock.now=30
    assert t.state=="timed_out" and t.snapshot()["rollback_recommended"]
    h,s,clock=start()
    t=trial(s,clock);t.prepare();t.mark_dispatched(complete=True)
    n=c.Handover().begin(43,KEY2,[CHILD],clock=clock)
    n.accept(boot(sid=43,member=CHILD,epoch=8,nonce=b"b"*16,key=KEY2))
    assert t.observe(n)=="wrong_boot"


def test_same_path_restart_requires_fresh_identity():
    h,s,clock=start()
    t=trial(s,clock,ROOT);t.prepare();t.mark_dispatched(complete=True)
    with pytest.raises(c.CompanionError):h.begin(43,KEY,[ROOT],clock=clock)
    n=h.begin(44,KEY2,[ROOT],clock=clock)
    n.accept(boot(sid=44,member=ROOT,epoch=8,nonce=b"c"*16,key=KEY2))
    n.accept(telem(sid=44,key=KEY2))
    assert t.observe(n)=="verified"
