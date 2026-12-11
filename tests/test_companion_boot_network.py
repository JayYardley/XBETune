"""Real TCP loopback gate: XBI1 first, then XBC1 only for that boot."""
import queue
import socket
import struct
import threading

import pytest

from xbetune.companion_boot_identity import (
    EpochLedger, PreparedTarget, seal_claim
)
from xbetune.companion_xbc1 import open_packet, seal_telemetry
from xbetune.companion_xbc1_network import (
    Listener, run_identity_bound_listener, read_exact
)
from xbetune.overlay_companion import CompanionError

KEY=bytes(range(1,33))
SESSION=0x1122334455667788
TITLE=0x4B550001
NONCE=bytes(range(0xA0,0xB0))
XBE="55"*32
INI="66"*32
FRAME=struct.Struct("<4s15I")
TARGET=PreparedTarget("engine/game.xbe",TITLE,XBE,INI)


def sample(seq, title=TITLE):
    return FRAME.pack(b"XBT1",0x00400001,seq,title,11,seq*500,
                      16384,1000,900,0,0,0,0,0,5838,0)


def prelude(*, title=TITLE, digest=XBE, nonce=NONCE, path="engine/game.xbe"):
    return seal_claim(KEY,SESSION,title,1,nonce,digest,path,INI)


def threaded_run(*, target=TARGET, limit=6, ledger=None):
    listener=Listener(port=0,accept_seconds=3,frame_seconds=2,limit=limit)
    ports, done=queue.Queue(),queue.Queue()
    identities,samples=[],[]
    def task():
        try:
            result=run_identity_bound_listener(
                listener,KEY,SESSION,[target],ledger=ledger,
                on_listening=ports.put,on_identity=identities.append,
                on_sample=samples.append)
            done.put(result)
        except BaseException as exc:
            done.put(exc)
    t=threading.Thread(target=task,daemon=True)
    t.start()
    return t,ports,done,identities,samples


def fragments(sock,data,step=13):
    for pos in range(0,len(data),step):
        sock.sendall(data[pos:pos+step])


def rejected_without_ack(sock):
    """FIN or WSAECONNRESET are both correct rejection; an ACK is never OK.

    On Windows a peer which closes with unread invalid bytes can reset
    the connection rather than send an orderly FIN. A timeout is NOT
    accepted as evidence of explicit refusal.
    """
    try:
        result = read_exact(sock, 64, 2)
    except CompanionError as exc:
        assert str(exc) == "Companion receive failed"
        return
    assert result is None


def test_authenticated_boot_claim_before_telemetry_over_real_tcp():
    thread,port,done,identities,events=threaded_run()
    try:
        endpoint=port.get(timeout=5)
        with socket.create_connection(("127.0.0.1",endpoint),timeout=3) as c:
            fragments(c,prelude())
            c.setblocking(False)
            ack=read_exact(c,64,2)
            assert open_packet(KEY,ack,session=SESSION,kind=2)[0]==0
            for seq in (1,2):
                fragments(c,seal_telemetry(KEY,SESSION,sample(seq)),9)
                ack=read_exact(c,64,2)
                assert open_packet(KEY,ack,session=SESSION,kind=2)[0]==seq
        thread.join(timeout=6)
        assert not thread.is_alive()
        outcome=done.get_nowait()
        assert isinstance(outcome,dict),outcome
        assert len(identities)==1 and len(events)==2
        assert identities[0]["identity_claim_matched_prepared_file"]
        assert identities[0]["member_path"]=="engine/game.xbe"
        assert events[0]["fresh_authenticated_telemetry"]
        assert events[-1]["samples"]==2
        assert outcome["state"]=="closed"
        assert not outcome["fresh_authenticated_telemetry"]
        assert not outcome["loaded_executable_independently_verified"]
        assert not outcome["ini_consumption_verified"]
        assert not outcome["automatic_patch_authorised"]
    finally:
        thread.join(timeout=6)


@pytest.mark.parametrize("kind",["legacy","wrong_xbe","wrong_path","bad_mac","wrong_title"])
def test_no_ack_or_authentication_for_missing_or_bad_boot_claim(kind):
    thread,port,done,identities,events=threaded_run()
    try:
        endpoint=port.get(timeout=5)
        with socket.create_connection(("127.0.0.1",endpoint),timeout=3) as c:
            if kind=="legacy":
                packet=seal_telemetry(KEY,SESSION,sample(1))
            elif kind=="wrong_xbe":
                packet=prelude(digest="22"*32)
            elif kind=="wrong_path":
                packet=prelude(path="demo/game.xbe")
            elif kind=="wrong_title":
                packet=prelude(title=TITLE+1)
            else:
                wrong=bytearray(prelude());wrong[-1]^=1;packet=bytes(wrong)
            fragments(c,packet)
            c.shutdown(socket.SHUT_WR)
            c.setblocking(False)
            # 128-byte legacy telemetry cannot be mistaken for a
            # 192-byte identity, and no invalid prelude gets an ACK.
            assert read_exact(c,64,2) is None
        thread.join(timeout=6)
        assert not thread.is_alive()
        outcome=done.get_nowait()
        assert isinstance(outcome,CompanionError),outcome
        assert not identities and not events
    finally:
        thread.join(timeout=6)


def test_title_switch_requires_a_new_boot_identity_in_another_session():
    ledger=EpochLedger()
    thread,port,done,identities,events=threaded_run(ledger=ledger)
    try:
        endpoint=port.get(timeout=5)
        with socket.create_connection(("127.0.0.1",endpoint),timeout=3) as c:
            c.sendall(prelude())
            c.setblocking(False)
            assert read_exact(c,64,2)
            c.sendall(seal_telemetry(KEY,SESSION,sample(1)))
            assert read_exact(c,64,2)
            # A child's XBI1 prelude cannot be inserted into the old
            # telemetry stream while the former game/session is alive.
            c.sendall(prelude(path="demo/new.xbe"))
            c.shutdown(socket.SHUT_WR)
            rejected_without_ack(c)
        thread.join(timeout=6)
        assert isinstance(done.get_nowait(), CompanionError)
        assert len(identities)==1 and len(events)==1
        # Even if the host opens a new listener, replaying the same
        # authenticated nonce/session cannot become a new boot epoch.
        another,ports2,done2,identities2,events2=threaded_run(ledger=ledger)
        try:
            endpoint2=ports2.get(timeout=5)
            with socket.create_connection(("127.0.0.1",endpoint2),timeout=3) as c:
                c.sendall(prelude())
                c.shutdown(socket.SHUT_WR)
                c.setblocking(False)
                rejected_without_ack(c)
            another.join(timeout=6)
            assert isinstance(done2.get_nowait(),CompanionError)
            assert not identities2 and not events2
        finally:
            another.join(timeout=6)
    finally:
        thread.join(timeout=6)


def test_cancelled_boot_listener_never_binds():
    with pytest.raises(CompanionError,match="cancelled"):
        run_identity_bound_listener(Listener(),KEY,SESSION,[TARGET],
                                    stopped=lambda:True)
