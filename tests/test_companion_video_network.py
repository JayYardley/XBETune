"""Real fragmented TCP XBI1 + interleaved XBC1/XVD1 without video ACK."""
import queue
import socket
import threading

import pytest

from xbetune.companion_boot_identity import PreparedTarget
from xbetune.companion_video_link import (
    encode_video, BACKBUFFER, AA, SWAP, OUTPUT
)
from xbetune.companion_xbc1 import open_packet, seal_telemetry
from xbetune.companion_xbc1_network import (
    Listener, read_exact, run_identity_bound_listener,
)
from xbetune.overlay_companion import CompanionError
from tests.test_companion_boot_network import (
    KEY, SESSION, TITLE, NONCE, XBE, INI, FRAME, prelude, sample,
)

TARGET=PreparedTarget("engine/game.xbe",TITLE,XBE,INI)


def video(seq=1, *, epoch=1, valid=None):
    settings={
        "title_epoch":epoch, "sample_ms":500,
        "valid":BACKBUFFER|AA|SWAP,
        "surface_source":1,"backbuffer_width":640,"backbuffer_height":480,
        "msaa_samples":0,
        "swap_source":1,"swap_rate_milli":60000,"swap_window_ms":500,
    }
    if valid:settings.update(valid)
    return encode_video(KEY,SESSION,epoch,seq,settings)


def setup():
    port=queue.Queue()
    done=queue.Queue()
    identities=[];samples=[];videos=[]
    def runner():
        try:
            result=run_identity_bound_listener(
                Listener(port=0,accept_seconds=3,frame_seconds=2,limit=8),
                KEY,SESSION,[TARGET],
                on_listening=port.put,
                on_identity=identities.append,
                on_sample=samples.append,
                on_video=videos.append)
            done.put(result)
        except BaseException as exc:
            done.put(exc)
    t=threading.Thread(target=runner,daemon=True)
    t.start()
    return t,port,done,identities,samples,videos


def send_fragments(sock,bytes_,amount=17):
    for i in range(0,len(bytes_),amount):
        sock.sendall(bytes_[i:i+amount])


def ack(sock,seq):
    got=read_exact(sock,64,2)
    assert got is not None
    assert open_packet(KEY,got,session=SESSION,kind=2)[0]==seq


def rejected_without_ack(sock):
    # On Windows a rejected/closed TCP connection may RST rather than FIN;
    # neither may carry an authenticated ACK to invalid traffic.
    try:
        assert read_exact(sock,64,2) is None
    except CompanionError as exc:
        assert str(exc)=="Companion receive failed"


def test_boot_video_telemetry_interleaving_and_distinct_refresh_sources():
    t,ports,done,identities,samples,videos=setup()
    try:
        endpoint=ports.get(timeout=5)
        with socket.create_connection(("127.0.0.1",endpoint),timeout=3) as s:
            s.setblocking(False)
            send_fragments(s,prelude(),11)
            ack(s,0)
            send_fragments(s,video(seq=1),7)
            send_fragments(s,seal_telemetry(KEY,SESSION,sample(1)),9)
            ack(s,1)
            send_fragments(s,video(seq=2,valid={
                "valid":BACKBUFFER|OUTPUT|AA|SWAP,
                "output_source":1,"output_width":720,"output_height":480,
                "output_millihz":59940,"output_scan":1,
            }),13)
            send_fragments(s,seal_telemetry(KEY,SESSION,sample(2)),15)
            ack(s,2)
        t.join(timeout=6)
        assert not t.is_alive()
        result=done.get_nowait()
        assert isinstance(result,dict),result
        assert len(identities)==1 and len(samples)==2 and len(videos)==2
        assert videos[0]["video"]["internal_backbuffer"]["width"]==640
        assert videos[0]["video"]["reported_game_frame_fps"] is None
        assert videos[0]["video"]["reported_swap_calls_per_second"]==60
        assert videos[1]["video"]["console_scanout"]["width"]==720
        assert videos[1]["video"]["external_monitor"] is None
        assert samples[-1]["video"]["sequence"]==2
        assert not result["automatic_patch_authorised"]
        assert result["video"] is None
    finally:
        t.join(timeout=6)


@pytest.mark.parametrize("invalid",["wrong_epoch","bad_mac","replay","unknown_magic"])
def test_invalid_video_fatally_closes_connection_without_video_ack(invalid):
    t,ports,done,identities,samples,videos=setup()
    try:
        endpoint=ports.get(timeout=5)
        with socket.create_connection(("127.0.0.1",endpoint),timeout=3) as s:
            s.setblocking(False)
            s.sendall(prelude())
            ack(s,0)
            good=video()
            if invalid=="replay":
                s.sendall(good)
                s.sendall(good)
            elif invalid=="wrong_epoch":
                s.sendall(video(epoch=2))
            elif invalid=="bad_mac":
                altered=bytearray(good);altered[-1]^=1;s.sendall(altered)
            else:
                s.sendall(b"XBZZ")
            s.shutdown(socket.SHUT_WR)
            rejected_without_ack(s)
        t.join(timeout=6)
        assert isinstance(done.get_nowait(),CompanionError)
        assert len(identities)==1
        assert not samples
        assert len(videos)==(1 if invalid=="replay" else 0)
    finally:
        t.join(timeout=6)


def test_legacy_unbound_connection_cannot_send_video_first():
    t,ports,done,identities,samples,videos=setup()
    try:
        endpoint=ports.get(timeout=5)
        with socket.create_connection(("127.0.0.1",endpoint),timeout=3) as s:
            s.sendall(video())
            s.shutdown(socket.SHUT_WR)
            s.setblocking(False)
            rejected_without_ack(s)
        t.join(timeout=6)
        assert isinstance(done.get_nowait(),CompanionError)
        assert not identities and not samples and not videos
    finally:
        t.join(timeout=6)
