"""Actual Companion XBI1 / XBC1 / XVD1 research wire, not proposed XBS1.

No listener, automatic pairing, guest command, FTP, or patch authorization.
The caller supplies a fresh independently approved session key and manifest,
owns the connected socket and closes it on a terminal state.
"""
from __future__ import annotations
from dataclasses import dataclass,replace
import hashlib
import hmac
import math
import struct
import time

from .overlay_companion import decode as decode_sample,CompanionError,CLOCK,MEMORY,KERNEL
from . import companion_video_snapshot as video
from . import companion_thumbnail_wire as thumbnail

BOOT=struct.Struct("<4sHHIQII16s32s32s32sI16s")
HEADER=struct.Struct("<4sHHIQIII")
DOM_BOOT=b"XBETune Companion XBI1 boot identity v1"
DOM_TELEM=b"XBETune Companion XBC1 auth v1"
DOM_VIDEO=b"XBETune Companion XVD1 video snapshot v1"
BOOT_BYTES=192
TELEM_BYTES=128
VIDEO_BYTES=176
ACK_BYTES=64
U32=0xffffffff


def require(ok,message):
    if not ok:raise CompanionError(message)


def relative_path_sha256(path):
    """Same ASCII normalization as native xbt_boot_path_sha256."""
    require(isinstance(path,str),"Invalid relative executable path")
    try:raw=path.encode("ascii").replace(b"\\",b"/").lower()
    except UnicodeEncodeError as exc:raise CompanionError("Invalid relative executable path") from exc
    require(4<=len(raw)<=230 and raw.endswith(b".xbe") and
            all(32<=c<=126 and c not in b'<>\"|?*:' for c in raw) and
            all(p and not p.endswith((b" ",b".")) for p in raw.split(b"/")),
            "Invalid relative executable path")
    return hashlib.sha256(raw).digest()


@dataclass(frozen=True)
class Member:
    title_id:int
    xbe_sha256:bytes
    path_sha256:bytes
    ini_sha256:bytes=bytes(32)
    def __post_init__(self):
        require(type(self.title_id) is int and 0<self.title_id<=U32 and
                all(type(x) is bytes and len(x)==32 for x in
                    (self.xbe_sha256,self.path_sha256,self.ini_sha256)) and
                any(self.xbe_sha256) and any(self.path_sha256),"Invalid approved boot member")


class ReplayLedger:
    """Finite per-paired-console, single-owner, process-lifetime ledger.

    No eviction that would permit an old session/key/nonce. At exhaustion require
    a new independently established trust epoch; this is not durable storage.
    """
    def __init__(self,capacity=4096):
        require(type(capacity) is int and 1<=capacity<=65536,"Invalid replay capacity")
        self.capacity=capacity
        self._sessions=set()
        self._nonces=set()
        self._key_fingerprints=set()
    def reserve(self,session,key):
        # Retain only a fingerprint of the independently provisioned random
        # key, not the key itself. No claim of entropy quality or persistence.
        require(type(session) is int and 0<session<1<<64 and
                type(key) is bytes and len(key)==32 and any(key),"Invalid session credentials")
        fingerprint=hashlib.sha256(b"XBETune Companion replay ledger key v1\0"+key).digest()
        require(session not in self._sessions and len(self._sessions)<self.capacity,
                "Reused session or replay ledger full")
        require(fingerprint not in self._key_fingerprints and len(self._key_fingerprints)<self.capacity,
                "Reused session key or replay ledger full")
        self._sessions.add(session)
        self._key_fingerprints.add(fingerprint)
    def claim_nonce(self,nonce):
        require(nonce not in self._nonces and len(self._nonces)<self.capacity,
                "Reused boot nonce or replay ledger full")
        self._nonces.add(nonce)


class Session:
    """Single approved XBE boot; no old video survives replacement or failure."""
    def __init__(self,session,key,members,ledger,*,clock=time.monotonic,timeout=3.0,loopback_thumbnail_research=False):
        require(type(session) is int and 0<session<1<<64 and
                type(key) is bytes and len(key)==32 and any(key),"Invalid session credentials")
        members=tuple(members)
        require(1<=len(members)<=4096 and all(isinstance(m,Member) for m in members) and
                len(set(members))==len(members),"Invalid approved member list")
        require(isinstance(ledger,ReplayLedger) and
                isinstance(timeout,(int,float)) and math.isfinite(timeout) and 1<=timeout<=60,
                "Invalid session lifetime")
        ledger.reserve(session,key)
        self.session=session
        self._key=key
        self._members=frozenset(members)
        self._ledger=ledger
        self.clock=clock
        self.timeout=float(timeout)
        self._last=clock()
        self.state="awaiting_boot"
        self.member=None
        self.epoch=None
        self._boot_nonce=None
        self._restart_used=False
        self.sample=None
        self._sample_sequence=None
        self._sample_clock=None
        self._total=None
        self._kernel=None
        self._minimum=None
        self._video=None
        self._video_sequence=0
        self._video_time=None
        require(type(loopback_thumbnail_research) is bool,"Invalid thumbnail policy")
        self._thumbnail_enabled=loopback_thumbnail_research
        self._thumbnail=None
        self._thumbnail_used=False
        self._thumbnail_result=None
        self._thumbnail_time=None

    def authorize_thumbnail(self,request):
        """Explicit local, one-use, research-only permission. No remote command."""
        self._expire()
        require(self.state=="connected" and self._thumbnail_enabled and not self._thumbnail_used,
                "Thumbnail approval unavailable")
        self._thumbnail=thumbnail.Thumbnail(self.session,self.epoch,request,self.clock())
        self._thumbnail_used=True

    def cancel_thumbnail(self):
        if self._thumbnail is not None:self._thumbnail.clear()
        self._thumbnail=None
        self._thumbnail_result=None
        self._thumbnail_time=None

    def _accept_thumbnail(self,packet):
        require(self.state=="connected" and self._thumbnail is not None,
                "Unsolicited thumbnail")
        result=self._thumbnail.accept(self._key,packet,self.clock())
        if result is not None:
            self._thumbnail=None
            self._thumbnail_result=result
            self._thumbnail_time=self.clock()
        # Image chunks never extend heartbeat liveness or change video rates.
        return None

    def _terminate(self,state):
        self.state=state
        self._key=b""
        self._boot_nonce=None
        self.cancel_thumbnail()
        self.member=self.epoch=self.sample=self._video=None
        self._video_time=None

    def close(self):
        if self.state not in ("failed","stale","closed"):self._terminate("closed")

    def _expire(self):
        if self.state in ("awaiting_boot","awaiting_telemetry","connected"):
            elapsed=self.clock()-self._last
            if not math.isfinite(elapsed) or not 0<=elapsed<self.timeout:
                self._terminate("stale")
        if self._thumbnail is not None and self._thumbnail.expired(self.clock()):
            self.cancel_thumbnail()
        if self._thumbnail_result is not None:
            age=self.clock()-self._thumbnail_time
            if not math.isfinite(age) or not 0<=age<5.0:self.cancel_thumbnail()

    def _tag(self,domain,packet):
        body=packet[:-32]
        require(hmac.compare_digest(hmac.digest(self._key,domain+body,"sha256"),packet[-32:]),
                "Companion authentication failed")
        return body

    def _ack(self,sequence):
        raw=HEADER.pack(b"XBC1",1,2,32,self.session,sequence,0,0)
        return raw+hmac.digest(self._key,DOM_TELEM+raw,"sha256")

    def _boot(self,packet):
        require(len(packet)==BOOT_BYTES,"Expected authenticated boot declaration")
        body=self._tag(DOM_BOOT,packet)
        magic,version,kind,size,sid,title,epoch,nonce,xbe,path,ini,flags,reserved=BOOT.unpack(body)
        require((magic,version,kind,size,sid)==(b"XBI1",1,1,160,self.session) and
                epoch and any(nonce) and flags in (0,1) and bool(flags)==any(ini) and
                reserved==bytes(16),"Invalid boot declaration")
        member=Member(title,xbe,path,ini)
        require(member in self._members,"Boot declaration did not match approved executable")
        self._ledger.claim_nonce(nonce)
        self.member=member
        self.epoch=epoch
        self._boot_nonce=nonce
        self.state="awaiting_telemetry"
        self._last=self.clock()
        return self._ack(0)

    def _telemetry(self,packet):
        require(len(packet)==TELEM_BYTES,"Invalid telemetry frame size")
        body=self._tag(DOM_TELEM,packet)
        magic,version,kind,size,sid,seq,dropped,reserved=HEADER.unpack_from(body)
        require((magic,version,kind,size,sid,reserved)==(b"XBC1",1,1,96,self.session,0),
                "Invalid telemetry frame header")
        s=decode_sample(body[32:])
        require(s.title_id==self.member.title_id and s.sequence==seq,"Telemetry identity mismatch")
        if self._sample_sequence is not None:
            require(0<((seq-self._sample_sequence)&U32)<0x80000000,"Replayed telemetry sequence")
        if s.valid&CLOCK:
            require(self._sample_clock is None or ((s.uptime_ms-self._sample_clock)&U32)<0x80000000,
                    "Telemetry clock regressed")
            self._sample_clock=s.uptime_ms
        if s.valid&MEMORY:
            require(self._total is None or s.physical_pages==self._total,"Physical total changed")
            require(self._minimum is None or s.minimum_free_pages<=self._minimum,"Minimum free regressed")
            self._total=s.physical_pages
            self._minimum=s.minimum_free_pages
        if s.valid&KERNEL:
            require(self._kernel is None or s.kernel_build==self._kernel,"Kernel changed")
            self._kernel=s.kernel_build
        self._sample_sequence=seq
        self.sample=s
        self._last=self.clock()
        self.state="connected"
        return self._ack(seq)

    def _accept_video(self,packet):
        require(len(packet)==VIDEO_BYTES,"Invalid video frame size")
        body=self._tag(DOM_VIDEO,packet)
        magic,version,kind,size,sid,seq,reserved1,reserved2=HEADER.unpack_from(body)
        require((magic,version,kind,size,sid,reserved1,reserved2)==(b"XVD1",1,1,144,self.session,0,0) and
                seq>self._video_sequence,"Invalid or replayed video frame")
        v=video.decode(body[32:])
        require(v.epoch==self.epoch and not v.valid&video.MONITOR and
                (not v.valid&video.ASPECT or v.aspect_source==1),"Video epoch or provenance mismatch")
        self._video=v
        self._video_time=self.clock()
        self._video_sequence=seq
        # Optional video never extends heartbeat liveness.
        return None

    def accept(self,packet):
        self._expire()
        require(self.state in ("awaiting_boot","awaiting_telemetry","connected"),"Session is not active")
        try:
            require(type(packet) is bytes,"Expected complete binary application packet")
            if self.state=="awaiting_boot":return self._boot(packet)
            if packet[:4]==b"XBC1":return self._telemetry(packet)
            if packet[:4]==b"XVD1":return self._accept_video(packet)
            if packet[:4]==b"XTC1":return self._accept_thumbnail(packet)
            raise CompanionError("Unexpected application packet")
        except (ValueError,struct.error) as exc:
            self._terminate("failed")
            if isinstance(exc,CompanionError):raise
            raise CompanionError("Malformed Companion application packet") from exc

    def snapshot(self):
        self._expire()
        live=self.state=="connected"
        v=self._video if live else None
        if v is not None:
            age=self.clock()-self._video_time
            if not math.isfinite(age) or not 0<=age<5.0:v=None
            elif age>=1.5:
                v=replace(v,valid=v.valid&~(video.FPS|video.SWAP),
                          fps_source=0,fps_milli=0,fps_window_ms=0,
                          swap_source=0,swap_rate_milli=0,swap_window_ms=0)
        return {"state":self.state,"authenticated_telemetry":live,
                "producer_claim_matches":self.member is not None,
                "title_epoch":self.epoch,"member":self.member,
                "sample":self.sample if live else None,"video":v,
                "thumbnail_metadata":dict(self._thumbnail_result) if live and self._thumbnail_result else None,
                "loaded_xbe_attested":False,"gameplay_patch_verified":False,
                "transfer_authorized":False}


class Handover:
    """Explicit fresh session replacement, never an automatic game launcher."""
    def __init__(self,ledger=None):
        self.ledger=ledger if ledger is not None else ReplayLedger()
        self.current=None
    def begin(self,session,key,members,**kwargs):
        if self.current is not None:self.current.close()
        self.current=None
        self.current=Session(session,key,members,self.ledger,**kwargs)
        return self.current
    def close(self):
        if self.current is not None:self.current.close()


def read_one(sock,session):
    """Bounded already-open socket I/O; no arbitrary wire lengths or listener."""
    session._expire()
    require(session.state in ("awaiting_boot","awaiting_telemetry","connected"),"Session is not active")
    deadline=time.monotonic()+min(session.timeout,session.timeout-(session.clock()-session._last))
    def exact(size):
        result=bytearray()
        while len(result)<size:
            left=deadline-time.monotonic()
            require(left>0,"Companion read deadline expired")
            sock.settimeout(left)
            chunk=sock.recv(size-len(result))
            require(chunk,"Companion disconnected")
            result.extend(chunk)
        return bytes(result)
    try:
        previous=sock.gettimeout()
        try:
            head=exact(4)
            if session.state=="awaiting_boot":
                require(head==b"XBI1","Boot prelude required")
                length=BOOT_BYTES
            else:
                if head==b"XTC1":
                    require(session._thumbnail_enabled and session._thumbnail is not None,
                            "Unsolicited thumbnail")
                    # Actual transport is IPv4 loopback ONLY. Direct
                    # accept() is the offline codec for independent tests.
                    local,peer=sock.getsockname(),sock.getpeername()
                    require(isinstance(local,tuple) and isinstance(peer,tuple) and len(local)==len(peer)==2 and
                            local[0]==peer[0]=="127.0.0.1",
                            "Thumbnail research requires loopback")
                    length=thumbnail.WIRE
                else:
                    require(head in (b"XBC1",b"XVD1"),"Unexpected application packet")
                    length=TELEM_BYTES if head==b"XBC1" else VIDEO_BYTES
            ack=session.accept(head+exact(length-4))
            if ack is not None:
                left=deadline-time.monotonic()
                require(left>0,"Companion ACK deadline expired")
                sock.settimeout(left)
                sock.sendall(ack)
        finally:
            sock.settimeout(previous)
        return session.snapshot()
    except (OSError,ValueError) as exc:
        session.close()
        if isinstance(exc,CompanionError):raise
        raise CompanionError("Companion transport failed") from exc
