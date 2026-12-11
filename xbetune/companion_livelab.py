"""LiveLab research: exact-target restart transaction for XBR1.

No listener, remote arbitrary paths, memory editor, writable media staging,
pairing or automatic rollback. Only the explicit caller may dispatch.
A sent request is NOT successful until an independently approved fresh
XBI1 + XBC1 boot matches the exact expected candidate and epoch.
"""
from __future__ import annotations
import hashlib
import hmac
import math
import struct
import time
from .companion_live_wire import Session,Member,require,U32
from .overlay_companion import CompanionError

DOMAIN=b"XBETune Companion XBR1 restart request v1"
BODY=struct.Struct("<4sHHIQIII16sI32s32s32sI8s")
WIRE_BYTES=192
DISPATCH_WINDOW=2.0
MAX_WAIT=120.0


class RestartTrial:
    """One local approval, one wire packet, one expected next boot.

    A single owner must coordinate this with its socket worker and staging
    journal. Target membership must come from independent file verification,
    not guest claims or a filename supplied by a remote peer. Research codec
    only; the caller must not send over unqualified production transports.
    """
    def __init__(self,source,target,request,*,local_approved=False,clock=time.monotonic,wait=30.0):
        require(isinstance(source,Session) and isinstance(target,Member),"Invalid restart members")
        require(local_approved is True and type(request) is int and 0<request<=U32,
                "Explicit local restart approval required")
        require(isinstance(wait,(int,float)) and math.isfinite(wait) and 1<=wait<=MAX_WAIT,
                "Invalid restart verification deadline")
        snap=source.snapshot()
        require(snap["authenticated_telemetry"] and source._boot_nonce and
                0<source.epoch<U32 and not source._restart_used and
                target in source._members and source.member.title_id==target.title_id,
                "Restart requires live exact boot and independently approved target")
        now=clock()
        require(math.isfinite(now),"Invalid restart clock")
        self._source=source
        self._ledger=source._ledger
        self._source_id=source.session
        self._source_nonce=source._boot_nonce
        self._source_key_fingerprint=hashlib.sha256(source._key).digest()
        self.source_member=source.member
        self.target=target
        self.target_epoch=source.epoch+1
        self.request=request
        self.clock=clock
        self.wait=float(wait)
        self._created=now
        self._sent=None
        self._state="approved"
        # Do not allow a second trial from the same boot even after refusal.
        source._restart_used=True

    @property
    def state(self):
        self._expire()
        return self._state

    def _expire(self):
        if self._state in ("approved","prepared"):
            age=self.clock()-self._created
            if not math.isfinite(age) or not 0<=age<DISPATCH_WINDOW:
                self._state="expired"
        elif self._state=="awaiting_boot":
            age=self.clock()-self._sent
            if not math.isfinite(age) or not 0<=age<self.wait:
                self._state="timed_out"

    def prepare(self):
        """Return one authenticated fixed request; does not send anything."""
        self._expire()
        require(self._state=="approved","Restart approval unavailable")
        s=self._source
        if not s.snapshot()["authenticated_telemetry"] or s.member!=self.source_member:
            self._state="refused"
            raise CompanionError("Source boot no longer live")
        raw=BODY.pack(b"XBR1",1,1,160,s.session,self.request,s.epoch,0,s._boot_nonce,
                      self.target.title_id,self.target.xbe_sha256,self.target.path_sha256,
                      self.target.ini_sha256,self.target_epoch,bytes(8))
        packet=raw+hmac.digest(s._key,DOMAIN+raw,"sha256")
        self._state="prepared"
        return packet

    def mark_dispatched(self,*,complete):
        """Caller reports complete channel write, not a guest ACK or launch."""
        self._expire()
        require(self._state=="prepared" and type(complete) is bool,"No pending restart dispatch")
        if not complete:
            self._state="refused"
            return False
        now=self.clock()
        if not math.isfinite(now) or not 0<=now-self._created<DISPATCH_WINDOW:
            self._state="expired"
            return False
        self._sent=now
        self._state="awaiting_boot"
        # Immediately invalidate old cached telemetry/video/capture.
        self._source.close()
        return True

    def observe(self,session):
        """Inspect independently established next session, never self-attest."""
        self._expire()
        if self._state!="awaiting_boot":return self._state
        require(isinstance(session,Session),"Expected independently authenticated session")
        if session is self._source or session.session==self._source_id:return self._state
        if session._ledger is not self._ledger:
            self._state="wrong_boot"
            return self._state
        snap=session.snapshot()
        if snap["state"] in ("failed","stale","closed"):
            self._state="wrong_boot"
            return self._state
        if snap["producer_claim_matches"] and (session.member!=self.target or session.epoch!=self.target_epoch or
                session._boot_nonce==self._source_nonce or
                hashlib.sha256(session._key).digest()==self._source_key_fingerprint):
            self._state="wrong_boot"
            return self._state
        if snap["authenticated_telemetry"]:
            self._state="verified"
        return self._state

    def cancel(self):
        self._expire()
        if self._state in ("approved","prepared","awaiting_boot"):
            self._state="cancelled"

    def snapshot(self):
        state=self.state
        return {"state":state,"target":self.target,"target_epoch":self.target_epoch,
                "restart_verified":state=="verified",
                "rollback_recommended":state in ("wrong_boot","timed_out"),
                "rollback_executed":False,"loaded_instructions_attested":False,
                "gameplay_verified":False}
