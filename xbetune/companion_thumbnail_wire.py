"""XTC1 fixed one-shot thumbnail research assembly.

No automatic capture, socket listener, GUI or production LAN permission.
Caller must approve the exact boot/request independently. HMAC is not
encryption. Only digest metadata is exposed by the current research path.
"""
import hashlib
import hmac
import math
import struct
from .overlay_companion import CompanionError

DOMAIN=b"XBETune Companion XTC1 thumbnail chunk v1"
HEADER=struct.Struct("<4sHHIQIIIII")
WIDTH=160
HEIGHT=120
BYTES=38400
CHUNK=960
COUNT=40
BODY=1000
WIRE=1032
DEADLINE=2.5


def require(ok,message):
    if not ok:raise CompanionError(message)


class Thumbnail:
    """Single owner; one fixed mutable slot, consumed/wiped on completion."""
    def __init__(self,session,epoch,request,now):
        require(type(session) is int and 0<session<1<<64 and
                type(epoch) is int and 0<epoch<=0xffffffff and
                type(request) is int and 0<request<=0xffffffff and
                math.isfinite(now),"Invalid thumbnail approval")
        self.session=session
        self.epoch=epoch
        self.request=request
        self.armed=now
        self.pixels=bytearray(BYTES)
        self.next=0
        self.sample_ms=None
        self.active=True

    def clear(self):
        # Best-effort application-level wipe, not a guarantee about Python,
        # kernel buffers, copies, interpreter allocator or swap storage.
        self.pixels[:]=bytes(BYTES)
        self.active=False

    def expired(self,now):
        return not self.active or not math.isfinite(now) or not 0<=now-self.armed<DEADLINE

    def accept(self,key,packet,now):
        try:
            require(not self.expired(now) and self.next<COUNT,"Thumbnail approval expired or consumed")
            require(type(key) is bytes and len(key)==32 and any(key) and
                    type(packet) is bytes and len(packet)==WIRE,"Invalid thumbnail frame size/key")
            body=memoryview(packet)[:BODY]
            # hmac.update accepts buffer-protocol objects without a second
            # image-sized copy; fixed 1,032-byte packet is caller-owned.
            mac=hmac.new(key,DOMAIN,"sha256")
            mac.update(body)
            require(hmac.compare_digest(mac.digest(),packet[BODY:]),"Thumbnail authentication failed")
            magic,version,kind,size,sid,epoch,request,sample,index,reserved=HEADER.unpack_from(body)
            require((magic,version,kind,size,sid,epoch,request,index,reserved)==
                    (b"XTC1",1,1,BODY,self.session,self.epoch,self.request,self.next,0)
                    and (self.sample_ms is None or self.sample_ms==sample),
                    "Thumbnail boot, request, sample or sequence mismatch")
            self.sample_ms=sample
            start=self.next*CHUNK
            self.pixels[start:start+CHUNK]=body[HEADER.size:]
            self.next+=1
            if self.next<COUNT:return None
            return {"title_epoch":self.epoch,"sample_ms":sample,"width":WIDTH,
                    "height":HEIGHT,"bytes":BYTES,"sha256":hashlib.sha256(self.pixels).hexdigest()}
        except (ValueError,struct.error):
            self.clear()
            raise
        finally:
            if self.next==COUNT:self.clear()
