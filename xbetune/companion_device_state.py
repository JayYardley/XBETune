"""Evidence-labelled one-console decision model for Suite and Companion.

This module has NO socket access, polling, FTP credentials, remote writes or
pairing implementation. Its fields must be populated only by independently
qualified producers. In particular a matching IP, UDP hint, FTP greeting,
timeout or disconnected Companion does not prove that a game has stopped.
"""
from dataclasses import dataclass
from enum import Enum

class GameState(str, Enum):
    UNKNOWN = "unknown"
    RUNNING = "running"
    STOPPED_CONFIRMED = "stopped_confirmed"

@dataclass(frozen=True)
class PreparedUpdate:
    title_id: int
    source_sha256: str
    patched_sha256: str

@dataclass(frozen=True)
class DeviceSnapshot:
    paired_fingerprint: str = ""
    live_fingerprint: str = ""
    live_authenticated_ack: bool = False
    live_fresh: bool = False
    live_title_id: int = 0
    live_xbe_sha256: str = ""
    live_epoch: int = 0
    ftp_hint: bool = False
    transfer_verified: bool = False
    game_state: GameState = GameState.UNKNOWN
    prepared: PreparedUpdate | None = None
    deployed_sha256: str = ""

@dataclass(frozen=True)
class DeviceView:
    live: str
    transfers: str
    update: str
    action: str
    may_offer_transfer: bool
    next_boot_verified: bool

def _sha(value):
    return (type(value) is str and len(value)==64 and
            all(c in "0123456789abcdef" for c in value))

def decide(s: DeviceSnapshot) -> DeviceView:
    """Compute a view, never perform an action or infer security from an IP."""
    if not isinstance(s,DeviceSnapshot) or not isinstance(s.game_state,GameState):
        raise ValueError("Invalid console state")
    # Only a paired, fresh, authenticated-ACK session is a live connection.
    # The real network layer (not this model) MUST verify session HMAC/key and
    # peer identity before populating any of the three proof fields.
    connected=(bool(s.paired_fingerprint) and
               s.live_fingerprint==s.paired_fingerprint and
               s.live_authenticated_ack and s.live_fresh)
    live="Connected" if connected else "Unavailable"
    transfers=("Ready" if s.transfer_verified else
               "Possible dashboard FTP" if s.ftp_hint else "Unavailable")
    if s.prepared is None:
        return DeviceView(live,transfers,"No update prepared",
                          "Watch live" if connected else "Find Xbox",False,False)
    candidate=s.prepared
    if not isinstance(candidate,PreparedUpdate) or not 0<candidate.title_id<=0xffffffff or not (
        _sha(candidate.source_sha256) and _sha(candidate.patched_sha256)):
        return DeviceView(live,transfers,"Invalid update identity",
                          "Review prepared files",False,False)
    if s.deployed_sha256:
        if not _sha(s.deployed_sha256) or s.deployed_sha256!=candidate.patched_sha256:
            return DeviceView(live,transfers,"Installed identity mismatch",
                              "Review backup and deployment receipt",False,False)
        # An authenticated ACK plus a title/attachment epoch and the exact
        # new XBE hash are required; generic telemetry has no XBE SHA field
        # today, so current builds will truthfully remain "awaiting".
        verified=(connected and s.live_title_id==candidate.title_id and
                  s.live_epoch!=0 and s.live_xbe_sha256==candidate.patched_sha256)
        return DeviceView(live,transfers,
                          "Verified on next launch" if verified else
                          "Deployed, awaiting next-launch verification",
                          "Keep changes or restore" if verified else
                          "Verify on next launch",False,verified)
    if s.game_state==GameState.RUNNING:
        return DeviceView(live,transfers,"Prepared, game still running",
                          "Ready when you finish playing",False,False)
    if s.game_state!=GameState.STOPPED_CONFIRMED:
        return DeviceView(live,transfers,"Prepared, title state unknown",
                          "Confirm game is closed",False,False)
    if not s.transfer_verified:
        return DeviceView(live,transfers,"Prepared, transfer unavailable",
                          "Waiting for dashboard transfer",False,False)
    # Still not authorization: this only offers the existing explicit
    # approval/backup/hash/rollback FTP transaction when already safe.
    return DeviceView(live,transfers,"Prepared, ready to review",
                      "Apply update",True,False)
