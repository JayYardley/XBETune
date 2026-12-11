from dataclasses import replace
import pytest
from xbetune.companion_device_state import decide,PreparedUpdate,DeviceSnapshot,GameState

BASE="a"*64
NEW="b"*64
WRONG="c"*64
def prepared():
    return PreparedUpdate(0x12345678,BASE,NEW)
def both(**kw):
    return replace(DeviceSnapshot(paired_fingerprint="trusted-key-hash",
      live_fingerprint="trusted-key-hash",live_authenticated_ack=True,
      live_fresh=True,live_title_id=0x12345678,live_epoch=7,
      live_xbe_sha256=BASE,transfer_verified=True,
      game_state=GameState.RUNNING,prepared=prepared()),**kw)

def test_one_xbox_live_and_ftp_are_independent():
    assert decide(both()).live=="Connected"
    assert decide(both()).transfers=="Ready"
    assert decide(both()).action=="Ready when you finish playing"
    assert not decide(both()).may_offer_transfer
    assert decide(both(transfer_verified=False)).live=="Connected"
    assert decide(both(transfer_verified=False)).transfers=="Unavailable"
    assert decide(both(live_fresh=False)).transfers=="Ready"
    assert decide(both(live_fresh=False)).live=="Unavailable"

def test_no_implicit_game_stopped_on_live_disconnect_or_ftp_banner():
    s=both(live_fresh=False,game_state=GameState.UNKNOWN,
           transfer_verified=True,ftp_hint=True)
    d=decide(s)
    assert not d.may_offer_transfer
    assert d.action=="Confirm game is closed"
    assert decide(both(game_state=GameState.RUNNING,ftp_hint=True)).may_offer_transfer is False

def test_explicit_transfer_gate_without_companion():
    s=both(live_fresh=False,game_state=GameState.STOPPED_CONFIRMED)
    assert decide(s).may_offer_transfer
    assert decide(s).action=="Apply update"
    assert not decide(replace(s,transfer_verified=False,ftp_hint=True)).may_offer_transfer
    assert decide(replace(s,transfer_verified=False,ftp_hint=True)).transfers=="Possible dashboard FTP"

def test_unpaired_or_spoofed_live_cannot_turn_green():
    s=both()
    for kw in (dict(paired_fingerprint=""),dict(live_fingerprint="different"),
               dict(live_authenticated_ack=False),dict(live_fresh=False)):
        assert decide(replace(s,**kw)).live=="Unavailable"

def test_deployment_needs_next_authenticated_matching_launch():
    s=both(deployed_sha256=NEW,live_xbe_sha256=BASE)
    d=decide(s)
    assert not d.next_boot_verified
    assert d.action=="Verify on next launch"
    assert decide(replace(s,live_xbe_sha256=NEW)).next_boot_verified
    matched=replace(s,live_xbe_sha256=NEW)
    for kw in (dict(live_title_id=0),dict(live_epoch=0),
               dict(live_fresh=False),dict(live_authenticated_ack=False),
               dict(live_fingerprint="spoofed"),
               dict(live_xbe_sha256=WRONG)):
        assert not decide(replace(matched,**kw)).next_boot_verified

def test_deployment_hash_mismatch_does_not_offer_apply_or_verify():
    d=decide(both(deployed_sha256=WRONG,live_xbe_sha256=NEW))
    assert d.update=="Installed identity mismatch"
    assert not d.may_offer_transfer and not d.next_boot_verified

def test_invalid_prepared_identity_refuses():
    for value in ("abc",BASE.upper(),"g"*64):
        d=decide(both(prepared=PreparedUpdate(1,value,NEW)))
        assert d.update=="Invalid update identity"
    assert decide(both(prepared=PreparedUpdate(0,BASE,NEW))).update=="Invalid update identity"
    with pytest.raises(ValueError):
        decide(object())
    with pytest.raises(ValueError):
        decide(both(game_state="unknown"))

def test_no_candidate_still_allows_live_or_offline():
    s=DeviceSnapshot(ftp_hint=True)
    v=decide(s)
    assert v.action=="Find Xbox" and not v.next_boot_verified
    assert v.transfers=="Possible dashboard FTP"
    assert decide(both(prepared=None)).action=="Watch live"
