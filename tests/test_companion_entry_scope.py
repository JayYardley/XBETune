"""Entry XBE candidates bind to exact XBI1 receiver scope, never title alone."""
import hashlib
import json
from pathlib import Path

import pytest

from tests.test_companion_entry_media import prepared
from tests.test_companion_entry_qualification import setup
from tests.test_xploder_adapter import fake as fake_allocator
from xbetune import companion_entry_qualification as Q
from xbetune import companion_entry_scope as Scope
from xbetune import companion_boot_identity as I
from xbetune.overlay_companion import CompanionError

KEY=bytes(range(1,33))
SID=0x1122334455667788
NONCE=bytes(range(0xa0,0xb0))


def prepare(tmp_path,monkeypatch):
    root,game,s,targets,helper=prepared(tmp_path,monkeypatch)
    monkeypatch.setattr(Scope,"current_prepared_targets",lambda *args:targets)
    result=Q.prepare(root,s,helper=helper,runner=fake_allocator)
    assert result["generated"]==2
    return root,game,s,targets,helper,result


def test_scope_whitelists_exact_entry_candidates_not_active_game_xbes(
        tmp_path,monkeypatch):
    root,game,s,original,helper,result=prepare(tmp_path,monkeypatch)
    scoped=Scope.qualified_entry_targets(root,s,result["folder"])
    assert len(scoped)==2
    for i,(before,candidate) in enumerate(zip(original,scoped)):
        assert candidate.role=="entry_only"
        assert candidate.relative==before.relative
        assert candidate.title_id==before.title_id
        assert candidate.executable_sha256!=before.executable_sha256
        assert candidate.ini_sha256==before.ini_sha256
        wire=(Path(result["folder"])/"boot-expectations"/f"{i:03d}.bin").read_bytes()
        assert wire[4:36]==bytes.fromhex(candidate.executable_sha256)
        assert wire[36:68]==I.path_digest(candidate.relative)
    assert all(t.role!="patched" for t in scoped)
    expected=scoped[-1]
    message=I.seal_claim(KEY,SID,expected.title_id,7,NONCE,
                         expected.executable_sha256,expected.relative,
                         expected.ini_sha256)
    observer=I.BoundTelemetrySession(KEY,SID,scoped)
    ack,first=observer.accept_identity(message)
    assert len(ack)==64
    assert first["identity_claim_matched_prepared_file"]
    assert first["member_role"]=="entry_only"
    assert not first["loaded_executable_independently_verified"]
    assert not first["automatic_patch_authorised"]
    original_message=I.seal_claim(
        KEY,SID,original[-1].title_id,7,NONCE,
        original[-1].executable_sha256,original[-1].relative,
        original[-1].ini_sha256)
    with pytest.raises(CompanionError):
        I.BoundTelemetrySession(KEY,SID,scoped).accept_identity(original_message)


def test_one_missing_gameplay_xbe_can_never_become_auth_whitelisted(
        tmp_path,monkeypatch):
    folder,game,s,original,helper=setup(
        tmp_path,monkeypatch,("default.xbe","nested/bad.xbe"))
    bad=game/"nested"/"bad.xbe"
    bad.write_bytes(b"not an XBE")
    targets=(
        original[0],
        I.PreparedTarget("nested/bad.xbe",original[0].title_id,
                         hashlib.sha256(bad.read_bytes()).hexdigest())
    )
    monkeypatch.setattr(Q,"current_prepared_targets",lambda *args:targets)
    monkeypatch.setattr(Scope,"current_prepared_targets",lambda *args:targets)
    result=Q.prepare(folder,s,helper=helper,runner=fake_allocator)
    assert result["generated"]==1 and result["blocked"]==1
    scoped=Scope.qualified_entry_targets(folder,s,result["folder"])
    assert len(scoped)==1 and scoped[0].relative=="default.xbe"
    assert scoped[0].role=="entry_only"
    assert not (Path(result["folder"])/"candidates"/"nested"/"bad.xbe").exists()


def test_candidate_tamper_refused_before_research_listener(tmp_path,monkeypatch):
    root,game,s,original,helper,result=prepare(tmp_path,monkeypatch)
    path=Path(result["folder"])/"candidates"/original[1].relative
    data=bytearray(path.read_bytes());data[-1]^=1;path.write_bytes(data)
    with pytest.raises(CompanionError):
        Scope.qualified_entry_targets(root,s,result["folder"])


def test_stale_saved_test_id_or_plan_never_resurrects_old_scope(tmp_path,monkeypatch):
    root,game,s,original,helper,result=prepare(tmp_path,monkeypatch)
    for field,new in (("id","a"*32),("key","multi:changed"),
                      ("sha256","b"*64)):
        changed=json.loads(json.dumps(s))
        place=changed if field=="id" else changed["current"]
        place[field]=new
        with pytest.raises(CompanionError,match="another prepared test"):
            Scope.qualified_entry_targets(root,changed,result["folder"])


def test_outside_or_symlinked_entry_bundle_is_never_accepted(tmp_path,monkeypatch):
    root,game,s,original,helper,result=prepare(tmp_path,monkeypatch)
    with pytest.raises(CompanionError,match="outside"):
        Scope.qualified_entry_targets(root,s,game)
    link=root/"companion-entry-shadow"
    try:
        link.symlink_to(result["folder"],target_is_directory=True)
    except (OSError,NotImplementedError):
        pytest.skip("This host disallows creating symlinks")
    with pytest.raises(CompanionError,match="outside"):
        Scope.qualified_entry_targets(root,s,link)


def test_unsafe_path_or_metadata_change_refused_before_bound_listener(
        tmp_path,monkeypatch):
    root,game,s,original,helper,result=prepare(tmp_path,monkeypatch)
    path=Path(result["folder"])/"entry-qualification.json"
    manifest=json.loads(path.read_text())
    manifest["members"][0]["candidate_sha256"]="11"*32
    path.write_text(json.dumps(manifest))
    with pytest.raises(CompanionError):
        Scope.qualified_entry_targets(root,s,result["folder"])
