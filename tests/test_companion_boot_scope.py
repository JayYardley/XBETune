"""Exact prepared file identity scope across launcher, sibling and nested XBEs."""
import hashlib
from pathlib import Path

import pytest

from tests.synth import build
from xbetune import auto_pipeline as A
from xbetune import companion_boot_scope as S
from xbetune.companion_boot_identity import (
    BoundTelemetrySession, path_digest, seal_claim
)
from xbetune.overlay_companion import CompanionError

KEY = bytes(range(1, 33))
SID = 0x1122334455667788


def prepared(tmp_path, monkeypatch, *, multi=True):
    root=tmp_path/"bundle"
    game=root/"game" if multi else root
    (game/"levels").mkdir(parents=True)
    raw=build()
    (game/"default.xbe").write_bytes(raw)
    child=bytearray(raw)
    child[-8:]=b"CHILD123"
    (game/"levels"/"engine.xbe").write_bytes(child)
    sha=lambda data:hashlib.sha256(data).hexdigest()
    rows=[
        {"path": "default.xbe", "status":"unchanged",
         "source_sha256":sha(raw),"patched_sha256":sha(raw)},
        {"path": "levels/engine.xbe","status":"patched",
         "source_sha256":"a"*64,"patched_sha256":sha(child)},
    ]
    current={"sha256":"b"*64,"key":"multi:"+"b"*64} if multi else {
        "sha256":sha(raw), "key":"plan:"+sha(raw),
        "configuration_path":"default.xbe"}
    session={"phase":"test","current":current}
    manifest={"members":rows} if multi else {
        "source_sha256":"a"*64,"patched_sha256":sha(raw)}
    monkeypatch.setattr(A,"current_manifest",lambda *args:(
        game/"default.xbe",manifest))
    return game,session,manifest,rows


def test_multi_scope_distinguishes_root_launcher_and_nested_game(tmp_path,monkeypatch):
    game,s,m,rows=prepared(tmp_path,monkeypatch)
    scope=S.current_prepared_targets(tmp_path,s)
    assert len(scope)==2
    assert {x.relative for x in scope}=={"default.xbe","levels/engine.xbe"}
    assert scope[0].role=="unchanged"
    assert scope[1].role=="patched"
    assert scope[0].title_id == scope[1].title_id == 0x4D530001
    assert scope[0].executable_sha256 != scope[1].executable_sha256
    assert scope[0].path_sha256 != scope[1].path_sha256
    binding=BoundTelemetrySession(KEY,SID,scope)
    from os import urandom
    pkt=seal_claim(KEY,SID,scope[1].title_id,1,urandom(16),
                   scope[1].executable_sha256,scope[1].relative)
    _,snap=binding.accept_identity(pkt)
    assert snap["member_path"]=="levels/engine.xbe"
    assert snap["member_role"]=="patched"
    assert not snap["loaded_executable_independently_verified"]


def test_single_scope_uses_staged_candidate_not_bundle_hash(tmp_path,monkeypatch):
    game,s,m,rows=prepared(tmp_path,monkeypatch,multi=False)
    scope=S.current_prepared_targets(tmp_path,s)
    assert len(scope)==1
    assert scope[0].relative=="default.xbe"
    assert scope[0].executable_sha256==m["patched_sha256"]
    assert scope[0].role=="patched"


def test_modified_nested_member_fails_preflight(tmp_path,monkeypatch):
    game,s,m,rows=prepared(tmp_path,monkeypatch)
    (game/"levels"/"engine.xbe").write_bytes(b"changed after preparation")
    with pytest.raises(CompanionError,match="Prepared XBE differs from sealed member"):
        S.current_prepared_targets(tmp_path,s)


def test_duplicate_case_folded_paths_are_refused(tmp_path,monkeypatch):
    game,s,m,rows=prepared(tmp_path,monkeypatch)
    m["members"].append({**rows[0],"path":"DEFAULT.XBE"})
    with pytest.raises(CompanionError,match="Ambiguous"):
        S.current_prepared_targets(tmp_path,s)


def test_readonly_scope_never_connects_or_claims_an_xbox(tmp_path,monkeypatch):
    game,s,m,rows=prepared(tmp_path,monkeypatch)
    assert len(S.current_prepared_targets(tmp_path,s))==2
    s["phase"]="complete"
    with pytest.raises(CompanionError,match="prepared test"):
        S.current_prepared_targets(tmp_path,s)
    s["phase"]="test"
    s["current"]["key"]="multi:"+"b"*64
    m["members"][1]["path"]="../engine.xbe"
    with pytest.raises(CompanionError):
        S.current_prepared_targets(tmp_path,s)
