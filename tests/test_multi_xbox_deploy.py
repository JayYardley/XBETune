"""Complete multi-XBE Xbox FTP regression: root bytes are NOT bundle digest."""
import hashlib
import pytest

from xbetune import auto_pipeline as A, xbox_deploy as D
from tests.test_xbox_deploy import FTP


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def prepared(tmp_path, monkeypatch):
    game = tmp_path/"test-multi-fixture"/"game"
    (game/"levels").mkdir(parents=True)
    (game/"default.xbe").write_bytes(b"unmodified launcher 01")
    (game/"engine.xbe").write_bytes(b"patched gameplay engine 02")
    (game/"levels"/"default.xbe").write_bytes(b"patched nested demo 03")
    (game/"levels"/"textures.bin").write_bytes(b"other data to transfer")
    (game/"xbetune.ini").write_bytes(b"console-configuration")
    hashes = {
        "default.xbe": sha((game/"default.xbe").read_bytes()),
        "engine.xbe": sha((game/"engine.xbe").read_bytes()),
        "levels/default.xbe": sha((game/"levels"/"default.xbe").read_bytes()),
    }
    manifest = {"schema":"xbetune-multi-test-v1",
        "configuration":{"name":"xbetune.ini",
                         "sha256":sha((game/"xbetune.ini").read_bytes())},
        "members": [
            {"path":path, "source_sha256": want if path == "default.xbe" else "a"*64,
             "patched_sha256": want, "status":
                 "unchanged" if path == "default.xbe" else "patched"}
            for path,want in hashes.items()]}
    session = {
        "phase":"test",
        "hardware":{"environment":"original_xbox"},
        "current":{"key":"multi:"+"b"*64, "sha256":"b"*64,
                   "game_folder":"game", "directory": "test-multi-fixture"},
    }
    monkeypatch.setattr(A,"current_manifest",lambda folder,s:(game/"default.xbe",manifest))
    monkeypatch.setattr(A,"validate_test_media",lambda *args:None)
    return game,hashes,manifest,session


def test_all_multi_xbes_and_assets_upload_into_one_isolated_folder(
        tmp_path,monkeypatch):
    game, hashes, manifest, s=prepared(tmp_path,monkeypatch)
    ftp=FTP()
    result=D.deploy_current(tmp_path,s,"192.168.137.42","xbox","xbox","F",
                            approved=True,ftp_factory=lambda:ftp)
    assert result["remote_path"].startswith(r"F:\XBETune Library\xbetune-test-")
    assert result["launch_filename"]=="default.xbe"
    assert result["patched_sha256"]==s["current"]["sha256"]  # bundle, not root
    assert result["bundle_sha256"]==s["current"]["sha256"]
    assert result["primary_xbe_sha256"]==hashes["default.xbe"]
    assert result["primary_xbe_sha256"]!=result["bundle_sha256"]
    assert result["deployment_kind"]=="multi_complete"
    assert result["configuration_sha256"]==sha((game/"xbetune.ini").read_bytes())
    assert result["files_verified"]==5
    assert ftp.files["default.xbe"]==(game/"default.xbe").read_bytes()
    assert ftp.files["engine.xbe"]==(game/"engine.xbe").read_bytes()
    assert ftp.files["levels/default.xbe"]==(game/"levels/default.xbe").read_bytes()
    assert ftp.files["levels/textures.bin"]==b"other data to transfer"
    assert ftp.files["xbetune.ini"]==b"console-configuration"
    assert [p for op,p in ftp.commands if op=="upload"][-1]=="default.xbe"
    from xbetune.console_services import snapshot
    s["current"]["deployment"]=result
    assert snapshot(s)["transfer"]=="readback_recorded"
    assert not snapshot(s)["active_xbe_identity_verified"]


@pytest.mark.parametrize("target",["engine.xbe","levels/default.xbe"])
def test_modified_child_is_refused_before_connect(tmp_path,monkeypatch,target):
    game, hashes, manifest,s=prepared(tmp_path,monkeypatch)
    (game/target).write_bytes(b"tampered after candidate preparation")
    class Never(FTP):
        def connect(self,*args,**kwargs):
            pytest.fail("Stale or modified child made FTP contact")
    with pytest.raises(D.DeploymentError,match="changed before transfer"):
        D.deploy_current(tmp_path,s,"192.168.137.42","xbox","xbox","F",
                         approved=True,ftp_factory=Never)


def test_missing_or_ambiguous_bundle_member_never_transfers(tmp_path,monkeypatch):
    game,hashes,manifest,s=prepared(tmp_path,monkeypatch)
    class Never(FTP):
        def connect(self,*args,**kwargs):
            pytest.fail("Incomplete game inventory reached the network")
    manifest["members"].pop()
    with pytest.raises(D.DeploymentError,match="paths do not match"):
        D.deploy_current(tmp_path,s,"192.168.137.42","xbox","xbox","F",
                         approved=True,ftp_factory=Never)
    manifest["members"].append({
        "path":"DEFAULT.XBE",
        "source_sha256":hashes["default.xbe"],
        "patched_sha256":hashes["default.xbe"],
        "status":"unchanged"})
    with pytest.raises(D.DeploymentError,match="Duplicate"):
        D.deploy_current(tmp_path,s,"192.168.137.42","xbox","xbox","F",
                         approved=True,ftp_factory=Never)


def test_alternate_main_hash_not_confused_with_bundle_or_unverified_file(
        tmp_path,monkeypatch):
    game,hashes,manifest,s=prepared(tmp_path,monkeypatch)
    # The original launcher is an unchanged XBE. A patched sibling still
    # makes the bundle a different identity and the root unchanged.
    assert manifest["members"][0]["status"]=="unchanged"
    assert s["current"]["sha256"]!=hashes["default.xbe"]
    class Never(FTP):
        def connect(self,*args,**kwargs):
            pytest.fail("Wrong main XBE reached network")
    manifest["members"][0]["patched_sha256"]="f"*64
    with pytest.raises(D.DeploymentError,match="Root launcher identity differs"):
        D.deploy_current(tmp_path,s,"192.168.137.42","xbox","xbox","F",
                         approved=True,ftp_factory=Never)


def test_standalone_full_game_ftp_keeps_single_xbe_receipt_unchanged(
        tmp_path):
    game=tmp_path/"ordinary-game"
    game.mkdir()
    (game/"default.xbe").write_bytes(b"single-game-xbe")
    r=D.deploy(game,"192.168.137.42","xbox","xbox","F",
               sha(b"single-game-xbe"),approved=True,ftp_factory=FTP)
    assert r["patched_sha256"]==sha(b"single-game-xbe")
    assert "bundle_sha256" not in r
    assert "primary_xbe_sha256" not in r



def test_modified_game_configuration_is_refused_before_ftp_login(
        tmp_path,monkeypatch):
    game,hashes,manifest,s=prepared(tmp_path,monkeypatch)
    (game/"xbetune.ini").write_bytes(b"unexpected altered configuration")
    class Never(FTP):
        def connect(self,*args,**kwargs):
            pytest.fail("Mutated INI reached the Xbox FTP service")
    with pytest.raises(D.DeploymentError,match="INI changed before transfer"):
        D.deploy_current(tmp_path,s,"192.168.137.42","xbox","xbox","F",
                         approved=True,ftp_factory=Never)
