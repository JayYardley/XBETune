"""Multi-XBE readback: exact child identity, temporal ambiguity, safe fallback."""
import hashlib
from pathlib import Path

import pytest

from xbetune import auto_pipeline as P
from xbetune import launch_identity as LI
from xbetune import running_xbe as X


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def fixture(tmp_path, monkeypatch):
    root = tmp_path / "game"
    (root / "levels").mkdir(parents=True)
    (root / "demo").mkdir()
    originals = {
        "default.xbe": b"synthetic-root-launcher" * 100,
        "levels/engine.xbe": b"patched-child-engine" * 150,
        "demo/default.xbe": b"synthetic-demo" * 200,
    }
    for path, data in originals.items():
        (root / Path(path)).write_bytes(data)
    members = [
        {
            "path": path, "status": "patched" if path == "levels/engine.xbe" else "unchanged",
            "patched_sha256": _digest(data),
            "source_sha256": _digest(data) if path != "levels/engine.xbe" else "a" * 64,
        }
        for path, data in originals.items()
    ]
    prepared = root / "default.xbe"
    manifest = {"schema": "xbetune-multi-test-v1", "members": members}
    session = {
        "phase": "test",
        "hardware": {"environment": "original_xbox", "bios": "Cerbios debug"},
        "current": {
            "key": "multi:" + "e" * 64,
            "sha256": "e" * 64,
            "deployment": {
                "patched_sha256": "e" * 64,
                "remote_path": r"F:\Games\XBETune Library\one-test",
                "launch_filename": "default.xbe", "files_verified": 4,
                "deployment_kind": "multi_complete",
            },
        },
    }
    monkeypatch.setattr(P, "current_manifest", lambda folder, s: (prepared, manifest))
    return root, manifest, session


class Monitor:
    def __init__(self, host, timeout, *, path, digest, change_to=None):
        assert timeout == 2
        assert host == "192.168.137.42"
        self.path = path
        self.digest = digest
        self.change_to = change_to
        self.calls = 0
        self.readbacks = []
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass
    def running_image(self):
        self.calls += 1
        if self.change_to and self.calls >= 2:
            return self.change_to
        return self.path
    def hash_running_xbe(self, path, size, *, stopped):
        self.readbacks.append((path, size))
        assert not stopped()
        return self.digest


def _inspect(tmp_path, session, member_path, content, *,
             digest=None, change_to=None):
    remote = session["current"]["deployment"]["remote_path"]
    path = remote + "\\" + member_path.replace("/", "\\")
    receivers = []
    def factory(host, timeout):
        m = Monitor(host, timeout, path=path, digest=digest or _digest(content),
                    change_to=change_to)
        receivers.append(m)
        return m
    result = X.inspect(tmp_path, session, "192.168.137.42",
                       monitor_factory=factory)
    return result, receivers


def test_launcher_vs_patched_nested_game_are_distinct(tmp_path, monkeypatch):
    root, manifest, s = fixture(tmp_path, monkeypatch)
    unchanged, monitors = _inspect(
        tmp_path, s, "default.xbe", (root / "default.xbe").read_bytes())
    assert unchanged["status"] == "running_unchanged_member_disk_match"
    assert unchanged["member_path"] == "default.xbe"
    assert not unchanged["patched_member_observed"]
    assert not unchanged["in_memory_executable_verified"]
    assert monitors[0].readbacks
    patched, _ = _inspect(
        tmp_path, s, "levels/engine.xbe", (root / "levels/engine.xbe").read_bytes())
    assert patched["status"] == "running_patched_member_disk_match"
    assert patched["member_path"] == "levels/engine.xbe"
    assert patched["patched_member_observed"]
    assert patched["backing_file_readback_match"]
    assert not patched["loaded_ini_verified"]
    assert not patched["companion_session_verified"]
    assert not patched["gameplay_or_performance_verified"]
    assert not patched["continuous_transition_trace"]
    assert patched["status"] in LI.STATES
    assert LI.check(tmp_path, s, "192.168.137.42",
                    monitor_factory=lambda host, timeout: Monitor(
                        host, timeout,
                        path=s["current"]["deployment"]["remote_path"] +
                            r"\levels\engine.xbe",
                        digest=_digest((root / "levels/engine.xbe").read_bytes())
                    )) == patched["status"]
    history = {}
    first = X.append_timeline(history, unchanged)
    second = X.append_timeline(history, patched)
    assert not first["changed_since_previous_check"]
    assert second["changed_since_previous_check"]
    assert len(history["running_xbe_snapshots"]) == 2
    assert "intervening launch" not in str(history)  # no invented history
    assert "unchanged" in X.describe(unchanged)
    assert "patched test XBE" in X.describe(patched)


def test_same_basename_nested_xbes_never_alias(tmp_path, monkeypatch):
    root, manifest, s = fixture(tmp_path, monkeypatch)
    entry, monitors = _inspect(
        tmp_path, s, "demo/default.xbe",
        (root / "demo/default.xbe").read_bytes())
    assert entry["status"] == "running_unchanged_member_disk_match"
    assert entry["member_path"] == "demo/default.xbe"
    assert monitors[0].readbacks[0][0].endswith(r"\demo\default.xbe")
    remote=s["current"]["deployment"]["remote_path"]
    listed=X.targets(remote,manifest["members"],root)
    assert len(listed) == 3
    assert (remote + r"\default.xbe").casefold() in listed
    assert (remote + r"\demo\default.xbe").casefold() in listed


def test_changed_bytes_and_title_switch_fail_closed(tmp_path, monkeypatch):
    root, _, s = fixture(tmp_path, monkeypatch)
    fake = (root / "levels/engine.xbe").read_bytes()
    wrong, _ = _inspect(tmp_path, s, "levels/engine.xbe", fake,
                        digest=_digest(b"a different executable"))
    assert wrong["status"] == "different_disk_bytes"
    assert not wrong["backing_file_readback_match"]
    remote = s["current"]["deployment"]["remote_path"]
    switched, _ = _inspect(tmp_path, s, "levels/engine.xbe", fake,
                           change_to=remote + r"\default.xbe")
    assert switched["status"] == "unavailable"
    assert not switched["patched_member_observed"]


def test_device_alias_and_unrelated_paths_do_not_claim_deployment(tmp_path, monkeypatch):
    root, _, s = fixture(tmp_path, monkeypatch)
    b = (root / "levels/engine.xbe").read_bytes()
    aliases = [
        (r"\Device\Harddisk0\Partition6\Games\XBETune Library\one-test\levels\engine.xbe",
         "unmapped_device_path"),
        (r"F:\Other\levels\engine.xbe", "different_path"),
        (r"F:\Games\XBETune Library\one-test\unknown.xbe", "different_path"),
    ]
    for path, expected in aliases:
        receivers = []
        def factory(host, timeout):
            m = Monitor(host, timeout, path=path, digest=_digest(b))
            receivers.append(m)
            return m
        observed = X.inspect(tmp_path, s, "192.168.137.42",
                             monitor_factory=factory)
        assert observed["status"] == expected
        assert not observed["backing_file_readback_match"]
        assert receivers and receivers[0].readbacks == []


def test_missing_or_stale_ftp_receipt_never_connects(tmp_path, monkeypatch):
    _, _, s = fixture(tmp_path, monkeypatch)
    def never(*args, **kw):
        pytest.fail("Unverified receipt attempted debugger contact")
    for changes in (
        {"files_verified": True},
        {"files_verified": 0},
        {"patched_sha256": "b" * 64},
        {"remote_path": ""},
        {"deployment_kind": "unknown"},
    ):
        d = s["current"]["deployment"].copy()
        d.update(changes)
        s["current"]["deployment"] = d
        state = X.inspect(tmp_path, s, "192.168.137.42", monitor_factory=never)
        assert state["status"] == "not_checked"
    s["phase"] = "prepare"
    assert X.inspect(tmp_path, s, "192.168.137.42",
                     monitor_factory=never)["status"] == "not_checked"


def test_unsafe_relative_paths_oversize_and_nested_links_rejected(tmp_path, monkeypatch):
    root, manifest, s = fixture(tmp_path, monkeypatch)
    for path in ("../escape.xbe", r"D:\engine.xbe",
                 "levels/../engine.xbe", "levels//engine.xbe",
                 "levels/bad?.xbe", "/root.xbe"):
        altered=[dict(row) for row in manifest["members"]]
        altered[0]["path"]=path
        with pytest.raises(ValueError):
            X.targets(s["current"]["deployment"]["remote_path"],altered,root)
    alt=[dict(row) for row in manifest["members"]]
    alt.append({**alt[0], "path": "DEFAULT.XBE"})
    with pytest.raises(ValueError, match="Ambiguous"):
        X.targets(s["current"]["deployment"]["remote_path"],alt,root)
    alt=[dict(row) for row in manifest["members"]]
    alt[0]["patched_sha256"]="z"*64
    with pytest.raises(ValueError):
        X.targets(s["current"]["deployment"]["remote_path"],alt,root)
    with pytest.raises(ValueError):
        X.targets(r"\Device\Harddisk0\Partition6\Somewhere",
                  manifest["members"], root)
    (root/"levels"/"engine.xbe").unlink()
    try:
        (root/"levels"/"engine.xbe").symlink_to(root/"default.xbe")
    except (OSError,NotImplementedError):
        pytest.skip("symlink creation not supported")
    with pytest.raises(ValueError):
        X.targets(s["current"]["deployment"]["remote_path"],manifest["members"],root)


def test_no_manual_report_is_upgraded_by_untrusted_snapshots(tmp_path, monkeypatch):
    _, _, s = fixture(tmp_path, monkeypatch)
    current=s["current"]
    with pytest.raises(ValueError):
        X.append_timeline(current, {"schema": X.SCHEMA,
            "status":"running_patched_member_disk_match",
            "automatic_patch_authorized":True})
    obs = X._observation("running_patched_member_disk_match",
                         "levels/engine.xbe",kind="patched")
    row=X.append_timeline(current,obs)
    assert row["patched_member_observed"] is True
    assert not row["in_memory_executable_verified"]
    assert not row["gameplay_or_performance_verified"]
    assert "running_patched_member_disk_match" in LI.STATES


def test_cancel_before_network_or_during_readback_never_proves_match(tmp_path, monkeypatch):
    root, _, s = fixture(tmp_path, monkeypatch)
    def never(*args,**kwargs):
        pytest.fail("Cancelled run contacted the Xbox")
    assert X.inspect(tmp_path,s,"192.168.137.42",
                     stopped=lambda:True,monitor_factory=never)["status"]=="not_checked"
    touched=[0]
    def stop_midway():
        touched[0]+=1
        return touched[0]>=3
    path=s["current"]["deployment"]["remote_path"]+r"\levels\engine.xbe"
    fake=lambda host,timeout:Monitor(host,timeout,path=path,
                                   digest=_digest((root/"levels"/"engine.xbe").read_bytes()))
    result=X.inspect(tmp_path,s,"192.168.137.42",
                     stopped=stop_midway,monitor_factory=fake)
    assert result["status"] in ("unavailable", "not_checked")
    assert not result["patched_member_observed"]



def test_read_only_check_requires_approved_debug_profile(tmp_path, monkeypatch):
    _, _, s=fixture(tmp_path,monkeypatch)
    def no_network(*args,**kwargs):
        pytest.fail("Read-only monitor contacted without debug setup")
    s["hardware"]["bios"]="stock"
    assert X.inspect(tmp_path,s,"192.168.137.42",
                     monitor_factory=no_network)["status"]=="not_checked"
    s["hardware"]["bios"]="Cerbios debug"
    s["hardware"]["environment"]="xemu"
    assert X.inspect(tmp_path,s,"192.168.137.42",
                     monitor_factory=no_network)["status"]=="not_checked"



def test_completed_game_preserves_only_sanitized_point_in_time_snapshots(
        tmp_path, monkeypatch):
    import json
    from xbetune import multi_game as M, executable_state as E
    from xbetune import multi_refinement as F, multi_recovery as MR
    directory=tmp_path/"test-multi-final"
    directory.mkdir()
    s={
        "id": "c"*32, "phase": "test",
        "hardware": {"environment": "original_xbox"},
        "current": {"key":"multi:"+"b"*64,"sha256":"b"*64,
                    "directory":directory.name},
    }
    first=X._observation("running_unchanged_member_disk_match",
                         "default.xbe",kind="unchanged")
    second=X._observation("running_patched_member_disk_match",
                          "engine.xbe",kind="patched")
    X.append_timeline(s["current"],first)
    X.append_timeline(s["current"],second)
    # An imported or mutated optional note cannot add new permissions.
    s["current"]["running_xbe_snapshots"].append({
        "schema":X.SCHEMA,"status":"running_patched_member_disk_match",
        "member_path":"fake.xbe","member_kind":"patched",
        "companion_session_verified":True,
    })
    monkeypatch.setattr(M,"verify",lambda folder,session:(None,{"members":[]}))
    monkeypatch.setattr(E,"observe",lambda *args:None)
    monkeypatch.setattr(F,"collect",lambda *args:({},[]))
    monkeypatch.setattr(F,"persist",lambda *args:None)
    monkeypatch.setattr(MR,"request",lambda *args:None)
    monkeypatch.setattr(P,"save",lambda *args:None)
    report=M.record(tmp_path,s,"works",{"launch_identity":
                                        "running_patched_member_disk_match"})
    assert s["phase"]=="complete" and s["current"] is None
    assert s["multi_result"]["running_xbe_checks_saved"]==2
    assert report["running_xbe_memory_or_gameplay_verified"] is False
    assert report["companion_identity_verified"] is False
    assert [x["member_path"] for x in report["running_xbe_observations"]]==[
        "default.xbe","engine.xbe"]
    assert report["running_xbe_observations"][-1]["changed_since_previous_check"]
    stored=json.loads((directory/"observation.json").read_text())
    assert stored["running_xbe_observations"]==report["running_xbe_observations"]
    assert "fake.xbe" not in str(stored)
