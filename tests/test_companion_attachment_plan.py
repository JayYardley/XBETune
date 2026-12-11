import pytest
from xbetune.companion_attachment_plan import build,MAX_EXECUTABLES
from xbetune.game_coverage import GameCoverage,GameExecutable,LaunchReference

def entry(path,refs=(),valid=True):
    return GameExecutable(path,"a"*64,4096,"4A5A9999","Test",
           "0x10000" if valid else None,valid,"not_testable",
           list(refs),"bad header" if not valid else "")
def ref(text,target=None,state="present"):
    return LaunchReference(text,"ascii",4096,target,state,"literal_reference_only")
def plan(*items):
    return build(GameCoverage("fixture","folder",list(items),[],[]))

def test_bond_three_main_xbes_nested_child_and_unreferenced():
    p=plan(
      entry("default.xbe",[ref(r"D:\BOND.xbe","BOND.xbe"),
                           ref(r"D:\DRIVING.xbe","DRIVING.xbe"),
                           ref("levels/scene.xbe","levels/scene.xbe")]),
      entry("BOND.xbe",[ref("levels/finale.xbe","levels/finale.xbe")]),
      entry("DRIVING.xbe"),entry("levels/scene.xbe"),
      entry("levels/finale.xbe"),entry("extras/unreferenced.xbe"))
    assert p.entry=="default.xbe" and len(p.candidates)==6 and len(p.links)==4
    assert all(not link.runtime_confirmed for link in p.links)
    assert not p.automatic_attachment_authorized and not p.live_hop_supported
    assert [c.path for c in p.candidates
            if c.static_visibility=="not_found_in_exact_static_path_hints"]==[
                "extras/unreferenced.xbe"]
    assert all(c.readiness=="individual_preflight_required" for c in p.candidates)
    assert p.to_json()["schema"]=="xbetune-attachment-plan-v1"

def test_ambiguous_duplicate_basename_must_not_be_assumed():
    p=plan(entry("default.xbe",[ref("level.xbe",None,"ambiguous_multiple_matches")]),
           entry("levels/a/level.xbe"),entry("levels/b/level.xbe"))
    assert p.links[0].resolution=="ambiguous"
    assert len(p.unresolved)==1
    assert all(c.static_visibility=="not_found_in_exact_static_path_hints"
               for c in p.candidates if c.role!="root_entry")

def test_unique_basename_only_is_not_a_verified_edge():
    p=plan(entry("default.xbe",[ref("level.xbe","nested/level.xbe",
                                      "present_by_filename")]),
           entry("nested/level.xbe"))
    assert p.links[0].resolution=="unique_filename_guess"
    assert p.candidates[1].static_visibility=="not_found_in_exact_static_path_hints"

def test_cycle_is_bounded_and_never_authorizes_hop():
    p=plan(entry("default.xbe",[ref("a.xbe","a.xbe")]),
           entry("a.xbe",[ref("default.xbe","default.xbe")]))
    assert len(p.candidates)==2 and not p.live_hop_supported

def test_missing_unparseable_entries_and_absent_root_refuse():
    p=plan(entry("default.xbe",[ref("lost.xbe",None,"missing_or_external")],False),
           entry("extras/title.xbe"))
    assert p.candidates[0].readiness=="refuse_unparseable"
    assert len(p.unresolved)==2
    assert plan(entry("engine.xbe")).entry is None

def test_paths_collisions_traversal_oversized_are_rejected():
    with pytest.raises(ValueError,match="collision"):
        plan(entry("levels/Game.xbe"),entry("LEVELS/game.XBE"))
    for path in ("../outside.xbe","F:/game.xbe","/absolute.xbe","game.txt"):
        with pytest.raises(ValueError):
            plan(entry(path))
    with pytest.raises(ValueError):
        plan(entry("default.xbe",[ref("x.xbe","x.xbe")]))
    with pytest.raises(ValueError):
        plan(*[entry(f"x/{i:04}.xbe") for i in range(MAX_EXECUTABLES+1)])


def test_existing_recursive_game_inventory_feeds_plan_read_only(tmp_path):
    from xbetune.game_coverage import scan_game_folder
    from tests.synth import build as synthetic_xbe
    root=tmp_path/"game"
    root.mkdir()
    raw=bytearray(synthetic_xbe())
    for at,path in ((0x2140,b"D:\\BOND.xbe\x00"),
                    (0x2170,b"D:\\DRIVING.xbe\x00"),
                    (0x21a0,b"levels\\episode.xbe\x00")):
        raw[at:at+len(path)]=path
    (root/"default.xbe").write_bytes(raw)
    (root/"BOND.xbe").write_bytes(synthetic_xbe())
    (root/"DRIVING.xbe").write_bytes(synthetic_xbe())
    (root/"levels").mkdir()
    (root/"levels"/"episode.xbe").write_bytes(synthetic_xbe())
    before={p.relative_to(root):p.read_bytes() for p in root.rglob("*.xbe")}
    coverage=scan_game_folder(root)
    result=build(coverage)
    assert len(result.candidates)==4 and result.entry=="default.xbe"
    assert {e.target for e in result.links if e.resolution=="exact_path_hint"}>={
        "BOND.xbe","DRIVING.xbe","levels/episode.xbe"}
    assert all(c.readiness=="individual_preflight_required" for c in result.candidates)
    assert all(not edge.runtime_confirmed for edge in result.links)
    assert not result.live_hop_supported
    assert before=={p.relative_to(root):p.read_bytes() for p in root.rglob("*.xbe")}
