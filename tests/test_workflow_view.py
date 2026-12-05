from xbetune.workflow_view import transfer_location,event_text

def test_transfer_paths(tmp_path):
    root=tmp_path/"test-1";root.mkdir();(root/"changes").mkdir();(root/"game").mkdir()
    assert transfer_location(tmp_path,{"directory":root.name,"incremental":True})==root/"changes"
    assert transfer_location(tmp_path,{"directory":root.name,"game_folder":"game"})==root/"game"
    assert transfer_location(tmp_path,{"directory":root.name})==root
    (root/"test.iso").touch()
    assert transfer_location(tmp_path,{"directory":root.name,"disc":"test.iso","incremental":True})==root

def test_readable_activity():
    assert not event_text({"event":"session_saved"})
    assert "Checking heaps" in event_text({"event":"operation_progress","message":"Checking heaps"})
    assert "One\n\nTwo" in event_text({"event":"workflow_summary","details":["One","Two"]})
    assert "black_screen" in event_text({"event":"test_observation","observation":{"outcome":"black_screen"}})
