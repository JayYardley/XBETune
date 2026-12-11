"""Presentation state must not manufacture test or connection evidence."""
import copy

import pytest

from xbetune import workflow_view as V


def session(phase="test"):
    return {
        "phase":phase,
        "source_sha256":"a"*64,
        "hardware_confirmed":True,
        "hardware":{"environment":"original_xbox"},
        "history":[{"key":"baseline","outcome":"works",
                    "evidence":"assumed_working","boot_verified":False}],
        "current":{"key":"plan:fixture","directory":"test-fixture",
                   "sha256":"b"*64,"media_pending":False},
    }


def test_no_game_and_unknown_session_do_not_imply_prepared_artifacts():
    assert V.workflow_overview(None)["stage"]==0
    assert V.workflow_overview({})["stage"]==0
    for value in ({"phase":"future-phase"},{"current":{"sha256":"b"*64}}):
        overview=V.workflow_overview(value)
        assert overview["stage"]==1 and overview["tone"]=="warning"
    overview=V.workflow_overview(None)
    assert set(overview)=={"stage","status","next_step","detail","tone"}
    assert all(overview[key] for key in ("status","next_step","detail"))


def test_hardware_confirmation_precedes_preparation_without_mutating_session():
    value=session("baseline");value["hardware_confirmed"]=False
    before=copy.deepcopy(value)
    overview=V.workflow_overview(value)
    assert overview["stage"]==1 and "setup" in overview["status"]
    assert value==before
    value["hardware_confirmed"]=True
    overview=V.workflow_overview(value)
    detail=overview["detail"].lower()
    assert "Check my game" in overview["next_step"]
    assert detail.index("memory")<detail.index("performance")<detail.index("higher-resolution")
    assert overview["tone"]!="success"


def test_hardware_route_requests_observations_instead_of_automatic_advance():
    value=session("prepare");value["diagnostic_route"]="hardware"
    value["native_continuation"]={"emulator_paused":True}
    overview=V.workflow_overview(value)
    assert overview["stage"]==1
    assert "Report gameplay and continue" in overview["next_step"]
    assert "automatic preparation" not in overview["next_step"].lower()
    assert "without recording a result" in overview["detail"]
    value["hardware_diagnostic_reviewed"]=True
    assert V.workflow_overview(value)["status"]!="Waiting for your Xbox observations"


def test_unconfirmed_old_terminal_session_matches_confirmation_page():
    value=session("complete");value["hardware_confirmed"]=False
    overview=V.workflow_overview(value)
    assert overview["stage"]==1 and "setup" in overview["status"]


@pytest.mark.parametrize("evidence",("transfer","disc","checklist","emulator","connection"))
def test_delivery_checklists_and_emulator_display_never_become_gameplay_success(evidence):
    value=session();before=V.workflow_overview(value)
    if evidence=="transfer":
        value["current"]["deployment"]={"patched_sha256":"b"*64,"files_verified":2}
    elif evidence=="disc":
        value["current"].update(disc="test.iso",disc_stamp=[4096,1234])
    elif evidence=="checklist":
        value["ui_checklists"]={"test-fixture":[key for key,_,_ in V.CHECKS]}
    elif evidence=="emulator":
        value["native_continuation"]={"emulator_result":{"status":"completed",
            "visual_evidence":{"screen_capture_status":"nonblack_surface_observed"}}}
    else:
        value["companion_connected"]=True
        value["overlay_heartbeat"]=True
    assert V.workflow_overview(value)==before
    assert before["stage"]==2 and before["tone"]!="success"
    assert "connected" not in " ".join(str(v) for v in before.values()).lower()


def test_missing_current_and_incomplete_media_cannot_be_ready_for_testing():
    value=session();value["current"]["media_pending"]=True
    value["current"]["deployment"]={"patched_sha256":"b"*64,"files_verified":2}
    overview=V.workflow_overview(value)
    assert overview["stage"]==1 and overview["tone"]=="warning"
    value["current"]=None
    overview=V.workflow_overview(value)
    assert overview["stage"]==1 and overview["tone"]=="warning"


def test_pending_overlay_is_preparation_until_separately_ready():
    value=session()
    value["qualification_return"]={"sha256":"a"*64,"scope":"original"}
    value["overlay_parent"]={"sha256":"a"*64}
    value["current"]["key"]="overlay:fixture"
    assert V.workflow_overview(value)["stage"]==1
    value["qualification_ready"]="b"*64
    overview=V.workflow_overview(value)
    assert overview["stage"]==2 and overview["tone"]!="success"
    assert "original-resolution" in overview["status"].lower()


def test_memory_trial_remains_original_resolution_and_unmeasured():
    value=session();value["current"]["key"]="memory-opt:fixture"
    overview=V.workflow_overview(value)
    assert overview["stage"]==2
    assert "original-resolution" in overview["status"].lower()
    assert "measurements" in overview["detail"]
    assert "before higher resolution" in overview["detail"]


def test_saved_memory_context_is_never_borrowed_from_another_executable():
    value=session("prepare");value["current"]=None
    before=V.workflow_overview(value)
    value["memory_preparation"]={"source_sha256":"c"*64,"status":"awaiting_measurement"}
    assert V.workflow_overview(value)==before
    value["memory_preparation"]["source_sha256"]="a"*64
    overview=V.workflow_overview(value)
    assert overview["stage"]==1 and "observations" in overview["status"]
    assert overview["tone"]!="success"


def test_paused_diagnostics_and_incomplete_analysis_retain_unknowns():
    value=session("prepare")
    value["native_continuation"]={"emulator_paused":True,"observations":[{"kind":"sample"}]}
    before=copy.deepcopy(value)
    overview=V.workflow_overview(value)
    assert overview["stage"]==1 and overview["tone"]=="warning"
    assert "collected" in overview["next_step"] and "unverified" in overview["detail"]
    assert value==before
    value.pop("native_continuation")
    value["memory_preparation"]={"source_sha256":"a"*64,"status":"analysis_incomplete"}
    overview=V.workflow_overview(value)
    assert overview["tone"]=="warning" and "incomplete" in overview["status"]
    assert "free memory" in overview["detail"]


@pytest.mark.parametrize("resolved",("skipped","completed"))
def test_old_pause_flag_does_not_reopen_finished_diagnostics(resolved):
    value=session("prepare")
    value["native_continuation"]={"emulator_paused":True,resolved:True}
    overview=V.workflow_overview(value)
    assert overview["status"]!="Diagnostics paused"
    assert "Retry" not in overview["next_step"]


@pytest.mark.parametrize("phase",("complete","blocked","exhausted"))
def test_terminal_phase_does_not_certify_a_working_game(phase):
    value=session(phase);value["current"]=None
    overview=V.workflow_overview(value)
    assert overview["stage"]==3 and overview["tone"]!="success"
    if phase=="complete":assert overview["status"]=="Results saved"
    else:assert overview["tone"]=="warning"
    # Even a saved reported success does not expand to every untested scene.
    value["history"].append({"key":"plan:fixture","outcome":"works","report_id":"report"})
    assert V.workflow_overview(value)==overview


def test_only_human_text_crosses_translation_boundary(monkeypatch):
    original=V.workflow_overview(session())
    monkeypatch.setattr(V,"tr",lambda text:"translated:"+text)
    translated=V.workflow_overview(session())
    assert translated["stage"]==original["stage"]
    assert translated["tone"]==original["tone"]
    for key in ("status","next_step","detail"):
        assert translated[key]=="translated:"+original[key]


def test_resumed_session_retains_scoped_notes_in_technical_details(tmp_path):
    value=session();value["current"]={}
    value["baseline_overlay_result"]={"source_sha256":"a"*64,"outcome":"not_qualified",
        "visibility":"unknown","note":"Overlay timing was not established."}
    value["memory_preparation"]={"source_sha256":"a"*64,
        "note":"No safe heap reduction was established.",
        "optimization_note":"The original-mode trial was reported working.",
        "optimization_blocker":"Physical memory savings remain unknown.",
        "performance_preparation":{"note":"Only static timing analysis is available."}}
    before=copy.deepcopy(value)
    details="\n".join(V.current_details(tmp_path,value,"Test ready","Try the game.",""))
    for text in ("Overlay timing was not established.","No safe heap reduction was established.",
                 "The original-mode trial was reported working.","Physical memory savings remain unknown.",
                 "Only static timing analysis is available."):
        assert text in details
    assert "source identity unavailable" not in details
    assert value==before
    value["baseline_overlay_result"]["source_sha256"]="c"*64
    value["memory_preparation"]["source_sha256"]="c"*64
    details="\n".join(V.current_details(tmp_path,value,"Test ready","Try the game.",""))
    assert "Overlay timing was not established." not in details
    assert "No safe heap reduction was established." not in details
    assert "Only static timing analysis is available." not in details


def test_legacy_notes_remain_explicitly_unscoped_and_bounded(tmp_path):
    value=session();value["current"]={}
    value["memory_preparation"]={"note":"n"*2000}
    lines=V.current_details(tmp_path,value,"Test ready","Try the game.","")
    notes=[line for line in lines if "Memory preparation:" in line]
    assert len(notes)==1 and "source identity unavailable" in notes[0]
    assert notes[0].endswith("n"*1024) and "n"*1025 not in notes[0]
