from xbetune import test_guidance as G,memory_checkpoints as M,heap_reduction as H,reports as R

def test_all_checkpoint_instructions():
    for stage in set(M.STAGES+H.STAGES+R.STAGES):
        assert len(G.guidance(stage))>100
        if stage!="unknown":assert G.guidance(stage)!=G.guidance("unknown")
    assert G.guidance("level_transition")==G.guidance("transition")
    assert G.guidance("startup") in G.guidance("startup_menu")
    assert G.guidance("menu") in G.guidance("startup_menu")
    assert "signal" in G.automatic_test()
    assert "FPS" in G.pacing_test()


def test_short_tests_and_missing_readings_do_not_become_failures():
    help_text=G.result_help().lower()
    assert "time runs out" in help_text and "unverified" in help_text
    assert "saving or transferring" in help_text
    instructions=G.automatic_test()
    assert len(instructions.split("\n\n"))==4
    assert "Menus alone do not prove gameplay works" in instructions
    assert "return to gameplay" in instructions and "checkpoint reload" in instructions
    diagnostic=G.diagnostic_test("gameplay")
    assert "If readings are unavailable" in diagnostic
    assert G.guidance("gameplay") in diagnostic
