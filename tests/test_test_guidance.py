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
