"""Conservative automatic backend selection, never proof of safe writes."""
def select(*,native_observation=None,clear_recognized=False):
    obs=native_observation or {}
    samples=obs.get("stable_scanout_samples")
    observed=type(samples)==int and samples>0 and obs.get("scanout_observed") is True
    conflict=obs.get("pvideo_conflict_observed") is True
    native="blocked_surface_lease_unverified"
    pvideo="blocked_hardware_fixture_unqualified"
    if conflict:pvideo="blocked_game_video_overlay_activity"
    elif observed:pvideo="research_candidate_no_conflict_observed_not_exclusive"
    return {"preferred_order":["native_cpu","independent_pvideo","legacy_clear"],
            "native_cpu":native,"independent_pvideo":pvideo,
            "legacy_clear":"qualification_candidate" if clear_recognized else "blocked_graphics_abi",
            "next_stage":"observe_scanout" if not observed else "qualify_surface_lease",
            "automatic_visible_backend":None,"automatic_framebuffer_write_authorized":False,
            "pvideo_conflict_observed":conflict}
