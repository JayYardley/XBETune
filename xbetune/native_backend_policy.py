"""Conservative automatic backend selection, never proof of safe writes."""
def select(*,native_observation=None,clear_recognized=False):
    obs=native_observation or {}
    samples=obs.get("stable_scanout_samples")
    observed=type(samples)==int and samples>0 and obs.get("scanout_observed") is True
    conflict=obs.get("pvideo_conflict_observed") is True
    native="blocked_surface_lease_unverified"
    # Revision 116 fixture failed on real hardware. A lack of observed
    # game PVIDEO activity cannot rehabilitate a failed hardware backend.
    pvideo="blocked_physical_fixture_failed"
    if conflict:pvideo="blocked_game_video_overlay_activity"
    return {"preferred_order":["native_cpu","legacy_clear"],
            "research_only_backends":["independent_pvideo"],"pvideo_fixture_result":"physical_failure_no_overlay_reported_frozen",
            "native_cpu":native,"independent_pvideo":pvideo,
            "legacy_clear":"qualification_candidate" if clear_recognized else "blocked_graphics_abi",
            "next_stage":"observe_scanout" if not observed else "qualify_surface_lease",
            "automatic_visible_backend":None,"automatic_framebuffer_write_authorized":False,
            "pvideo_conflict_observed":conflict}
