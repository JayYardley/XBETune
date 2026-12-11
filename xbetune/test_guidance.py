"""Shared original hardware-test instructions, not compatibility guarantees."""
from .localization import tr
from .online_safety import WARNING
GUIDANCE={
"startup":"Launch the indicated test copy and watch for the first logo or game screen. Listen for audio. If the picture stays black, note whether sound still plays and whether the TV has a signal. Report any freeze, corrupted picture or return to the dashboard.",
"intro":"Watch the opening video without skipping. Check picture size, colours, playback speed and whether sound matches the picture. Report frozen video, missing audio or a crash. If memory readings are available, record the lowest video reading separately from menus and gameplay.",
"menu":"Open a few menu options and a submenu. Check readable text, cursor alignment, controls, animation and music. Compare the same menu with the original and look for shifted, clipped, stretched or missing elements. A full-screen screenshot helps show the problem.",
"gameplay":"Use the same level or save as the original. Move, turn, aim and interact for a few minutes if practical. Check HUD, walking animations, controls, textures, shadows, audio and smoothness. Look for effects stuck in a corner. If time runs out, report the point reached and leave later checks unverified.",
"transition":"Use the same route to change level, enter another area or reload a checkpoint. Check loading and the first playable moments afterward. Report freezes, missing objects, audio dropouts, stutter or a return to the dashboard.",
"fmv":"Watch the same video through to the end without skipping. Check picture shape, cropping, colours, speed, sound synchronization and freezes. If free RAM is displayed, note its lowest reading and precision; zero displayed MiB does not necessarily mean zero bytes. Then check the return to gameplay.",
"after_fmv":"Let the video finish and wait for gameplay or the menu to return. Check controls, HUD, camera, sound and the next area. Compare with the same point before the video. If memory readings are available, record them; free RAM alone does not identify which part of the game owns an allocation.",
"cinematic_or_stress":"Try a busy scene with enemies or effects, or watch an available cinematic through to the return to gameplay. Use the same event in both builds. Check slowdowns, sound synchronization, rendering and freezes. Capture the demanding part if possible.",
"unknown":"Record only what you observed. If you could not reach the requested part of the game, report the earlier problem or choose unknown. Untested checks are not failures or successful tests."
}
def guidance(stage):
    if stage=="startup_menu":return tr(GUIDANCE["startup"])+"\n\n"+tr(GUIDANCE["menu"])
    return tr(GUIDANCE.get("transition" if stage=="level_transition" else stage,GUIDANCE["unknown"]))
def result_help():
    return tr("Choose Works only for checks you completed successfully. Saving or transferring files is not a gameplay test. Report the first problem if one occurs. If time runs out or you are unsure, leave the remaining checks unverified and choose Skip / unknown where offered. No memory calculations or debugging knowledge are required.")
def automatic_test():
    return tr("1. Launch the prepared copy on the same console or emulator setup as the original. Check the intro and menus, including text and controls.\n\n"
        "2. Play a familiar level. Move, aim, turn the camera and try a busy scene. Compare HUD, world framing, game speed, physics, audio and smoothness. Look for missing animation or effects stuck in a corner. Intentional cinematic bars are not automatically a problem.\n\n"
        "3. Watch a video through to the return to gameplay, then try a level change or checkpoint reload if reachable.\n\n"
        "Report the first problem. For a black screen, note whether audio plays and whether the TV has a signal. If time runs out, report what you reached and leave the rest unverified. Menus alone do not prove gameplay works; appearance alone does not establish native resolution or FPS.")
def diagnostic_test(stage):
    return tr("Use the same save, route and setup as the failed test. Reproduce the problem and, if possible, collect the requested readings before restarting. If readings are unavailable, report what you saw; you can still provide a useful result.")+"\n\n"+guidance(stage)
def pacing_test():
    return tr("Use the same repeatable gameplay scene in both builds, not a paused or menu screen. Move and turn, compare travel distance over the same time, jump or interact with physics objects, and listen for audio or animation speeding up. Watch for stutter and inconsistent motion. Keep the same scene during measurement. A higher call rate alone does not prove higher displayed FPS.")+"\n\n"+tr(WARNING)
