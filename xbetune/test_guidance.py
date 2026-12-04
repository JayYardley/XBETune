"""Shared original hardware-test instructions, not compatibility guarantees."""
from .localization import tr
from .online_safety import WARNING
GUIDANCE={
"startup":"Launch the indicated build from the dashboard. Watch for the first logo or game screen and listen for audio. Check for loss of TV signal, black screen with sound, corrupted picture, freezes or return to the dashboard. Capture once the title draws reliably.",
"intro":"Watch the opening logos and intro without skipping. Check picture size, colours, aspect ratio, playback speed and audio synchronization. Watch for black screens, frozen video, missing audio or crashes. Capture during playback or at its end if too short.",
"menu":"Navigate several menu options and open and close a submenu. Check readable text, correct cursor alignment, responsive controls, background animation and music. Look for clipped, stretched or missing UI. Capture at the same menu in each build.",
"gameplay":"Load the same level or save and play normally for about two to five minutes if practical. Move and turn the camera, interact with objects, check HUD, aiming, textures, shadows, walking animations, controls and audio. Look for effects or image regions stuck in the top-left corner or covering only part of the screen. Try a busy scene with effects or characters. Compare game speed, physics and smoothness with the original. Capture during gameplay.",
"transition":"Complete a level change, enter another area or reload a checkpoint using the same route. Watch loading and the first moments afterward. Check for freezes, missing assets, audio dropouts, stutter or return to the dashboard. Capture as soon as the new area is playable.",
"fmv":"Play the same cinematic or video without skipping. Check picture size, cropping, aspect ratio, colours, playback speed, dropped frames, audio synchronization and freezes partway through. Capture during playback if the monitor responds.",
"after_fmv":"Let the video finish normally and return to gameplay or menu. Check that controls, HUD, camera, sound and rendering recover and the next area loads. Capture after control returns; compare with the pre-video stage.",
"cinematic_or_stress":"Play an available cinematic all the way through, then return to gameplay. If no cinematic is available, use a demanding scene with effects, enemies or a busy environment. Check audio sync, rendering, slowdowns, freezing and whether gameplay resumes. Use the same event in both builds; capture during demanding activity if possible.",
"unknown":"Record only what you actually observed. If the required stage cannot be reached, report the earlier failure or choose unknown rather than claiming success."
}
def guidance(stage):
    if stage=="startup_menu":return tr(GUIDANCE["startup"])+"\n\n"+tr(GUIDANCE["menu"])
    return tr(GUIDANCE.get("transition" if stage=="level_transition" else stage,GUIDANCE["unknown"]))
def result_help():
    return tr("Choose Works only after the indicated checks pass. If the game fails, record the first failure; do not force later checkpoints. If unavailable or unsure, choose Skip / unknown where offered. No memory calculations or debugging knowledge are required.")
def automatic_test():
    return tr("On the same Xbox and TV/video setup as the original, launch this isolated test copy. Check logos and intro, navigate the menu, then play a familiar level. Turn the camera, check HUD and aspect ratio, compare how much of the world is visible at the sides and whether vertical framing stays natural, and try a busy scene. Check unwanted black side bars or cinematic bars separately; do not count intentional cinematic framing as a failure. Look for shadows or effects stuck in a corner, missing walking animations or unresponsive controls. Watch a video through to the return to gameplay, and load another level if reachable. Compare controls, game speed, physics, audio and smoothness with the original. Report untested stages as unverified. Reaching the menu alone is not a successful gameplay test. Report the first problem; if there is no picture, note whether sound still plays and whether the TV reports a signal. Do not infer native resolution or FPS from appearance.")
def diagnostic_test(stage):
    return tr("Use the same save, route, video mode and console as the failed test. Reproduce the symptom; do not restart before attempting the diagnostic read. If the monitor cannot respond, report the visible failure without telemetry.")+"\n\n"+guidance(stage)
def pacing_test():
    return tr("Use the same repeatable gameplay scene in both builds, not a paused or menu screen. Move and turn, compare travel distance over the same time, jump or interact with physics objects, and listen for audio or animation speeding up. Watch for stutter and inconsistent motion. Keep the same scene during measurement. A higher call rate alone does not prove higher displayed FPS.")+"\n\n"+tr(WARNING)
