# AV cable, desired video output and the game's original code path

These are three **different** facts and must never be represented by one field.

| Selected AV connection | Possible output goals in guided UI | Meaning |
|---|---|---|
| Component / compatible HD adapter | 720p, SD widescreen; experimental 1080i in Manual Tools | Capability only, not guaranteed supported by game/firmware/TV |
| Composite | SD widescreen (480i NTSC, 576i PAL signal) | A 720×480 *image surface* does **not** turn composite into 480p |
| S-Video | SD widescreen (480i NTSC, 576i PAL signal) | Same interlaced limitation |

Dashboard HDTV flags, region, encoder and display compatibility also matter. On an NTSC original Xbox, component is generally required for the dashboard's 480p/720p/1080i options; PAL and modified firmware can differ.

## Why the old selector was misleading

The former 'Active setup = component/720p' setting was passed directly as a **source-branch filter**. When a game only contained a 480p display-setup path, asking to patch it to 720p disabled the code that most needed editing.

The new guided choices are:

- **AV cable**: the output formats the physical connection can carry
- **Desired result**: what to attempt (e.g. 1280×720)
- **Console RAM**: memory-risk estimate
- **Existing game code branch (Advanced)**: optional override; automatic source-branch heuristics prefer 720p when found, falling back to 480p or SD code when necessary

An automatic fallback is not proof that the game executes that path. Users should check output signal, actual internal render targets and the game on hardware/xemu. No output format or patch is marked working based solely on these settings.

For composite/S-Video, the SD widescreen option proposes aspect and Hor+ changes where evidence supports them. It may help framing or letterboxing; it does not claim to solve every black-bar or HUD problem.

## Literal ampersands in Qt

For buttons, checkboxes, menus and group boxes, Qt treats `&` as a mnemonic prefix. A visible ampersand must be written as `&&` in the UI source. Regression tests check literal widget labels for this mistake.
