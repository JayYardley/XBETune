# XBETune 720p Test Lab — experiment workflow

This is a **conservative first version** of a guided 720p investigation environment. It does not make native 720p automatic, and cannot currently construct/repack an XISO without user tools.

## How to use it

1. On **Home**, choose **Open an Xbox game…** and allow its analysis to complete.
2. Choose **Explore 720p solutions**. Select the target (720p or 720×480 widescreen), hardware (64/128 MB) and original video-mode branch.
3. Select one experiment: **Display setup**, **Internal rendering**, or **Perspective corrections**. Each later stage includes earlier stages when the analyzer has enough evidence.
4. If a stage is available, inspect the exact addresses, confidence and warnings. **Review & create test XBE** writes a **separate file** only after explicit confirmation and generates both a rollback journal and a lab manifest.
5. To use **Open patched disc in xemu**, first put the test XBE in a game folder and repack an XISO with your existing Xbox tools. The launcher only starts the XISO you select; it cannot check that its contents match the test XBE.
6. Record real console/xemu observations in **Record test result** and compare baseline/patched screenshots. The test manifest is local, append-only in intent and uses atomic writes.

## What constitutes real HD evidence?

- **720p enabled:** only means an output mode is requested.
- **Viewport enlarged:** may be nothing more than scaling 480p content.
- **Backbuffer configured for 1280×720:** relevant structural evidence but still not proof of the main scene renderer's internal pixel count.
- **Internal render-target creation detected:** a stronger hypothesis, not proof that the game draws into it as expected.
- **GPU observation or independently measured target usage:** required before making any *native resolution* claim.
- **Boots in xemu / retail Xbox:** must be recorded per machine/configuration; neither is predicted by a successful file patch.

The lab currently builds cumulative candidate plans from XBETune's existing `build_plan` and `PatchSession` APIs rather than mining raw constants. The **Patch library** can add matching Magic Patches hints, but their filenames and notes never cause a patch to be applied automatically. JMP records stay read-only until explicit application via separate tools.

## Deliberate restrictions

- No changing the original game XBE in place.
- No blind patching of unmatched bytes or skipping dependencies.
- No auto-approval of community patches from title ID alone; exact matching is useful but still insufficient.
- No native-720p claim from screenshots, output resolution or author labels.
- No automatic KB promotion based solely on a submitted test report.
- Stock 64 MB is a high-risk target for 720p; experiments remain explicitly experimental.

## Next engineering milestones

- Verified XISO repacking adapters with checkable game-directory manifest and guest output hashing.
- xemu GDB/GPU trace integration with comparable camera checkpoints and instrumentation of actual render-target dimensions.
- Hardware-specific boot/memory/performance profiles and structured validation for gameplay, HUD, video playback and split-screen.
- Better screen-space heuristics and independent renderer-code provenance across related game revisions.
