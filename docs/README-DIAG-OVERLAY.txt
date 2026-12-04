XBETune Diagnostic Overlay Patcher
=================================
Run diag-overlay-patcher.exe from its portable folder. Drop a stock or
previously patched XBE. Choose No overlay, Basic or Advanced. Check
compatibility or save a separate XBE. Unsupported inputs are not patched.
Keep the input and sidecars. Remove own overlay restores the exact prior
revision, preserving pre-existing game patches. No game data is uploaded.

Basic: FPS (presentation-call rate), current free MiB.
Advanced: also total/minimum free RAM, presentation interval and history,
nominal framebuffer estimate and selected allocation failures where
recognized. CPU utilization is not measured yet. Dashes mean unavailable.
No extra framebuffer or runtime allocation. Actual rendering cost varies.

Requires compatible recognized rendering hooks, existing imports and
safe preloaded storage. LTCG, missing symbols and insufficient storage may
block injection. Optional external xbsym helper may improve recognition;
see xbetune/bin/README-GPL.txt in the source repository.

Use hardware capable of modified XBEs or an emulator. Test cold startup,
HUD/menu, FMV, gameplay and transitions. Compare the same scene with the
clean executable and stop on any regression. No game binary is shipped.
