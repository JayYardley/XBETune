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

Independent diagnostic storage: choose Basic or Advanced and Test independent
diagnostic storage to create a separate loader-only test. The tool copies
the section table into verified zero header-page slack and appends isolated
RX and RW pages. No existing game code changes, no overlay is drawn.
The test costs 8 KiB (Basic) or 16 KiB (Advanced) of additional mapped pages.
If successful, report the title and mode. This is not validation of an
overlay hook. Keep the exact rollback journal; Remove own overlay can also
restore this control. No private SDK documents are used.

Optional external storage allocator (experimental, CLI only):
XboxImageXploder by Grimdoomer — https://github.com/grimdoomer/XboxImageXploder
No upstream licence was identified; no code or executable is bundled.
Supply a trusted local copy of the utility yourself. It is invoked only
on an isolated temporary copy, headlessly, with a timeout. The resulting
section count, mappings, original body, metadata and output length are
validated; new permissions and digest are finalized by XBETune. The
original header is kept in a local exact-rollback journal. The adapter
intentionally rejects unsupported metadata/layouts. This is a storage-only
control, not an overlay or verified game build. For example:
python -m xbetune.diag_overlay_patcher input.xbe --storage-control --xploder C:\tools\XboxImageXploder.exe --section-kind code --section-bytes 8192 --out control.xbe
Use --restore --out restored.xbe with the control XBE and its sidecar.

Revision 48 supersedes the earlier native section-control workflow. New
standalone independent-storage controls use XboxImageXploder by Grimdoomer
exclusively. Browse for a trusted local helper once, or configure
XBETUNE_XPLODER. Default workspace: 64 KiB, 32 KiB RX code plus 32 KiB RW data.
Both sections must succeed before export. No native fallback. Legacy
rollback remains supported. No overlay and ordinary equal-length patches
do not automatically add a workspace. General patch consumers, reusable
suballocation and game-specific INI loading remain future integration.
