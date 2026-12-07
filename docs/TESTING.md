# XBETune Suite — current Windows hardware testing checklist

This portable build is a **test candidate**, not a feature-complete HD patcher. Use only a successful debug prerelease or matching completed workflow. Extract the entire ZIP; run XBETune-Debug.exe. Include BUILD-IDENTITY.json when reporting a problem. The version label may be historical; the development revision and commit identify the actual build. Local builds are marked unverified source.

## Revision 216 — FMV memory-first testing

Use the normal automatic game workflow. No additional mandatory diagnostic
screen has been added. For a movie-format experiment, test the same in-game
cinematic to the end, check colour, audio, transitions and resumed gameplay,
and mark Gameplay and Cinematic playback only if tested. A menu-only success
does not qualify this experiment. If the movie is unavailable, continue
without qualifying the change. XBETune Suite retains the original-mode result
separately from any native 720p combination.

Optional debug-console memory research: More test options → Open optional
FMV memory comparison files, if present. Keep the pair folder and its
descriptors intact. On a separate backed-up working game installation,
deploy the matching baseline/candidate XBE under the title's launch filename,
with the same hardware and game settings. Record native FMV memory in the
debugger, mark movie start/end, and finish after returning to gameplay.
Allow at least ten distinct samples and five seconds per phase; slow or
missing reads may require a repeat. Compare matched captures in the
debugger; at least two independent runs per variant are needed for an
exploratory repeatable result. Imported captures do not qualify patches.

Unsupported titles and non-debug consoles continue the normal testing path.
No guaranteed RGB565 compatibility, RAM savings, native 720p or FPS gain.
Do not upload commercial game executables or firmware.

## Revision 80 — incremental physical Xbox testing

Choose the overlay (or none) at baseline, then confirm the original works. The normal physical Xbox output is now a small `changes` folder: one uniquely named XBE and its matching static metadata INI, not a full copied game. Select Transfer test files to Xbox, enter the existing game folder (e.g. `F:\Games\My Game`), and launch the exact reported XBE. The installed original executable must match the source checksum. Existing identical test files are reused; conflicting names are refused. FTP requires a trusted local network and exclusive use of the destination during transfer. The renamed INI is not a runtime configuration reader. Linked/multi-XBE games export changed original relative filenames and an INI; apply to a separate existing working copy and restore original executable files before independent tests. Do not rename launch targets or replace the original installation. Full disc generation remains necessary for xemu; advanced full-media controls remain separate. Selected overlays are attempted before presenting a test; unsupported or linked cases are clearly reported. Overlay controls still retain a clean comparison.

The visual HTML/PDF guide currently illustrates revision 78; this section supersedes its old full-game transfer workflow. Report a problem… replaces the separate failure buttons, and More test options… contains secondary actions. Hardware INI revisions are metadata-only and do not copy or rebuild a game.

## Normal use (no reverse engineering required)

1. Select the complete original extracted game folder. Keep all files including other XBEs. XISO/CCI extraction and rebuilding are optional. A loose XBE does not make a standalone playable game.
2. Confirm actual hardware and environment (stock 64 MB, upgrades, video connection, encoder, BIOS and region); select unknown where uncertain. Enable 720p on compatible hardware.
3. Confirm the unmodified original runs. Leave scaled fallback off unless you specifically accept lower-detail alternatives. XBETune Suite prefers native, followed by available higher-detail alternatives; unchanged-SD scaling is last.
4. Test the clean generated game copy first. Never overwrite the original or use it as an output directory. For a missing dependency, retry with complete original media. Missing debug-only XBE references are advisory; only found eligible executable members can be patched.
5. Check boot/logo, intro and FMV, menus, HUD and input, same-scene gameplay, level transitions, save/reload. Compare screenshots with the original. A 720p signal is not proof of 720p scene rendering.
6. Record the exact result in the app. It selects another eligible candidate or explains why it cannot. Keep the last working output even if later tests fail. Save the local report bundle; do not upload commercial XBE files, BIOS/MCPX, private SDK material, or private data.
7. For failures with audio but no image, record that explicitly. For slow gameplay, compare the same scene and note audio/FMV behavior. Do not label a test Works just because a menu boots.
8. When no suitable higher-detail candidate remains, optional scaled fallback can be permitted in an eligible guided session; it stays off by default.

## Suggested game coverage

- Simple progressive original: direct native resolution, original aspect and geometry, compare 480p and 720p.
- Multi-XBE title such as Half-Life 2: launcher and gameplay executable, complete media and normal launch flow; record which stage fails.
- Complex title such as Steel Battalion: menus, cockpit screens, HUD, camera/culling, mission loading and later FMV, with original hardware and matching controller.
- Games with known device transitions: verify graphics reset and level/load behavior, not only first boot. Test memory-reduced variants independently.

## Optional diagnostics (only after clean test)

Basic or advanced overlay, red/green debugger heartbeat, memory and selected resource tracking use separate instrumented outputs. Keep the clean copy. The expanded-storage control separates loader failures from overlay failures. Read diagnostics only against the matching executable identity. Selected query timestamps and synchronization waits are not verified GPU utilization; presentation entries are not completed FPS; release returns are not proof of GPU retirement.

Reviewed advanced experiments include a bounded native/reduced/native scale trial, optional finite measured-response hold and binding-only fresh allocation after a successful original Reset. These are not automatically enabled on arbitrary games. Follow the review prerequisites and stop if graphics or input are wrong. Fixed enhanced internal dimensions and hybrid UI hypotheses are not fully autonomous adaptive rendering.

For xemu use your own BIOS/MCPX; use the managed emulator/HDD image where supported. Emulator observations do not prove physical Xbox operation.

## Readiness limits

CI validates parsing, exact patch groups, regression fixtures, generated payloads and Windows packaging/startup. It does not establish commercial game compatibility, effective GPU-state restoration, actual raster, universal continuous geometry redirection, complete resource retirement or continuous adaptive rendering. Report no-patch outcomes instead of forcing arbitrary changes. No claim of feature completeness is made. The public engineering guide governs future work.
