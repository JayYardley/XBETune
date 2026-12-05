# XBETune — current Windows hardware testing checklist

This portable build is a **test candidate**, not a feature-complete HD patcher. Use only a successful debug prerelease or matching completed workflow. Extract the entire ZIP; run XBETune-Debug.exe. Include BUILD-IDENTITY.json when reporting a problem. The version label may be historical; the development revision and commit identify the actual build. Local builds are marked unverified source.

## Normal use (no reverse engineering required)

1. Select the complete original extracted game folder. Keep all files including other XBEs. XISO/CCI extraction and rebuilding are optional. A loose XBE does not make a standalone playable game.
2. Confirm actual hardware and environment (stock 64 MB, upgrades, video connection, encoder, BIOS and region); select unknown where uncertain. Enable 720p on compatible hardware.
3. Confirm the unmodified original runs. Leave scaled fallback off unless you specifically accept lower-detail alternatives. XBETune prefers native, followed by available higher-detail alternatives; unchanged-SD scaling is last.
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
