# XBETune Suite — current Windows hardware testing checklist

This portable build is a **test candidate**, not a feature-complete HD patcher. Use only a successful debug prerelease or matching completed workflow. Extract the entire ZIP; run XBETune-Debug.exe. Include BUILD-IDENTITY.json when reporting a problem. The version label may be historical; the development revision and commit identify the actual build. Local builds are marked unverified source.

## Revision 217 — current guided testing workflow

The main window shows **Choose game → Prepare → Test → Results**, a current
status and the next available action. The strip describes progress through the
session; reaching Results does not establish a successful patch. No reverse
engineering knowledge is required for the normal workflow.

1. Select **Choose game folder…** or **Choose a disc image or XBE…**. You can
   also drop the source into the window. Prefer a complete original game folder
   or supported disc image, including other XBEs. A loose XBE is a valid
   analysis input but may lack the media needed for a playable test.
2. Confirm the actual testing hardware when **Confirm target Xbox…** appears.
   Keep uncertain RAM, CPU, BIOS, encoder and connection details unknown.
   **Settings → Your Xbox or emulator…** opens the profile. A change of hardware
   after testing requires a new session so earlier observations keep their context.
3. In **Test setup**, choose **On my Xbox**, **In xemu automatically** or
   **Play in xemu myself**. Optional on-screen diagnostics can be expanded here.
   Select **Check my game** to analyse the files and begin preparation.
   Local analysis does not establish a boot or gameplay result: the internal assumed
   baseline is not an observed result and is not counted as a saved test report.
4. Follow the preparation actions. Supported original-resolution diagnostics,
   memory checks and performance preparation come before higher-resolution
   tests. A heap reduction needs the supported measurement and test path;
   **Continue without heap changes** is available when that path cannot be used.
   Missing measurements stay unknown. If the page says preparation is incomplete,
   use its retry/details actions; do not record a gameplay outcome for unfinished
   media.
5. When the test is ready, follow **1. Copy the test to your Xbox**. Choose
   **Send to Xbox…** for the supported FTP transfer, or **Open files to copy…**
   for manual copying. After a recorded transfer the button reads
   **Send to Xbox again…**. Follow the displayed destination and launch path.
   Preserve originals, game-relative subfolders and the matching supplied INI;
   manual replacement files belong in a separate backed-up working installation.
   For an emulator test, use **Launch test in xemu** or **Open test image location**.
6. Follow **2. Play, then record what happened**. Expand the checklist and tick
   only what you tried: startup, intro, menus, gameplay, a busy scene, a cinematic
   and a transition or reload. Compare with the unmodified game in the same
   conditions where possible. Record the first problem, including whether a black
   screen still has audio or a TV signal. A menu-only check does not establish
   gameplay compatibility.
7. Select **The checks I tried worked** for those observed checks, or
   **I found a problem** and describe what happened. Checklist ticks are coverage
   reminders, not submitted test results. Untested scenes and executable members
   remain unverified. Movie-format experiments still require the gameplay and
   cinematic checks described below before a working result can qualify them.
8. If you have not finished, select **Finish testing later**. This saves the same
   pending test without recording success, failure or a skipped diagnostic.
   Close the window when ready and resume on the next launch, or use
   **Settings → Resume saved test…**. On the separate hardware diagnostic page,
   **Report gameplay and continue → I haven't finished testing yet** has the same
   save-for-later behavior.

### Understand the saved state

**Results saved** and **Results saved locally** describe retained reports. A
saved failure, an unfinished investigation and a successful observation are
different outcomes. Prepared files, a completed transfer, a launched emulator
process, an overlay or a saved screenshot do not prove that a game played
successfully. The app can retain useful partial observations without claiming
whole-game compatibility, reclaimed RAM, a frame-rate gain or native HD raster.
The saved-report count excludes the assumed original-game baseline.

Open **Technical details and activity** for preparation notes, diagnostic limits
and retained observations, including those from resumed sessions. **More test
options…** holds secondary test actions. **Session options → Share results
(optional)…** opens manual sharing with a preview. Keep local reports and
working outputs even when a later attempt fails. Never upload commercial XBE
files, BIOS/MCPX, private SDK material or personal data.

### Optional Xbox and emulator diagnostics

Manual physical Xbox testing works without xemu or a legacy debugger. Use
**Settings → How to test…** to choose another diagnostic route. On the hardware
diagnostic page, prepare/copy the available diagnostic files, play the indicated
test, then use **Report gameplay and continue**. Reports from this page are user
observations; missing overlay or memory readings do not become measured results.

The current desktop screen **does not establish a live XBETune Companion network
session**. FTP readback, a configured address, a displayed overlay and a legacy
debugger heartbeat do not establish that connection. **Settings → XBETune
Companion status…** explains this limitation. Record manual observations in the
guided session while live Companion collection remains unavailable here.

xemu is optional. The automatic experimental environment obtains OXOS firmware
and a public test HDD without requiring a personal MCPX dump. A custom BIOS/MCPX
environment is available for comparison through **Settings → Advanced tools →
Emulator environment…**; keep those private files local. The public
[Copyright-Free Xbox HDD Image](https://github.com/xemu-project/xemu-hdd-image/releases)
is provided by the xemu project / Matt Borgerson (mborgerson) and contributors.
Automatic diagnostics can be paused, retried or continued with collected results;
manual xemu play is also available. No emulator result establishes physical Xbox
compatibility or the safety of hardware clock changes.

Experimental patches remain for offline testing. Use the unmodified original
and stock clocks for public multiplayer. The memory/performance-before-HD order
and the hardware evidence requirements are unchanged by this UI revision.

## Revision 216 — FMV memory-first testing

Historical feature notes retained for the original-resolution FMV experiments.
Use the revision 217 controls above for the current desktop workflow.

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

Historical delivery notes; the revision 217 section supersedes earlier button
names and baseline prompts. Physical Xbox tests can use a small `changes`
folder containing the changed XBE and matching metadata INI. The current
**Send to Xbox…** action asks for the existing game folder (e.g.
`F:\Games\My Game`) and reports the exact XBE to launch. The installed original
must match the source checksum; identical test files can be reused and
conflicting names are refused. FTP requires a trusted local network and
exclusive use of the destination during transfer. Static-patch INIs record
metadata and do not imply a runtime configuration reader. Linked/multi-XBE
tests preserve the changed original relative filenames; apply manual
replacements to a separate working copy and restore originals before
independent tests. Follow the launch path shown by the app rather than renaming
it. xemu still requires complete test media. Where a safe adapter supports a
selected overlay, retain a clean comparison; unsupported instrumentation does
not make a static patch or a missing observation successful.

The older visual HTML/PDF guide illustrates revision 78. Follow revision 217
above for current controls and incremental transfer instructions. Hardware INI
declarations alone do not prove that the Xbox has read or applied them.

## Gameplay coverage and comparison

Test the unmodified original under matching conditions when possible, and
record its actual behavior separately from local analysis. Compare startup,
intro and FMV, menus, HUD and input, same-scene gameplay, level transitions and
save/reload. If a particular cinematic or transition was not reached, leave
that check unknown. For slow gameplay, compare the same route and note speed,
physics, audio and video behavior. A 720p output signal is not proof of 720p
scene rendering, and visible smoothness alone is not a measured FPS gain.

Keep all original files and use separate outputs. Missing optional/debug-only
XBE references are advisory; only eligible members that are actually present
can be patched. A normal-launch test does not prove that every member was
reached. Keep the last working output while testing further isolated changes.

Enable 720p only on a compatible target. Leave lower-detail scaling off unless
you accept that option explicitly: native rendering and other supported
higher-detail paths come first. Unchanged-SD scaling remains an optional last
resort, not evidence of native HD rendering.

## Suggested game coverage

- Simple progressive original: direct native resolution, original aspect and geometry, compare 480p and 720p.
- Multi-XBE title such as Half-Life 2: launcher and gameplay executable, complete media and normal launch flow; record which stage fails.
- Complex title such as Steel Battalion: menus, cockpit screens, HUD, camera/culling, mission loading and later FMV, with original hardware and matching controller.
- Games with known device transitions: verify graphics reset and level/load behavior, not only first boot. Test memory-reduced variants independently.

## Interpreting optional diagnostics

Where supported, basic or advanced overlay, legacy debugger heartbeat, memory
and selected resource tracking use separate instrumented outputs. A selected
overlay may be tested at original resolution before memory/HD preparation;
preserve the clean copy for comparison. The expanded-storage control separates
loader failures from overlay failures. Read diagnostics only against the
matching executable and configuration identity. Selected query timestamps and
synchronization waits are not verified GPU utilization; presentation entries
are not completed FPS; release returns are not proof of GPU retirement.

Reviewed advanced experiments include a bounded native/reduced/native scale trial, optional finite measured-response hold and binding-only fresh allocation after a successful original Reset. These are not automatically enabled on arbitrary games. Follow the review prerequisites and stop if graphics or input are wrong. Fixed enhanced internal dimensions and hybrid UI hypotheses are not fully autonomous adaptive rendering.

The automatic OXOS and custom BIOS/MCPX emulator paths can behave differently.
Keep their observations separate from each other and from physical Xbox tests.

## Readiness limits

CI validates parsing, exact patch groups, regression fixtures, generated payloads and Windows packaging/startup. It does not establish commercial game compatibility, effective GPU-state restoration, actual raster, universal continuous geometry redirection, complete resource retirement or continuous adaptive rendering. Report no-patch outcomes instead of forcing arbitrary changes. No claim of feature completeness is made. The public engineering guide governs future work.
