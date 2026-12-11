# Revision 217 — guided desktop experience

XBETune Suite should help someone prepare and test an original Xbox game without
asking them to understand executable patching, memory layouts or reverse
engineering. This revision changes the default `AutomaticWindow`, the shared
application theme and the supporting test/result dialogs. It preserves the
existing patch planner, evidence requirements and per-executable identity.

## The main journey

| Step | What the user sees and does | What the application records |
| --- | --- | --- |
| Choose game | **Choose game folder…** is the main action. A second action accepts a disc image or XBE, with a short explanation of complete game media. | The selected source and existing session scope. Selecting or analysing files is not a boot observation. |
| Prepare | Confirm the actual Xbox or emulator, then choose **Check my game**. Optional on-screen diagnostics and advanced controls are disclosed only when relevant. | Preparation and supported experiments. Memory/performance work remains before eligible HD experiments. |
| Test | **Send to Xbox…** and **Open files to copy…** appear before the test-result controls. The page asks the user to play and record what happened. | Copy/read-back evidence stays separate from runtime observations. The checklist records only the activities the user selected. |
| Results | **The checks I tried worked**, **I found a problem**, or **Finish testing later**. Saved results and next steps use plain language. | An observed result stays scoped to the current test. Finishing later creates neither a success nor a failure. |

The four-step strip shows the user's location in this process. It does not mark
earlier steps as verified game compatibility. A completed session says **Your
results are saved**; this is not a statement that every experiment succeeded.

### Home — dark theme

![Dark home screen](previews/workflow-home-dark.png)

### Home — light theme

![Light home screen](previews/workflow-home-light.png)

### A prepared test

![Prepared test with separate transfer and observation actions](previews/workflow-test-dark.png)

These are captures of the real Qt application. The prepared-test screen uses
authored synthetic state labelled **Example game · interface preview**. No game
was patched, launched or transferred to make these images.

## Interaction decisions

### Show one main action

Only one action in a page's action area receives the primary visual treatment.
Supporting actions have quieter styling. On a prepared hardware test, the first
task is copying the files. After a matching transfer read-back, the repeat action
becomes **Send to Xbox again…**; this does not turn any game test or Companion
connection green.

The main screen uses consistent cards, spacing, heading sizes and a restrained
green accent. Dark and light modes apply a shared Qt palette as well as the
stylesheet, so menus, forms and scroll content follow the selected appearance.
Outcome buttons include text and a distinct icon; colour is not the only cue.

### Ask for observations the user can actually provide

The positive action describes **the checks I tried**, rather than implying that
one boot proves the whole game works. The checklist makes partial coverage
visible. Cinematic playback requirements remain expanded when an experiment
requires that evidence. Unknown measurements remain unknown.

**I haven't finished testing yet** is separate from an observed failure in the
hardware observation dialog. Cancelling that dialog creates no outcome.
**Finish testing later** saves the same pending candidate and the resume location;
it does not advance the experiment, alter the test history or manufacture a report.

The result counter uses saved reports. The pipeline's assumed-working original
baseline is not counted as a user test result. File preparation and static
analysis continue to be distinct from a confirmed boot.

### Keep optional detail available without filling the page

The test checklist and technical activity are collapsible. **More test options…**
contains secondary test actions. **Session options** groups starting another game,
sharing results and exporting the session log. **Settings → Advanced tools**
retains the research workbench, separate overlay preparation and legacy debugger.

The patch summary preserves exact before/after values. Technical addresses and
raw diagnostic JSON are available on demand. Existing outcome, memory,
performance and blocking notes remain in the current test's details; explicitly
mismatched source records are excluded and older unbound records are labelled.

Test Lab saving no longer opens an unsolicited sharing dialog. **Share saved
result…** is a deliberate action tied to the report just saved, and resets when
the source or test changes. The result dashboard gives the outcome and next
action before its technical details. Screenshot comparison reflows vertically
in a narrow window while preserving each source image's aspect ratio.

### Fit real desktop windows

The default window is 960 × 820. Compact testing used 640 × 560 with normal and
enlarged text in both themes. Buttons wrap using the original accessible label;
a temporary narrow layout cannot progressively shrink their preferred width.
The stage strip reflows to two rows when needed. The revision badge yields space
in a compact header, while Settings and About remain available.

Long diagnostics use wrapping labels and values. The page scrolls vertically
instead of forcing a wide window. The current step's main action receives focus
after navigation. Re-rendering a checklist does not repeatedly reset the scroll
position; a change of phase or test does reset the page to its beginning.

The main front-page credits and About retain **mulzoffh / Xbox HD Patcher** and
**Grimdoomer / XboxImageXploder**, with the other upstream project links preserved.

## XBETune Companion stays part of the design

Suite prepares and compares patches on the PC. Companion is the separate Xbox
diagnostic component, with a network transport developed alongside Suite.

The current desktop screen does **not** establish a live Companion session. Its
visible Companion card says so plainly and explains the available manual testing
route. Optional xemu testing remains available. No debug kernel, XBDM or official
XDK is introduced as a prerequisite for the ordinary workflow.

FTP transfer, an IP address, an overlay or a legacy debugger connection cannot
stand in for a verified Companion session. This revision adds no new wire
protocol, pairing or retail networking claim. The existing native Companion
receiver and its limits are documented separately in
[the native Companion integration notes](../native/README.md#native-retail-companion-receiver-and-local-experiment-archive).

## Verification and its limits

Focused regression coverage exercises the default window and the supporting
dialogs, including incomplete preparation, partial hardware tests, session
preservation, source-scoped details, single-primary-action behavior, report
sharing, checklist layout, large text, diagnostic labels and permanent credits.

The visual review sampled seven synthetic states across both themes and two text
sizes: 28 combinations at 640 × 560. Diagnostic labels were rechecked after the
final wrapping fix. The sampled layouts have no horizontal overflow or clipped
action labels; enlarged text remains reachable through vertical scrolling.

These checks establish presentation and state-handling behavior. They do not
establish retail-game compatibility, measured RAM recovery, live Companion
collection or physical Xbox operation. The exact commit's hosted Linux/Windows
results and portable build are recorded in its GitHub Actions run and
`BUILD-IDENTITY.json`.

### Recreate the screenshots

With the normal desktop requirements installed, run from the repository root:

```bash
python tools/render_workflow_previews.py --output docs/previews
```

The renderer uses offscreen Qt, isolated temporary preferences and synthetic
session state. It refuses worker execution. No game, emulator or network input is
needed. The script writes the three PNG files shown above.

Current user testing instructions are in [TESTING.md](TESTING.md). The revision
number is a development build identity, not a new release tag or hardware
qualification.


## Post-217 local discovery checkpoint — desktop network selection

**Find Xbox automatically…** now checks the connected private IPv4
networks without asking a novice to identify Wi-Fi, Ethernet, a USB dongle,
or the adapter used by Windows Internet Connection Sharing (ICS). The
common ICS network `192.168.137.0/24` is checked first; a router on
`192.168.8.0/24` is checked separately if the PC has an interface on both.
Duplicate adapter entries do not cause repeated scans. The same bounded
search works with another private address range or a direct link-local
connection. A broad subnet is capped at /24 per adapter, and the total
network count is bounded.

The user's click is explicit permission for this read-only discovery.
It reads short FTP greetings without logging in, writing, launching, or
altering the console. A matching banner is a **possible console**, not
verified identity. The user still approves transfer, and the existing
checksum/backup/readback rules remain unchanged.

When no service is recognizable, the address field remains editable. For
example, a PC connected to a Wi-Fi router at `192.168.8.x` may also expose
`192.168.137.1` on its shared Ethernet adapter; a console on that link may
use `192.168.137.x`. An Xbox must already be showing an FTP service in
its dashboard for this discovery method to find it.

This is **not** discovery, pairing, encrypted transport, or a working
network session for XBETune Companion. The intended Suite+Companion
integration must keep authenticated telemetry and verified deployment
as separate capabilities attached to the same selected console identity.
Future pairing, routes, TLS/proxy/tunnel support and retail game identity
attestation still need implementation and independent guest testing.
No official SDK, debug kernel or XBDM is needed by this discovery.

## Companion receiver checkpoint — source-accurate protocols

The default four-step user workflow does **not** require a network session.
The advanced Settings menu now offers a separate **Companion live telemetry
(research)…** screen. This is for an already provisioned authored nxdk
experiment with a 32-byte raw ephemeral key, 64-bit session ID and known
title ID. It cannot pair, provision a runtime, attach to an arbitrary retail
game, certify a running XBE, or replace dashboard FTP. Successful HMAC and
ACK only establish the tested session's message integrity/liveness, not
encryption or original/candidate/INI identity.

The receiver supports loopback by default and an explicitly selected trusted
private Xbox-facing IPv4 interface plus exact peer allowlist for an ICS or
direct-LAN experiment. Nothing automatically opens the LAN socket. The
normal Companion card continues to say automatic live collection is not
connected, even if a legacy debugger or FTP transfer is available.

For developer setup, protocol vectors, capability boundaries and CI
verification see [Companion XBC1 integration](COMPANION-XBC1-INTEGRATION.md).


## Cross-platform compact-scroll repair checkpoint

Historical post-217 Windows/Linux CI logs identified an unrelated but real
layout problem: scroll content was sometimes wider than its viewport at
400-640 pixel windows despite responsive forms. The compact-scroller fix
allows the containing widget to shrink horizontally, keeps labels and
forms wrapping vertically, and prevents a wide result list or inactive
Test Lab page from setting the minimum width of every other page.
It is applied to the main four-stage workflow, Test Lab, result entry,
screenshot comparison, report dashboard and hardware configuration.

Do not replace this with merely hiding a scrollbar while leaving oversized
content. Existing visual/interaction tests still require every visible
control in the main workflow to remain reachable and correctly sized, with
screenshot pixels and saved diagnostic facts unchanged. Hosted Windows/Linux
tests are the qualification gate for these layout changes.

The advanced Companion research viewer also contains an optional
Find authored Companion sender action for research-only XBD1 UDP
announcements. It is not in the novice workflow, and no UDP/TCP listener
opens automatically. Untrusted address hints cannot establish a verified
Companion session, FTP permission or game-compatibility result.
See docs/COMPANION-XBC1-INTEGRATION.md for limits.

## Optional research diagnostics across scenes

An already configured XBC1 Companion experimental sender can now be
observed through one *advanced-only* receiver run. Expand **Scene labels
and local research capture (optional)** if you want to mark the current
menu, gameplay, busy effects, loading or FMV as you test. The labels are
manual notes, not game-side detections, and the capture is never filed
as a verified patch result. After stopping, the researcher can save a
bounded, privacy-minimised JSON record locally. Suite does not perform
the transfer or repeat the test automatically from these research data.
The default Xbox XBE + INI copy, FTP readback and manual-test options
remain available regardless of Companion status.


## Multiple Xbox executable files

Some games launch a small `default.xbe` first and then jump into another
XBE, sometimes in a nested folder. XBETune checks the complete game's
file inventory and prepares every eligible target separately; it does not
assume the initial menu/launcher is the game that was patched.

For normal Xbox use, simply test through the usual menus, gameplay,
cinematics and transitions. Your original XBE files are preserved for
rollback, and an INI/test copy can still be transferred manually. If you
have a separately configured debug-enabled console and have already
transferred a verified test copy, **More test options → Check active game
XBE** offers an optional read-only check. It tells you if the Xbox
currently reports an unchanged launcher or a patched sibling/nested
XBE's *backing file*. Repeat the check during gameplay if you want to
observe a possible change. This does not prove the executable is running
unchanged in RAM, that the INI loaded or that Companion attached.
See [multi-XBE running evidence](MULTI-XBE-RUNTIME-EVIDENCE.md).
