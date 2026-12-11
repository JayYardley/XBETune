# Multi-XBE running-file evidence — optional research verification

## What problem this closes

Original Xbox games can contain a root launcher \`default.xbe\`, sibling
gameplay XBEs, regional/menu executables, and nested \`default.xbe\` files.
Launching the root does not prove the patched child was ever loaded. File
references and launch tables found by static scanning are leads, not actual
runtime execution. A successfully transferred XBE is not necessarily the
one the Xbox executes.

Suite already prepares whole-game candidates with each relative XBE path,
individual original/candidate hashes and preserved sibling directory
structure. This checkpoint adds a **read-only point-in-time check** of
the *reported running backing file* for multi-executable sessions. It
does not attach Companion to retail games or make XBDM a prerequisite.

## How to use it

1. Choose and prepare the **complete game folder** so Suite inventories all
   root, sibling and nested XBE files. Run the normal memory-first pipeline.
2. If testing on ordinary hardware, copy the prepared XBE + INI and game
   files using the existing folder or approved FTP deployment. Play, pause,
   test the menu, cinematics, gameplay and transitions and report the result
   normally. **No debugger, IP address, Companion, or pairing is required.**
3. On a separately prepared **debug-enabled Xbox**, after an approved FTP
   deployment, use **More test options → Check active game XBE** at different
   points in the game. The check uses the already selected debug setup and
   returns one observation; do not assume that an unseen transition occurred.
4. If the root launcher is reported unchanged, Suite says so. Load gameplay
   and repeat the optional check to see whether a patched sibling/nested
   XBE's backing file is now being reported. A matching child is different
   from a matching launcher. The history is stored only with this exact
   test copy. It is not a frame-by-frame transition log.
5. If the debug monitor fails, a device/partition alias cannot be mapped,
   a child XBE differs, or the title changes during hashing, the result is
   unavailable/unmatched rather than fabricated. Manual test reporting
   remains available. A mismatching known running path/bytes must not be
   interpreted as evidence that this patch ran.

The optional automatic readback at the moment of a debug-enabled test
report now covers multi-XBE games too. It is deliberately absent on stock,
regular Cerbios and emulator setups.

## Exact complete-game FTP identity

The full-game deployment route now derives its upload root from the
multi-XBE manifest's actual `<test>/game/default.xbe` location, not a
nonexistent `<test>/game/game` folder. It passes the verified root
`default.xbe` **file SHA-256** to the existing FTP uploader, and
preflights every sibling/nested XBE against its own manifest digest
before opening the FTP connection. It also independently verifies the
selected generated XBETune INI against its sealed configuration digest
before FTP contact and again while uploading. Every file (including
assets and the INI) is uploaded and read back into one fresh isolated
`XBETune Library` directory; the launcher is uploaded last.
If an XBE changes while uploading, deployment fails closed and the
partially staged directory is not authorized for launch.

The ordinary transfer dialog now accepts a complete multi-XBE package
in **separate test folder** mode. Being a linked multi-XBE game no longer
forces the destructive changed-file replacement path. Only the explicit
incremental option selects backed-up replacement; ordinary complete-game
FTP creates a fresh folder and never overwrites installed originals.
This resolves an additional prior UI rejection before FTP could start.

The completion receipt contains both `primary_xbe_sha256` (the exact
root launcher's verified file hash) and `bundle_sha256` (the sealed
whole-game test identity), with `patched_sha256` scoped to the same
bundle for the existing workflow. These **must not** be confused:
a bundle hash is not the hash of any single member XBE. Existing
single-XBE transfers, incremental staging, approved replacement,
manual transfer and rollback workflows retain their own contracts.

## What is actually checked

- The stored FTP readback receipt must belong to the **current** candidate
  bundle. A stale receipt, zero files verified, or mismatched digest does
  not even initiate optional monitor contact.
- The complete multi-executable manifest is revalidated. A maximum of 128
  XBE entries, exact relative FATX-safe paths, unique case-insensitive
  names, source/candidate hashes and separate \`patched\`/\`unchanged\` roles
  form a whitelist for the remote deployment root. Parent symlinks and
  unsafe paths are refused.
- The monitor reports its **full running-XBE path**; matching only a
  basename is forbidden. Drive-letter paths must exactly match one member
  in the selected game deployment. A \`\Device\Harddisk0\PartitionN\`
  alias is not silently assumed to mean drive F:, E: or G:.
- For the one matching member, Suite rehashes its prepared local bytes,
  retrieves at most 32 MiB of the reported backing file through the
  existing bounded read-only monitor, verifies its SHA-256, reads the
  running path once more and rechecks the prepared file. Any intervening
  path/byte change invalidates the result. There are no Xbox file writes,
  memory modifications, kernel hooks, FTP mutations or launch commands.
- A checked **unchanged** member is displayed as an unchanged launcher or
  unpatched branch, never as proof that gameplay reached the modified XBE.
  A checked **patched** member confirms only the corresponding disk file,
  not its mapped RAM image or the running code's state.

If the game contains a child larger than the bounded limit or the debug
service does not provide these read-only operations, the check stays
unavailable. Ordinary hardware and xemu users can always continue.

## Evidence and Companion boundaries

The last 32 strict nonauthorising read-only snapshots are stored with
the finished multi-game `observation.json` file; they are sanitized and
their transition markers recomputed when saving. This prevents valuable
launcher-versus-gameplay observations from disappearing when Suite clears
the current test while preserving the fact that the intervening XBE jump
was not continuously observed. Stale or malformed notes are dropped.

These snapshots **do not** prove that Companion is attached, an INI was
opened or consumed, gameplay is compatible, any FPS improvement happened,
memory was reclaimed, or a 720p render/scanout path worked. They cannot
authorize an automatic patch or be treated as a verified Companion pairing.

A launcher or game's \`XLaunchNewImage\` transfer restarts the process:
resident hooks, workers and sockets from the preceding XBE are gone.
**Companion cannot hop into an unprepared child in time by guessing.**
The safe future flow preflights and prepares each target independently,
preserves originals, then restarts a proven bootstrap in each qualified
XBE. Unqualified targets must launch untouched, and telemetry goes
temporarily unavailable rather than displaying stale readings.

An authenticated XBC1 HMAC telemetry frame and a matching title ID
still do not bind measurements to this disk-file observation. A future
versioned Companion identity event will need a fresh per-boot epoch,
a host-authenticated session, a digest of the exact loaded candidate,
and separately verified configuration consumption, with scene provenance.
Only then may Suite compare like-for-like FPS/memory measurements for
a specific executable. No such retail-game identity message is implemented
or claimed here.

## Tests

\`tests/test_running_xbe.py\`, \`tests/test_running_xbe_ui.py\`,
\`tests/test_launch_identity.py\` and \`tests/test_console_services.py\`
cover root-versus-child distinction, repeated basenames under different
directories, wrong bytes, title changes, device aliases, unrelated paths,
stale receipts, unsafe paths, case collisions, symlinks, interruption,
Qt optional action dispatch, stale UI callbacks, stock BIOS fallback and
preservation of the no-automatic-proof rule.

No original retail game XBE, title key, Xbox device identifier, network
credential or executable content is written to this evidence format.
