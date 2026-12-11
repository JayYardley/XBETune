# Transactional per-XBE entry attachment qualification

## Current checkpoint — an executable entry control, not a networked attacher

The first production attachment risk is changing an Xbox executable's
loader entry without changing anything else. Suite can now prepare an
independent, **dormant entry-only research candidate** for every XBE in
the current sealed test, not just the main default.xbe. This is a step
toward Companion attachment, **not** an installed retail Companion.

For a conventional eligible XBE, a 14-byte reviewed x86 bootstrap
preserves general-purpose registers, stack and arithmetic flags:
it atomically increments one private aligned DWORD, then jumps directly
to the original loader entry. It never touches the game heap or input,
renders pixels, downloads data, opens a file, starts a socket, sends a
packet or reads the INI. It cannot survive a title reboot or follow
another XBE by itself. This marker shows whether the entry transfer
was reached only when independently observed at runtime; its mere
presence in an output XBE proves nothing about execution.

The generated copy adds two preloaded pages through the pinned, reviewed
XboxImageXploder control: one RX code page and one RW state page. The
total *file-backed* increment is just **8 KiB**, rather than allocating
the previous generic 32/64 KiB workspace. This is a static lower bound,
**not** measured total physical RAM pressure: page tables, GPU/driver
reservations, other diagnostics, heap sharing and Xbox loader overhead
must be measured before granting anything a production memory budget.
An existing *empty*, independently journal-verified workspace can be
reused without appending pages. Occupied, ambiguous or unproven
sections are refused, never silently overwritten.

## User flow

With a prepared Suite test, open **More test options → Prepare entry-only
attachment safety copies…**. One worker verifies the current sealed
test and processes up to 128 root, sibling and nested executable
members, including unchanged launchers. There are no per-XBE prompts
or offset entry fields. A missing/unsupported allocator, nonstandard
entry key, occupied reservation or incompatible XBE blocks only that
member; the rest are still checked.

Output is an isolated research folder next to the saved Suite test,
named companion-entry-[digest]. The current patched XBE and complete
game folder are **never modified**. The process cannot auto-transfer
to an Xbox or replace the active test; manual XBE+INI/diagnostic-overlay
testing remains available even when no entry candidate qualifies.
Cancelling removes every partial temporary file. Repeating the same
request independently validates an existing package, including all
asset bytes of an available complete game copy, instead of blindly
overwriting it.

When the **current prepared Suite test already contains a complete game
folder**, this same operation also assembles an entirely separate
`game/` directory inside the qualification output. It copies all
verified test assets, preserves empty subdirectories, and replaces only
the exact relative XBEs for which entry-only qualification succeeded.
This is a PC-local, unlaunched research copy, not a validated playable
game or an installed Companion. It never transfers through FTP, changes
the active test, or automatically approves a patch. If the selected
target is xemu and a trusted xdvdfs tool is available (or can be
installed through the ordinary managed-tools flow), Suite can also
build a separate optional XISO from the *complete* game/ directory,
then independently unpack and SHA-256-check **every** asset, including
the nested XBE replacements. An isolated archive is published only
when the readback inventory, paths, directory set and every file byte
match; otherwise the disc is removed and the full copied folder
remains available. A verified archive does not prove the game boots.

When the selected test is *incremental* or has no complete verified
game folder, the report marks complete media **unavailable** and keeps
the sparse candidate files. It must never construct an XBE-only
`test.iso` that cannot actually load a game's assets. If the trusted
packer is unavailable, disk capacity cannot hold the complete ISO and
independent unpack, or readback differs, only the separate full
game/ folder is retained. The normal complete-game XISO/FTP/manual
game-test workflow is unchanged.

Output layout:

- entry-qualification.json: per-member plain-language static result,
  isolated block reasons, entry/counter addresses and memory estimate;
  explicitly false values for loaded runtime, physical hardware,
  gameplay, pairing and automated patch authority.
- candidates/[relative XBE path]: file-backed entry-control copies
  preserving nested executable names. This folder alone is a sparse
  collection of replacements, **not** standalone game media.
- game/[all original test media]: present **only when** a complete
  prepared game tree can be independently copied and checked. Every
  asset, INI and empty subdirectory is preserved, and each eligible
  XBE is replaced with its exact entry-only research candidate.
  The other executables remain unchanged. This is not a verified boot.
- entry-research.iso: **optional**, only when xdvdfs successfully packs
  the complete *separate* game/ folder and then unpacks the resulting
  archive into a disposable directory for a full file/directory and
  SHA-256 comparison. The archive is removed when validation fails.
  No game disc is generated from the sparse candidates/ folder.
  This image has not been launched in xemu or qualified on Xbox.
- proof/[member index].json: explicit two-layer recovery journal, including
  reviewed entry code and the Xploder source-header reservation proof.
  **This journal can contain original XBE header/certificate bytes;
  keep it private and do not publish or send the complete report folder.**
  To verify restoration, Suite reverses the entry jump, code bytes,
  section digest and header; then reverses section expansion and compares
  the entire original prepared XBE SHA-256.
- boot-expectations/[member index].bin: exact 100-byte native Companion
  receiver expectation: LE title ID, SHA-256 of this **entry candidate**
  file, SHA-256 of exact normalized relative XBE path, and the optional
  prepared INI SHA-256 or 32 zeros. This has no key, session ID or nonce,
  is not an XBI1 message, and **must not** be treated as pairing.

## Connecting the exact candidate to Companion research

An entry-qualified XBE has a new complete file SHA-256, which means
Suite **must not** listen for the original prepared XBE's digest.
After successfully preparing the entry-only research folder, using
**Research: identify a prepared XBE with Companion…** in the same
test automatically selects the *entry candidate* identity scope:
the generated candidate's complete SHA-256, its original exact
relative XBE path, original certificate title ID and prepared INI
digest. Only generated, independently reversible entry candidates
are allowlisted; blocked members are **not** accepted simply because
they share a title ID.

Before opening the research dialog Suite independently verifies
the complete qualification package again, checks its selected test
ID, plan, SHA-256, candidate hashes, exact rollback journals, copied
game assets and optional XISO digest. A stale or modified package
is rejected without opening a listener. Changing games or revisions
reverts to the ordinary prepared test scope rather than borrowing
the old candidate's identity.

The research dialog explicitly states that these are *entry-only*
XBEs with **no Companion sender**. A matching authenticated XBI1
declaration would remain a *producer claim*, not proof of execution,
INI use or gameplay; a plain entry marker cannot send any live
telemetry or video. The required secure guest-side sender, fresh
session key and nonce after every XBE title transition are separate
future qualifications.

The native expectation files close the host/guest identity-format gap
without shipping hardcoded credentials inside retail game executables.
An authored sender with independently provisioned secure credentials
could later use the same expectation format after qualifying that it
really executed the candidate. This stage intentionally has **no sender**.

## Exact safety and failure gates

1. Verify all existing prepared XBE and INI bytes through Suite's sealed
   test manifest *before* creating output.
2. Require a unique game-relative path per member. Files in different
   directories remain distinct even when they share the same name or
   title certificate ID. No literal string reference is claimed to
   prove an actual launch transition.
3. Accept a supported loader encoding only after the existing
   native_bootstrap entry transfer reconstructs the original preloaded
   executable target. Reject ambiguous keys, non-preloaded entry,
   read/write/executable overlap or missing free Xploder header space.
4. Allocate only the small private RX/RW sections through the pinned
   helper. Preserve the original game section data, imports, original
   entry, libraries, certificate and TLS. The generated loader marker
   never calls kernel or SDK functions before the original entry.
5. Verify the whole reversible chain in memory, on disk and again
   whenever a previous output is reused. Reject modified candidates,
   code, metadata, expectation tuples, reserved sections or rollback
   header changes before presenting them.
6. Check the source digest again after each member. Cancellation,
   missing source, concurrent mutation or unexpected output collision
   aborts the transaction and cleans all partial files. A structurally
   incompatible member is marked unsupported while the remaining
   members continue.
7. If a full prepared game is available, independently hash and copy
   every asset, check case-insensitive file/directory inventories, then
   install each candidate by its *original nested path* in the separate
   research folder. Rehash all copied files and verify unchanged assets
   and the complete source on reuse. A missing/linked source, changed
   file or insufficient disk must never yield a success-labelled image.
8. Optionally pack only the isolated, complete game/ folder with
   a selected xdvdfs, unpack the entire ISO into temporary storage,
   and require exact files, directories and hashes. Refuse/erase any
   incomplete archive; retain the complete separate research folder
   on pack or readback failure. An ISO build is not a boot test.
9. Keep every positive hardware/runtime/graphics/security qualification
   flag false. The ordinary Suite/Xbox game output is not replaced,
   and no new memory reclaim or 720p patch is approved by this test.

The **next executable runtime gate** is to boot the prepared but still
unlaunched full game research copy (where available), testing one
entry candidate at a time against its unchanged baseline, compare
against its unmodified baseline in xemu, and (where explicitly
available) observe the counter and original loader entry in the
emulated process. After that, real physical Xbox tests on stock
64 MiB and multiple exact revisions must confirm normal boot, menu,
gameplay, transition, exit and memory footprint. Only then should an
optional guest-side Companion sender be admitted with a secure
network stack/credential implementation and fresh XBI1/XVD1 session
on *each* executable launch. There is still no universal safe
retail-game attachment claim or automatic qualification from these
static results.
