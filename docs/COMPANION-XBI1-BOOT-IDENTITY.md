# Suite/Companion per-boot XBI1 handshake — research integration

**Checkpoint:** XBETune Companion provides a new optional 160-byte XBI1
identity body + 32-byte HMAC tag. Suite independently implements this wire
format, a strict host acceptor, exact prepared XBE allowlist generation
and an explicitly started research-only TCP listener. Existing XBC1 v1
telemetry and XBD1 discovery formats remain untouched.

**Not yet available:** production pairing, resident title switching, retail
game bootstrap, authenticated physical-console ownership, independent
loaded-RAM attestation, automatic INI consumption proof, FPS qualification
or automatic patch refinement from XBI1. This is host-side infrastructure.

## What happens when an XBE changes

A game such as a launcher with root `default.xbe`, `engine.xbe` and
`demos/default.xbe` can use the same title certificate ID throughout.
XBE-to-XBE launch *reboots* the title: all previous runtime code and TCP
sockets terminate. The host must treat the live telemetry as
**unavailable** until a new executable independently starts a fresh
identity-bound connection.

The new connection begins with exactly one authenticated 192-byte XBI1
boot declaration. It must carry a fresh session ID, newly provisioned
32-byte key, nonzero secure 16-byte boot nonce, title ID, boot epoch,
SHA-256 of the prepared candidate bytes, SHA-256 of its complete
normalized relative path, and optional SHA-256 of the prepared INI.
There are no raw game paths or XBE bytes on the wire. The fixed tag is

`HMAC_SHA256(key, "XBETune Companion XBI1 boot identity v1" || body)`

All field lengths, flags, reserved zeros and expected session must be
checked **after** authenticating the tag. The receiver sends a 64-byte
authenticated XBC1 ACK for identity sequence 0, then accepts legacy
128-byte XBC1 telemetry with normal replay and title rules.
An unpaired legacy producer can continue using the separate explicitly
requested old XBC1 research window; it cannot bypass the bound listener.

A new XBE **cannot** send its prelude before it has booted, cannot
inherit the preceding game's socket, and cannot continue its old session.
Reusing a previous ID, nonce or key is refused by the bounded in-memory
epoch ledger. Restarting Suite loses that experimental replay cache;
durable anti-replay and pairing are future separate qualifications.

## How to inspect this in Suite

1. Prepare a normal test copy (single XBE or whole-game multi-XBE).
   The regular memory-first optimisation pipeline is unchanged.
2. Open **More test options → Research: identify a prepared XBE with
   Companion…**. Suite verifies the sealed active test workspace on
   a worker, using each executable's full relative path, SHA-256,
   title certificate and optional generated INI digest. It never
   guesses which child executable ran.
3. In the advanced research dialog, choose an already securely supplied
   ephemeral session key and enter its 64-bit session ID. Default
   loopback is safe for authored desktop tests; a trusted local PC/Xbox
   interface/peer and explicit LAN approval are required for an
   independently configured authored guest sender. There is no
   automatic pairing or network discovery in this step.
4. Send a valid XBI1 claim from a separately qualified authored
   Companion sender, followed by XBC1 samples. Suite displays which
   prepared member the *producer claims*, plus freshness and reported
   free physical memory/frame interval. It does **not** write these
   values into the gameplay report, grant auto-optimisation authority,
   or treat the declared INI digest as proof the game read its config.
5. To research another executable after a title reboot, close the old
   connection and provision a new session/key/boot nonce. When
   unsupported, ordinary overlay/manual Xbox reporting and FTP remain
   fully usable without Companion.

The research GUI does not export a capture that could be mistaken for
verified gameplay. Its model class deliberately returns
`loaded_executable_independently_verified = false`,
`ini_consumption_verified = false`,
`console_pairing_verified = false`,
`gameplay_verified = false`,
`hd_rendering_verified = false` and
`automatic_patch_authorised = false`.

The optional Cerbios-debug running-file readback added previously
remains *separate* backing-file evidence. A matching XBI1 producer
claim and matching FTP transferred bytes are still **not** loaded-RAM
attestation. This distinction prevents the patcher from automatically
promoting a failed/unknown 720p or memory optimisation based on an
unproven source label.

## Video messages after XBI1

Following a valid boot claim, Suite also accepts Companion's
HMAC-authenticated XVD1 video application messages interleaved with
ordinary XBC1 telemetry. Video frames are 176 bytes and receive **no
ACK**; XBC1's legacy 128-byte telemetry and 64-byte ACK remain
unchanged. XVD1 is independently tied to the same session and boot
epoch, refuses external-monitor assertions from a guest, and
never reports Swap calls as completed game FPS. Rate samples expire
after 1.5 seconds, setup metadata after 5 seconds; invalid video
clears the whole producer-bound session. See
[COMPANION-XVD1-VIDEO-LINK.md](COMPANION-XVD1-VIDEO-LINK.md).

## Research scope for generated entry-only XBE candidates

When the current prepared game has been explicitly passed through
the separate entry-only attachment qualification, the Suite research
listener must use **candidate XBE SHA-256**, not the original
prepared executable's SHA-256. It independently rechecks the exact
saved game session and candidate rollback journal before establishing
the XBI1 research allowlist. Only generated entry candidates are
allowed; an unsupported sibling with the same title ID is excluded.

This **does not** install a sender or confer executable attestations.
A valid XBI1 on this channel is still only a producer claim. An entry
marker that immediately jumps back to the game entry cannot itself
open a network connection or send XVD1/XBC1 telemetry. Normal users
without Companion can still use FTP/INI/manual overlay testing.

## Exact test coverage and completion gates

Suite Python tests cover: portable C/Python XBI1 frame vector parity,
all-byte HMAC tampering, correct MAC with illegal fields, wrong
XBE/INI/title/path, case-folded nested path disambiguation, fail-before-
ACK telemetry, key/nonce/session replay, boot transition invalidation,
real TCP loopback fragmentation and partial frames, legacy XBC1
backward compatibility, changed local manifest, Qt research UI scope,
stale test callbacks, lack of default listener and packaged GUI
availability.

Companion C tests cover read-only streaming full-file hashing, path
normalization, field validity, 192-byte exact seal/open, every-byte
tampering, wrong key/session, bad boot entropy, source read failures
and an independently constructed stdlib Python HMAC reference vector.

**Remaining hardware gates:** secure pair-once enrollment and durable
secret rotation, on-console CSPRNG/nonce generation, launched child's
file/loaded code provenance, XBE ABI and NIC stack coexistence on
stock 64 MiB, safe re-initialisation on title transitions, real
physical Xbox frame/memory telemetry and configuration-consumption
evidence. No release/retail auto-attachment claim is warranted without
those gates. See Companion's `docs/boot-identity-prelude.md` for the
exact binary layout.
