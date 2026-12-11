# Suite and Companion XBC1 interoperability (post-Revision 217)

**Status:** PC research-only receive path, not production Companion pairing or
retail-game telemetry. Companion reference: main branch, 11 December 2026;
the independently authored protocol contracts are in its public headers and
implementation include/xbt_transport.h, include/xbt_auth.h, src/auth.c,
include/xbt_discovery.h and include/xbt_telemetry.h. Its standalone nxdk
network experiment and native PC receiver have authenticated telemetry/ACK
evidence in xemu. Its retail-game socket ownership and automatic network
discovery are still unqualified.

## What is implemented in Suite

- xbetune/companion_xbc1.py implements Companion's actual **XBC1** fixed
  frames and HMAC-SHA256 domain. It receives a **128-byte telemetry packet**
  (96-byte XBC1 frame + 32-byte HMAC), independently validates the contained
  64-byte XBT1 record, then generates a **64-byte authenticated ACK**.
  Sequence wrap, gaps, overwritten counts, monotonic counters, expected title,
  kernel and page-total consistency, session ID, stale data and replay are
  accounted for.
- xbetune/companion_xbc1_network.py implements a **single-client bounded**
  Python TCP research listener with cancellation-aware total deadlines, exact
  source IPv4 allowlist, 4,096-record upper bound, loopback default and
  explicitly approved private-LAN mode. It never sends arbitrary commands or
  uploads binaries.
- xbetune/companion_discovery.py matches Companion's **XBD1** 32-byte
  REQUEST/CANDIDATE vectors. The echoed challenge is an *untrusted hint*.
  This is a pure codec, not an enabled Xbox UDP discovery service.
- xbetune/companion_xbc1_ui.py exposes the experimental receiver under
  **Settings > Advanced tools > Companion live telemetry (research)**.
  The operator supplies an existing raw ephemeral session key, session ID,
  expected title, bound PC interface and preapproved peer. The GUI does not
  automatically open the LAN or persist the secret.
- Existing dashboard FTP discovery, readback verification, transactional
  deployment and fallback XBE + INI copying are unchanged. No XBDM or official
  Xbox development kit is a dependency of this research path.

The older Suite desktop **XBS1** proposed challenge session is historical
research. It is NOT wire-compatible with the actual Companion **XBC1** frame
format. The old challenge also used the XBC1 magic in a different layout;
do not send those challenge bytes to this listener. No silent downgrade or
protocol guessing is permitted.

## Running an already-provisioned authored experiment

1. Supply a private **raw 32-byte ephemeral session key** and its matching
   nonzero **64-bit hexadecimal session ID** from your authored Companion
   network test. The guest sender must already hold the same values.
   Never use a short human code or hardcoded fixture key on a real network.
2. Open **Settings > Advanced tools > Companion live telemetry (research)**.
   Choose **This PC only** for a local authored sender, or explicitly select
   **Trusted local Xbox / ICS** for an isolated console test.
3. In LAN mode, enter the laptop's *Xbox-facing* IPv4 and the authorized
   console's IPv4. Example: Wi-Fi 192.168.8.20 may be the laptop's normal
   route, while the Xbox Ethernet/ICS adapter is 192.168.137.1 and the Xbox
   peer is 192.168.137.42. Do not choose the Wi-Fi IP just because it is the
   default route. A scoped Windows Firewall rule may be needed; do not
   disable the firewall wholesale.
4. Enter the expected hexadecimal title ID, select the existing key file,
   enter the session ID, and choose **Start approved local receiver**.
   A producer must connect from the allowed address and send valid HMAC
   telemetry; each fully validated frame produces a matching authenticated
   ACK. Stopping/closing discards this research session; no automatic pairing.
5. Watch sample count, sampled free physical pages, reported frame interval,
   missing sequence records and reception status. These observations are
   *exploratory*, not an accepted patch result or memory-saving claim.

An authenticated source IP and a matching title ID do **not** establish the
loaded game's original/candidate SHA-256, relative file path, or actual INI
consumption, and do not prove the game reached gameplay. XBC1 v1 does not
carry those identities. Suite must not attach these observations to an XBE
candidate automatically or promote them to the verified patch knowledge base.
The normal four-step Companion card remains unconnected even when the
separate advanced research window sees telemetry.

## Security, lifecycle and graceful failure

- **Trusted local networks only.** By default bind 127.0.0.1 for peer
  127.0.0.1. LAN mode requires an explicitly selected RFC1918 or link-local
  local IPv4, a *different* approved private peer and an explicit user
  selection. Wildcard 0.0.0.0, public/WAN/CGNAT addresses and unknown peers
  are not accepted. TCP bind fails if the chosen local address is unavailable.
- **Not encryption:** XBC1 HMAC-SHA256 provides integrity and authentication
  to the pre-provisioned key, NOT TLS or confidentiality. Do not use the
  receiver over a public network, untrusted tunnel, proxy or Internet.
  Source-IP allowlisting is a restriction, not cryptographic console identity.
- **Single owner and bounded:** only a user click opens a socket. Receive
  work and network polling run on a Qt worker, not the desktop render thread.
  Each frame and ACK uses a bounded total timeout rather than per-byte
  unlimited waits; cancellation checks occur between short select polls.
  There is no unbounded reconnect loop or default LAN listener.
- **No data-plane privilege:** XBC1 exchanges telemetry and authenticated
  ACKs only. It does not alter memory, launch a game, patch XBE files or
  manage a console. Authentication never authorizes file transfer.
- **Fail closed:** invalid key, tag, frame, session, expected title, replay,
  clock, kernel, memory counters, lost socket, stale heartbeat or stopped
  worker retires the research receiver. Nothing touches the game files or
  FTP transaction state; manual hardware observations remain available.
- **No persistent secrets:** The UI references a selected key file during
  the explicitly started session. Keys, MACs, frame contents, session IDs
  and IPs are not saved as a diagnostic report or app preference by this
  feature. Never commit, upload or distribute private keys, firmware, game
  executables or diagnostic captures to CI.

## Verification contract

The Suite tests cover independent stdlib HMAC packet construction and exact
XBC1 header/ACK bytes, XBT1 validity, C-published XBD1 vectors, malformed
headers and challenges, wrong key/session/title, replay, sequence wrap and
regressing counters. A loopback TCP test uses fragments of 11 bytes and
validates the matching authenticated ACK, bad-MAC refusal, clean disconnect
and cancellation. Listener policy tests include ICS private subnets and
blocked WAN/wildcard addresses; Qt tests check no default live connection
and explicit credentials.

These tests do **not** establish a real Xbox UDP responder, pair-once
provisioning, automatic identity discovery, a true Xbox-to-PC ICS route,
game networking-stack coexistence, TCP confidentiality, gameplay hook,
running-XBE/hash attestation, memory recovery, actual frame pacing, or HD
compatibility. A valid packet is one piece of evidence, not a full Xbox test.

## Next cross-repository milestones

1. Build **one scoped console record** in Suite that tracks device pairing,
   live Companion telemetry, available FTP transfer, deployed candidate and
   next-boot evidence as *separate* capabilities. Matching IP alone cannot
   merge identities or assert tested gameplay.
2. Implement XBD1 UDP discovery on reviewed guest and PC adapters, after
   guest thread ownership and teardown are qualified. Pair using an explicit
   short *confirmation code*, not a short cryptographic HMAC key. Keep fresh
   authenticated sessions and scoped firewall approval.
3. Obtain an independent loaded-image XBE hash/path and loaded INI readback
   in the guest before source-scoped telemetry can drive refinement.
4. Qualify network-driver coexistence, stock 64 MiB memory, startup/exit,
   menus, loading, effects, FMV, gameplay and multi-XBE transitions on real
   hardware. If not provably safe, disable live telemetry while retaining
   ordinary launch and bounded offline local diagnostics.
5. Add optional encrypted PC-side proxy/VPN/relay only after local pairing,
   Xbox-to-relay transport security, and real topology tests. Never require
   remote networking for local FTP or physical testing.


## Default home-card service separation

The ordinary Companion card now derives its explanatory status from
xbetune/console_services.py. It displays the existing session's file-transfer
receipt separately from unavailable automatic Companion live collection.
A read-back-verified transfer can say that copied bytes were checked, but
never that the game executed or that Companion authenticated the active
candidate. A receipt for a different candidate is shown as previous/different.
A mere configured IP, matching FTP address, overlay flag or arbitrary
companion_connected boolean never creates a paired device or turns the live
status positive. Research reception remains in its advanced window only.
The original manual test and FTP deployment controls are unaffected.


The trusted LAN advanced dialog now proposes the actual connected PC adapter
selected by the same network planner as the FTP interface inventory, with a
common ICS subnet taking priority over the normal Wi-Fi default route.
It never hardcodes an available address or treats a proposed PC adapter as
proof of the Xbox's identity. The Xbox peer address and pre-provisioned
session key remain explicit, and listening starts only on user approval.

## Authored guest-to-PC XBD1 UDP announcement research

Companion's independently authored xbox/research/discovery_socket.cpp now
contains an nxdk UDP responder used only in its dedicated network experiments.
The latest test sends an initial XBD1 REQUEST from the guest's network stack
to a chosen PC listener through xemu NAT mapping. The PC returns a new,
cryptographically random XBD1 REQUEST challenge, and the guest replies with
a CANDIDATE echoing that nonce. Correlation is **not authentication**.
The dedicated research guest is not a retail-game service or general LAN
broadcast responder; check the private xemu qualification separately.

Suite's xbetune/companion_xbd1_network.py implements the matching bounded
PC host role, disabled until the operator explicitly starts discovery.
It accepts only a selected numerical local private interface and directly
attached subnet, or explicit 127.0.0.1 loopback for an authored xemu test.
Wildcard binding, public routing, automatic broadcast, transmitted secrets,
remote commands, game writes and a default UDP listener are prohibited.
Limits are 64 received datagrams, 16 issued challenges, eight untrusted
candidate hints, fixed 32-byte packets and a 20-second discovery window.
Unsolicited/malformed/replayed/expired/wrong-nonce/foreign-peer packets
cannot turn into candidates.

In Settings > Advanced tools > Companion live telemetry (research),
choose Find authored Companion sender to open the separate XBD1 viewer.
Choose the PC's actual Xbox-facing network interface (ICS is preferred
when detected) or the isolated xemu loopback route. The guest test must
target the same UDP port (the research UI suggests 18743, while Companion's
private harness may use a different ephemeral port). Start listening
explicitly. Any result is labelled UNTRUSTED. Only after checking the
device should an operator elect to prefill the TCP research peer address.
That selection never opens TCP, pairs a console, saves a secret, launches
a game or authorizes FTP. XBC1 HMAC remains a separate explicitly started
session with separately provisioned research credentials.

Automated tests exercise a real loopback UDP sender, host nonce correlation,
malformed and unsolicited frames, absence of automatic starts, ICS-first
adapter ordering, stale interface rejection and lack of implicit TCP.
No physical Xbox ICS route, retail driver coexistence or encrypted channel
is inferred from host-only tests.

## Actual XBC1 research capture — bounded and intentionally unattributed

Suite now captures the **actual XBC1 HMAC-authenticated frames** through
the existing advanced research receiver. Unlike the historical XBS1 capture
prototype, the XBC1 packet supplies no executing-XBE digest, INI file
identity or guaranteed game-side stage marker. Never equate a matching
title ID, HMAC session, IP address, FTP readback or host-selected label
with a verified running patched executable.

An optional collapsed **Scene labels and local research capture** area
lets a researcher manually select Startup, Menu, Loading, Gameplay, FMV,
Heavy effects, Pause, Mission end or Other while the selected guest test
is running. These are host annotations only; no stage transition is
automatically inferred. Each accepted, fresh, authenticated sample enters
one volatile timeline with local monotonic elapsed time, sequence gap
count, the producer's reported overwritten count, observed free physical
memory, reported kernel build and reported frame interval. No configuration
patches, runtime writes, network commands or automatic patch decisions
are involved. The original game and FTP workflow are untouched.

The journal has a hard limit of 4,096 samples and one-hour elapsed span.
It rejects wrong-title, stale, replayed, time-regressing, malformed,
privileged or inconsistent-memory observations. A rejected timeline is
terminal. An explicit **Save unattributed research locally** action is
available after the receiver finishes. The export is maximum 2 MiB,
exclusive-create (never overwrites), allowlisted local JSON only and
contains no IP, session ID, pairing key, MAC, network addresses, launch
path, XBE bytes or assumed candidate SHA-256. Import refuses duplicate
JSON keys and any injected claims of verification or patch authorisation.

Local descriptive statistics can show the lowest *sampled* free-memory
value per manually labelled scene and median *reported* frame-rate estimate
(from positive frame intervals). They are descriptive, not memory
reclamation, performance improvement, actual frame pacing, gameplay
integrity or HD render verification. Each exported document records
candidate identity, loaded INI consumption, gameplay verification, memory
improvement, frame-rate improvement and automatic patch authorisation
as **false**. Source/candidate baseline comparisons must remain blocked
until the loaded executable and configuration are independently attested
and equivalent stage coverage and network quality are verified.

Existing offline XBS1 capture research remains intact, but no XBS1
authenticity or XBE-scoping claims can migrate silently onto real XBC1
samples. The `ResearchCapture` class and Qt viewer enforce that boundary.

### CI fixes included with this checkpoint

The Suite Python version of Companion's REQUEST vector accidentally
omitted one zero byte from the six-byte reserved tail. This made a valid
32-byte C fixture appear as 31 bytes and broke two tests. The vector is
now exact. Windows also found compact-header Settings text too wide
at enlarged font sizes and a centered checklist group box extending
four pixels beyond its scroll viewport. At compact widths Settings
uses its accessible icon/menu. The checklist retains its original
560-pixel maximum and centered layout, but uses shorter readable
button labels and separate full accessible names/tooltips instead of
unbounded minimum widths. The previous Ignored size policies could
produce zero-width controls and are intentionally not retained.
Both the small-window tests and all original per-XBE patch data remain.

The native Windows portable GUI self-test now also constructs both advanced
Companion research dialogs, confirms neither creates a network listener at
startup and validates an empty research capture. That checks bundled lazy
imports and packaged GUI availability, not a console connection or game boot.


## Multi-XBE bridge: current read-only qualification, not pairing

Suite's optional running-XBE research check now supports individual
XBE paths in complete multi-file game bundles: a matching launcher
is explicitly **not** a matching patched gameplay child. The check
requires an existing debug-enabled setup and current FTP file readback;
stock retail and normal user testing never require XBDM or debugger
commands. It verifies one reported backing-file digest and checks the
running path again, but neither executes any retail Companion hook
nor binds XBC1 telemetry to the patched game. An XBE-to-XBE reboot
loses prior processes, sockets and Companion runtime state; a future
confirmed bootstrap in each supported target will be required before
per-XBE session re-establishment. See
[MULTI-XBE-RUNTIME-EVIDENCE.md](MULTI-XBE-RUNTIME-EVIDENCE.md).
