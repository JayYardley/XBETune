> **Historical proposal only (December 2026):** this XBS1 design is
> **not wire-compatible** with the currently implemented XBETune Companion
> XBC1 authenticated 128-byte telemetry / 64-byte ACK exchange. The
> proposal's host challenge magic XBC1 is a different, obsolete packet
> layout. Do not send these challenge bytes to the current Companion receiver.
> Suite's compatible PC-only experimental implementation is now documented in
> [COMPANION-XBC1-INTEGRATION.md](COMPANION-XBC1-INTEGRATION.md).
> Existing XBS1 synthetic tests remain historical research, not live support.

# XBS1 companion session proposal (desktop-owned, NOT a Companion release)

Pinned historical reference: XBETune | Companion (formerly XBETune-Overlay) main 9a4828702165a7f6eed0b1476eccac948dfa88dc,
existing XBT1 telemetry v1. Do not change the Xbox runtime in this branch.
Coordinate this proposed wire contract with the parallel Overlay work before
adding a listener or claiming compatibility. Desktop codec and synthetic
socket-pair tests do not qualify the console.

All fields little endian; no padding. Host sends 76-byte XBC1 challenge:
magic[4], version u16=1, length u16=76, fresh random nonce[32],
expected title ID u32, expected candidate SHA-256[32] (binary digest).
The expected identity is public and not independent proof of what runs.
Pair with a random 32-byte key provisioned out of band; no default key,
plaintext secret in logs, or short human PIN used as the MAC key.
Key management/pairing UX and Xbox cryptographic implementation are not
implemented. HMAC authenticates messages, not confidentiality; use a trusted
local network only. This is one-way guest authentication, not mutual
authentication, and must not authorize remote controls.

Guest sends a fixed 16-byte XBS1 header: magic[4], version u16=1, kind u16,
payload length u32, session frame sequence u32. Then payload and 32-byte
HMAC-SHA256 over ASCII XBETune/XBS1/guest followed by a zero byte, the entire
challenge, then header and payload. Constant-time comparison on host.
Frame kinds:
* 1 HELLO, 40 bytes: title u32, claimed candidate SHA-256[32], capability
  mask u32 (bit 0 = XBT1 telemetry; unknown bits refused).
* 2 HEARTBEAT, zero payload bytes.
* 3 SAMPLE, 64-byte unmodified XBT1 v1 record.

HELLO is sequence zero and required before anything else. Every subsequent
frame increments exactly one; no wrap, new nonce on reconnect. XBT1 sample
sequence is distinct, supports modular wrap, and reports gaps. A transport
frame has a maximum of 112 bytes. No arbitrary memory operations, remote
controls, address discovery or auto-binding. A single socket owner reads
each complete frame with a bounded total deadline, not unbounded per-byte
timeouts. Invalid frames or disconnect terminate the session.

Host liveness expires after five seconds by default. Heartbeats do not
make old telemetry fresh. Missing metrics display unavailable; last-known
kernel and minimum memory remain historical. Invalid sample identity,
sequence, clock, kernel/physical-total or minimum-counter regressions
terminate the connection. A fresh authenticated peer is not a verified
running title or proof that the diagnostic hook executed. Never turn the
existing XBDM guest-connected indicator green from these messages.
Independent launch identity, configuration, instrumentation cost and
coverage evidence are still required to qualify patches.

## Next coordinated milestones

* Agree on pairing/crypto feasibility and protocol revision with Companion
  before implementing a guest network worker or a desktop listener.
* Preserve existing XBDM and standalone XBE/INI paths. Add companion UI as a
  separate capability, not a second competing implementation of XBDM.
* Add explicit host session ownership, safe LAN opt-in, independent identity
  readback and durable sanitized capture. Never serialize pairing keys.
* Measure resource overhead on 64 MB hardware; keep bounded low-rate
  snapshots, no per-frame network blocking. Add allocation and surface
  events only after basic sampling/launch qualification.
* Remote overlay mode and automatic test controls need a separately reviewed
  mutually authenticated, acknowledged protocol. They are not XBS1 v1.
