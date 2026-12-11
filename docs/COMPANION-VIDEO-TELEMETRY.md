# Suite XBV1 display snapshot interpretation

The native Companion XBV1 encoder has an equivalent Suite-side strict
decoder and user-facing rendering helper. This is a codec/quality gate,
not an actual GPU observer, screenshot API or authenticated receiver.

When a future paired/verified Companion session includes a video payload:
- Game rendering is the validated live backbuffer surface size, not output.
- Console output is observed scanout dimensions, progressive/interlaced,
  refresh milliHz; not guaranteed to be the final monitor resolution.
- AA samples=0 is shown as Off only with the independently set AA-valid bit;
  otherwise Unknown. Same for 4:3/wide and anamorphic request flags.
- FPS shows "unavailable" without an independently qualified frame
  completion metric; Swap/s is separate and diagnostic only.
- External display resolution/refresh requires a PC-side adapter/monitor
  observer; raw Xbox analogue AV output does not establish TV mode.
- Screenshot stays "not captured" by default; no framebuffer reads or
  raw frames are embedded in periodic telemetry.

The codec rejects invalid group combinations, field provenance, unknown
flags, inconsistent windows and reserved bytes. No wire data is trusted
until paired transport and matching title epoch have been independently
established; this pure parser cannot supply authentication.

Recommended frequency: qualified frame statistics every 500 ms; memory
and link heartbeat once per second; video modes 2–5 seconds/on change;
monitor change only on actual external PC report; screenshot manually
on request only, after separate GPU ownership/CPU/memory qualification.

## Authenticated native Companion research path

`companion_live_wire.py` implements the separate actual native XBI1/XBC1/XVD1
wire, without changing the older proposed XBS1 challenge protocol. An already
approved fresh session must authenticate XBI1 and match its exact title, XBE,
relative-path and optional INI digests against a caller-supplied prepared-member
allowlist. The process-lifetime replay ledger refuses reused session IDs,
key fingerprints and boot nonces; the new session clears old telemetry and video. The host receives
bounded XBC1 telemetry/ACK and XVD1 video with independent HMAC domains. Guest
monitor claims and old epochs are rejected; video cannot prolong heartbeat
liveness. Rates expire after 1.5 seconds and setup after 5 seconds (or earlier
when heartbeat is stale). The socket adapter is deliberately opt-in and only
operates on an existing approved connection. No automatic pairing, network
listener, GUI activation, deployment permission or loaded-instruction proof.
Native contract: Companion commit 05cd626 and docs/video-link-v1.md.

The previous native three-XBE experiment passed in Companion run 48767429295:
three fresh authenticated connections from distinct authored root, sibling
and nested executables sharing the same title ID, two heartbeats per boot
and different verified authored render sizes (160x120, 320x240, 320x180).
This is not a physical-console, secure guest RNG, production pairing,
or retail attachment result. Suite clears a prior session on failed
handover and reports no live observation after a socket I/O failure,
including failure to restore its original timeout. Replay reservations
are retained for the ledger lifetime even if authentication never completes.

## Optional thumbnail research transport

Suite's actual native-wire codec now independently accepts XTC1 in explicitly
approved loopback-only research sessions, only after matching XBI1 and a
valid heartbeat. One pre-authorized request per boot, 40 fixed 960-byte
RGB565 chunks, 2.5s whole-capture deadline, exact epoch/session/request/time,
HMAC domain independent of telemetry. Default disabled. Partial/failed,
revoked or stale captures are cleared; image traffic cannot sustain liveness.
The current output is digest/geometry metadata only, not a GUI screenshot,
remote command, image export, or permission to send private game pixels.
No confidential production transport yet. Python buffer clearing is best
effort, not guaranteed process/kernel/allocator memory erasure.
Companion contract: docs/thumbnail-link-v1.md, commit 43f8f9e plus fixes.
