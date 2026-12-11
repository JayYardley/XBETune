# XBI1 + XVD1 — boot-identity and video observations

Suite's advanced Companion research receiver now supports the exact native
XVD1 authenticated video-message format, following a successful XBI1
boot-identity prelude. This is an opt-in authored-research interface,
**not** an installed retail-game video observer, independent loaded-code
attestation, physical Xbox pairing or universal title-switch attachment.

## Strictly ordered, per-boot connection

1. A user explicitly chooses the prepared game, an ephemeral key/session
   and an approved PC/peer interface. Suite verifies each root, sibling
   and nested XBE file, its title ID and normalized relative path,
   and optional generated INI digest. No listener opens automatically.
2. The client must send one 192-byte XBI1 claim with an authenticated,
   fresh key/session/nonce. The host allows only the matching
   prepared XBE/INI tuple, then sends its authenticated ACK sequence 0.
3. The active session admits **128-byte XBC1** telemetry with standard
   ACKs, and **176-byte XVD1** video messages with **no ACK**. The PC
   reads exactly four magic bytes before the bounded appropriate
   remainder; unknown types fail closed. XVD1 has its own nonzero,
   strictly increasing video sequence.
4. Wrong title epoch, wrong session, forged external-monitor source,
   mismatching HMAC, unsupported field or repeated video sequence
   invalidates the connection and clears all video. A switch into a
   child XBE requires a new handshake, key, nonce and session; the
   previous launcher's video must not survive the jump.

## Exact XVD1 framing

| Offset | Bytes | Content |
|---|---:|---|
| 0 | 4 | ASCII XVD1 |
| 4 | 2 | version 1 |
| 6 | 2 | kind 1 |
| 8 | 4 | body length 144 |
| 12 | 8 | session ID from accepted XBI1 |
| 20 | 4 | nonzero increasing video sequence |
| 24 | 8 | reserved zeros |
| 32 | 112 | independently validated nested XBV1 |
| 144 | 32 | full HMAC-SHA256 tag |

HMAC input is ASCII "XBETune Companion XVD1 video snapshot v1"
(no NUL) concatenated with all 144 bytes of the body. All numbers are
little-endian. XBV1 uses 25 uint32 groups and a final reserved zero,
with independently validated source/validity bits and bounds.

## Never present guesses as hardware measurements

- **Internal backbuffer dimensions** and **console scanout** are
  different. A producer claiming 640×480 internal rendering and
  720×480 progressive output is not proof of 720p or 16:9.
- **AA zero** means explicitly disabled only if the AA validity group
  is present. Without that bit, anti-aliasing is **unknown**.
- **Requested 16:9** and **anamorphic stretch** are separate flags.
  Guest telemetry is forbidden from claiming external TV aspect,
  EDID, scaler or final monitor dimensions.
- **Completed-frame FPS** and **Swap-call frequency** are separate.
  A 60 Swap/s rate does not establish 60 displayed game frames/s;
  FPS is unknown unless its own validated group is present.
- Console scanout has its own timing and progressive/interlaced
  provenance, and never supplies the external monitor mode.
- These are authenticated **producer declarations**, not independent
  proof of loaded RAM, actual completed frames, recovered memory,
  graphics compatibility or performance improvements.

PC monotonic receipt time determines freshness: rate groups expire
after 1.5 seconds; setup, aspect, AA and output groups expire after
5 seconds. The guest's sample tick cannot be compared directly
to PC time. Failure, reboot, reset or timeout erases the cached
video. The advanced interface removes values when the session ends
or fails and does not export pixels, XBE bytes or sensitive keys.

## Tests and next gates

Suite test coverage checks every-byte wire tampering, HMAC and
re-signed-invalid frames, guest-forbidden provenance, title/epoch and
session binding, repeated sequence rejection, AA off versus unknown,
internal versus output resolution, rate expiry, and real loopback
fragmentation with interleaved XBI1/XBC1/XVD1. The packaged Windows
GUI smoke test constructs the dialog without opening sockets.

Companion's authored CPU-owned RGB565 observer and single-slot optional
thumbnail research are independently useful, but do not verify a
retail D3D/NV2A frame owner, GPU fence, scanout timing or safe
screenshot acquisition. A future production gate still requires
per-XBE bootstraps, independent loaded-code and INI-use provenance,
secure pairing, measured stock-64-MiB overhead, network-stack
coexistence, real frame completion, and physical Xbox testing.
