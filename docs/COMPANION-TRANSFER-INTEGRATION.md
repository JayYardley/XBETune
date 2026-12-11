# Suite ↔ Companion: one Xbox, two services

This is a **design/acceptance plan**, not a shipped integration.

Canonical architecture and tests: [Companion integration specification](https://github.com/JayYardley/XBETune-Companion/blob/main/docs/suite-workflow-integration.md). The Companion repository may be private to some contributors.

## Existing Suite behavior to preserve

- `xbetune/xbox_discovery.py` scans a **selected directly attached private subnet** for Xbox-like **FTP banners**. A banner is not an authenticated Companion identity.
- `xbetune/xbox_deploy_ui.py` currently asks for a network adapter in the Find Xbox flow. A future **Connect to Xbox** should enumerate trusted local adapters automatically, including Windows ICS direct Ethernet; do not silently replace FTP functionality.
- `xbetune/xbox_deploy.py` uses FTP for approved isolated test transfers and verifies file hashes; `xbetune/replacement_deploy.py` maintains scoped backup/rollback receipts for approved changes, with the target game closed. Preserve these safeguards, path constraints, and explicit approvals.
- FTP and Companion live telemetry remain **separate capabilities** under one paired device record. A connected authenticated Companion session never authorizes FTP credentials or an XBE replacement. An FTP greeting never authorizes a Companion link.

## Normal UX

**My Xbox** shows independently **Live diagnostics** and **Game transfers**, not two devices. On first use: discover trusted local endpoints and pair once on Companion. While running a game: collect authenticated and explicitly qualified measurements. Suite prepares an XBE/INI proposal **offline on the PC** from the verified source media, with hashes and rollback manifest. **Apply to Xbox** is available only when the target game is closed and a verified transfer endpoint exists; otherwise show **Ready when you finish playing**. Preserve the user's progress and do not force exit, launch, or overwrite running content.

Use the current FTP transaction initially. After deployment: mark **deployed, awaiting next-boot verification**; only an independently authenticated return session that reports the expected binary identity can confirm the installed candidate started. Show **Keep** or **Restore previous version** after evidence, never solely on successful upload.

**ICS example:** laptop Wi-Fi `192.168.8.x`, Ethernet `192.168.137.1`, Xbox `192.168.137.y`. Suite must enumerate both adapters; its direct route to Xbox is the **Ethernet** one and the Xbox uses that interface's PC address. Do not route via Wi-Fi just because that is the default Internet route. The existing FTP scanner cannot yet discover automatically across all interfaces, and Companion's research receiver currently listens on loopback only; neither claim is solved by this document.

Connection details and advanced settings should be hidden unless needed. Discovery, pairing, remote TLS/proxy/tunnelling, optional standalone Companion file bridge and retail network-stack qualification are **future work**. Never send unencrypted FTP or HMAC-only telemetry through an untrusted Internet relay.

## First implementation acceptance

PC-only tests for dual-interface 192.168.8/192.168.137 routes, FTP-only, live-only, both, neither, competing consoles, misbound addresses, stale sessions and title change. The fallback must preserve the existing verified FTP flow and offline analysis. Later, require authored xemu connection and real retail/hardware qualification before promising automatic networked gameplay.

## Implementation update: bounded multi-interface FTP leads (December 2026)

Suite now has an explicit opt-in `Find Xbox` scan across up to twelve active, eligible private IPv4 source adapters, including separate laptop Wi-Fi and Windows ICS Ethernet. It source-binds TCP port 21 banner probes and preserves the matching interface in each result. Clearly named VPN/tunnel interfaces are excluded from normal scans as a best-effort UX safeguard; users with unusual routing can still enter the address manually. The existing selected-adapter picker is removed from the ordinary search flow; with multiple FTP candidates, the user must choose and confirm the console IP. A single result is populated as an **unverified FTP lead**, not an authenticated Companion connection. No credentials, login or transfer happen during discovery; existing FTP deployment and rollback are untouched. Unit tests cover the `192.168.8.x`/ `192.168.137.x` two-interface case, source binding, bounded scans, cancellation, malformed/public interfaces, and legacy single-subnet behavior. This does **not** implement Companion pairing, telemetry discovery, auto-reconnect, firewall configuration, or a proof of Xbox identity. The scan is a user-requested local LAN operation, not a background network scanner.

## Research-only XBD1 PC-side local probe (December 2026)

A standalone pure-Python XBD1 codec now matches the fixed 32-byte Companion C wire vectors. The `companion_discovery.probe_adapter` helper can emit **one** user-requested UDP probe from an explicitly chosen eligible local IPv4 source address to its subnet's broadcast address (default port 18743). It uses a new 64-bit random challenge, checks bounded replies and route scope, and reports only `unverified_companion_hint` entries. The manager can try multiple previously filtered local interfaces independently; a failed Wi-Fi bind does not hide a valid ICS/Ethernet reply, and failures remain explicit. No Xbox responder, live pairing, trusted identity, PC listening service, encrypted transport, automatic activation, or GUI integration is claimed. Never accept a discovered host as paired or deploy to it solely because it echoed the challenge. FTP discovery and existing deployment are unchanged. The local interface selection for this path remains an explicit user action once a qualified Xbox endpoint is available.


## One-click dual-capability scan (2026-12-11)

Suite's existing user-triggered **Find Xbox** now also runs the bounded Companion XBD1 local probe on the same ICS-aware source adapter list, in parallel with the existing FTP banner scanner. `xbetune/xbox_connection_scan.py` returns independent `ftp` and `companion` lead collections plus per-check failures. Neither can change the trust state or start telemetry. The deployment dialog populates an address only from an FTP lead and explicitly labels matching IP/source addresses as an unverified coincidence, not paired console identity. Companion-only results do not auto-populate FTP credentials, grant a transfer or falsely mark an Xbox connected. Both scans are bounded, cancellable and off the GUI thread; failing the UDP side does not disable FTP. This is the first shared UX entry point, not pairing or actual retail Xbox discovery; the Xbox responder is not yet running. A completed FTP transfer still depends on the existing separate explicit user approval and verified deployment transaction.


## Explicit two-capability update decision model (December 2026)

`xbetune/companion_device_state.py` now provides an independent, **side-effect-free** decision model for one device's live telemetry, FTP transfer, running-game status and prepared/deployed update. A fresh authenticated Companion ACK *can* supply a live signal only with a matching paired fingerprint, while FTP verification is separate from either that link or a banner hint. A prepared update cannot be offered for deployment until the game has been **positively confirmed closed** and the transfer path verified. Loss of telemetry is never interpreted as safe shutdown. Even a successfully deployed XBE remains **awaiting next-launch verification** until a future paired, fresh session reports the exact patched XBE SHA256, title ID and nonzero attachment epoch. Current XBC1 telemetry does **not** supply full executable SHA, so no current game session is silently promoted to verified. UI wiring and actual pairing are future work; the model does not connect sockets, transfer files, create credentials or approve operations. Tests cover live-only/FTP-only, spoofed hints, cross-session identity, unknown game state, hash mismatch and safe offer conditions.
