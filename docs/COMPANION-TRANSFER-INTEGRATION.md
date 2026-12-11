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
