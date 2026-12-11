# XBETune LiveLab — Apply & Restart

Research milestone: build a safe loop from staged patch to reboot to verified
new telemetry. Never overwrite the original or mistake a dispatched request
for a successful boot. The XBR1 192-byte fixed packet matches Companion's
docs/livelab-restart.md, commit 1bcd932325d02bb9c4bab94e33e9e7fe1ce9cdf7.

Suite's `RestartTrial` requires an authenticated live source, explicit local
approval, exact independently approved target Member (title/XBE/path/INI),
nonzero request ID and a single-use per-boot gate. Current nonce, session
and epoch bind the packet; independent HMAC domain. The 2-second prepare/
dispatch approval expires. There is no listener, transport dispatch method,
arbitrary remote path or memory write. The owner must report complete
delivery before old session data is cleared and next-boot verification starts.
A matching independently authenticated XBI1 alone is insufficient: wait for
first valid heartbeat of the exact expected new epoch, new session and
different key/nonce in the same replay ledger. A timeout or wrong boot
recommends rollback but does not execute one.

The staged target must be independently verified before approval; existing
candidate/journal work is the basis for later writable-media integration.
No real HDD transaction, UI, safe runtime code writes, production pairing,
remote upload, physical reboot recovery or gameplay claim in this milestone.
Native fixture will qualify host-commanded immutable DVD transitions first.
