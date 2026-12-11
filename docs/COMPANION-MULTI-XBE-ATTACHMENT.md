# Multi-XBE Companion attachment plan

This is a **read-only Suite attachment matrix**, not an installed retail
hook. The full-game inventory already discovers root, sibling, nested and
unlinked Xbox executables and extracts possible path references. A literal
reference cannot establish a title-switch call. Independent xemu boot
substitution is not an authentic game launch chain.

The new companion_attachment_plan module records every executable path,
hash, and individual preflight requirement. It separates exact-path hints,
unique-basename guesses, missing paths and ambiguity, and safely terminates
cycles. Neither static reachability nor a path string authorizes a patch.
No executable is modified. automatic_attachment_authorized and
live_hop_supported always remain false in this plan.

## Correct way to cover a launcher with multiple game XBEs

1. Scan all game media, including nested directories, and retain actual
   relative filenames, exact SHA256 and title certificate identity.
2. Identify root default.xbe, all candidate branches, launch parameters,
   and possible nested/external targets. Mark dynamically generated paths
   unknown until runtime trace or exact supported profile.
3. Independently qualify every executable's bootstrap, imports, memory
   availability, graphics ABI and compatibility. Launcher may qualify for
   a minimal heartbeat but not a full renderer.
4. Before gameplay, stage matching candidate filenames and verified backups
   through Suite's explicit journalled deployment. Side-by-side xbtauto.xbe
   cannot intercept a game's request to launch bond.xbe or driving.xbe.
5. On each real title change, old sockets/hooks die; a freshly loaded
   prepared executable runs its own bootstrap, starts a new title epoch
   and reauthenticates to Suite. There is no in-flight hook hop or
   persistent title-independent kernel resident agent by default.
6. If any target is unsafe or unavailable, preserve original boot and
   show that executable's telemetry as unavailable. Never overwrite
   running executable content.

James Bond style examples with three root executables and nested
submenus are represented as one game with many independently qualified
components. Two files with the same basename in different folders are
not silently merged. Verify actual runtime launch decisions before
claiming full game coverage. Next work is transition trace qualification,
per-entry bootstrap installation and safe rollback on actual 64 MiB Xbox.

The current beta.10 standalone Companion launcher does not yet install
this multi-executable plan or automatically attach to retail titles.
