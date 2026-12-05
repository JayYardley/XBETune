# Revision 90 — one startup mode, live debugger switch

New combined diagnostic controls use version 5 guest runtime configuration. The only overlay setting is:

    # Diagnostic Overlay 0 = None, 1 = Basic, 2 = Advanced
    overlay_enabled = 2

All three modes reserve one Advanced-capacity overlay with a separate 12-byte live control block. Startup mode is read once from the exact scoped INI; debugger commands affect guest memory and are not persisted to disk. The INI editor exposes one combo for V5, retaining legacy V3/V4 controls only when opening existing exports. Linked diagnostic bundles accept the V5 reader. Normal automatic static overlay variants from Revision 89 are live switchable but retain their baked startup mode and static INI; no startup INI consumption is claimed for them. Explicitly uninstrumented None tests cannot be remotely enabled. No hardware boot/render success claimed.
