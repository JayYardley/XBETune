# Revision 101 — guarded guest kernel discovery and regression fix

Revision 100's Linux and Windows suites each failed on one legacy assertion expecting duplicate interrupt-clock imports to prevent overlay generation. Now the test expects the clock to be unavailable and RAM to remain available.

Added a separate reviewed entry-point probe using the shared 32 KiB Xploder allocation. It requires a unique loader-resolved preloaded MmIsAddressValid (174) slot, uses the documented Xbox kernel image base 0x80010000, validates bounded PE32 reads, correlates the validator against the discovered export table, reads running XboxKrnlVersion (324) as data, inventories optional timing/memory/INI service addresses, and returns to the original entry with restored integer registers/flags/stack. No changes to original import table or original section bodies; no discovered services are called. Unsupported/forwarded/missing exports are excluded, no fallback to build-number-specific addresses. The record is guest-local, not yet automatically consumed by the overlay. Trust assumes a valid loader-resolved address validator and normal Xbox kernel mapping; no SEH guarantee against concurrent invalidation. No physical boot verification yet. Entry redirection is isolated/reviewed, not silently applied.

Tests cover generated code under Unicorn, invalid PE/version/anchor, missing and forwarded exports, refused mapping, original XBE preservation and two-stage rollback.

References: https://xboxdevwiki.net/Kernel and https://github.com/XboxDev/OpenXDK/blob/master/src/xboxkrnl/xboxkrnl.exe.def.
