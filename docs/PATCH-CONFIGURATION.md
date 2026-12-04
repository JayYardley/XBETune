# Per-executable patch configuration

Automatic patch preparation emits one generated INI per test, including single-XBE sessions. The file is also included in complete copied games and verified xdvdfs discs. Existing original INIs are never overwritten. The bundle binds the exact generated file by SHA-256. Old sessions without this field remain readable.

- `[xbe:<game-relative filename>:<original SHA-256>]` describes the original and output executable. The filename in the section key is case-folded and percent-encoded; the exact filename is also preserved as a JSON string.
- `[patch:<game-relative filename>:<original SHA-256>:<patched SHA-256>:<patch ID>]` describes an individual static edit or catalog option. Unchanged members have no patch sections. Isolation tests regenerate the configuration from only their active changes.
- All currently supported automatic candidates are static: these settings are provenance, not runtime toggles. Editing an INI cannot change the binary and invalidates its test identity. No executable-side INI parser or file-opening hook is claimed. Runtime configuration requires a separately validated injected reader and per-patch binding using the original identity, not a hash of its own modified image. Direct/manual/diagnostic exporters still require integration before universal coverage can be claimed.
