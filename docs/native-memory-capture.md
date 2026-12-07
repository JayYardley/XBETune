# Standalone native movie memory recording

The advanced debugger now records sampled physical free-memory pages using
an already generated, exact reconstructed native memory-timing or unified
diagnostic descriptor. No Companion, extra console instrumentation,
additional game calls, remote writes, or emulator pause. Disk identity and
full diagnostic payload are verified at start/end; during each read the
selected memory code, presentation hooks and running image path are
checked around coherent double-read. For unified scanout chaining the
selected scanout code is checked too. Local descriptor reconstruction and
original workspace rollback remain required. This does not independently
prove uninterrupted execution or INI consumption.

Start in gameplay, mark movie start/end, finish after gameplay resumes.
Only distinct memory publications become rows. Host time and missed poll
counts are explicit; no invented producer timestamp, kernel build or
FPS. The 360-second cap and cancellation keep the debugger bounded.
A stage transition during a successful read discards that poll and records its boundary identity. At most one such discard per adjacent observed stage change can explain a missed poll, only within the existing time-gap limit. All other misses remain disqualifying. Old captures without this evidence retain the strict original interpretation. Three comparable
covered phases yield a phase-local minimum, pre-to-movie dip and
post-minus-pre median, not an inferred heap size. Slow XBDM reads,
missing/unstable publications and insufficient coverage remain visible.
Export snapshot saves the raw distinct native schema.

This is an optional native research tool, not yet automatic matched
baseline/candidate instrumentation generation. Native original source
and instrumented SHA are preserved; no conversion into Companion's
authenticated-session capture schema, no imported patch qualification,
no automatic HD composition. Retail consoles without compatible XBDM
remain unsupported for this recording method. Manual visual testing
and existing diagnostic overlay paths remain available.
