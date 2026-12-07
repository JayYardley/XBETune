# Matched FMV memory research

Compare one to four independent captures per executable variant, retaining
the exact same declared original, INI, title, scenario, instrumentation,
RAM, CPU and environment. Require consistent reported physical total and
kernel throughout; duplicate run IDs and duplicate sample timelines refuse.
Every movie needs adjacent gameplay/FMV/gameplay segments, continuous
sample coverage including boundaries, and comparable duration/count.
Compute the phase-local minimum, the dip from pre-movie gameplay median,
and post-minus-pre median. Compare all baseline/candidate combinations,
not the best pair. 128 KiB is a conservative exploratory tolerance, not
a validated significance threshold. Starting-headroom differences,
regression and incomplete observations block the repeatable-improvement
label. Two runs per variant are required; optional sampled frame timing
can flag regression but cannot establish timing compatibility.

Existing debugger Companion comparison now displays these phase-relative
results, with the single pair explicitly requiring repeats. Offline CLI:
python -m xbetune.fmv_memory_comparison --baseline base1.json base2.json --candidate trial1.json trial2.json

Imported captures remain research only. No claim of independently
verified executable identity, physical heap recovery, playback success,
or HD eligibility. A full matched native capture recorder for non-Companion
hardware is not implemented here; no mandatory extra test or live Companion
dependency introduced. Finite native resource traces now also expose
the compatible 32-bit copy count, so a compatible 16-bit or old ambiguous
trace cannot qualify the original 32-to-16-bit experiment.
