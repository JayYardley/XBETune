# Suite XBV1 display snapshot interpretation

The native Companion XBV1 encoder has an equivalent Suite-side strict
decoder and user-facing rendering helper. This is a codec/quality gate,
not an actual GPU observer, screenshot API or authenticated receiver.

When a future paired/verified Companion session includes a video payload:
- Game rendering is the validated live backbuffer surface size, not output.
- Console output is observed scanout dimensions, progressive/interlaced,
  refresh milliHz; not guaranteed to be the final monitor resolution.
- AA samples=0 is shown as Off only with the independently set AA-valid bit;
  otherwise Unknown. Same for 4:3/wide and anamorphic request flags.
- FPS shows "unavailable" without an independently qualified frame
  completion metric; Swap/s is separate and diagnostic only.
- External display resolution/refresh requires a PC-side adapter/monitor
  observer; raw Xbox analogue AV output does not establish TV mode.
- Screenshot stays "not captured" by default; no framebuffer reads or
  raw frames are embedded in periodic telemetry.

The codec rejects invalid group combinations, field provenance, unknown
flags, inconsistent windows and reserved bytes. No wire data is trusted
until paired transport and matching title epoch have been independently
established; this pure parser cannot supply authentication.

Recommended frequency: qualified frame statistics every 500 ms; memory
and link heartbeat once per second; video modes 2–5 seconds/on change;
monitor change only on actual external PC report; screenshot manually
on request only, after separate GPU ownership/CPU/memory qualification.
