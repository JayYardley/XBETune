# Research-guided scheduling (desktop)

Use locally accepted native probe evidence, recomputed at selection time.
Do not use external Companion JSON or cached research scores as planner
inputs. Three bounded scheduling hooks:

- After a unified diagnostic, existing fallback slots may prioritize
  selected allocator lifetime evidence after observed allocation failure,
  or surface correlation after ambiguity when memory pressure is absent.
  Do not alter eligibility, the two-fallback limit, retry rules or identity.
- Original-mode memory experiment ordering may prefer a measured arena
  family or recognized buffer/MSAA reduction, inside the existing
  independent-family and measured-heap tiers. Family preference is constant
  across cuts. Existing failed cut bounds, successful group retention,
  plan deduplication, budget, exact byte preflight and post-build arena
  verification remain unchanged. Generic failure is not heap eligibility.
- HD selection uses a final tie-break only before the first HD result, after
  existing quality tiers, backoff, isolation, retention and numeric ranks.
  No new fallback permission, no candidate synthesis, no changed failure
  isolation. Native/adaptive/hybrid/scaled preference stays intact.

Persist selected original-mode research preferences for debugging. This is
not an automatic optimization guarantee and no memory savings or FPS
increase are claimed. No change to XBETune | Companion or runtime protocol.
