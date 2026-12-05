"""Quality ordering for explicit strategy groups, including derived variants.

Unknown experiments are not certified native. Fixed enhanced scene raster
is a separate fallback, not live adaptive or hybrid UI. Scaling stays last.
"""
def hypothesis(stage,recipes=()):
    names=[stage]+[str(getattr(r,"group","") or "") for r in recipes]+[str(getattr(r,"id","") or "") for r in recipes]
    if any(n.startswith("research-sd-composite-") for n in names):return "scaled_output"
    if any(n.startswith("research-native-mode-") and "-scale-factor-" in n for n in names):return "scale_factor_experiment"
    if any(n.startswith("research-hybrid-composite-") for n in names):return "hybrid"
    if any(n.startswith(("research-enhanced-composite-","internal-composite-","research-memory-recovery-composite-")) for n in names):return "enhanced_internal_scaled"
    if any(n.startswith("research-native-composite-") for n in names):return "native_composite"
    if any(n.startswith("research-native-mode-") for n in names):return "native_mode"
    return "unclassified"

def fallback_tier(candidate):
    h=hypothesis(candidate.stage,getattr(candidate.value,"recipes",()) if candidate.kind=="generated" else ())
    return {"hybrid":1,"enhanced_internal_scaled":2,"scaled_output":4,"scale_factor_experiment":3}.get(h,0)

def allowed(candidate,session):
    return fallback_tier(candidate)<3 or session.get("allow_scaled_output") is True

def report_fields(manifest):
    h=manifest.get("rendering_hypothesis")
    if h not in ("scaled_output","scale_factor_experiment","enhanced_internal_scaled","hybrid","native_composite","native_mode","unclassified"):return {}
    # Intentionally no observed raster values based on static patch recipes.
    return {"rendering_hypothesis":h,"native_raster_verified":False}
