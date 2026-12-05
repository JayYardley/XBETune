"""In-memory, session-scoped reuse of completed exact-source analysis."""
def reuse_or_scan(x,cache,scan,progress=lambda _:None,stopped=lambda:False):
    existing=(cache or {}).get("analysis")
    if stopped():
        from .analysis import ScanCancelled
        raise ScanCancelled("Cancelled")
    if existing is not None and getattr(getattr(existing,"xbe",None),"sha256",lambda:None)()==x.sha256():
        progress("Reusing completed executable analysis (matching source SHA-256).")
        return existing
    result=scan()
    if not stopped() and cache is not None:cache["analysis"]=result
    return result
