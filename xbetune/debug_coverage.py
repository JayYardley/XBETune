"""Per-candidate diagnostics coverage. No automatic hook authorization."""
from .patch_config import section,hash_value
from .runtime_config import descriptor

def coverage(path, meta, ini_name, preflight=None):
    original=hash_value(meta["source_sha256"])
    candidate=hash_value(meta["patched_sha256"])
    identity=section(path,original)
    preflight=preflight or {}
    imports=preflight.get("existing_imports_eligible") is True
    return {"schema":"xbetune-debug-coverage-v1","path":path,"source_sha256":original,
            "patched_sha256":candidate,"executable_section":identity,
            "ini_name":ini_name,"hardware_section":descriptor(path,original,"hardware-profile",ini_name)["section"],
            "instrumentation":"not_installed",
            "reason":"Reviewed passive hook and candidate-specific code/data validation required" if imports else
                     "Kernel import eligibility and reviewed hook/storage not established",
            "available":["local_xbe_identity","configuration_provenance","external_debug_monitor"],
            "unavailable":["runtime_initialization","consumed_ini_fingerprint","parsed_hardware_profile",
                           "kernel_memory","frame_timing","render_targets","crash_context"],
            "automatic_injection_authorized":False,"runtime_verified":False}
