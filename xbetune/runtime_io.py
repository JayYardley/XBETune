"""Conservative eligibility for an Xbox runtime-INI diagnostic experiment.

Never add imports or infer an initialization hook here. The actual patched
XBE writer must verify hook timing, file-backed storage and relocations.
"""
from .runtime_config import descriptor,encode,blob_sha256

REQUIRED={"irql":103,"close":187,"open":202,"read":219,"image":326}

def inspect(xbe,relative_path,ini_name,patch_id="diagnostic-config"):
    d=descriptor(relative_path,xbe.sha256(),patch_id,ini_name)
    blob=encode(d)
    slots={}
    problems=[]
    for key,ordinal in REQUIRED.items():
        matches=sorted(va for va,value in xbe.kernel_imports.items() if value==ordinal)
        if len(matches)!=1:
            problems.append(key+": requires exactly one existing kernel import")
        else:
            va=matches[0]
            off=xbe.va_to_off(va)
            if off is None or xbe.va_to_off(va+3)!=off+3:
                problems.append(key+": kernel slot is not fully file backed")
            else:slots[key]=va
    from .xbe import Xbe
    from .runtime_structure import inspect as inspect_structure
    structure=inspect_structure(xbe) if isinstance(xbe,Xbe) else None
    return {"schema":"xbetune-runtime-io-preflight-v1","descriptor":d,"structure":structure,
            "descriptor_sha256":blob_sha256(d),"descriptor_bytes":len(blob),
            "kernel_slots":slots,"missing_or_ambiguous":problems,
            "existing_imports_eligible":not problems,"hook_verified":False,
            "injected":False,"runtime_verified":False}
