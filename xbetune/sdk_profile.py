"""Read-only SDK and kernel capability evidence, independent of game identity.

SDK library revisions describe the linked code, not the running Xbox kernel.
No profile alone authorizes a call convention, import relocation or a patch.
"""
from collections import Counter
from .patch import PatchError

def kernel_slot(x,ordinal):
    slots=[a for a,o in x.kernel_imports.items() if o==ordinal]
    if len(slots)!=1:return None
    a=slots[0];s=x.section_of_va(a)
    if s is None or not s.flags&2 or x.read_va(a,4) is None:return None
    return a

def overlay_slots(x):
    """Optional, independently validated telemetry channels for drawing.
    Never synthesize a kernel pointer or infer runtime version from SDK.
    A missing clock disables FPS and heartbeat freshness, not rendering.
    """
    qpc,qpf,stats=(kernel_slot(x,o) for o in (126,127,181))
    if qpc is not None and qpf is not None:return [qpc,qpf,stats]
    return [kernel_slot(x,125),None,stats]

def timing_slots(x):
    qpc,qpf,stats=(kernel_slot(x,o) for o in (126,127,181))
    if stats is None:raise PatchError("Requires unique preloaded memory-statistics import")
    if qpc is not None and qpf is not None:return [qpc,qpf,stats]
    interrupt=kernel_slot(x,125)
    if interrupt is not None:return [interrupt,None,stats]
    raise PatchError("Requires performance-counter imports or a unique interrupt-time import")

def profile(x):
    libs=[]
    for l in getattr(x,"libs",()):
        name=l.name.upper()
        libs.append({"name":name,"major":getattr(l,"major",None),"minor":getattr(l,"minor",None),
                     "build":l.build,"qfe":getattr(l,"qfe",None),"debug":bool(getattr(l,"debug_build",False))})
    libs.sort(key=lambda l:(l["name"],l["build"],l["qfe"] or 0))
    d3d=[l for l in libs if l["name"].startswith("D3D")]
    api=[l for l in libs if l["name"].startswith("XAPI")]
    def linked(field,prefix):
        v=getattr(x,field,None)
        candidates=[l for l in libs if l["name"].startswith(prefix)]
        if v is not None:
            row={"name":v.name,"major":v.major,"minor":v.minor,"build":v.build,"qfe":v.qfe,"debug":v.debug_build}
            conflicting=any(l["build"]!=v.build or l["major"]!=v.major or l["minor"]!=v.minor for l in candidates)
            return {**row,"source":"header_pointer","conflict":conflicting}
        if len(candidates)==1:return {**candidates[0],"source":"library_table","conflict":False}
        return None
    kernel=linked("kernel_library","XBOXKRNL");xapi=linked("xapi_library","XAPI")
    counts=Counter(x.kernel_imports.values())
    unique=[o for o in sorted(counts) if counts[o]==1 and kernel_slot(x,o) is not None]
    mode="mixed" if any("LTCG" in l["name"] for l in d3d) and any("LTCG" not in l["name"] for l in d3d) else "ltcg" if any("LTCG" in l["name"] for l in d3d) else "conventional" if d3d else "unknown"
    timer="performance_counter" if 126 in unique and 127 in unique else "interrupt_time" if 125 in unique else "unavailable"
    return {"schema":"xbetune-sdk-profile-v1","libraries":libs,"graphics_builds":sorted({l["build"] for l in d3d}),
            "xapi_builds":sorted({l["build"] for l in api}|({xapi["build"]} if xapi else set())),"graphics_abi_family":mode,
            "linked_kernel_library":kernel,"linked_xapi_library":xapi,
            "unique_preloaded_imports":unique,"ambiguous_imports":sorted(o for o,c in counts.items() if c>1),
            "timing":timer,"memory_statistics":181 in unique,"runtime_kernel_build":None,
            "calling_convention_verified":False,
            "guest_kernel_resolver":{"address_validator_slot":kernel_slot(x,174),
                "version_data_slot":kernel_slot(x,324),"runtime_verified":False}}
def label(p):
    builds=", ".join(str(b) for b in p["graphics_builds"]) or "unknown"
    k=p.get("linked_kernel_library");linked=("Linked kernel "+str(k["build"])+(" (conflicting metadata)" if k["conflict"] else "")+"; ") if k else "Linked kernel unknown; "
    return linked+"Graphics SDK "+builds+" ("+p["graphics_abi_family"]+"); timing: "+p["timing"].replace("_"," ")+", memory statistics: "+("available" if p["memory_statistics"] else "unavailable")
