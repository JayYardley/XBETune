"""Default overlay-only workflow, shared by GUI and CLI.

Create uses the allocator-first guided path, not the legacy padding scan.
A failure to construct a drawing candidate can produce explicitly non-drawing
native diagnostics instead. An inspection never claims expansion succeeded.
"""
from pathlib import Path
from .patch import PatchError
from . import diag_overlay_patcher as D,standalone_qualification as Q

def inspect(path,mode,*,helper=None,heartbeat=False,progress=lambda _:None,stopped=lambda:False):
    if mode=="none":return D.prepare(path,mode,progress,stopped)[2]
    from . import compact_overlay as C,xploder_adapter as X
    from .workspace_reuse import verified_parent,reservation
    from .analysis import Analyzer
    selected=D.read_xbe(path);x=selected
    info=D.header_review(x,mode)
    info["storage_backend"]="allocator_first"
    info["overlay_installed"]=False
    info["visible_pixels_verified"]=False
    info["notes"].append("Create overlay automatically reserves or reuses workspace and prepares independent hardware tests.")
    try:
        if D.metadata(path,selected):raise PatchError("Select the uninstrumented executable")
        existing=verified_parent(path,selected)
        if existing:x=existing[0]
        blockers=[v for v in info["blockers"] if not v.startswith("No existing writable non-executable section;")]
        if blockers:raise PatchError("; ".join(blockers))
        info["blockers"]=[]
        if stopped():raise PatchError("Cancelled")
        if existing:
            pair=reservation(selected)
            info["workspace_bytes"]=pair[0].raw_size+pair[1].raw_size
            info["workspace_action"]="reuse"
        else:
            X.configured_helper(helper)
            info["allocator_preflight"]=X.preflight(x)
            info["workspace_bytes"]=32768
            info["workspace_action"]="allocate"
        progress("Checking graphics contract and planned workspace capacity…")
        res=Analyzer(x,learn=False,cancel=stopped,progress=lambda s,f:progress(s)).run()
        w,h=D.dimensions(x,res)
        _,n,d,_=C.placement_spec(x,res,origin_x=C.COMPACT_GEOMETRY[0],origin_y=C.COMPACT_GEOMETRY[1],scale=C.COMPACT_GEOMETRY[2],mode="advanced",heartbeat=heartbeat,observability=True,live_default=C.MODES.index(mode),draw_after=Q.DELAY)
        plan=X.shared_plan([("overlay-code","code",n),("overlay-state","data",d)])
        if existing and (n>pair[0].raw_size or d>pair[1].raw_size):raise PatchError("Existing workspace capacity insufficient")
        if stopped():raise PatchError("Cancelled")
        info.update(status="qualification_required",target_resolution=[w,h],code_bytes=n,state_bytes=d,planned_code_capacity=plan["code_bytes"],planned_data_capacity=plan["data_bytes"])
        info["notes"].append("No existing code caves required. Actual allocation, injection and hardware tests have not yet run.")
    except PatchError as exc:
        if stopped():raise
        info.update(status="qualification_available",blockers=[str(exc)])
        info["notes"].append("Create overlay attempts the expanded drawing candidate, then independent native diagnostics if needed. A failed graphics contract is not a storage failure.")
    return info

def create(path,root,mode,*,helper=None,heartbeat=False,progress=lambda _:None,stopped=lambda:False):
    if mode not in ("basic","advanced"):raise PatchError("Choose Basic or Advanced")
    if not Path(root).is_dir():raise PatchError("Choose an existing test output folder")
    source=D.read_xbe(path).sha256()
    progress("Preparing overlay using the shared Xploder workspace…")
    try:
        result=Q.prepare(path,root,mode,helper=helper,heartbeat=heartbeat,progress=progress,stopped=stopped)
    except PatchError as exc:
        if stopped() or D.read_xbe(path).sha256()!=source:raise
        detail=str(exc)
        # A second attempt at the same failed allocator is not a meaningful
        # fallback. Return its real error, not another padding error.
        if any(v in detail.lower() for v in ("xploder","allocator","workspace","reservation","section extent","header capacity","source changed","cancelled")):raise PatchError("Workspace preparation failed: "+detail) from exc
        progress("Drawing path unavailable; preparing independent native diagnostics…")
        from . import native_overlay as N
        result=N.prepare(path,root,unified=True,helper=helper,progress=progress,stopped=stopped)
        result["drawing_path_blocker"]=detail
        result["requested_mode"]=mode
        result["overlay_installed"]=False
        from .auto_pipeline import atomic
        atomic(Path(result["folder"])/"native-overlay-report.json",{k:v for k,v in result.items() if k!="folder"})
    return result
