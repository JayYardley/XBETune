"""Native CPU overlay backend and independently bounded guest self-test.

The renderer is real freestanding i386 code. The retail integration here
only exercises private scratch memory, never guesses a display pointer.
Surface contracts are discovered as leads, not automatically authorized.
"""
import json,struct,shutil,tempfile
from pathlib import Path
from .patch import PatchError,Recipe
from .runtime_graphics import Code,u32,_rel32,checked_session
from .runtime_inject import compile_payload
from .engine_experiments import direct_target,storage_check
from .analysis import Analyzer
from .overlay_hooks import presentation_group
from .diagnostic_workspace import allocate,rebase_analysis
from .workspace_reuse import reservation,verified_parent,describe
from . import diag_overlay_patcher as D
from .revision import DEVELOPMENT_REVISION

SCRATCH=4096
STATE_BYTES=16+SCRATCH
WRAPPER_BYTES=256
SCHEMA="xbetune-native-overlay-selftest-v1"

def readiness(res):
    from .graphics_contracts import inventory
    names=("D3DDevice_GetBackBuffer","D3DDevice_GetBackBuffer2","D3DSurface_GetDesc",
           "D3DSurface_LockRect","D3DSurface_UnlockRect","D3DResource_BlockUntilNotBusy",
           "D3DDevice_BlockUntilIdle","D3DResource_Release","D3DDevice_SetRenderTarget")
    rows={name:[] for name in names}
    for va,s in getattr(res,"symbols",{}).items():
        name=getattr(s,"base",None)
        if name in rows:rows[name].append({"va":va,"ltcg":bool(getattr(s,"ltcg",False)),"calling_convention":(getattr(s,"sig",None) or {}).get("conv")})
    return {"api_leads":rows,"graphics_contracts":inventory(res),
            "surface_binding_verified":False,"synchronization_verified":False,
            "blocker":"A synchronized CPU-writable linear presentation surface is not yet verified. No retail framebuffer writes are authorized."}

def payload(cave,state,target):
    body,entry=compile_payload(cave+WRAPPER_BYTES,entry_name="xbt_native_overlay_selftest")
    c=Code(cave)
    # Preserve original flags and registers; only the first acquired call
    # runs the test. Counter increment does not change original arguments.
    c.emit(b"\x9c\x60\xfc\xf0\xff\x05"+u32(state))
    c.emit(b"\x31\xc0\xba\x01\x00\x00\x00\xf0\x0f\xb1\x15"+u32(state+4))
    c.jump(b"\x0f\x85","done")
    # cdecl selftest(scratch,capacity,result) -> EAX, caller cleans stack.
    c.emit(b"\x68"+u32(state+12)+b"\x68"+u32(SCRATCH)+b"\x68"+u32(state+16))
    c.emit(b"\xe8"+_rel32(cave+len(c.data),entry)+b"\x83\xc4\x0c\xa3"+u32(state+8))
    c.emit(b"\xc7\x05"+u32(state+4)+u32(2))
    c.label("done");c.emit(b"\x61\x9d\xe9"+_rel32(cave+len(c.data)+2,target))
    wrapper=c.finish()
    if len(wrapper)>WRAPPER_BYTES:raise PatchError("Native self-test wrapper exceeds reservation")
    return wrapper+bytes(WRAPPER_BYTES-len(wrapper))+body

def prepare(path,root,*,helper=None,progress=lambda t:None,stopped=lambda:False):
    path=Path(path);root=Path(root)
    if not root.is_dir():raise PatchError("Choose an existing output folder")
    selected=D.read_xbe(path);original=selected
    existing=verified_parent(path,selected)
    if existing:original,journal=existing
    if D.metadata(path,selected):raise PatchError("Select an uninstrumented XBE")
    progress("Analyzing native overlay presentation and surface contracts…")
    res=Analyzer(original,learn=False,cancel=stopped,progress=lambda s,f:progress(s)).run()
    if stopped():raise PatchError("Cancelled")
    report={"schema":SCHEMA,"revision":DEVELOPMENT_REVISION,"title":original.cert.title_name if original.cert else "Unknown title",
            "source_sha256":original.sha256(),"status":"surface_binding_unverified","native_renderer":"self_contained_i386",
            "surface":readiness(res),"notes":["The native self-test draws exclusively into private Xploder scratch memory, not the game's framebuffer. The game should look unchanged.",
            "A separate homebrew fixture tests visible rendering with an owned framebuffer. No HD, FOV or frame-limit changes."]}
    try:group=presentation_group(original,res,multiple=True)
    except PatchError as exc:
        report["hook_blocker"]=str(exc);group=()
    folder=Path(tempfile.mkdtemp(prefix="xbetune-native-overlay-",dir=root))
    try:
        controls=[]
        if group:
            _,_,target=group[0]
            size=len(payload(0x40000,0x50000,target))
            if existing:
                parent=selected
                r=rebase_analysis(res,original,parent)
                pair=reservation(parent)
                if size>pair[0].raw_size or STATE_BYTES>pair[1].raw_size:raise PatchError("Existing workspace too small for native renderer")
                cave,state=pair[0].vaddr,pair[1].vaddr
            else:
                parent,e,journal=allocate(path,original,[("native-renderer","code",size),("native-state","data",STATE_BYTES)],helper,stopped=stopped)
                r=rebase_analysis(res,original,parent)
                loc={v["name"]:v["va"] for v in e["layout"]["components"]}
                cave,state=loc["native-renderer"],loc["native-state"]
            report["workspace"]=describe(parent,reservation(parent))
            storage=folder/"storage-only.xbe";storage.write_bytes(parent.data)
            (folder/"storage-only.xbe.xbetune-patch.json").write_text(json.dumps(journal,indent=2),encoding="utf-8")
            controls.append({"file":storage.name,"sha256":parent.sha256(),"kind":"storage_only"})
            for i,(call,expected,target) in enumerate(group,1):
                if stopped():raise PatchError("Cancelled")
                old,actual=direct_target(parent,r,call)
                if old!=expected or actual!=target:raise PatchError("Presentation call changed")
                code=payload(cave,state,target)
                if len(code)!=size:raise PatchError("Native payload size changed")
                recs=[Recipe("native-selftest-code","Native raster self-test",cave,storage_check(parent,r,cave,len(code),exec=True),code,category="diagnostics"),
                      Recipe("native-selftest-hook","Redirect one reviewed presentation call",call,old,b"\xe8"+_rel32(call,cave),category="diagnostics")]
                storage_check(parent,r,state,STATE_BYTES,write=True)
                trial=checked_session(parent,recs)
                out=folder/f"native-selftest-{i:02d}.xbe";out.write_bytes(trial.xbe.data)
                meta={"schema":SCHEMA,"source_sha256":parent.sha256(),"patched_sha256":trial.xbe.sha256(),"file":out.name,"call_va":call,"code_va":cave,"state_va":state,
                      "state_bytes":STATE_BYTES,"code_bytes":len(code),"kind":"private_scratch_selftest","expected_changed_pixels":144,"visible_overlay":False}
                (folder/(out.name+".xbetune-native.json")).write_text(json.dumps(meta,indent=2),encoding="utf-8")
                (folder/(out.name+".xbetune-patch.json")).write_text(json.dumps(trial.journal(),indent=2),encoding="utf-8")
                controls.append(meta)
        report["controls"]=controls
        if controls:report["status"]="native_selftest_prepared"
        if stopped() or D.read_xbe(path).sha256()!=selected.sha256():raise PatchError("Cancelled or source changed")
        (folder/"native-overlay-report.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
        return {**report,"folder":str(folder)}
    except Exception:
        shutil.rmtree(folder,ignore_errors=True);raise

def decode(raw):
    if len(raw)!=16:raise PatchError("Incomplete native self-test counters")
    entries,status,success,pixels=struct.unpack("<4I",raw)
    return {"hook_entries":entries,"selftest_status":{0:"not_started",1:"running",2:"completed"}.get(status,"invalid"),
            "selftest_passed":status==2 and success==1 and pixels==144,"changed_pixels":pixels,
            "visible_pixels_verified":False}
