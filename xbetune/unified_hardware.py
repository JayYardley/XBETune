"""Verified physical Xbox overlay/INI and unified observation bundle.

All runtime addresses are rediscovered from the original and the exact
allocator parent. No arbitrary descriptor-controlled memory access.
"""
import hashlib,json
from pathlib import Path
from .xbe import Xbe
from .patch import PatchError
from .xbdm_reader import DebugError
from .runtime_readback import load
from . import xploder_adapter as X
from .analysis import Analyzer
from .diagnostic_workspace import rebase_analysis
from .unified_diagnostics import build,decode
from .overlay_hooks import presentation_group

def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def bundle(folder,s):
    ref=s.get("hardware_overlay_bundle") or {}
    name=ref.get("directory","")
    if not isinstance(name,str) or not name.startswith("diagnostic-overlay-") or Path(name).name!=name:raise PatchError("No saved hardware overlay bundle")
    root=Path(folder)/name
    if root.is_symlink() or not root.is_dir():raise PatchError("Hardware overlay bundle missing")
    m,_,_=load(root/"combined/runtime-probe.json")
    if m["source_sha256"]!=s["source_sha256"] or m["patched_sha256"]!=ref.get("patched_sha256"):raise PatchError("Hardware bundle identity differs")
    rel=m["configuration"]["path"];ini=m["configuration"]["ini_name"]
    from .replacement_deploy import relpath
    relpath(rel);relpath(ini)
    if "/" in rel or "/" in ini or not rel.lower().endswith(".xbe") or not ini.lower().endswith(".ini"):raise PatchError("Hardware transfer requires root XBE and INI")
    transfer=root/"copy-to-xbox"
    if transfer.is_symlink() or {p.name for p in transfer.iterdir()}!={rel,ini}:raise PatchError("Unexpected transfer files")
    for p in (transfer/rel,transfer/ini):
        if p.is_symlink() or not p.is_file():raise PatchError("Missing transfer artifact")
    if digest(transfer/rel)!=m["patched_sha256"] or digest(transfer/ini)!=m["ini_sha256"]:raise PatchError("Transfer artifact changed")
    return root,m,transfer,rel,ini

def capture(folder,s,monitor,*,stopped=lambda:False):
    root,m,transfer,rel,ini=bundle(folder,s)
    p=root/"composition.json"
    if p.is_symlink() or p.stat().st_size>256*1024:raise DebugError("Invalid composition")
    e=json.loads(p.read_text(encoding="utf-8"));u=e.get("unified")
    if not u:raise DebugError("Overlay-only fallback; report visible metrics manually")
    base_manifest,signatures,_=load(root/"overlay-control/runtime-probe.json")
    if base_manifest["source_sha256"]!=s["source_sha256"] or base_manifest["patched_sha256"]!=u["overlay_base_sha256"]:raise DebugError("Overlay control identity differs")
    for p in (root/"storage-only"/rel,root/"overlay-control"/rel):
        if p.is_symlink() or not p.is_file() or p.stat().st_size>32*1024*1024:raise DebugError("Invalid composition executable")
    storage=Xbe((root/"storage-only"/rel).read_bytes())
    original=Xbe(X.restore(bytes(storage.data),e["workspace_journal"]))
    if original.sha256()!=s["source_sha256"]:raise DebugError("Original identity differs")
    base=Xbe((root/"overlay-control"/rel).read_bytes())
    res=Analyzer(original,learn=False,cancel=stopped).run()
    present=[v[0] for v in presentation_group(original,res,multiple=True)]
    layout=m["shared_workspace"]["layout"]["components"]
    loc={v["name"]:v["va"] for v in layout}
    # The start and entry must be valid original-relative mapped locations;
    # reconstruct the exact final binary, not only a supplied hash.
    start=(loc["unified-code"],loc["unified-state"])
    entry=loc["overlay-code"]
    if list(start)!=u["start"] or present!=u["present_calls"]:raise DebugError("Unified layout differs")
    for call in present:
        import struct
        if base.read_va(call,5)!=b"\xe8"+struct.pack("<i",entry-call-5):raise DebugError("Overlay control hook differs")
    session,code,hooks,parts,_=build(storage,rebase_analysis(res,original,storage),start=start,protected=base,overlay_entry=entry,overlay_calls=present)
    if parts!=u["components"] or session.xbe.sha256()!=m["patched_sha256"]:raise DebugError("Unified hardware reconstruction differs")
    running=monitor.running_image()
    if monitor.hash_running_xbe(running,(transfer/rel).stat().st_size,stopped=stopped)!=m["patched_sha256"]:raise DebugError("Running diagnostic XBE differs")
    regions=monitor.readable_regions()
    def read(va,n):
        if stopped():raise DebugError("Cancelled")
        return b"".join(monitor.read_probe_bytes(va+i,min(64,n-i),regions) for i in range(0,n,64))
    def verify():
        if read(start[0],len(code))!=code or any(read(v,len(b))!=b for v,b in hooks) or any(read(v,len(b))!=b for v,b in signatures) or monitor.running_image()!=running:raise DebugError("Live combined probe differs")
    verify();result=decode(storage,parts,read)
    from .tagged_pool import discover,capture as capture_pools
    result["tagged_pool_observations"]=capture_pools(read,discover(original,res))
    verify()
    return {"schema":"xbetune-native-overlay-observation-v1","kind":"unified_observation","environment":"original_xbox","source_sha256":original.sha256(),"patched_sha256":m["patched_sha256"],"running_disk_identity_verified":True,"live_hook_and_payload_verified":True,"combined_hardware_overlay":True,"sample_window_complete":False,**result}
