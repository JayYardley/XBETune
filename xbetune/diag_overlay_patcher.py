"""Independent overlay preparation for stock or already modified XBEs.
No original-game identity, session, network, execution or forced injection.
"""
import argparse,json,hashlib,base64,zlib
from pathlib import Path
from .xbe import Xbe
from .patch import PatchError
from . import compact_overlay as C
from .analysis import Analyzer
from .runtime_graphics import checked_session
from .research_patch import _checked_immediate

SCHEMA="xbetune-standalone-overlay-v1"
def read_xbe(path):
    p=Path(path)
    if not p.is_file() or p.stat().st_size>256*1024*1024:raise PatchError("Choose an existing XBE up to 256 MiB")
    return Xbe.load(str(p))

def header_review(x,mode):
    if mode not in C.MODES:raise PatchError("Unknown overlay mode")
    required={str(o):sum(v==o for v in x.kernel_imports.values()) for o in (125,126,127,181)}
    code=[s for s in x.sections if s.flags&2 and s.executable and s.raw_size]
    data=[s for s in x.sections if s.flags&2 and s.writable and not s.executable and s.raw_size]
    ltcg=any("LTCG" in l.name.upper() for l in x.libs)
    blockers=[];notes=[]
    if mode!="none":
        if x.build_type not in ("retail","debug"):blockers.append("Unsupported build identity")
        clock,frequency,stats=C.imports(x)
        if clock is None:notes.append("No unique preloaded clock import; FPS and frame time unavailable, debugger indicator remains disconnected")
        if stats is None:notes.append("No unique preloaded memory statistics import; RAM readings unavailable")
        if not code:blockers.append("No preloaded file-backed executable section")
        if not data:
            blockers.append("No existing writable non-executable section; use guided testing to prepare the 32 KiB expanded-storage overlay")
        if ltcg:notes.append("LTCG library detected; reviewed exact-revision adapter or verified named presentation and Clear ABI required")
        from .symbols import available
        if not available():notes.append("Optional xbsym helper not found; recognition may be limited")
    return {"schema":SCHEMA,"title":x.cert.title_name if x.cert else "Unknown title","source_sha256":x.sha256(),
            "file_bytes":len(x.data),"build_type":x.build_type,"mode":mode,"ltcg_library":ltcg,"required_import_counts":required,
            "preloaded_code_sections":len(code),"preloaded_writable_nonexec_sections":len(data),"blockers":blockers,"notes":notes,
            "status":"blocked" if blockers else "header_eligible"}

def dimensions(x,res):
    sizes=set()
    for f in res.findings:
        if f.category!="resolution_setup" or not f.data.get("linked"):continue
        rows=[s for s in f.data.get("sites",()) if s.get("role") in ("width","height") and _checked_immediate(x,s)]
        if len(rows)!=2 or {s["role"] for s in rows}!={"width","height"}:continue
        v={s["role"]:s["imm"] for s in rows};sizes.add((v["width"],v["height"]))
    if not sizes:
        from .ltcg_display import SHA,exact_experiment,TARGET
        # Only the unchanged reviewed source can be recognized standalone
        # without its original parent. This is static request evidence.
        if x.sha256()==SHA and exact_experiment(x,TARGET) is not None:return (640,480)
    if len(sizes)!=1:raise PatchError("No unique linked backbuffer size; cannot safely position overlay")
    w,h=next(iter(sizes))
    if not 320<=w<=1920 or not 240<=h<=1080:raise PatchError("Unsupported backbuffer size")
    return w,h

def metadata(path,x):
    p=Path(str(path)+".xbetune-overlay-tool.json")
    if not p.exists():return None
    if p.stat().st_size>65536:raise PatchError("Oversized overlay metadata")
    v=json.loads(p.read_text(encoding="utf-8"))
    if v.get("schema")!=SCHEMA or v.get("patched_sha256")!=x.sha256():raise PatchError("Overlay metadata does not match executable")
    return v

def prepare(path,mode,progress=lambda s:None,stopped=lambda:False,*,heartbeat=False):
    x=read_xbe(path);info=header_review(x,mode)
    if heartbeat and mode=="none":raise PatchError("Heartbeat requires Basic or Advanced overlay")
    if mode=="none":
        info.update(status="clean_copy",code_bytes=0,state_bytes=0,clear_calls_per_present=0)
        return x,None,info
    previous=metadata(path,x)
    if previous and previous.get("mode") in ("basic","advanced"):info["blockers"].append("Already has a standalone overlay; restore the prior revision first")
    if info["blockers"]:
        info["status"]="blocked";return x,None,info
    if stopped():raise PatchError("Cancelled")
    progress("Scanning selected executable…")
    res=Analyzer(x,learn=False,cancel=stopped,progress=lambda s,f:progress(s)).run()
    if stopped():raise PatchError("Cancelled")
    try:
        from .workspace_reuse import verified_parent
        previous_workspace=verified_parent(path,x)
        if previous_workspace:
            original,_=previous_workspace
            original_res=Analyzer(original,learn=False,cancel=stopped,progress=lambda s,f:progress(s)).run()
            w,h=dimensions(original,original_res)
            info["notes"].append("Verified existing allocator reservation; original resolution recovered from exact pre-expansion identity. Test the storage-only parent first.")
        else:w,h=dimensions(x,res)
        from .ltcg_display import SHA
        if (previous_workspace[0] if previous_workspace else x).sha256()==SHA:info["notes"].append("Reviewed original LTCG device request; active render-target dimensions remain unmeasured.")
        ox,oy,scale=C.COMPACT_GEOMETRY
        placement,recs,budget=C.suggest(x,res,origin_x=ox,origin_y=oy,scale=scale,width=w,height=h,mode=mode,heartbeat=heartbeat,observability=True)
        call,cave,state,clear=placement
        info["overlay_review"]={"call":call,"cave":cave,"state":state,"clear":clear,
            "width":w,"height":h,"mode":mode,"scale":scale,"origin_x":ox,"origin_y":oy}
        info.update(overlay_observability=True,overlay_heartbeat=heartbeat)
        if heartbeat:info["heartbeat_review"]=info["overlay_review"]
        session=checked_session(x,recs)
        from .overlay_status import verify_payload
        verify_payload(session.xbe,recs,info["overlay_review"],heartbeat=heartbeat,observability=True)
        from .overlay_status import placement_evidence
        info.update(status="ready_for_review",target_resolution=[w,h],**budget,placement_evidence=placement_evidence(session.xbe,recs,info["overlay_review"]))
        return x,session,info
    except PatchError as e:
        info["blockers"].append(str(e));info["status"]="blocked"
        if isinstance(e,C.PaddingUnavailable):
            info["workspace_required"]=True
            info["notes"].append("Use Prepare guided overlay-only tests to create an exact storage control and no-drawing presentation controls before exporting the active overlay.")
        return x,None,info

def export(path,out,x,session,info,*,reviewed=False):
    out=Path(out);path=Path(path)
    if out.suffix.lower()!=".xbe" or out.resolve()==path.resolve():raise PatchError("Choose a new .xbe path")
    if read_xbe(path).sha256()!=x.sha256() or info["source_sha256"]!=x.sha256():raise PatchError("Input changed since inspection")
    if info["mode"]=="none":
        if info["status"]!="clean_copy" or session is not None:raise PatchError("Invalid copy state")
        raw=bytes(x.data);j=None
    else:
        if reviewed is not True or info["status"]!="ready_for_review" or session is None or session.original!=bytes(x.data):raise PatchError("Overlay not eligible or reviewed")
        raw=bytes(session.xbe.data);j=session.journal()
        if raw==bytes(x.data):raise PatchError("No overlay generated")
    jp=Path(str(out)+".xbetune-patch.json");mp=Path(str(out)+".xbetune-overlay-tool.json")
    if any(p.exists() or p.is_symlink() for p in (out,jp,mp)):raise PatchError("Output or sidecar exists")
    meta={**info,"patched_sha256":hashlib.sha256(raw).hexdigest(),"quality":"UNVERIFIED" if j else "UNCHANGED"}
    if "heartbeat_review" in info:meta["heartbeat_reviewed"]=reviewed is True
    created=[]
    try:
        with out.open("xb") as f:created.append(out);f.write(raw)
        if j:
            with jp.open("x",encoding="utf-8") as f:created.append(jp);json.dump(j,f,indent=2)
        with mp.open("x",encoding="utf-8") as f:created.append(mp);json.dump(meta,f,indent=2)
        if read_xbe(out).sha256()!=meta["patched_sha256"]:raise PatchError("Output readback differs")
    except Exception:
        for p in reversed(created):p.unlink()
        raise
    return meta

def bounded(v):
    if not isinstance(v,str) or len(v)>65536:raise PatchError("Invalid journal bytes")
    if not v.startswith("z:"):
        raw=bytes.fromhex(v)
        if len(raw)>16384:raise PatchError("Oversized journal entry")
        return raw
    d=zlib.decompressobj();raw=d.decompress(base64.b64decode(v[2:],validate=True),16385)
    if len(raw)>16384 or d.unconsumed_tail or not d.eof or d.unused_data:raise PatchError("Oversized journal expansion")
    return raw

def restore(path,out):
    p=Path(path);out=Path(out);x=read_xbe(p);meta=metadata(p,x)
    if out.suffix.lower()!=".xbe" or out.resolve()==p.resolve():raise PatchError("Choose a new restored XBE path")
    jp=Path(str(p)+".xbetune-patch.json")
    if meta is None and jp.is_file() and jp.stat().st_size<=256*1024:
        external=json.loads(jp.read_text(encoding="utf-8"))
        if external.get("xbetune_journal")==4:
            from .xploder_adapter import restore as undo
            raw=undo(x.data,external)
            with out.open("xb") as f:f.write(raw)
            return str(out)
    if meta is None and jp.is_file() and jp.stat().st_size<=16384:
        structural=json.loads(jp.read_text(encoding="utf-8"))
        if structural.get("xbetune_journal")==3:
            from .overlay_sections import restore as undo,SectionError
            try:raw=undo(x.data,structural)
            except SectionError as e:raise PatchError(str(e)) from e
            with out.open("xb") as f:f.write(raw)
            return str(out)
    if not meta or meta.get("mode") not in ("basic","advanced"):raise PatchError("No matching standalone overlay metadata")
    if not jp.is_file() or jp.stat().st_size>512*1024:raise PatchError("Missing or oversized overlay journal")
    j=json.loads(jp.read_text(encoding="utf-8"))
    if j.get("xbetune_journal")!=1 or j.get("patched_sha256")!=x.sha256() or j.get("source_sha256")!=meta.get("source_sha256"):raise PatchError("Journal identity differs")
    rows=j.get("applied")
    if not isinstance(rows,list) or not 1<=len(rows)<=64:raise PatchError("Invalid overlay journal")
    data=bytearray(x.data)
    for a in reversed(rows):
        new,old=bounded(a["new"]),bounded(a["original"]);off=a["offset"]
        if type(off)!=int or not 0<=off<=len(data)-len(new) or len(old)!=len(new) or data[off:off+len(new)]!=new:raise PatchError("Journal no longer matches input")
        data[off:off+len(new)]=old
    if hashlib.sha256(data).hexdigest()!=meta["source_sha256"]:raise PatchError("Restored revision differs")
    if meta.get("expanded_clean_sha256"):
        from .expanded_overlay import JOURNAL_NAME
        from .xploder_adapter import restore as undo
        ws=p.parent/JOURNAL_NAME
        if ws.is_symlink() or not ws.is_file() or ws.stat().st_size>256*1024:raise PatchError("Missing exact workspace rollback journal")
        data=undo(data,json.loads(ws.read_text(encoding="utf-8")))
        if hashlib.sha256(data).hexdigest()!=meta["expanded_clean_sha256"]:raise PatchError("Original pre-expansion revision differs")
    with out.open("xb") as f:f.write(data)
    return str(out)

def storage_control(path,out,mode="basic",*,helper=None,stopped=lambda:False):
    from .xploder_adapter import export as expand
    x=read_xbe(path)
    if mode not in C.MODES:raise PatchError("Invalid overlay mode")
    info=expand(path,out,helper,stopped=stopped)
    return {**info,"status":"storage_control","title":x.cert.title_name if x.cert else "Unknown title","mode":mode,"state_bytes":info["data_bytes"],"blockers":[],"notes":["64 KiB shared workspace, no overlay injected. Cold boot and compare menus, FMV, gameplay and transitions. Keep the journal."],"source_sha256":x.sha256(),"patched_sha256":read_xbe(out).sha256()}

def batch_storage(paths,out_root,*,helper=None,progress=lambda text:None,stopped=lambda:False):
    """Local sequential expansion, one isolated folder per input, no upload."""
    import tempfile
    from .xploder_adapter import configured_helper,preflight
    helper=configured_helper(helper)
    paths=list(dict.fromkeys(str(Path(p).resolve()) for p in paths))
    if not 1<=len(paths)<=256:raise PatchError("Select 1 to 256 XBE files")
    root=Path(out_root)
    if not root.is_dir():raise PatchError("Choose an existing output directory")
    folder=Path(tempfile.mkdtemp(prefix="xbetune-storage-batch-",dir=root))
    rows=[]
    for i,p in enumerate(paths,1):
        if stopped():break
        p=Path(p);progress(f"Checking executable {i} of {len(paths)}: {p.name}")
        row={"file":p.name,"status":"blocked"}
        try:
            x=read_xbe(p)
            row.update(title=x.cert.title_name if x.cert else "Unknown title",source_sha256=x.sha256(),section_count=x.num_sections)
            row.update(preflight(x))
            dest=folder/f"{i:03d}";dest.mkdir()
            out=dest/"default.xbe"
            try:
                info=storage_control(p,out,helper=helper,stopped=stopped)
                row.update(status="structurally_verified",patched_sha256=info["patched_sha256"],mapped_bytes=info["mapped_bytes"],output=f"{i:03d}/default.xbe",hardware_validation="not_tested")
            except Exception:
                if not any(dest.iterdir()):dest.rmdir()
                raise
        except Exception as e:
            row["reason"]=str(e).replace(str(p),p.name).replace(str(root),"<output>")
        rows.append(row)
        # Report after each input, so completed work survives cancellation.
        report={"schema":"xbetune-storage-batch-v1","backend":"XboxImageXploder","workspace_bytes":65536,"requested":len(paths),"completed":len(rows),"results":rows}
        tmp=folder/"report.tmp";tmp.write_text(json.dumps(report,indent=2),encoding="utf-8");tmp.replace(folder/"report.json")
    return {"status":"storage_batch","folder":str(folder),"completed":len(rows),"requested":len(paths),"results":rows}

def cli(argv=None):
    p=argparse.ArgumentParser(description="Standalone XBE diagnostic overlay")
    p.add_argument("xbe");p.add_argument("--mode",choices=C.MODES,default="none");p.add_argument("--out");p.add_argument("--reviewed",action="store_true");p.add_argument("--restore",action="store_true");p.add_argument("--storage-control",action="store_true")
    p.add_argument("--xploder",help="Path to a trusted user-supplied XboxImageXploder.exe");p.add_argument("--section-kind",choices=("workspace","code","data"),default="workspace");p.add_argument("--section-bytes",type=int,default=32768)
    p.add_argument("--heartbeat",action="store_true",help="Opt-in reviewed red/green PC connection indicator")
    a=p.parse_args(argv)
    if a.heartbeat and (a.storage_control or a.restore or a.mode=="none"):p.error("--heartbeat requires a Basic or Advanced overlay")
    if a.xploder and a.storage_control:
        if not a.out or a.restore:p.error("--storage-control requires --out")
        from .xploder_adapter import export as external
        print(json.dumps(external(a.xbe,a.out,a.xploder,a.section_kind,a.section_bytes),indent=2));return 0
    if a.storage_control:
        if not a.out or a.restore:p.error("--storage-control requires --out and configured XboxImageXploder")
        print(json.dumps(storage_control(a.xbe,a.out,a.mode),indent=2));return 0
    if a.restore:
        if not a.out:p.error("--restore requires --out")
        print(restore(a.xbe,a.out));return 0
    if a.mode!="none":
        from . import overlay_workflow as F
        if a.out:
            if not a.reviewed:p.error("Overlay qualification requires --reviewed")
            root=Path(a.out)
            # Preserve existing command syntax: a requested .xbe name
            # selects its parent output folder, not an unqualified XBE.
            if root.suffix.lower()==".xbe":root=root.parent
            info=F.create(a.xbe,root,a.mode,helper=a.xploder,heartbeat=a.heartbeat)
        else:info=F.inspect(a.xbe,a.mode,helper=a.xploder,heartbeat=a.heartbeat)
    else:
        x,s,info=prepare(a.xbe,a.mode,heartbeat=a.heartbeat)
        if a.out:info=export(a.xbe,a.out,x,s,info,reviewed=a.reviewed)
    print(json.dumps(info,indent=2));return 2 if info["status"]=="blocked" else 0
if __name__=="__main__":raise SystemExit(cli())
