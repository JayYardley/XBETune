"""Bounded multi-site frame entry observer; never redirects rendering.

One shared nonblocking lock protects counters, not original GPU calls.
Reset/release/create entries invalidate pending binding evidence. These
are selected call-entry observations, not completed frames or ownership.
"""
import struct
from .runtime_graphics import Code,u32,_rel32,checked_session
from .patch import Recipe,PatchError
from .engine_experiments import direct_target,stack_abi,storage_check
from .engine_discovery import PlacementIndex
from .frame_lifecycle import inventory,NAMES as LIFECYCLE_NAMES
from .scale_paths import SCALE
NAMES={**LIFECYCLE_NAMES,SCALE:("scale",2)}

MAX_SITES=16
LOCK,FAULT,EVENTS,BINDS,PRESENTS,PAIRED,UNPAIRED,PENDING,INVALIDATED,EPOCHS=range(0,40,4)
HEADER=40
ROLES=("initialize","reset","release","bind","backbuffer","present")
FAULTS={1:"overlap",2:"saturation"}
def size(n):return HEADER+4*n

def has_scale(rows):return any(r[2]==SCALE for r in rows)

def state_size(rows):return size(len(rows))+(12 if has_scale(rows) else 0)

def roles_for(rows):return ROLES+(("scale",) if has_scale(rows) else ())

def sites(x,res):
    v=inventory(x,res)
    if v["truncated"]:raise PatchError("Frame lifecycle inventory truncated")
    rows=v["calls"]
    if not 2<=len(rows)<=MAX_SITES or not v["counts"]["bind"] or not v["counts"]["present"]:
        raise PatchError("Require bounded recognized bind and presentation call sites")
    out=[]
    for r in sorted(rows,key=lambda r:r["call_va"]):
        call,target=r["call_va"],r["target_va"]
        if r["interior_reference"] or direct_target(x,res,call)[1]!=target:
            raise PatchError("Ambiguous lifecycle call")
        stack_abi(res,target,4*NAMES[r["api"]][1])
        out.append([call,target,r["api"]])
    from .scale_contract import sites as scale_sites
    try:extra=[[call,target,SCALE] for _,call,target in scale_sites(x,res)]
    except PatchError:extra=[] # optional observations never imply complete coverage
    if len(out)+len(extra)<=MAX_SITES and not {r[0] for r in extra}&{r[0] for r in out}:out+=extra
    return sorted(out)

def blob(cave,target,state,index,role,scale_offset=None):
    if state%4 or not 0<=index<MAX_SITES or role not in (*ROLES,"scale") or (role=="scale" and scale_offset is None):raise PatchError("Invalid lifecycle hook")
    c=Code(cave)
    def a(off):return u32(state+off)
    def cmp(off,v):c.emit(b"\x81\x3d"+a(off)+u32(v))
    def put(off,v):c.emit(b"\xc7\x05"+a(off)+u32(v))
    def inc(off):c.emit(b"\xff\x05"+a(off))
    def je(k):c.jump(b"\x0f\x84",k)
    def jump(k):c.jump(b"\xe9",k)
    def fault(n):c.emit(b"\xf0\x83\x0d"+a(FAULT)+bytes([n]))
    c.emit(b"\x9c\x60\xb8\x01\x00\x00\x00\x87\x05"+a(LOCK)+b"\x85\xc0")
    c.jump(b"\x0f\x85","contention")
    cmp(FAULT,0);c.jump(b"\x0f\x85","unlock")
    cmp(EVENTS,0xffffffff);je("saturated")
    inc(EVENTS);inc(HEADER+4*index)
    if role=="bind":
        inc(BINDS);put(PENDING,1)
    elif role=="present":
        inc(PRESENTS);cmp(PENDING,0);je("unpaired")
        inc(PAIRED);put(PENDING,0);jump("unlock")
        c.label("unpaired");inc(UNPAIRED)
    elif role=="scale":
        # pushfd+pushad = 36 bytes; return address precedes two original
        # DWORD float arguments. No pointer dereference or GPU state changes.
        c.emit(b"\x8b\x44\x24\x28\xa3"+a(scale_offset+4))
        c.emit(b"\x8b\x44\x24\x2c\xa3"+a(scale_offset+8));put(scale_offset,1)
    elif role in ("initialize","reset","release"):
        if scale_offset is not None:put(scale_offset,0);put(scale_offset+4,0);put(scale_offset+8,0)
        inc(EPOCHS);cmp(PENDING,0);je("unlock")
        inc(INVALIDATED);put(PENDING,0)
    jump("unlock")
    c.label("saturated");fault(2)
    c.label("unlock");put(LOCK,0);jump("done")
    c.label("contention");fault(1)
    c.label("done");c.emit(b"\x61\x9d")
    c.emit(b"\xe9"+_rel32(cave+len(c.data),target))
    return c.finish()

def payloads(cave,state,rows):
    if not isinstance(rows,list) or not 2<=len(rows)<=MAX_SITES:raise PatchError("Invalid lifecycle rows")
    if any(not isinstance(r,list) or len(r)!=3 or any(type(v)!=int or not 0x10000<=v<0x80000000 for v in r[:2]) or r[2] not in NAMES for r in rows):
        raise PatchError("Invalid lifecycle identity")
    calls=[r[0] for r in rows]
    if calls!=sorted(set(calls)):raise PatchError("Unordered or duplicate lifecycle sites")
    roles=[NAMES[r[2]][0] for r in rows]
    if "bind" not in roles or "present" not in roles:raise PatchError("Incomplete lifecycle roles")
    code=bytearray();hooks=[]
    for i,(call,target,name) in enumerate(rows):
        va=cave+len(code)
        code.extend(blob(va,target,state,i,NAMES[name][0],size(len(rows)) if has_scale(rows) else None))
        hooks.append((call,b"\xe8"+_rel32(call,va)))
    return bytes(code),hooks

def spans(x,cave,state,rows,code):
    if state%4:raise PatchError("Lifecycle storage alignment")
    all_spans=[(cave,len(code),True),(state,state_size(rows),False)]+[(r[0],5,True) for r in rows]
    for i,(va,n,executable) in enumerate(all_spans):
        sec=x.section_of_va(va)
        if (not sec or not sec.flags&2 or sec.executable!=executable or (not executable and not sec.writable)
            or va+n>sec.vaddr+min(sec.vsize,sec.raw_size)
            or any(va<b+m and b<va+n for b,m,_ in all_spans[:i])):
            raise PatchError("Invalid lifecycle probe spans")
    for _,target,_ in rows:
        sec=x.section_of_va(target)
        if not sec or not sec.executable or not sec.flags&2 or target+1>sec.vaddr+min(sec.vsize,sec.raw_size) or any(a<=target<a+n for a,n,_ in all_spans):
            raise PatchError("Lifecycle callee overlaps probe")

def recipes(x,res,cave,state,rows,*,reviewed=False):
    if reviewed is not True or rows!=sites(x,res):raise PatchError("Require reviewed exact lifecycle sites")
    code,hooks=payloads(cave,state,rows);spans(x,cave,state,rows,code)
    pad=storage_check(x,res,cave,len(code),exec=True)
    old=storage_check(x,res,state,state_size(rows),write=True)
    if old!=bytes(len(old)):raise PatchError("Lifecycle state must start zero")
    parts=[("code",cave,pad,code)]+[(str(i),va,x.read_va(va,5),h) for i,(va,h) in enumerate(hooks)]
    key="frame-lifecycle"
    return [Recipe(key+"-"+name,"Selected frame entry observer "+name,va,old,new,category=key,group=key,
                   depends_on=[key+"-"+other for other,*_ in parts if other!=name]) for name,va,old,new in parts]

def validate(x,d):
    rows=d["lifecycle_sites"];cave,state=d["cave"],d["storage"]
    code,hooks=payloads(cave,state,rows);spans(x,cave,state,rows,code)
    if d["call"]!=hooks[0][0] or x.read_va(cave,len(code))!=code or x.read_va(state,state_size(rows))!=bytes(state_size(rows)) or any(x.read_va(va,5)!=h for va,h in hooks):
        raise PatchError("Lifecycle hook or zero state differs")
    return hooks[0][1],code,hooks

def summarize(raw,rows):
    if len(raw)!=state_size(rows):raise PatchError("Incomplete lifecycle sample")
    lock,fault,events,bind,present,paired,unpaired,pending,invalidated,epochs=struct.unpack_from("<10I",raw)
    counts=list(struct.unpack_from("<"+"I"*len(rows),raw,HEADER))
    sums={k:sum(n for n,r in zip(counts,rows) if NAMES[r[2]][0]==k) for k in roles_for(rows)}
    if (lock or fault&~3 or pending not in (0,1) or sum(counts)!=events
        or bind!=sums["bind"] or present!=sums["present"] or present!=paired+unpaired
        or paired+invalidated+pending>bind or invalidated>epochs
        or epochs!=sum(sums[k] for k in ("initialize","reset","release"))):
        raise PatchError("Busy or inconsistent frame lifecycle observation")
    extra={}
    if has_scale(rows):
        valid,x,y=struct.unpack_from("<3I",raw,size(len(rows)))
        if valid not in (0,1) or (not valid and (x or y)) or (valid and not sums["scale"]):raise PatchError("Invalid scale observation")
        pair=list(struct.unpack("<2f",struct.pack("<2I",x,y))) if valid and not fault else None
        if pair is not None and not all(.125<=v<=4 for v in pair):pair=None
        extra={"scale_request_since_boundary":bool(valid and not fault),"last_requested_scale":pair,"effective_raster_verified":False}
    return {**extra,"mode":"frame_lifecycle","selected_entry_counts":sums,"selected_sites":len(rows),
            "observed_sites":sum(n>0 for n in counts),"entries":events,"fault_flags":fault,
            "bind_then_present_entries":paired if not fault else None,
            "present_without_selected_bind_entries":unpaired if not fault else None,
            "pending_bind_invalidations":invalidated if not fault else None,
            "lifecycle_boundary_entries":epochs,"coverage_complete":False,
            "completed_frames_verified":False,"persistent_redirection_authorized":False}

def clean(v):
    """Validate bounded counters without claiming completed frames."""
    if not isinstance(v,dict) or v.get("mode")!="frame_lifecycle":return None
    def uint(n):return type(n)==int and 0<=n<=0xffffffff
    c=v.get("selected_entry_counts")
    if not isinstance(c,dict) or set(c) not in (set(ROLES),set((*ROLES,"scale"))) or not all(uint(n) for n in c.values()):return None
    keys=("selected_sites","observed_sites","entries","fault_flags","lifecycle_boundary_entries")
    if any(not uint(v.get(k)) for k in keys):return None
    selected,observed,entries,fault,epochs=(v[k] for k in keys)
    if not 2<=selected<=MAX_SITES or observed>min(selected,entries) or (entries==0)!=(observed==0) or fault&~3:return None
    if sum(c.values())!=entries or epochs!=sum(c[k] for k in ("initialize","reset","release")):return None
    derived=("bind_then_present_entries","present_without_selected_bind_entries","pending_bind_invalidations")
    paired,unpaired,invalidated=(v.get(k) for k in derived)
    if fault:
        if any(n is not None for n in (paired,unpaired,invalidated)):return None
    elif not all(uint(n) for n in (paired,unpaired,invalidated)) or paired+unpaired!=c["present"] or paired+invalidated>c["bind"] or invalidated>epochs:return None
    flags=("coverage_complete","completed_frames_verified","persistent_redirection_authorized")
    if any(v.get(k) is not False for k in flags):return None
    extra={}
    scale_keys=("scale_request_since_boundary","last_requested_scale","effective_raster_verified")
    if "scale" in c:
        request=v.get(scale_keys[0]);pair=v.get(scale_keys[1])
        if type(request)!=bool or v.get(scale_keys[2]) is not False or (request and (not c["scale"] or fault)):return None
        if pair is not None and (not request or not isinstance(pair,list) or len(pair)!=2 or any(type(n) not in (int,float) or not .125<=n<=4 for n in pair)):return None
        extra={scale_keys[0]:request,scale_keys[1]:pair,scale_keys[2]:False}
    elif any(k in v for k in scale_keys):return None
    return {**extra,"mode":"frame_lifecycle","selected_entry_counts":dict(c),**{k:v[k] for k in (*keys,*derived,*flags)}}

def capture(read,state,rows):
    raw=read(state,state_size(rows))
    if raw!=read(state,len(raw)):raise PatchError("Lifecycle state changed during capture")
    return summarize(raw,rows)

def prepare(path,out,*,reviewed=False,helper=None,stopped=lambda:False):
    if reviewed is not True:raise PatchError("Explicit isolated lifecycle observation review required")
    import json,shutil
    from pathlib import Path
    from .xbe import Xbe
    from .analysis import Analyzer
    from . import patch_config as C,xploder_adapter as X
    from .stage_probe import descriptor
    src=Path(path);out=Path(out)
    if src.is_symlink() or not src.is_file() or src.stat().st_size>256*1024*1024 or out.exists() or src.parent.resolve() in out.resolve().parents:
        raise PatchError("Choose a new folder outside the original game")
    original=Xbe.load(str(src));x=original;r=Analyzer(x,learn=False,cancel=stopped).run()
    rows=sites(x,r);n=len(payloads(rows[0][0],rows[0][0],rows)[0]);idx=PlacementIndex(r)
    recs=None;workspace=None;journal=None
    for cave in idx.find(n,executable=True,limit=12):
        for state in idx.find(state_size(rows),writable=True,exclude=[(cave,cave+n)],limit=12):
            try:recs=recipes(x,r,cave,state,rows,reviewed=True)
            except (PatchError,ValueError):continue
            break
        if recs:break
    if not recs:
        if not helper:raise PatchError("No safe lifecycle storage; configure shared allocator")
        raw,workspace,journal=X.shared_workspace(src,[("frame-code","code",n),("frame-state","data",state_size(rows))],helper,stopped=stopped)
        if X.restore(raw,journal)!=bytes(original.data):raise PatchError("Workspace rollback differs")
        x=Xbe(raw);r=Analyzer(x,learn=False,cancel=stopped).run()
        if sites(x,r)!=rows:raise PatchError("Expanded lifecycle identities differ")
        loc={v["name"]:v["va"] for v in workspace["layout"]["components"]}
        cave,state=loc["frame-code"],loc["frame-state"]
        recs=recipes(x,r,cave,state,rows,reviewed=True)
    trial=checked_session(x,recs)
    if stopped() or Xbe.load(str(src)).sha256()!=original.sha256():raise PatchError("Cancelled or original changed")
    out.mkdir()
    try:
        exe=out/src.name;exe.write_bytes(trial.xbe.data)
        d=descriptor(original,trial.xbe,exe.name,rows[0][0],cave,state,"frame_lifecycle",pair_info={"lifecycle_sites":rows})
        meta={"source_sha256":original.sha256(),"patched_sha256":trial.xbe.sha256(),"stage":"frame-lifecycle",
              "patch_ids":[r.id for r in recs],"target_resolution":[]}
        row={"path":exe.name,"source_sha256":meta["source_sha256"],"patched_sha256":meta["patched_sha256"],"status":"patched","configuration":C.binding(exe.name,meta)}
        config=C.write(out,[row],src.parent);C.verify(out,config,[row]);d["static_configuration"]=config
        (out/(exe.name+".xbetune-patch.json")).write_text(json.dumps(trial.journal(),indent=2),encoding="utf-8")
        if journal is not None:
            (out/(exe.name+".xbetune-workspace.json")).write_text(json.dumps(journal,indent=2),encoding="utf-8")
            d["shared_workspace"]=workspace;d["rollback_order"]=[".xbetune-patch.json",".xbetune-workspace.json"]
        (out/(exe.name+".xbetune-probe.json")).write_text(json.dumps(d,indent=2),encoding="utf-8")
        if Xbe.load(str(exe)).sha256()!=d["patched_sha256"]:raise PatchError("Candidate readback differs")
    except Exception:
        shutil.rmtree(out);raise
    return d
