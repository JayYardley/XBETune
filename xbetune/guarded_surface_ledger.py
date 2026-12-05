"""Versioned selected-site ledger with device-boundary invalidation.

The existing creation/release ledger is preserved byte-for-byte. Additional
reviewed lifecycle CALL wrappers observe entry, keep an in-flight counter
across the original call and permanently invalidate totals on any transition
other than the first observed initialization before ledger activity. Never
release, clear, recreate, or dereference game resources at a boundary.
"""
import struct
from . import surface_ledger as L,surface_lifetime as S
from .runtime_graphics import Code,u32,_rel32,checked_session
from .patch import PatchError,Recipe
from .engine_experiments import direct_target,stack_abi,storage_check
from .frame_lifecycle import inventory,NAMES

BOUNDARY_COUNT=L.SIZE
SIZE=L.SIZE+4
MAX_BOUNDARIES=12
INVALIDATED=32

def boundary_blob(cave,target,state,api):
    if api not in NAMES or NAMES[api][0] not in ("initialize","reset","release") or state%4:
        raise PatchError("Unsupported ledger boundary")
    role,argc=NAMES[api]
    c=Code(cave)
    def a(off):return u32(state+off)
    def cmp(off,n):c.emit(b"\x81\x3d"+a(off)+u32(n))
    def fault(n):c.emit(b"\xf0\x83\x0d"+a(L.FAULT)+bytes([n]))
    def jump(op,label):c.jump(bytes.fromhex(op),label)
    # The atomic prior active count detects overlap without blocking.
    c.emit(b"\x9c\x50\xb8\x01\x00\x00\x00\xf0\x0f\xc1\x05"+a(L.ACTIVE)+b"\x85\xc0")
    jump("0f85","overlap")
    cmp(BOUNDARY_COUNT,0xffffffff);jump("0f84","saturated")
    c.emit(b"\xff\x05"+a(BOUNDARY_COUNT))
    if role=="initialize":
        cmp(BOUNDARY_COUNT,1);jump("0f85","invalidate")
        cmp(L.EVENTS,0);jump("0f84","invoke")
    jump("e9","invalidate")
    c.label("overlap");fault(1);jump("e9","invalidate")
    c.label("saturated");fault(16)
    c.label("invalidate");fault(INVALIDATED)
    c.label("invoke");c.emit(b"\x58\x9d")
    # Duplicate stdcall args, preserve original input registers and returned
    # registers/flags. No lock held across the original engine call.
    c.emit((b"\xff\x74\x24"+bytes([argc*4]))*argc)
    c.emit(b"\xe8"+_rel32(cave+len(c.data),target))
    c.emit(b"\x9c\xf0\xff\x0d"+a(L.ACTIVE)+b"\x9d")
    c.emit(b"\xc2"+struct.pack("<H",argc*4) if argc else b"\xc3")
    return c.finish()

def checked_rows(rows):
    if (not isinstance(rows,list) or not 1<=len(rows)<=MAX_BOUNDARIES
        or any(not isinstance(r,list) or len(r)!=3 or any(type(v)!=int or not 0x10000<=v<0x80000000 for v in r[:2])
               or r[2] not in NAMES or NAMES[r[2]][0] not in ("initialize","reset","release") for r in rows)
        or rows!=sorted(rows) or len({r[0] for r in rows})!=len(rows)
        or sum(NAMES[r[2]][0]=="initialize" for r in rows)!=1):
        raise PatchError("Require one recognized initialization and bounded ledger boundary sites")
    return rows

def boundaries(x,res):
    inv=inventory(x,res)
    if inv["truncated"]:raise PatchError("Lifecycle inventory truncated")
    rows=checked_rows(sorted([[r["call_va"],r["target_va"],r["api"]] for r in inv["calls"]
                             if r["role"] in ("initialize","reset","release")]))
    # Do not silently omit a named boundary whose decoded ABI is unresolved.
    expected={(a,t) for f in res.funcs.values() for a,t in f.calls
              if (s:=res.symbols.get(t)) and s.base in NAMES and NAMES[s.base][0] in ("initialize","reset","release")}
    if expected!={(a,t) for a,t,_ in rows}:raise PatchError("Incomplete recognized boundary ABI coverage")
    for a,t,name in rows:
        if direct_target(x,res,a)[1]!=t or any(a<i<a+5 for i in set(res.xrefs)|set(res.branch_destinations)):
            raise PatchError("Ambiguous ledger boundary call")
        stack_abi(res,t,4*NAMES[name][1])
    return rows

def payloads(cave,state,identity,rows):
    checked_rows(rows)
    call,release,target,free,slot=identity
    code=bytearray();hooks=[]
    for a,t,kind in [(call,target,1),(release,free,2)]:
        va=cave+len(code);code.extend(L.blob(va,t,state,kind,slot))
        hooks.append((a,b"\xe8"+_rel32(a,va)))
    for a,t,api in rows:
        va=cave+len(code);code.extend(boundary_blob(va,t,state,api))
        hooks.append((a,b"\xe8"+_rel32(a,va)))
    return bytes(code),hooks

def spans(x,cave,state,identity,rows,code,hooks):
    if state%4 or identity[4]%4:raise PatchError("Invalid ledger alignment")
    targets=sorted({identity[2],identity[3],*[r[1] for r in rows]})
    spans=[(cave,len(code),True),(state,SIZE,False),(identity[4],4,False)]
    spans.extend((va,5,True) for va,_ in hooks)
    spans.extend((va,16,True) for va in targets)
    for i,(va,n,execute) in enumerate(spans):
        sec=x.section_of_va(va)
        if (not sec or not sec.flags&2 or sec.executable!=execute or (not execute and not sec.writable)
            or va+n>sec.vaddr+min(sec.vsize,sec.raw_size)
            or any(va<b+m and b<va+n for b,m,_ in spans[:i])):
            raise PatchError("Invalid guarded surface ledger spans")
    if any(a<v+4 and v<a+n for a,n in ((identity[4],4),(state,SIZE)) for v in x.kernel_imports):
        raise PatchError("Guarded ledger storage intersects imports")

def recipes(x,res,cave,state,identity,rows):
    if identity!=S.pair(x,res) or rows!=boundaries(x,res):raise PatchError("Ledger identities changed")
    code,hooks=payloads(cave,state,identity,rows);spans(x,cave,state,identity,rows,code,hooks)
    pad=storage_check(x,res,cave,len(code),exec=True)
    old=storage_check(x,res,state,SIZE,write=True)
    if old!=bytes(SIZE):raise PatchError("Guarded ledger state must be zero")
    parts=[("code",cave,pad,code)]+[(str(i),va,x.read_va(va,5),h) for i,(va,h) in enumerate(hooks)]
    key="guarded-surface-ledger"
    return [Recipe(key+"-"+name,"Reviewed surface and device boundary observation "+name,va,old,new,
                   category=key,group=key,depends_on=[key+"-"+n for n,*_ in parts if n!=name]) for name,va,old,new in parts]

def validate(x,d):
    names=("call","release","surface_target","release_target","output_slot","cave","storage")
    if any(type(d.get(k))!=int or not 0x10000<=d[k]<0x80000000 for k in names):
        raise PatchError("Invalid guarded ledger identity")
    identity=tuple(d[k] for k in names[:5]);cave,state=(d[k] for k in names[5:])
    rows=d.get("ledger_boundaries")
    code,hooks=payloads(cave,state,identity,rows)
    spans(x,cave,state,identity,rows,code,hooks)
    if (x.read_va(cave,len(code))!=code or x.read_va(state,SIZE)!=bytes(SIZE)
        or x.read_va(identity[4],4)!=bytes(4) or any(x.read_va(va,5)!=h for va,h in hooks)):
        raise PatchError("Guarded ledger bytes differ")
    return hooks[0][1],code,hooks

def summarize(raw):
    if len(raw)!=SIZE:raise PatchError("Invalid guarded surface ledger length")
    v=L.summarize(raw[:L.SIZE]);n=struct.unpack_from("<I",raw,BOUNDARY_COUNT)[0]
    v.update(lifecycle_boundary_entries=n,boundary_invalidated=bool(v["fault_flags"]&INVALIDATED),
             generation_coverage_verified=False)
    if L.clean(v) is None:raise PatchError("Invalid guarded surface ledger observation")
    return v

def capture(read,state):
    raw=read(state,SIZE)
    if raw!=read(state,SIZE):raise PatchError("Guarded ledger changed during capture")
    return summarize(raw)

def prepare(path,out,*,reviewed=False,helper=None,stopped=lambda:False):
    if reviewed is not True:raise PatchError("Explicit paired resource and boundary review required")
    import json,shutil
    from pathlib import Path
    from .xbe import Xbe
    from .analysis import Analyzer
    from .engine_discovery import PlacementIndex
    from . import patch_config as C,xploder_adapter as X
    from .stage_probe import descriptor
    src=Path(path);out=Path(out)
    if src.is_symlink() or not src.is_file() or src.stat().st_size>256*1024*1024 or out.exists() or src.parent.resolve() in out.resolve().parents:
        raise PatchError("Choose a new folder outside the original game")
    original=Xbe.load(str(src));x=original;res=Analyzer(x,learn=False,cancel=stopped).run()
    identity=S.pair(x,res);rows=boundaries(x,res)
    n=len(payloads(identity[0],identity[0],identity,rows)[0])
    X.shared_plan([("ledger-code","code",n),("ledger-state","data",SIZE)])
    idx=PlacementIndex(res);recs=None;workspace=None;journal=None
    for cave in idx.find(n,executable=True,limit=12):
        for state in idx.find(SIZE,writable=True,exclude=[(cave,cave+n)],limit=12):
            try:recs=recipes(x,res,cave,state,identity,rows)
            except (PatchError,ValueError):continue
            break
        if recs:break
    if not recs:
        if not helper:raise PatchError("No safe ledger storage; configure shared allocator")
        raw,workspace,journal=X.shared_workspace(src,[("ledger-code","code",n),("ledger-state","data",SIZE)],helper,stopped=stopped)
        if X.restore(raw,journal)!=bytes(original.data):raise PatchError("Workspace rollback differs")
        x=Xbe(raw);res=Analyzer(x,learn=False,cancel=stopped).run()
        if S.pair(x,res)!=identity or boundaries(x,res)!=rows:raise PatchError("Expanded ledger identities differ")
        loc={v["name"]:v["va"] for v in workspace["layout"]["components"]}
        cave,state=loc["ledger-code"],loc["ledger-state"]
        recs=recipes(x,res,cave,state,identity,rows)
    trial=checked_session(x,recs)
    if stopped() or Xbe.load(str(src)).sha256()!=original.sha256():raise PatchError("Cancelled or original changed")
    out.mkdir()
    try:
        exe=out/src.name;exe.write_bytes(trial.xbe.data)
        info=dict(zip(("call","release","surface_target","release_target","output_slot"),identity))
        info["ledger_boundaries"]=rows
        d=descriptor(original,trial.xbe,exe.name,identity[0],cave,state,"surface_ledger",pair_info=info)
        meta={"source_sha256":original.sha256(),"patched_sha256":trial.xbe.sha256(),"stage":"guarded-surface-ledger",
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
