"""Isolated 32 KiB expanded overlay control, never an automatic gameplay patch."""
import json
from pathlib import Path
from . import compact_overlay as C,xploder_adapter as X
from .analysis import Analyzer
from .patch import PatchError
from .xbe import Xbe
from .runtime_graphics import checked_session

PARENT_NAME="overlay-storage-only.xbe"
JOURNAL_NAME="overlay-storage-only.xbetune-workspace.json"

def prepare(path,x,res,*,width,height,mode,heartbeat,helper=None,runner=None,stopped=lambda:False,observability=False,live_default=None,draw_after=0,geometry=(16,16,2)):
    spec,n,size,_=C.placement_spec(x,res,origin_x=geometry[0],origin_y=geometry[1],scale=geometry[2],mode=mode,heartbeat=heartbeat,observability=observability,live_default=live_default,draw_after=draw_after)
    parts=[("overlay-code","code",n),("overlay-state","data",size)]
    from .diagnostic_workspace import allocate,rebase_analysis
    parent,e,j=allocate(path,x,parts,helper,runner=runner,stopped=stopped)
    raw=bytes(parent.data)
    r=rebase_analysis(res,x,parent)
    spec2,n2,size2,_=C.placement_spec(parent,r,origin_x=geometry[0],origin_y=geometry[1],scale=geometry[2],mode=mode,heartbeat=heartbeat,observability=observability,live_default=live_default,draw_after=draw_after)
    if stopped() or (spec,n,size)!=(spec2,n2,size2):raise PatchError("Expanded overlay identity or size changed")
    loc={v["name"]:v["va"] for v in e["layout"]["components"]}
    cave,state=loc["overlay-code"],loc["overlay-state"]
    call,_,clear,_,allocator=spec
    recs=C.recipes(parent,r,call,cave,state,clear,*geometry,C.COLOR_FLAGS,width,height,mode=mode,heartbeat=heartbeat,observability=observability,live_default=live_default,draw_after=draw_after)
    for suffix,addr,length in (("-code",cave,n),("-state",state,size)):
        rows=[v for v in recs if v.id.endswith(suffix)]
        if len(rows)!=1 or rows[0].va!=addr or len(rows[0].new)!=length:raise PatchError("Expanded overlay placement differs")
    trial=checked_session(parent,recs)
    if len(trial.xbe.data)!=len(raw):raise PatchError("Overlay grew the reserved workspace")
    budget={"code_bytes":n,"state_bytes":size,"clear_calls_per_present":2 if heartbeat else 1,
            **({"presentation_hook_count":sum(r.id.endswith("-hook") and not r.id.endswith("-alloc-hook") for r in recs)} if observability else {}),
            "tracked_allocation_sites":int(allocator is not None),
            "framebuffer_estimate_mib":C.framebuffer_estimate(parent,r,width,height) if mode=="advanced" else None}
    return parent,j,(call,cave,state,clear),recs,budget

def load_parent(directory,clean,expected,*,workspace_bytes=32768):
    """Verify local control identity and exact rollback to the clean test."""
    root=Path(directory);p=root/PARENT_NAME;jp=root/JOURNAL_NAME
    if p.is_symlink() or jp.is_symlink() or not p.is_file() or not jp.is_file() or jp.stat().st_size>256*1024:
        raise PatchError("Missing isolated overlay storage control")
    if workspace_bytes not in (32768,65536) or p.stat().st_size!=len(clean.data)+workspace_bytes:raise PatchError("Expanded overlay extent differs")
    x=Xbe.load(str(p));j=json.loads(jp.read_text(encoding="utf-8"))
    if x.sha256()!=expected or X.restore(bytes(x.data),j)!=bytes(clean.data):raise PatchError("Expanded overlay parent or rollback differs")
    X.validate(x)
    def mapping(s):return (s.name,s.flags,s.vaddr,s.vsize,s.raw_addr,s.raw_size)
    if (x.num_sections!=clean.num_sections+2 or [mapping(s) for s in x.sections[:-2]]!=[mapping(s) for s in clean.sections]
        or x.entry_point!=clean.entry_point or x.kernel_imports!=clean.kernel_imports
        or x.cert!=clean.cert or x.libs!=clean.libs):
        raise PatchError("Expanded overlay changed existing mappings")
    a,b=x.sections[-2:]
    if (a.name,a.flags,b.name,b.flags)!=(".xbtcod",6,".xbtdat",3) or a.raw_size+b.raw_size!=workspace_bytes or any(
        s.raw_size!=s.vsize or s.raw_size%4096 or s.raw_size<4096 or s.raw_addr%4096 or s.vaddr%4096 or x.section_bytes(s)!=bytes(s.raw_size) for s in (a,b)):
        raise PatchError("Invalid expanded overlay storage")
    if a.raw_addr!=len(clean.data) or b.raw_addr!=a.raw_addr+a.raw_size:raise PatchError("Expanded overlay append order differs")
    return x
