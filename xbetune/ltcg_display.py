"""Conservative LTCG presentation recovery; never claim measured native raster."""
import struct
from dataclasses import replace
from .disasm import parse_imm,branch_target
from .patch import Recipe

PREFIX="research-ltcg-display-"
SHA="aac8f90c32365543517ba368eff820b838af4c3d15e95ab123a9cc874f7ee928"
TARGET=(1280,720)

def caller_roles(res,fn):
    """Classify direct caller sites, never infer execution order from VA."""
    out=[]
    for site in sorted(set(getattr(res,"xrefs",{}).get(fn,())))[:32]:
        ins=res.disasm_function(site)
        i=next((i for i,v in enumerate(ins) if v[0]==site and v[2]=="call" and branch_target(v[2],v[3])==fn),None)
        if i is None:continue
        guarded=False
        for j in range(max(0,i-12),i):
            va,n,m,ops=ins[j]
            dest=branch_target(m,ops)
            if m.startswith("j") and m!="jmp" and dest is not None and site<dest<=site+64:
                if all(v[0]+v[1]==w[0] for v,w in zip(ins[j:i],ins[j+1:i+1])) and not any(v[2] in ("jmp","ret","retn") for v in ins[j+1:i]):
                    guarded=True;break
        out.append({"caller_va":site,"locally_bypassed_by_branch":guarded})
    return out

def discover(a):
    from .analysis import compute_sp,resolve_pointer
    res=a.res;x=a.xbe
    if not any(l.name.upper().startswith("D3D") and "LTCG" in l.name.upper() for l in getattr(x,'libs',())):return
    grouped={}
    for f in res.findings:
        if f.category=="resolution_setup" and f.data.get("struct",{}).get("base")=="esp":
            grouped.setdefault(f.func_va,[]).append(f)
    cache={};linked=0;leads=0
    for fn,findings in grouped.items():
        a._check_cancel()
        ins=res.disasm_function(fn);sps=compute_sp(ins)
        for i,(va,_,mn,ops) in enumerate(ins):
            if mn!="call":continue
            dest=branch_target(mn,ops)
            if dest is None:continue
            sy=res.symbols.get(dest);sec=x.section_of_va(dest)
            known=bool(sy and sy.ltcg and sy.base=="Direct3D_CreateDevice")
            if not known and (not sec or sec.name.upper()!="D3D"):continue
            if dest not in cache:
                ci=res.disasm_function(dest)
                cache[dest]=bool(ci and ci[0][0]==dest and any(m=="ret" and parse_imm(o)==4 for _,_,m,o in ci))
            if not cache[dest]:continue
            key=resolve_pointer(ins,sps,i,0)
            if key is None:continue
            for f in findings:
                if a._struct_key(f.data["struct"])!=key:continue
                # A matched pointer is useful evidence, but does not establish
                # all optimized register arguments or every structure field.
                f.data.setdefault("ltcg_display_leads",[]).append({"call_va":va,"target_va":dest,"symbol_confirmed":known,"caller_roles":caller_roles(res,fn)})
                f.evidence.append("LTCG candidate: normalized stack fill reaches a one-stack-argument D3D call.")
                leads+=1
                if known:linked+=1
    res.stats["ltcg_display"]={"symbol_matched_leads":linked,"total_leads":leads}

def u32(v):return struct.pack("<I",v)

def exact_experiment(x,target):
    if target!=TARGET or x.sha256()!=SHA:return None
    # Addresses and original bytes checked against the privately supplied XBE.
    # Keep both creation requests and known initial global writers consistent.
    edits=[
      (0x117215,u32(640),u32(1280),"First device width"),
      (0x11721d,u32(480),u32(720),"First device height"),
      (0x119e17,bytes.fromhex("a160452400"),bytes.fromhex("b8")+u32(1280),"Second device width"),
      (0x119e1c,bytes.fromhex("8b0d64452400"),bytes.fromhex("b9")+u32(720)+b"\x90","Second device height"),
      (0x17658,u32(480),u32(720),"Initial game height"),
      (0x17673,u32(640),u32(1280),"Initial game width"),
      (0xaac31,u32(640),u32(1280),"Alternate game width"),
      (0xaac3b,u32(480),u32(720),"Alternate game height"),
      (0x117231,bytes.fromhex("896c2450896c2454"),bytes.fromhex("c744245050000000"),"First progressive + widescreen flags; refresh remains zero"),
      (0x119e84,bytes.fromhex("896c2450896c2454"),bytes.fromhex("c744245050000000"),"Second progressive + widescreen flags; refresh remains zero"),
    ]
    key=PREFIX+"gladiator-5558-coordinated-mode50"
    rs=[]
    for va,old,new,label in edits:
        s=x.section_of_va(va)
        if not s or not s.executable or not s.flags&2 or va+len(old)>s.vaddr+min(s.vsize,s.raw_size) or x.read_va(va,len(old))!=old:return None
        rs.append(Recipe(key+":"+format(va,"x"),label,va,old,new,category="ltcg-display",group=key))
    for r in rs:r.depends_on=[q.id for q in rs if q.id!=r.id]
    from .test_lab import Experiment
    return Experiment(key,"Experimental coordinated 720p — Gladiator",
        "Resize both device requests and initial game dimensions; request progressive output.",
        "ready",("Exact original checksum; two recovered creation callers converge on the same graphics routine.",
        "Both known initial global writers updated; progressive + widescreen flags match the two reviewed 720p mode rows.",
        "Original color, depth, AA, buffer count and timing preserved."),
        ("Not verified on hardware. Other runtime writers, viewport, memory pressure, aspect and native scene raster remain unresolved.",),
        tuple(rs),"speculative",("ltcg-display","coordinated"),TARGET)

def isolation_experiments(x,target):
    """Reviewed subsets of the existing exact-coordinated regression fixture.
    Not generalized recovery of arbitrary global dimension writers.
    """
    base=exact_experiment(x,target)
    if base is None:return []
    out=[]
    for suffix,include_globals in (("engine-request",False),("engine-and-defaults",True)):
        key=base.key+"-"+suffix
        selected=[r for r in base.recipes if r.description.startswith("Second ") or (include_globals and r.description.startswith(("Initial game ","Alternate game ")))]
        if len(selected)!=(7 if include_globals else 3):continue
        ids=[key+":"+format(r.va,"x") for r in selected]
        recipes=tuple(replace(r,id=rid,group=key,depends_on=[v for v in ids if v!=rid]) for r,rid in zip(selected,ids))
        out.append(replace(base,key=key,title="Diagnostic 720p: "+suffix.replace("-"," "),
                   description="Isolate engine device request; preserve the conditional fixed-size path.",
                   recipes=recipes,touched=("ltcg-display","isolated-device"),
                   evidence=("Reviewed original bytes; conditional fixed-size device left unchanged.",
                             "Global defaults changed." if include_globals else "Original global defaults retained."),
                   warnings=("Diagnostic only. Check actual scanout, menus, gameplay and transitions; native raster is not established.",)))
    return out

def preflight(x,e):
    if not (e.key.startswith(PREFIX) or any((r.group or "").startswith(PREFIX) or r.id.startswith(PREFIX) for r in e.recipes)):return []
    choices=[exact_experiment(x,e.target)]+isolation_experiments(x,e.target)
    def key(r):return (r.id,r.va,r.expected,r.new,r.group,r.category,tuple(sorted(r.depends_on)))
    if any(want and e.key==want.key and sorted(map(key,e.recipes))==sorted(map(key,want.recipes)) for want in choices):return []
    return ["LTCG coordinated experiment must retain every verified original byte and group member."]


def reviewed_request(original,candidate,manifest):
    """Static device-request evidence, not an observed backbuffer.

    The original must be the exact supported revision, every coordinated
    edit must be present, and replay including section digests must yield
    the identical candidate. Neither a target-resolution manifest field
    nor plausible integers at known addresses grant overlay authority.
    """
    if manifest.get("source_sha256")!=SHA or manifest.get("patched_sha256")!=candidate.sha256():
        return None
    if manifest.get("target_resolution")!=list(TARGET):
        return None
    e=exact_experiment(original,TARGET)
    if not e or manifest.get("stage")!=e.key or manifest.get("patch_ids")!=[r.id for r in e.recipes]:
        return None
    from .runtime_graphics import checked_session
    from .patch import PatchError
    try:replay=checked_session(original,list(e.recipes)).xbe
    except (PatchError,ValueError):return None
    if bytes(replay.data)!=bytes(candidate.data):return None
    return TARGET
