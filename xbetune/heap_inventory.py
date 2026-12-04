"""Conservative game-specific heap/arena leads, never authorization to resize.

Group exact allocation returns stored in absolute writable DWORDs, and
immediate pool tags. Short register-copy chains can connect allocation
returns to slots and slots to matching free calls. These are release leads,
not proof of lifetime or ownership. No runtime addresses or tags in reports.
"""
from dataclasses import dataclass
from collections import defaultdict
import struct
from .allocation_lifetime import ALLOC,exact_call
from .allocation_inventory import inventory as allocation_inventory
from .disasm import parse_imm

LIMIT=1024
MAX_BYTES=250000
MAX_FLOW=8
# x86 register encoding, excluding stack/frame pointers.
GPRS={0,1,2,3,6,7}
CONTEXTS=("surface_link","graphics_context","fmv_context","mixed_context","unclassified")
COUNT_KEYS=("anchor_slots","matched_release_slots","ambiguous_slots","tag_groups","repeated_tag_groups","surface_link","graphics_context","fmv_context","mixed_context","unclassified")
FMV_NAMES=("bink","fmv","movie","videodecode")

@dataclass(frozen=True)
class Anchor:
    slot:int
    allocation_sites:tuple
    release_sites:tuple
    context:str
    ambiguous:bool
    matched_release:bool
    forwarded_store:bool=False
    forwarded_release:bool=False

@dataclass(frozen=True)
class TagGroup:
    tag:int
    sites:tuple
    context:str

def _safe_span(ins,branches):
    return not any(a+j in branches for a,n,_,_ in ins for j in range(n))

def _absolute(raw,prefixes):
    for prefix in prefixes:
        if raw and raw.startswith(prefix) and len(raw)==len(prefix)+4:
            return struct.unpack_from("<I",raw,len(prefix))[0]
    return None

def _writable(x,va):
    if va is None or va%4 or any(va<s+4 and s<va+4 for s in x.kernel_imports):return False
    sec=x.section_of_va(va)
    return bool(sec and sec.writable and not sec.executable and x.read_va(va,4) is not None and va+4<=sec.vaddr+min(sec.vsize,sec.raw_size))

def reg_copy(raw):
    """Exact MOV r32,r32, no prefixes, subregisters or memory aliases."""
    if not raw or len(raw)!=2 or raw[0] not in (0x89,0x8b) or raw[1]&0xc0!=0xc0:return None
    reg=(raw[1]>>3)&7;rm=raw[1]&7
    dst,src=(rm,reg) if raw[0]==0x89 else (reg,rm)
    return (dst,src) if dst in GPRS and src in GPRS else None

def slot_store(raw):
    slot=_absolute(raw,(b"\xa3",))
    if slot is not None:return 0,slot
    if raw and len(raw)==6 and raw[0]==0x89 and raw[1]&0xc7==5:
        reg=(raw[1]>>3)&7
        if reg in GPRS:return reg,struct.unpack_from("<I",raw,2)[0]
    return None

def slot_load(raw):
    slot=_absolute(raw,(b"\xa1",))
    if slot is not None:return 0,slot
    if raw and len(raw)==6 and raw[0]==0x8b and raw[1]&0xc7==5:
        reg=(raw[1]>>3)&7
        if reg in GPRS:return reg,struct.unpack_from("<I",raw,2)[0]
    return None

def anchor_after(x,ins,i,branches):
    """Follow a returned pointer to its first absolute slot store."""
    live={0};end=ins[i][0]+ins[i][1]
    for j in range(i+1,min(len(ins),i+1+MAX_FLOW)):
        row=ins[j];a,n,m,_=row
        if a!=end or not _safe_span([row],branches):break
        end=a+n;raw=x.read_va(a,n)
        store=slot_store(raw) if m=="mov" else None
        if store:
            reg,slot=store
            if reg in live and _writable(x,slot):return slot,j!=i+1
            break
        copy=reg_copy(raw) if m=="mov" else None
        if copy:
            dst,src=copy
            if src in live:live.add(dst)
            else:live.discard(dst)
            if not live:break
        elif raw!=b"\x90":break
    return None

def anchor_before(x,ins,i,branches):
    """Trace the exact pushed pointer backward through register copies."""
    if i<1:return None
    prev=ins[i-1];cur=ins[i]
    if prev[0]+prev[1]!=cur[0] or prev[2]!="push" or not _safe_span([prev,cur],branches):return None
    raw=x.read_va(prev[0],prev[1])
    slot=_absolute(raw,(b"\xff\x35",))
    if _writable(x,slot):return slot,False
    if not raw or len(raw)!=1 or raw[0]-0x50 not in GPRS:return None
    reg=raw[0]-0x50;end=prev[0]
    for j in range(i-2,max(-1,i-2-MAX_FLOW),-1):
        row=ins[j];a,n,m,_=row
        if a+n!=end or not _safe_span([row],branches):break
        end=a;raw=x.read_va(a,n)
        load=slot_load(raw) if m=="mov" else None
        if load:
            dst,slot=load
            if dst==reg and _writable(x,slot):return slot,True
            break
        copy=reg_copy(raw) if m=="mov" else None
        if copy:
            dst,src=copy
            if dst==reg:reg=src
        elif raw!=b"\x90":break
    return None

def _context(fn,call,links,graphics,fmv):
    if call in links:return "surface_link"
    if fn in graphics and fn in fmv:return "mixed_context"
    if fn in graphics:return "graphics_context"
    if fn in fmv:return "fmv_context"
    return "unclassified"

def _combined(values):
    kinds=set(values)
    # A single unknown use must not turn a mixed/unknown arena into a
    # graphics-owned heap. A surface link is only call-site evidence.
    if len(kinds)!=1:return "mixed_context"
    return next(iter(kinds),"unclassified")

def scan(x,res):
    funcs=getattr(res,"funcs",{})
    if not hasattr(res,"disasm_function"):return [],[],False
    inv,truncated=allocation_inventory(x,res)
    links={l.call for l in inv if l.context=="surface_link"}
    graphics_calls={l.call for l in inv if l.context in ("surface_link","graphics_context")}
    graphics={fn for fn,f in funcs.items() if any(a in graphics_calls for a,_,_ in getattr(f,"kernel_calls",()))}
    # Only matched named functions, not inferred substring ownership from
    # arbitrary callers. Mixed/unknown uses are retained, never promoted.
    fmv={fn for fn,f in funcs.items() if any(s in (getattr(f,"name",None) or "").lower() for s in FMV_NAMES)}
    branches=getattr(res,"branch_destinations",set())
    allocs=defaultdict(dict);releases=defaultdict(dict);tags=defaultdict(dict)
    forwarded_stores=set();forwarded_releases=set()
    count=0;budget=MAX_BYTES
    ordered=sorted(funcs.items(),key=lambda item:(item[0] not in graphics,item[0]))
    for fn,f in ordered:
        calls={a:o for a,o,_ in getattr(f,"kernel_calls",()) if o in ALLOC or o in (17,171)}
        if not calls:continue
        size=getattr(f,"size",0)
        if not 0<size<=budget:
            truncated=True;continue
        budget-=size
        ins=res.disasm_function(fn)
        for i,cur in enumerate(ins):
            a,n,_,_=cur;o=calls.get(a)
            if o is None or not exact_call(x,cur,o) or any(a+j in branches for j in range(1,n)):continue
            ctx=_context(fn,a,links,graphics,fmv)
            if o in ALLOC:
                hit=anchor_after(x,ins,i,branches)
                if hit:
                    slot,forwarded=hit
                    if count>=LIMIT:truncated=True
                    elif a not in allocs[slot]:
                        allocs[slot][a]=(o,ctx);count+=1
                        if forwarded:forwarded_stores.add(slot)
            if o in (17,171):
                hit=anchor_before(x,ins,i,branches)
                if hit:
                    slot,forwarded=hit
                    if count>=LIMIT:truncated=True
                    elif a not in releases[slot]:
                        releases[slot][a]=o;count+=1
                        if forwarded:forwarded_releases.add(slot)
            if o==15 and i>=2:
                p,q=ins[i-2:i]
                if p[0]+p[1]!=q[0] or q[0]+q[1]!=a or p[2]!=q[2] or q[2]!="push" or not _safe_span([p,q,cur],branches):continue
                # Two exact immediate pushes in stdcall order: Tag, Size.
                r=x.read_va(p[0],p[1]);t=x.read_va(q[0],q[1])
                if not r or not t or len(r)!=5 or r[0]!=0x68 or not ((len(t)==5 and t[0]==0x68) or (len(t)==2 and t[0]==0x6a)):continue
                tag=struct.unpack_from("<I",r,1)[0]
                if parse_imm(p[3])!=tag or parse_imm(q[3]) is None:continue
                if count>=LIMIT:truncated=True
                elif a not in tags[tag]:
                    tags[tag][a]=ctx;count+=1
    anchors=[]
    for slot,sites in sorted(allocs.items()):
        frees=releases.get(slot,{})
        families={ALLOC[o] for o,_ in sites.values()}
        compatible={a for a,o in frees.items() if o in families}
        ambiguous=len(sites)!=1 or len(families)!=1 or len(compatible)!=len(frees)
        anchors.append(Anchor(slot,tuple(sorted(sites)),tuple(sorted(frees)),_combined(ctx for _,ctx in sites.values()),ambiguous,bool(compatible) and not ambiguous,slot in forwarded_stores,slot in forwarded_releases))
    groups=[TagGroup(t,tuple(sorted(sites)),_combined(sites.values())) for t,sites in sorted(tags.items())]
    return anchors,groups,truncated

def summarize(anchors,tags,truncated):
    counts=dict.fromkeys(COUNT_KEYS,0)
    counts["anchor_slots"]=len(anchors)
    counts["matched_release_slots"]=sum(a.matched_release for a in anchors)
    counts["ambiguous_slots"]=sum(a.ambiguous for a in anchors)
    counts["tag_groups"]=len(tags)
    counts["repeated_tag_groups"]=sum(len(t.sites)>1 for t in tags)
    for a in anchors:counts[a.context]+=1
    return {"counts":counts,"truncated":truncated,"pointer_flow":{
        "forwarded_store_slots":sum(a.forwarded_store for a in anchors),
        "forwarded_release_slots":sum(a.forwarded_release for a in anchors),
        "matched_forwarded_slots":sum(a.matched_release and (a.forwarded_store or a.forwarded_release) for a in anchors)}}

def summary(x,res):
    return summarize(*scan(x,res))

def describe(x,res):
    anchors,tags,truncated=scan(x,res)
    counts=summarize(anchors,tags,truncated)["counts"]
    lines=["Static heap/arena leads — not verified ownership or safe resize targets.",
           f"{counts['anchor_slots']} pointer slots; {counts['matched_release_slots']} matching release references; {counts['ambiguous_slots']} ambiguous slots.",
           f"{counts['tag_groups']} immediate pool tags; {counts['repeated_tag_groups']} repeated at multiple call sites.",""]
    for a in anchors[:128]:
        lines.append(f"0x{a.slot:08X}: {a.context}; {len(a.allocation_sites)} allocation site(s); {len(a.release_sites)} release site(s); "+("ambiguous" if a.ambiguous else "matching release lead" if a.matched_release else "release unresolved"))
    for t in tags[:128]:
        lines.append(f"Tag 0x{t.tag:08X}: {len(t.sites)} site(s); {t.context}")
    if truncated or len(anchors)>128 or len(tags)>128:lines.append("Results limited by scan/display budget.")
    lines.append("No heap size changes inferred. A tag or pointer slot may be shared, reused, or unrelated to a game heap.")
    return "\n".join(lines)
