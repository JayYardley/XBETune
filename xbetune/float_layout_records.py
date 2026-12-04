"""Evidence-led float record inventory for menu, HUD and cockpit layouts.

Scan only file-backed data with decoded scalar float consumers. A repeated
record shape is a hypothesis, not proof of a texture rectangle or camera.
No byte edits are emitted. Keep XYWH versus LTRB ambiguity visible.
"""
import math,struct
from .disasm import split_ops,parse_mem

STRIDES=(16,20,24,28,32,36,40,48,56,64,80,96)
MAX_ANCHORS=12000
MAX_FUNCTIONS=512
MAX_INSTRUCTIONS=100000
MAX_RECORDS=256
MAX_TABLES=64
MAX_RUN=128
MAX_PROBES=40000
X87=frozenset(("fld","fadd","fsub","fsubr","fmul","fdiv","fdivr","fcom","fcomp","fucom","fucomp"))
SSE=frozenset(("movss","addss","subss","mulss","divss","minss","maxss","comiss","ucomiss"))

def _consumer(va,ins):
    _,_,mn,ops=ins
    args=split_ops(ops)
    if mn in X87 and len(args)==1:op=args[0]
    elif mn in SSE and len(args)==2 and args[0].startswith("xmm"):op=args[1]
    else:return None
    if not op.startswith("dword ptr ") or ":" in op:return None
    m=parse_mem(op)
    if not m or m[3]!=va:return None
    if m[0] is None and m[1] is None:return "direct"
    # Register-indexed absolute displacement is a table lead only. No
    # stride or selector range can be inferred from the addressing alone.
    if m[0] is None and m[1] is not None:return "indexed"
    if m[0] is not None and m[1] is None:return "indexed"
    return None

def _data(x,va,n):
    sec=x.section_of_va(va)
    if (sec is None or sec.executable or va%4 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size)
        or any(va<=v<va+n for v in x.kernel_imports)):return None
    raw=x.read_va(va,n)
    return raw if raw is not None and len(raw)==n else None

def geometry(values,canvas):
    if len(values)!=4 or not all(math.isfinite(v) for v in values):return {}
    x,y,a,b=values;w,h=canvas
    # Pixel-space only. Preserve offscreen starts for menu animations,
    # but do not let arbitrary world values dominate the inventory.
    if not (-w<=x<=2*w and -h<=y<=2*h):return {}
    out={}
    for kind,rw,rh in (("xywh",a,b),("ltrb",a-x,b-y)):
        if (2<=rw<=2*w and 2<=rh<=2*h and x+rw>=-w and y+rh>=-h
            and x+rw<=3*w and y+rh<=3*h and max(abs(x),abs(y),rw,rh)>=16):
            out[kind]=[x,y,rw,rh]
    return out

def inspect(res,*,cancel=lambda:False):
    x=res.xbe
    canvases=sorted({(f.data.get("width"),f.data.get("height")) for f in res.findings
        if f.category=="resolution_setup" and f.data.get("linked") and
        all(type(f.data.get(k))==int and 240<=f.data[k]<=4096 for k in ("width","height"))})[:8]
    out={"schema":"xbetune-float-layout-records-v1","tables":[],"truncated":False,
         "runtime_verified":False,"patch_eligible":False,"typed_anchor_count":0}
    if not canvases:return out
    refs={};cache={};decoded=0;scanned=0
    # Build typed consumer index without repeatedly decoding functions.
    for va,sites in sorted(res.xrefs.items()):
        if cancel():return {**out,"truncated":True}
        if not _data(x,va,4):continue
        scanned+=1
        if scanned>MAX_ANCHORS:out["truncated"]=True;break
        for site in sorted(set(sites))[:32]:
            f=res.func_at(site)
            if f is None:continue
            if f.va not in cache:
                if len(cache)>=MAX_FUNCTIONS or f.size>32768 or decoded>=MAX_INSTRUCTIONS:
                    out["truncated"]=True;continue
                rows=res.disasm_function(f.va);decoded+=len(rows)
                cache[f.va]={row[0]:row for row in rows}
            ins=cache[f.va].get(site)
            if ins and (kind:=_consumer(va,ins)):
                refs.setdefault(va,set()).add((f.va,kind))
    out["typed_anchor_count"]=len(refs)
    if not refs:return out
    # Require at least two scalar fields with a shared decoded consumer.
    # For unindexed data, require at least two referenced records before
    # treating neighboring geometry as a table. Indexed leads stay speculative.
    starts=sorted({va-i*4 for va in refs for i in range(4) if va>=i*4},
                  key=lambda va:(-sum(va+4*i in refs for i in range(4)),va))
    seen=set();accepted=0;probes=0
    def read(va,canvas):
        nonlocal probes
        probes+=1
        if probes>MAX_PROBES:return None
        raw=_data(x,va,16)
        if raw is None:return None
        values=struct.unpack("<4f",raw);g=geometry(values,canvas)
        if not g:return None
        anchors={i:refs[va+4*i] for i in range(4) if va+4*i in refs}
        owners={fn for v in anchors.values() for fn,_ in v}
        shared={fn for fn in owners if sum(any(f==fn for f,_ in v) for v in anchors.values())>=2}
        indexed=any(kind=="indexed" and fn in shared for v in anchors.values() for fn,kind in v)
        return {"record_va":va,"values":list(values),"geometry":g,"referenced_fields":sorted(anchors)},shared,indexed
    for canvas in canvases:
        for start in starts:
            if cancel() or probes>=MAX_PROBES:out["truncated"]=True;return out
            first=read(start,canvas)
            if not first or not first[1]:continue
            candidates=[]
            for stride in STRIDES:
                if probes>=MAX_PROBES:out["truncated"]=True;return out
                if (canvas,start,stride) in seen:continue
                rows=[];linked=0;common=set(first[1]);indexed=first[2];kinds=set(first[0]["geometry"])
                for i in range(MAX_RUN):
                    v=read(start+i*stride,canvas)
                    if not v:break
                    row,owners,ind=v
                    kinds&=set(row["geometry"])
                    if not kinds:break
                    if owners&common:linked+=1
                    elif owners:break
                    # Unreferenced neighbors are hypotheses; bound extension
                    # and stop after the last directly evidenced row.
                    if not owners and not indexed and len(rows)>linked+8:break
                    rows.append(row);indexed|=ind
                if len(rows)==MAX_RUN:out["truncated"]=True
                if len(rows)<3 or (linked<2 and not indexed):continue
                if not indexed:
                    last=max(i for i,r in enumerate(rows) if len(r["referenced_fields"])>=2)
                    rows=rows[:last+1]
                    if len(rows)<3:continue
                evidence=sum(len(row["referenced_fields"]) for row in rows)
                candidates.append((evidence,linked,len(rows),stride,rows,kinds,indexed))
            # Prefer direct field coverage over an accidentally plausible
            # shifted stride. Retain competing layouts as unresolved leads.
            candidates.sort(key=lambda v:(-v[0],-v[1],-v[2],v[3]))
            for evidence,linked,_,stride,rows,kinds,indexed in candidates:
                if len(out["tables"])>=MAX_TABLES:
                    out["truncated"]=True;return out
                # Bound the visible inventory, but keep explicit ambiguity
                # instead of pretending a first plausible stride is proven.
                end=rows[-1]["record_va"]+16
                overlap=[t for t in out["tables"] if t["canvas"]==list(canvas) and start<t["end_va"] and t["start_va"]<end]
                if overlap:
                    for t in overlap:
                        if (start-t["start_va"])%t["stride_bytes"] or stride!=t["stride_bytes"]:
                            alternatives=t["alternate_layout_leads"]
                            alt={"start_va":start,"stride_bytes":stride,"record_count":len(rows)}
                            if alt not in alternatives and len(alternatives)<8:alternatives.append(alt)
                    continue
                if accepted+len(rows)>MAX_RECORDS:
                    out["truncated"]=True;return out
                for row in rows:
                    row["geometry"]={k:v for k,v in row["geometry"].items() if k in kinds}
                    seen.add((canvas,row["record_va"],stride))
                out["tables"].append({"start_va":start,"end_va":end,"stride_bytes":stride,
                    "canvas":list(canvas),"records":rows,"shared_consumer_count":len(common),
                    "directly_linked_records":linked,"indexed_consumer_lead":indexed,
                    "possible_layouts":sorted(kinds),"record_boundary_verified":False,
                    "coordinate_role_verified":False,"alternate_layout_leads":[],"patch_eligible":False})
                accepted+=len(rows)
    return out
