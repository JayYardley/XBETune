"""Group observed dependent resources, without treating shared slots as identity.

All links are conditional static observations, not proven simultaneous
allocations. The result is local research guidance, never patch authority.
"""
from collections import defaultdict
from .display_compatibility import COLOR,DEPTH
MAX_GROUPS=128
MAX_LINKS=1024
SCALES=((1152,648),(1024,576),(960,540))

def group(rows,events,*,truncated=False):
    nodes={(r["function_va"],r["creation_call_va"]):r for r in rows}
    if len(nodes)!=len(rows) or len(nodes)>MAX_GROUPS:raise ValueError("Invalid resource origins")
    parent={k:k for k in nodes}
    def find(k):
        while parent[k]!=k:
            parent[k]=parent[parent[k]];k=parent[k]
        return k
    links={};cut=truncated
    def connect(a,b,kind,call=None):
        nonlocal cut
        if a not in nodes or b not in nodes:return
        if a==b:return
        key=(*sorted((a,b)),kind,call)
        if key in links:return
        if len(links)>=MAX_LINKS:cut=True;return
        links[key]={"a":a,"b":b,"kind":kind,"call_va":call}
        parent[find(b)]=find(a)
    for e in events:
        fn=e["function_va"];a=(fn,e.get("origin"));kind=e["kind"]
        if kind=="paired_surface_arguments":
            connect(a,(fn,e["depth_origin"]),"paired_color_depth",e["call_va"])
        elif kind=="copy_source":
            other=e.get("other_origin")
            if other and other[0]=="surface":
                connect(a,(fn,other[1]),"whole_copy" if e.get("whole") else "partial_or_unknown_copy",e["call_va"])
    # Repeated absolute slot references are ambiguity links, not proof that
    # two creation sites represent a single resource or share lifetime.
    slots=defaultdict(list)
    for k,r in nodes.items():
        for slot in set([r["output_slot_va"],*r["alias_slots"]]):slots[slot].append(k)
    for keys in slots.values():
        for k in keys[1:]:connect(keys[0],k,"shared_slot_ambiguity")
    components=defaultdict(list)
    for k in nodes:components[find(k)].append(k)
    groups=[]
    for keys in sorted(components.values(),key=lambda k:min(k)):
        keys=sorted(keys);members=[nodes[k] for k in keys];keyset=set(keys)
        edges=[e for e in links.values() if e["a"] in keyset and e["b"] in keyset]
        kinds={e["kind"] for e in edges}
        blocked=set()
        for r in members:blocked.update(r["blockers"])
        if "shared_slot_ambiguity" in kinds:blocked.add("Shared slot may identify different resources; do not sum them as simultaneous allocations.")
        if kinds&{"whole_copy","partial_or_unknown_copy"}:blocked.add("Copy geometry is not an established scaling path.")
        if cut:blocked.add("Dependency graph incomplete.")
        pairs=[]
        for e in edges:
            if e["kind"]!="paired_color_depth":continue
            a,b=nodes[e["a"]],nodes[e["b"]]
            pairs.append({"call_va":e["call_va"],"origins":[e["a"],e["b"]],
                          "dimensions_match":a["dimensions"]==b["dimensions"]})
            if a["dimensions"]!=b["dimensions"]:blocked.add("Observed paired color/depth dimensions differ.")
        # Explicit hypothetical sum of creation-site pixel bytes only;
        # no estimate if slot identity is ambiguous, formats unknown or
        # any observed dimensions/roles contradict a simple paired group.
        proposals=[];nominal=None
        eligible=(not cut and len(members)==2 and kinds=={"paired_color_depth"} and len(pairs)>0
                  and all(p["dimensions_match"] for p in pairs)
                  and all(r["dimensions"]==[1280,720] and r["nominal_pixel_bytes"] for r in members)
                  and sum(r["observed_color_binding"] and not r["observed_depth_binding"] and r["format"] in COLOR for r in members)==1
                  and sum(r["observed_depth_binding"] and not r["observed_color_binding"] and r["format"] in DEPTH for r in members)==1
                  and all(not r["external_slot_reference_count"] and not r["reference_inventory_incomplete"]
                          and not r["alias_slots"] and not r["events_truncated"]
                          and not any(e["kind"] in ("slot_overwrite","opaque_argument","flow_lost","viewport_unknown","viewport_exceeds_surface","copy_source","copy_destination","release_return_unknown") for e in r["events"])
                          and not any(e["kind"]=="binding_depth_status" and e["status"]=="unknown" for e in r["events"]) for r in members))
        if eligible:
            nominal=sum(r["nominal_pixel_bytes"] for r in members)
            bpp=nominal//(1280*720)
            proposals=[{"dimensions":[w,h],"nominal_creation_site_delta_bytes":nominal-w*h*bpp,
                        "status":"research_only"} for w,h in SCALES]
        groups.append({"origins":keys,"links":edges,"paired_bindings":pairs,
                       "nominal_creation_site_sum_bytes":nominal,"arithmetic_alternatives":proposals,
                       "blockers":sorted(blocked),"resize_authorized":False,
                       "simultaneous_allocations_verified":False})
    return {"schema":"xbetune-surface-dependency-groups-v1","groups":groups,
            "group_count":len(groups),"linked_group_count":sum(len(g["origins"])>1 for g in groups),
            "truncated":cut,"resize_authorized":False}


def preflight(x,res,recipes):
    """Reject incoherent edits of positively matched equal-size pairs.

    Only exact creation call identities and original-byte-checked immediate
    sites participate. Do not extrapolate to unrelated equal-sized surfaces.
    A pass is not an endorsement of the resize or its visual behavior.
    """
    from .internal_resolution import pair
    from .allocation_layout import effective
    from .static_surface_dependencies import scan
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():return []
    findings={}
    for f in getattr(res,"findings",()):
        if f.category=="render_target" and f.data.get("callee")=="D3DDevice_CreateImageSurface":
            findings.setdefault((f.func_va,f.va),[]).append(f)
    if not findings:return []
    def touched(f):
        return any(type(s.get("imm_va"))==int and r.va<s["imm_va"]+4 and s["imm_va"]<r.va+len(r.new)
                   for s in f.data.get("sites",()) for r in recipes)
    if not any(touched(f) for fs in findings.values() for f in fs):return []
    result=scan(x,res)
    rows={(r["function_va"],r["creation_call_va"]):r for r in result["rows"]}
    errors=[]
    for g in result.get("dependency_groups",{}).get("groups",[]):
        for edge in g["paired_bindings"]:
            if not edge["dimensions_match"]:continue
            keys=[tuple(k) for k in edge["origins"]]
            fs=[findings.get(k,[]) for k in keys]
            if not any(touched(f) for v in fs for f in v):continue
            vals=[]
            for k,v in zip(keys,fs):
                if len(v)!=1 or not pair(x,v[0]) or list((v[0].data["width"],v[0].data["height"]))!=rows[k]["dimensions"]:
                    vals.append(None);continue
                sites={s["role"]:s for s in v[0].data["sites"]}
                dims=tuple(effective(x,sites[role],recipes) for role in ("width","height"))
                vals.append(dims if all(type(n)==int and 1<=n<=4096 for n in dims) else None)
            if None in vals or vals[0]!=vals[1]:
                errors.append("Recognized equal-size color/depth pair requires matching checked dimensions; isolated or ambiguous resize refused.")
    return list(dict.fromkeys(errors))
