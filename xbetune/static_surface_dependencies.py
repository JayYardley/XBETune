"""Bounded static surface dependency inventory; no resize or lifetime authority."""
from collections import Counter
from . import surface_provenance as P
from .display_compatibility import COLOR,DEPTH

MAX_ORIGINS=128
MAX_EVENTS=1024
MAX_REFS=256
COUNTS=("origins","color_bindings","depth_bindings","whole_copy_constraints",
        "viewport_constraints","release_leads","alias_leads","opaque_uses",
        "external_slot_references","unclassified")
SCALES=((1152,648),(1024,576),(960,540))

def scan(x,res):
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():
        raise ValueError("Analysis identity mismatch")
    origins={};events=[];truncated=False;decoded=0
    funcs=getattr(res,"funcs",{})
    if not isinstance(funcs,dict) or not callable(getattr(res,"disasm_function",None)):
        return {"schema":"xbetune-static-surface-dependencies-v1","rows":[],"counts":dict.fromkeys(COUNTS,0),"truncated":True,"resize_authorized":False}
    selected=[(va,f) for va,f in sorted(funcs.items()) if any(P.symbol(res,t) and P.symbol(res,t)[0]=="D3DDevice_CreateImageSurface" for _,t in f.calls)]
    if len(selected)>P.MAX_FUNCTIONS:truncated=True
    def emit(kind,fn,va,**data):
        nonlocal truncated
        if kind=="creation_slot":
            key=(fn,va)
            if key in origins:return
            if len(origins)>=MAX_ORIGINS:truncated=True;return
            origins[key]={"function_va":fn,"call_va":va,**data}
            return
        if kind not in ("render_target_bindings","depth_binding","whole_surface_copy",
                        "viewport_dimensions_match","viewport_exceeds_surface","viewport_other_dimensions",
                        "release_return_unknown","alias_slot","slot_overwrite","opaque_argument",
                        "flow_lost","copy_source","copy_destination","paired_surface_arguments",
                        "binding_depth_status","viewport_unknown"):return
        if len(events)>=MAX_EVENTS:truncated=True;return
        events.append({"kind":kind,"function_va":fn,"call_va":va,**data})
    for fn,f in selected[:P.MAX_FUNCTIONS]:
        if f.size>P.MAX_INSNS*15:truncated=True;continue
        ins=res.disasm_function(fn)
        if len(ins)>P.MAX_INSNS or decoded+len(ins)>P.MAX_TOTAL_INSNS:truncated=True;continue
        decoded+=len(ins)
        P.flow(x,res,fn,ins,emit,audit=emit)
    counts=Counter(dict.fromkeys(COUNTS,0));rows=[]
    for (fn,va),origin in sorted(origins.items()):
        linked=[e for e in events if e["function_va"]==fn and e.get("origin")==va]
        kinds={e["kind"] for e in linked}
        slots={origin["slot"]}|{e["slot"] for e in linked if e["kind"]=="alias_slot"}
        refs=set();external=set();ref_truncated=False
        xrefs=getattr(res,"xrefs",None);f=funcs[fn]
        if isinstance(xrefs,dict):
            for address in slots:
                values=xrefs.get(address,())
                if len(values)>MAX_REFS:ref_truncated=True;continue
                refs.update(values)
                if len(refs)>MAX_REFS:ref_truncated=True;break
            external={r for r in refs if not fn<=r<fn+f.size}
        else:ref_truncated=True
        if ref_truncated:truncated=True
        color="render_target_bindings" in kinds;depth="depth_binding" in kinds
        whole_copy="whole_surface_copy" in kinds
        viewport=bool(kinds&{"viewport_dimensions_match","viewport_exceeds_surface","viewport_other_dimensions","viewport_unknown"})
        release="release_return_unknown" in kinds
        alias=bool(kinds&{"alias_slot","slot_overwrite"})
        opaque=bool(kinds&{"opaque_argument","flow_lost"})
        counts["origins"]+=1
        for k,v in (("color_bindings",color),("depth_bindings",depth),("whole_copy_constraints",whole_copy),
                    ("viewport_constraints",viewport),("release_leads",release),("alias_leads",alias),
                    ("opaque_uses",opaque),("external_slot_references",bool(external)),("unclassified",not(color or depth))):
            counts[k]+=int(v)
        blockers=["Creation success, lifetime and all resource consumers are not established.",
                  "Pitch, tiling, shader sampling and physical allocation remain unverified."]
        if color and depth:blockers.append("Observed as both color and depth; role ambiguity.")
        if depth:blockers.append("Depth binding: preserve compatible dimensions and stencil semantics.")
        if whole_copy:blockers.append("Whole-surface CopyRects to backbuffer: not an established scaling path.")
        if viewport:blockers.append("Linked viewport must be reconciled with any dimension change.")
        if "viewport_unknown" in kinds:blockers.append("Viewport dimensions are unknown.")
        if any(e["kind"]=="binding_depth_status" and e["status"]=="unknown" for e in linked):blockers.append("Depth binding is not resolved.")
        if kinds&{"copy_source","copy_destination"}:blockers.append("Copy source/destination geometry and bounds require coordination.")
        if alias:blockers.append("Slot aliases or overwrites require ownership review.")
        if release:blockers.append("Release return unknown; do not infer reclaimed allocation.")
        if opaque:blockers.append("Conditional provenance ends at an opaque operation or control-flow boundary.")
        if external:blockers.append("Other functions reference a tracked output or alias slot.")
        if ref_truncated:blockers.append("Complete bounded static slot reference inventory unavailable.")
        w,h=origin["dimensions"];fmt=origin["format"];bpp=({**COLOR,**DEPTH}).get(fmt)
        nominal=w*h*bpp if bpp else None
        rows.append({"function_va":fn,"creation_call_va":va,"output_slot_va":origin["slot"],
                     "dimensions":[w,h],"format":fmt,"nominal_pixel_bytes":nominal,
                     "observed_color_binding":color,"observed_depth_binding":depth,
                     "whole_surface_copy":whole_copy,"viewport_dependency":viewport,
                     "release_return_unknown":release,"alias_slots":sorted(slots-{origin["slot"]}),
                     "static_slot_reference_count":len(refs),"external_slot_reference_count":len(external),
                     "reference_inventory_incomplete":ref_truncated,
                     "events":linked[:64],"events_truncated":len(linked)>64,
                     "blockers":blockers,"resize_authorized":False,"lifetime_verified":False})
    # Never hide a global scan limit in individual rows. Arithmetic estimates
    # are available only as research leads, not patch recipes.
    for row in rows:
        row["arithmetic_alternatives"]=[]
        if truncated:row["blockers"].append("Static inventory truncated.")
        if not truncated and row["dimensions"]==[1280,720] and row["nominal_pixel_bytes"] and row["observed_color_binding"] and len(row["blockers"])==2:
            bpp=row["nominal_pixel_bytes"]//(1280*720)
            row["arithmetic_alternatives"]=[{"dimensions":[a,b],"nominal_pixel_delta_bytes":(1280*720-a*b)*bpp,"status":"research_only"} for a,b in SCALES]
    from .surface_dependency_groups import group
    groups=group(rows,events,truncated=truncated)
    return {"schema":"xbetune-static-surface-dependencies-v1","rows":rows,"counts":dict(counts),
            "dependency_groups":groups,"truncated":truncated,"resize_authorized":False,
            "interpretation":"Conditional fixed-slot resource provenance and dependency blockers only. No verified independent scaling or physical savings."}

def summary(x,res):
    v=scan(x,res)
    return {k:v[k] for k in ("schema","counts","truncated","resize_authorized")}

def clean(v):
    if not isinstance(v,dict) or v.get("schema")!="xbetune-static-surface-dependencies-v1" or type(v.get("truncated"))!=bool or v.get("resize_authorized") is not False:return None
    c=v.get("counts")
    if not isinstance(c,dict) or any(type(c.get(k))!=int or not 0<=c[k]<=MAX_ORIGINS for k in COUNTS) or any(c[k]>c["origins"] for k in COUNTS):return None
    return {"schema":v["schema"],"counts":{k:c[k] for k in COUNTS},"truncated":v["truncated"],"resize_authorized":False}
