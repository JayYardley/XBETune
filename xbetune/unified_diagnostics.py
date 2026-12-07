"""Compose reviewed original-relative probes into one bounded executable.

No game allocation, resolution changes or speculative hook sharing.
Rebuild each component independently and validate original bytes and spans.
"""
from dataclasses import replace
from . import native_live as L,native_scanout as S,native_allocations as A,native_bootstrap as B,native_runtime_probe as R,native_memory_ledger as M,native_input_probe as I
from .workspace_reuse import reservation,fits
from .runtime_graphics import checked_session
from .patch import PatchError,Recipe
from .xbdm_reader import DebugError

KIND="unified_observation"
def align(n):return (n+15)&~15
def overlaps(a,b):return a.va<b.va+len(b.new) and b.va<a.va+len(a.new)

def build(x,res,*,start=None,protected=None,overlay_entry=None,overlay_calls=()):
    pair=reservation(x)
    if not pair or res.xbe.sha256()!=x.sha256():raise PatchError("Unified workspace identity differs")
    code0,state0=pair[0].vaddr,pair[1].vaddr
    c,d=start or (code0,state0);parts=[];recipes=[];links=[];blocked=[]
    if not fits(pair,c,d,1,1):raise PatchError("Invalid unified component start")
    def add(kind,meta,n,fn,*,chain=None):
        nonlocal c,d
        try:
            trial,code,hooks=fn(c,d)
            if not fits(pair,c,d,len(code),n):raise PatchError("Unified workspace exhausted")
            recs=[a["recipe"] for a in trial.applied.values() if a["recipe"].category!="section integrity"]
            prev=set()
            if overlay_entry is not None and kind=="memory_timing_observation":
                effective=L.telemetry_imports(x,res)[0] if meta["added_imports"] else x
                code=L.payload(c,d,overlay_entry,L.slots(effective),metrics_only=True,runtime_resolve=meta["runtime_resolve"])
                recs=[replace(r,new=code) if r.va==c else r for r in recs]
            elif overlay_entry is not None and kind=="scanout_observation" and chain is None:
                first=B.av_payload(c,d,B.av_site(x,meta["av_calls"][0])[1])
                code=first+bytes(S.WRAP-len(first))+S.present_blob(c+S.WRAP,d,overlay_entry)
                recs=[replace(r,new=code) if r.va==c else r for r in recs]
            if not fits(pair,c,d,len(code),n):raise PatchError("Unified chained region exhausted")
            if protected is not None and any(r.va not in overlay_calls and protected.read_va(r.va,len(r.expected))!=r.expected for r in recs):raise PatchError("Component conflicts with existing INI or overlay hook")
            if chain is not None:
                # Both wrappers restore flags/GPRs and tail-jump. Execute
                # scanout, then metrics, then the original callee once.
                if chain["present_calls"]!=meta["present_calls"]:raise PatchError("Presentation group differs")
                target=chain["code_va"]
                av=B.av_site(x,meta["av_calls"][0])[1]
                first=B.av_payload(c,d,av)
                if len(first)>S.WRAP:raise PatchError("AV wrapper exceeds region")
                code=first+bytes(S.WRAP-len(first))+S.present_blob(c+S.WRAP,d,target)
                if not fits(pair,c,d,len(code),n):raise PatchError("Chained scanout exceeds workspace")
                prev=set(meta["present_calls"])
                recs=[replace(r,new=code) if r.va==c else r for r in recs]
            retained=[r for r in recipes if r.va not in prev]
            if any(overlaps(r,q) for r in recs for q in retained):raise PatchError("Overlapping original hook; retain isolated fallback")
            prefix=f"unified-{len(parts)}-"
            recs=[replace(r,id=prefix+r.id,depends_on=[prefix+v for v in r.depends_on],conflicts_with=[prefix+v for v in r.conflicts_with],group=prefix+r.group if r.group else None) for r in recs]
            recipes[:]=retained+recs
            links[:]=[(v,b) for v,b in links if v not in prev]+hooks
            parts.append({"kind":kind,"code_va":c,"code_bytes":len(code),"state_va":d,"state_bytes":n,**meta})
            c=align(c+len(code));d=align(d+n)
            return True
        except (PatchError,ValueError,KeyError,TypeError) as exc:
            blocked.append({"kind":kind,"reason":str(exc)[:180]});return False
    from .overlay_hooks import presentation_group
    try:present=[v[0] for v in presentation_group(x,res,multiple=True)]
    except PatchError:present=[]
    try:av=[v[0] for v in B.av_sites(x,res)]
    except PatchError:av=[]
    if overlay_entry is not None and tuple(present)!=tuple(overlay_calls):raise PatchError("Overlay presentation group differs")
    if present:
        ext=False;resolve=False
        try:effective,_=L.telemetry_imports(x,res);ext=effective.kernel_imports!=x.kernel_imports
        except PatchError:resolve=L.slots(x)[1] is not None
        add("memory_timing_observation",{"present_calls":present,"added_imports":ext,"runtime_resolve":resolve},L.METRICS_BYTES,lambda c,d:L.session(x,c,d,present,metrics_only=True,analysis=res,add_imports=ext,runtime_resolve=resolve,sub=True))
    if av and present:
        metric=next((v for v in parts if v["kind"]=="memory_timing_observation"),None)
        add("scanout_observation",{"av_calls":av,"present_calls":present},S.STATE_BYTES,lambda c,d:S.session(x,c,d,av,present,sub=True),chain=metric)
    try:ledger=M.specs(x,res)
    except (PatchError,ValueError):ledger=[]
    if ledger:add("allocation_lifetime_observation",{"ledger_pairs":ledger},M.size(ledger),lambda c,d:M.session(x,res,c,d,ledger,sub=True))
    try:calls=[v for v in A.candidates(x,res) if not any(v==p for p,_ in links)]
    except (PatchError,ValueError):calls=[]
    if calls:
        combined=[] if any(v["kind"]=="scanout_observation" for v in parts) else av[:A.MAX_AV]
        add("allocation_observation",{"allocation_calls":calls,"combined_av_calls":combined},A.record_size(calls,combined,extended=True),lambda c,d:A.session(x,res,c,d,calls,av_calls=combined,sub=True))
    try:arenas=R.arena_specs(x,res)[:3]
    except (PatchError,ValueError):arenas=[]
    for spec in arenas:
        add("arena_highwater_observation",{"arena_spec":spec},R.arena_size(spec),lambda c,d:R.arena_session(x,res,c,d,spec,sub=True))
    # FMV prefix is optional and never claims complete gameplay coverage.
    # Give it priority over only the exact overlapping generic surface sites.
    # The full graph remains an independent fallback.
    from . import fmv_resource_trace as F
    excluded=[]
    try:movie=F.discover(x,res)
    except (PatchError,ValueError,KeyError,TypeError,AttributeError) as exc:
        movie=None
        blocked.append({"kind":F.MODE,"reason":str(exc)[:180]})
    if movie:
        from . import fmv_continuous as FC
        try:continuous=FC.discover(x,res)
        except (PatchError,ValueError,KeyError,TypeError,AttributeError) as exc:
            continuous=None
            blocked.append({"kind":FC.MODE,"reason":str(exc)[:180]})
        if continuous and add(FC.MODE,{"fmv_spec":continuous},FC.SIZE,lambda c,d:FC.session(x,res,c,d,continuous)):
            excluded=sorted(FC.calls(continuous))
        elif add(F.MODE,{"fmv_spec":movie},F.SIZE,lambda c,d:F.workspace_session(x,res,c,d,movie)):
            excluded=sorted(movie[k] for k in ("call","view_call","lock_call","copy_call"))
    try:surfaces=[v for v in R.surface_sites(x,res) if v[0] not in excluded]
    except (PatchError,ValueError):surfaces=[]
    if surfaces:
        meta={"surface_sites":surfaces}
        if excluded:meta["fmv_excluded_calls"]=excluded
        add("surface_graph_observation",meta,R.surface_size(surfaces),lambda c,d:R.surface_session(x,res,c,d,surfaces,sub=True,exclude_calls=excluded))
    try:inputs=I.sites(x,res)
    except (PatchError,ValueError):inputs=[]
    if inputs:
        try:
            code,hooks=I.append(x,res,c,d,b"",[],inputs,poll_only=True)
            if not fits(pair,c,d,len(code),I.SIZE):raise PatchError("Input workspace exhausted")
            from .engine_experiments import storage_check
            storage_check(x,res,c,len(code),exec=True);storage_check(x,res,d,I.SIZE,write=True)
            recs=[Recipe("unified-input-code","Observe controller input",c,bytes(len(code)),code,category="diagnostics")]
            recs.extend(Recipe(f"unified-input-{i}","Observe controller poll",v,x.read_va(v,len(b)),b,category="diagnostics") for i,(v,b) in enumerate(hooks))
            if any(overlaps(r,q) for r in recs for q in recipes) or (protected is not None and any(protected.read_va(r.va,len(r.expected))!=r.expected for r in recs)):raise PatchError("Input hook overlaps")
            recipes.extend(recs);links.extend(hooks)
            parts.append({"kind":"input_observation","code_va":c,"code_bytes":len(code),"state_va":d,"state_bytes":I.SIZE,"input_sites":inputs,"poll_only":True});c=align(c+len(code))
        except (PatchError,ValueError) as exc:blocked.append({"kind":"input_observation","reason":str(exc)})
    if len([v for v in parts if v["kind"]!="input_observation"])<2:raise PatchError("Fewer than two independent diagnostic components")
    session=checked_session(x,recipes) if protected is None else checked_session(protected,[replace(r,expected=protected.read_va(r.va,len(r.new))) if r.va in overlay_calls else r for r in recipes])
    from .xbe import Xbe
    parsed=Xbe(session.xbe.data)
    if parsed.thunk_addr!=x.thunk_addr:raise PatchError("Unified thunk moved")
    return session,session.xbe.read_va((start or (code0,state0))[0],c-(start or (code0,state0))[0]),links,parts,blocked

def decode(x,parts,read,*,coherent=None):
    results=[];errors=[];input_result=None
    for i,p in enumerate(parts):
        k=p["kind"];va=p["state_va"];n=p["state_bytes"]
        try:
            if k=="allocation_lifetime_observation":v=M.sample(read,va,p["ledger_pairs"])
            else:
                first=read(va,n);last=read(va,n)
                if k=="memory_timing_observation":
                    import struct
                    if first[24:28]!=last[24:28] or first[36:52]!=last[36:52] or first[156:]!=last[156:] or struct.unpack_from("<I",first,4)[0] or struct.unpack_from("<I",last,4)[0]:raise DebugError("Metrics changing")
                    v=L.decode_metrics(last)
                elif k=="scanout_observation":
                    import struct
                    if first[4:40]!=last[4:40] or first[60:76]!=last[60:76] or struct.unpack_from("<I",last,4)[0]:raise DebugError("Scanout changing")
                    v=S.decode(last)
                elif k=="allocation_observation":v=A.decode(x,p["allocation_calls"],first,last,av_calls=p["combined_av_calls"])
                else:
                    if first!=last and coherent is not None and k!="input_observation":
                        with coherent():first=read(va,n);last=read(va,n)
                    if first!=last and k!="input_observation":raise DebugError("Component changing")
                    if k=="arena_highwater_observation":v=R.arena_decode(last,p["arena_spec"])
                    elif k=="surface_graph_observation":v=R.surface_decode(last,p["surface_sites"])
                    elif k=="fmv_continuous_observation":
                        from .fmv_continuous import summarize
                        v=summarize(last);v["fault_flags"]=int(v["coverage_fault"]);v["fmv_trace_events"]=v["total_selected_events"]
                    elif k=="fmv_resource_trace":
                        from .fmv_resource_trace import summarize
                        v=summarize(last);v["fault_flags"]=int(v["coverage_fault"]);v["fmv_trace_events"]=v["events"]
                    elif k=="input_observation":input_result=I.decode(last,poll_only=True);continue
                    else:raise DebugError("Unknown unified component")
            results.append({"component":i,"kind":k,**v})
        except (DebugError,PatchError,ValueError,OSError) as exc:errors.append({"component":i,"kind":k,"reason":str(exc)[:120]})
    return {"components":results,"component_errors":errors,"input_observation":input_result,"fault_flags":int(any(v.get("fault_flags") for v in results))}
