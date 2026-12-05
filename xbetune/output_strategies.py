"""Source-mode first strategy inventory; existing 720p is never a prerequisite.

Direct backbuffer rendering is a positive local observation only; no
absence-of-compositor inference. No injection authority is granted here.
"""
from .disasm import branch_target
from .texture_composite_paths import scan as composite_scan
from .scale_paths import scan as scale_scan

LIMIT=256
DRAW={"D3DDevice_DrawVerticesUP","D3DDevice_DrawVertices","D3DDevice_DrawIndexedVertices","D3DDevice_DrawIndexedVerticesUP"}
PRESENT={"D3DDevice_Present","D3DDevice_Swap"}

def direct_backbuffer_leads(x,res):
    direct=[]
    # Positive draw/present sequence after explicit backbuffer binding:
    # use conventional local argument provenance, not global symbol counts.
    from .texture_composite_paths import api
    from .surface_provenance import slot,absolute_out
    from .disasm import split_ops,parse_imm
    funcs=getattr(res,"funcs",{})
    selected=[(va,f) for va,f in sorted(funcs.items()) if any(api(res,t) in ("D3DDevice_GetBackBuffer","D3DDevice_GetBackBuffer2") for _,t in f.calls)]
    truncated=len(selected)>LIMIT
    total=0
    for fn,f in selected[:LIMIT]:
        if f.size>4096*15:truncated=True;continue
        ins=res.disasm_function(fn)
        if len(ins)>4096 or total+len(ins)>32768:truncated=True;continue
        total+=len(ins);joins=set(getattr(res,"branch_destinations",()))
        joins.update(t for _,_,m,o in ins if m!="call" and (t:=branch_target(m,o)) is not None)
        args=[];regs={};slots={};bound=False;draw=None;binding=None;prev=None
        def reset():
            nonlocal bound,draw,binding
            args.clear();regs.clear();slots.clear();bound=False;draw=binding=None
        def value(op):
            if op in ("eax","ebx","ecx","edx","esi","edi"):return regs.get(op)
            v=parse_imm(op)
            if v is not None:return ("imm",v)
            a=slot(x,op)
            return slots.get(a) if a is not None else None
        for va,n,m,o in ins:
            if (prev is not None and prev!=va) or va in joins:reset()
            prev=va+n;p=split_ops(o)
            if m=="nop":continue
            if m=="mov" and len(p)==2 and not args:
                v=value(p[1]);dst=p[0]
                if dst in ("eax","ebx","ecx","edx","esi","edi"):
                    regs[dst]=v;continue
                a=slot(x,dst,write=True)
                if a is not None and a not in slots:slots[a]=v;continue
                reset();continue
            if m=="push" and len(p)==1 and len(args)<16:args.append(value(p[0]));continue
            if m!="call" or n!=5:reset();continue
            name=api(res,branch_target(m,o));a=list(reversed(args));args.clear();regs.clear()
            if name=="D3DDevice_GetBackBuffer2" and a==[("imm",0)]:regs["eax"]=("backbuffer",va)
            elif name=="D3DDevice_GetBackBuffer" and len(a)==3 and a[:2]==[("imm",0),("imm",0)]:
                addr=absolute_out(x,a[2])
                if addr is None or addr in slots:reset();continue
                slots[addr]=("backbuffer",va)
            elif name=="D3DDevice_SetRenderTarget" and len(a)==2 and a[0] and a[0][0]=="backbuffer":
                bound=True;binding=va;draw=None
            elif name=="D3DDevice_DrawVerticesUP" and len(a)==4 and bound:draw=va
            elif name in PRESENT:
                if bound and draw is not None and len(a)==(1 if name=="D3DDevice_Swap" else 4) and all(v==("imm",0) for v in a):
                    if len(direct)>=LIMIT:truncated=True;break
                    direct.append({"function_va":fn,"binding_call_va":binding,"draw_call_va":draw,"presentation_call_va":va})
                reset()
            else:reset()
    return direct,truncated

def inventory(x,res):
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():raise ValueError("Analysis identity mismatch")
    findings=[f for f in getattr(res,"findings",()) if f.category=="resolution_setup" and f.data.get("linked")]
    sizes=sorted({(f.data.get("width"),f.data.get("height")) for f in findings[:LIMIT]
                  if all(type(f.data.get(k))==int and 1<=f.data[k]<=4096 for k in ("width","height"))})
    sd=[list(s) for s in sizes if s[1]<=576];hd_sizes=[list(s) for s in sizes if s[1]>=720]
    composite=composite_scan(x,res);scaling=scale_scan(x,res)
    hybrid=composite_scan(x,res,hybrid=True)
    known_sd=[r for r in composite["rows"] if r["kind"]=="explicit_viewport_composite" and r["output_dimensions"][1]<=576]
    known_hd=[r for r in composite["rows"] if r["kind"]=="explicit_viewport_composite" and r["output_dimensions"]==[1280,720]]
    direct,direct_truncated=direct_backbuffer_leads(x,res)
    truncated=len(findings)>LIMIT or direct_truncated or composite["truncated"] or scaling["truncated"] or hybrid["truncated"]
    from .graphics_contracts import inventory as contract_inventory,strategy_policy
    from .surface_budget import presentation
    from .tile_budget import presentation_scenario
    policy=strategy_policy()
    contracts=contract_inventory(res)
    from .effective_state import inventory as state_inventory
    from .adaptive_controller import capability as adaptive_capability
    state=state_inventory(contracts)
    budgets=[{"dimensions":[f.data.get("width"),f.data.get("height")],
              **presentation({**f.data.get("fields",{}),"width":f.data.get("width"),"height":f.data.get("height")}),
              "tiled_scenario":presentation_scenario({**f.data.get("fields",{}),"width":f.data.get("width"),"height":f.data.get("height")})}
             for f in findings[:LIMIT]]
    from .direct_scene_probe import feasibility
    injection=feasibility(x,res)
    from .frame_lifecycle import inventory as lifecycle_inventory
    lifecycle=lifecycle_inventory(x,res,direct)
    from .persistent_scene_probe import identities,payloads,storage_size
    from .xploder_adapter import shared_plan
    from .patch import PatchError
    from .display_compatibility import COLOR
    for label,draw,capture,copy,hd in (("bounded_reuse_experiment",False,False,False,False),("bounded_draw_reuse_experiment",True,False,False,False),("bounded_game_draw_experiment",True,True,False,False),("bounded_frame_copy_experiment",True,False,True,False),("bounded_hd_region_experiment",True,False,True,True)):
        try:
            identity=identities(x,res,draw=draw,capture=capture,copy=copy,hd=hd)
            cfg,call=identity[:2];n=len(payloads(call,call&~3,*identity)[0])
            shared_plan([("reuse-code","code",n),("reuse-state","data",storage_size(cfg))])
            lifecycle[label]={"eligible_for_review":True,"code_bytes":n,"data_bytes":storage_size(cfg),
                "known_device_boundary_sites":len(identity[-1]),"presentation_limit":None if capture else 3,
                "selected_draw_entry_limit":3 if capture else None,
                "nominal_private_pixel_bytes":cfg["nominal_pixel_bytes"]+(1280*720*COLOR[cfg["color_format"]] if draw else 0),
                "guest_verified":False,"display_mode_changed":False,"hd_mode_requested":hd,
                "strategy_classification":"scaled_diagnostic" if hd else "diagnostic_only",
                "automatic_gameplay_eligible":False,
                "nominal_added_hd_backbuffer_bytes":(1280*720-640*480)*COLOR[cfg["color_format"]] if hd else 0}
        except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError) as exc:
            lifecycle[label]={"eligible_for_review":False,"reason":str(exc)[:240],"guest_verified":False}
    try:
        identity=identities(x,res,generation=True)
        cfg,call=identity[:2];n=len(payloads(call,call&~3,*identity)[0])
        shared_plan([("recreation-code","code",n),("recreation-state","data",storage_size(cfg))])
        lifecycle["bounded_recreation_experiment"]={"eligible_for_review":True,"code_bytes":n,"data_bytes":storage_size(cfg),
            "maximum_generations":2,"maximum_binding_rounds":6,"guest_verified":False,"automatic_gameplay_eligible":False}
    except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError) as exc:
        lifecycle["bounded_recreation_experiment"]={"eligible_for_review":False,"reason":str(exc)[:240],"guest_verified":False}
    return {"frame_lifecycle":lifecycle,"direct_scene_injection":injection,
            "quality_policy":policy,"graphics_contracts":contracts,"effective_state":state,
            "adaptive_capability":adaptive_capability(),"hybrid_composite_leads":hybrid["counts"].get("hybrid_viewport_composite",0),
            "nominal_presentation_budgets":budgets,"schema":"xbetune-output-strategies-v1","source_sd_dimensions":sd,"source_hd_dimensions":hd_sizes,
            "native_hd_conversion_lead":bool(sd or hd_sizes),"sd_composite_leads":len(known_sd),"hd_composite_leads":len(known_hd),
            "explicit_backbuffer_draw_leads":direct,"existing_scale_calls":scaling["counts"]["scale_calls"],
            "new_compositor_required_if_no_other_route":True,"new_compositor_implemented":False,
            "existing_hd_required":policy["existing_hd_required"],"truncated":truncated,
            "interpretation":"Original-source mode leads, not verified active rendering. Native direct conversion remains available without any compositor. Missing recognized paths do not prove absence."}
