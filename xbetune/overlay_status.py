"""Explicit overlay preparation, immutable byte checks and bounded public status.

No guessed hook, no claim that executing Clear proves visible output.
"""
import struct
from .patch import PatchError

MODES=("none","basic","advanced")
REASONS=("none","backbuffer_unresolved","presentation_unresolved","clear_abi_unresolved","imports_unresolved","storage_unavailable","graphics_contract","linked_executable","not_eligible","cancelled","other")
STATES=("not_requested","not_installed","installed_bytes_verified","recorded_legacy")

def reason_code(exc):
    msg=str(exc).lower()
    if "cancel" in msg or "stopped" in msg:return "cancelled"
    if "backbuffer" in msg or "device-request replay" in msg or "target differ" in msg:return "backbuffer_unresolved"
    if "clear" in msg:return "clear_abi_unresolved"
    if "presentation" in msg:return "presentation_unresolved"
    if "import" in msg:return "imports_unresolved"
    if any(v in msg for v in ("padding","storage","workspace","xploder","budget")):return "storage_unavailable"
    if any(v in msg for v in ("shader","recorded command","graphics contract")):return "graphics_contract"
    return "other"

def installed(mode,digest,heartbeat=False):
    return {"requested":mode,"status":"installed_bytes_verified","reason":"none","candidate_sha256":digest,
            "heartbeat":bool(heartbeat),"runtime_verified":False,"ini_visibility_control":False}

def verify_payload(x,recs,review,*,heartbeat=False,observability=False,live_default=None):
    """Verify actual file-backed state, code, and direct CALL target."""
    from . import compact_overlay as C
    chosen={}
    for suffix in ("state","code"):
        items=[r for r in recs if r.id.endswith("-"+suffix)]
        if len(items)!=1:raise PatchError("Incomplete overlay payload: "+suffix)
        chosen[suffix]=items[0]
    hooks=[r for r in recs if r.id.endswith("-hook") and not r.id.endswith("-alloc-hook")]
    if not 1<=len(hooks)<=16 or len({r.va for r in hooks})!=len(hooks):raise PatchError("Incomplete or ambiguous overlay hooks")
    chosen["hook"]=hooks[0]
    for r in recs:
        sec=x.section_of_va(r.va)
        if not sec or not sec.flags&2 or r.va+len(r.new)>sec.vaddr+min(sec.vsize,sec.raw_size) or x.read_va(r.va,len(r.new))!=r.new:
            raise PatchError("Overlay bytes are not installed at the recorded location")
    state,code,hook=(chosen[k] for k in ("state","code","hook"))
    if (state.va,code.va,hook.va)!=(review["state"],review["cave"],review["call"]):raise PatchError("Overlay placement differs")
    if any(len(r.new)!=5 or r.new[0]!=0xe8 or r.va+5+struct.unpack_from("<i",r.new,1)[0]!=code.va for r in hooks):raise PatchError("Overlay CALL target differs")
    if not x.section_of_va(code.va).executable or not x.section_of_va(state.va).writable or x.section_of_va(state.va).executable:raise PatchError("Overlay section permissions differ")
    if observability:
        offset=C.observation_offset(review["origin_x"],review["origin_y"],review["scale"],review["mode"],heartbeat)
        expected=bytes(12)+(struct.pack("<III",0xffffffff,0xffffffff,0) if live_default is not None else b"")
        if len(state.new)!=offset+len(expected) or state.new[offset:]!=expected:raise PatchError("Overlay observation state differs")

def placement_evidence(x,recs,review):
    """File-level evidence, deliberately not a runtime execution claim."""
    rows={}
    for suffix in ("code","state"):
        r=next(v for v in recs if v.id.endswith("-"+suffix))
        sec=x.section_of_va(r.va)
        rows[suffix]={"section":sec.name,"va":r.va,"raw_offset":x.va_to_off(r.va),"bytes":len(r.new),"preloaded":bool(sec.flags&2)}
    rows["presentation_calls"]=[{"va":r.va,"original_target":r.va+5+struct.unpack_from("<i",r.expected,1)[0],"redirect_target":r.va+5+struct.unpack_from("<i",r.new,1)[0]} for r in recs if r.id.endswith("-hook") and not r.id.endswith("-alloc-hook")]
    rows["clear_va"]=review["clear"]
    rows["runtime_execution_verified"]=False
    rows["visible_pixels_verified"]=False
    return rows

def execution_assessment(execution,control=None):
    if not isinstance(execution,dict):return "counters_unavailable"
    entries,attempts,returns=(execution.get(k) for k in ("hook_entries","draw_attempts","draw_returns"))
    if any(type(v)!=int or not 0<=v<=0xffffffff for v in (entries,attempts,returns)):return "counters_unavailable"
    if not entries and not attempts and not returns:return "no_hook_execution_observed"
    if not attempts and not returns:return "hook_observed_no_drawing"
    if attempts and not returns:return "draw_entered_no_return_observed"
    if returns:return "clear_return_observed_visibility_unverified"
    return "counters_inconclusive"

def attempt(folder,s,packer="",converter="",mode="none",heartbeat=False,*,reviewed=False,helper=None,progress=lambda t:None,stopped=lambda:False,analysis_cache=None):
    from . import auto_pipeline as A,overlay_checkout as O
    from .analysis import ScanCancelled
    if mode not in MODES:raise PatchError("Invalid overlay selection")
    if s.get("phase")!="test":return s,None
    start_hidden=mode=="none" and s.get("overlay_remote_when_hidden") is True
    if mode=="none" and not start_hidden:
        if not s.get("overlay_parent"):
            s["current"]["overlay_status"]={"requested":"none","status":"not_requested","reason":"none"}
            A.save(folder,s)
        return s,None
    if reviewed is not True:raise PatchError("Overlay requires explicit approval")
    analysis_cache={} if analysis_cache is None else analysis_cache
    reason=None;detail=""
    if s.get("overlay_parent") and s.get("current",{}).get("overlay_status",{}).get("status")=="installed_bytes_verified":return s,None
    if stopped():reason="cancelled"
    elif not O.eligible(s):
        reason="linked_executable" if str(s["current"].get("key","")).startswith("multi:") else "not_eligible"
        detail="This executable or test preparation is not eligible for the standard overlay."
    else:
        progress("Preparing selected diagnostic overlay…")
        try:return O.prepare(folder,s,packer,converter,mode,heartbeat,reviewed=True,helper=helper,progress=progress,stopped=stopped,start_hidden=start_hidden,analysis_cache=analysis_cache)
        except (PatchError,ScanCancelled,ValueError,RuntimeError,OSError,KeyError) as exc:
            reason=reason_code(exc);detail=str(exc)[:320]
            s=A.load(folder)
            if s.get("overlay_parent") and s.get("current",{}).get("overlay_status",{}).get("status")=="installed_bytes_verified":
                # Media preparation may fail after the verified executable
                # was committed. Do not mislabel it as clean or absent.
                return s,None
    s["current"]["overlay_status"]={"requested":mode,"status":"not_installed","reason":reason,
                                    "detail":detail,"runtime_verified":False,**({"live_mode_control":True} if start_hidden else {})}
    A.save(folder,s)
    progress("Overlay not installed: "+reason.replace("_"," "))
    if reason in ("backbuffer_unresolved","presentation_unresolved","clear_abi_unresolved","imports_unresolved","storage_unavailable","graphics_contract") and O.eligible(s) and not stopped():
        try:
            from .native_overlay import prepare as native
            from pathlib import Path
            parent,_=A.current_manifest(folder,s)
            result=native(parent,folder,unified=True,progress=progress,stopped=stopped,helper=helper,analysis_cache=analysis_cache)
            s["current"]["overlay_status"]["native_diagnostic"]={"directory":Path(result["folder"]).name,"status":result["status"],"controls":len(result.get("controls",[]))}
            s["last_native_overlay_diagnostic"]=dict(s["current"]["overlay_status"]["native_diagnostic"])
        except (PatchError,ScanCancelled,ValueError,RuntimeError,OSError,KeyError) as exc:
            s["current"]["overlay_status"]["native_failure"]=str(exc)[:320]
            if not stopped():
                try:
                    from .passive_overlay_probe import prepare as passive
                    from pathlib import Path
                    result=passive(folder,s,progress=progress,stopped=stopped,helper=helper)
                    s["current"]["overlay_status"]["passive_diagnostic"]={**result,"directory":Path(result["directory"]).name}
                except (PatchError,ScanCancelled,ValueError,RuntimeError,OSError,KeyError) as fallback:
                    s["current"]["overlay_status"]["passive_failure"]=str(fallback)[:320]
        A.save(folder,s)
    return s,analysis_cache.get("analysis")

def describe(current,preference="none"):
    st=current.get("overlay_status") or {}
    if not st and str(current.get("key","")).startswith("overlay:"):
        return ["Legacy overlay export recorded; runtime visibility unknown. Reprepare for execution counters."]
    mode=st.get("requested",preference)
    if mode=="none" and not st.get("live_mode_control"):return ["Not requested — clean test."]
    if st.get("status")=="installed_bytes_verified" and st.get("candidate_sha256")==current.get("sha256"):
        detail="None / Basic / Advanced can be switched in the connected debugger." if st.get("live_mode_control") else "Standard overlay is not INI-controlled."
        lines=[("Starts hidden" if mode=="none" else mode.title()+" requested")+" · code, state and CALL bytes verified in exported XBE.",
                "Runtime execution and visible pixels: not verified. "+detail]
        if st.get("sdk_profile"):lines.append(st["sdk_profile"])
        if st.get("storage_backend"):lines.append("Storage: "+("32 KiB isolated RX/RW workspace" if st["storage_backend"]=="shared_workspace" else "existing reserved RX/RW sections" if st["storage_backend"]=="existing_workspace" else "legacy verified padding fallback"))
        if st.get("dimension_source")=="exact_ltcg_request_replay":lines.append("LTCG device requests checked by exact replay. Active backbuffer dimensions and framebuffer usage are not measured.")
        return lines
    if st.get("status")=="not_installed":
        lines=[mode.title()+" requested · NOT INSTALLED — clean test.",
                st.get("detail") or st.get("reason","unknown").replace("_"," ")]
        if st.get("native_diagnostic"):lines.append("Independent native diagnostics prepared (no visible overlay): "+st["native_diagnostic"]["directory"])
        elif st.get("passive_diagnostic"):lines.append("Separate no-drawing diagnostic prepared automatically. The active gameplay candidate is unchanged.")
        elif st.get("passive_failure"):lines.append("No-drawing diagnostic unavailable: "+st["passive_failure"])
        return lines
    return [str(mode).title()+" requested · NOT INSTALLED in this clean candidate. No overlay should appear."]

def clean_public(value):
    if not isinstance(value,dict):return None
    mode=value.get("requested");state=value.get("status");reason=value.get("reason");visibility=value.get("visibility")
    if mode not in MODES or state not in STATES or reason not in REASONS or visibility not in ("unknown","visible","missing"):return None
    if state=="not_requested" and (mode!="none" or reason!="none" or visibility!="unknown"):return None
    live=value.get("live_mode_control") is True
    if "live_mode_control" in value and not live:return None
    if state!="not_requested" and mode=="none" and not live:return None
    if state=="not_requested" and live:return None
    if state=="not_installed" and (reason=="none" or visibility!="unknown"):return None
    if state in ("installed_bytes_verified","recorded_legacy") and reason!="none":return None
    return dict(requested=mode,status=state,reason=reason,visibility=visibility,**({"live_mode_control":True} if live else {}))

def for_report(current,manifest,obs):
    st=current.get("overlay_status")
    if not st:
        info=manifest.get("testing_overlay")
        if not info:return None
        st={"requested":info.get("mode"),"status":"recorded_legacy","reason":"none"}
    if st.get("status")=="installed_bytes_verified" and st.get("candidate_sha256")!=manifest.get("patched_sha256"):return None
    visibility=obs.get("overlay_visibility","unknown") if st.get("status") in ("installed_bytes_verified","recorded_legacy") else "unknown"
    return clean_public({**st,"visibility":visibility})

def decode_execution(raw):
    if len(raw)!=12:raise ValueError("Invalid overlay counter size")
    entries,attempts,returns=struct.unpack("<III",raw)
    # Counters wrap independently; do not fabricate a crash classification
    # from an inconsistent snapshot or a wrap boundary.
    return {"hook_entries":entries,"draw_attempts":attempts,"draw_returns":returns,
            "hook_execution_observed":True if entries or attempts or returns else None,
            "draw_return_observed":True if returns else None,"visible_pixels_verified":False}
