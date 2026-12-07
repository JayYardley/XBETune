"""Very narrow, reversible original-mode FMV experiment.

Never patch global pixel-format literals. Change a single isolated helper's
selector argument and its linked decoder conversion together. Structural
coverage and observed baseline are not proof of correct pixels or RAM.
No HD composition until separately qualified; no automatic deployment.
"""
from . import fmv_selector as S,fmv_copy_flow as C,fmv_resource_link as L,fmv_lifetime_audit as A
from .patch import Recipe,PatchError
from .engine_experiments import direct_target,stack_abi
from .disasm import parse_imm
from .texture_composite_paths import api
from . import fmv_resource_trace as F

CATEGORY="original-mode movie texture memory"
TOUCH="fmv_native_format"
STAGE="original-mode-memory-optimization"
GROUP="prehd-fmv-"
MAX_CALLER_BYTES=8192

def edit_push(x,res,va,old,new):
    """Only full decoded PUSH imm8/imm32 instructions, same size and length."""
    rows=[r for r in res.disasm_function(va) if r[0]==va]
    if len(rows)!=1:return None
    _,n,m,o=rows[0]
    if m!="push" or parse_imm(o)!=old or not 0<=new<=127:return None
    sec=x.section_of_va(va)
    if not sec or not sec.executable or not sec.flags&2 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size):return None
    if any(va+i in res.xrefs or va+i in res.branch_destinations for i in range(1,n)):return None
    if n==2:before,after=bytes([0x6a,old]),bytes([0x6a,new])
    elif n==5:before,after=bytes([0x68])+old.to_bytes(4,"little"),bytes([0x68])+new.to_bytes(4,"little")
    else:return None
    if x.read_va(va,n)!=before or before==after:return None
    return va,before,after

def minimal_helper(res,lead):
    """No unrelated selector uses, writes, additional calls or branches.
    Only prologue, exact format diamond, seven pushes, creation, epilogue.
    """
    fn=lead["function_va"];ins=res.disasm_function(fn)
    if len(ins)!=17 or not all(S._contiguous(a,b) for a,b in zip(ins,ins[1:])):return False
    if ins[0][2:]!=("push","ebp") or ins[1][2:]!=("mov","ebp, esp"):return False
    if ins[2][0]!=lead["compare_va"] or ins[7][0]!=lead["join_va"]:return False
    if ins[-2][2:]!=("pop","ebp") or ins[-1][2:]!=("ret",""):return False
    if ins[14][0]!=lead["local_format_consumer"]["call_va"] or ins[14][2]!="call":return False
    if any(v[2]!="push" for v in ins[7:14]):return False
    if ins[7:14][2][3]!=lead["result_register"]:return False
    # Only the format push may use the selected register; selector stack
    # argument itself must not be reused in texture dimensions/usage.
    import re
    from .disasm import parse_mem
    for i,v in enumerate(ins[7:14]):
        if i==2:continue
        op=v[3]
        if re.search(r"\b"+lead["result_register"]+r"\b",op):return False
        if parse_imm(op) is not None:continue
        mem=parse_mem(op)
        if not mem or mem[:2]!=("ebp",None) or mem[3] not in (8,12,16,20) or mem[3]==8+4*lead["argument_index"]:return False
    return True

def _audit_ok(a,link):
    if a.get("status")!="literal_audit" or a.get("truncated"):return False
    rows={r["slot_va"]:r for r in a.get("slots",[])}
    tex=rows.get(link["texture_slot_va"]);surf=rows.get(link["surface_slot_va"])
    if not tex or not surf or len(rows)!=2:return False
    if any(r.get("unresolved_reference_leads")!=0 for r in (tex,surf)):return False
    t,s=tex["counts"],surf["counts"]
    if set(t)-{"creation_output_address","surface_accessor_read","texture_binding_lead","release_call_lead","slot_clear"}:return False
    if set(s)-{"surface_accessor_store","surface_lock_read","unlock_call_lead","release_call_lead","slot_clear"}:return False
    return (t.get("creation_output_address")==1 and t.get("surface_accessor_read")==1
        and t.get("texture_binding_lead",0)>=1 and t.get("release_call_lead",0)>=1
        and s.get("surface_accessor_store")==1 and s.get("surface_lock_read")==1
        and s.get("release_call_lead",0)>=1)

def structural(x,res):
    """Fresh original-relative reconstruction; absence of eligibility is normal."""
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():return []
    selectors=S.inspect(x,res);copies=C.inspect(x,res)
    links=L.inspect(x,res,selectors,copies)
    if any(v.get("truncated") for v in (selectors,copies,links)) or len(links["links"])!=1:return []
    link=links["links"][0]
    if link.get("multiple_indexed_creation_leads") or link.get("multiple_indexed_accessor_leads") or link["conversion_value"]!=3:return []
    leads=[v for v in selectors["leads"] if v["function_va"]==link["selector_function_va"] and v.get("local_format_consumer",{} ) and v["local_format_consumer"]["call_va"]==link["creation_call_va"]]
    dec=[v for v in copies["leads"] if v["copy_call_va"]==link["copy_call_va"]]
    if len(leads)!=1 or len(dec)!=1:return []
    lead,copy=leads[0],dec[0]
    if lead.get("indexed_direct_callers")!=1 or lead.get("unresolved_indexed_callers") or lead.get("caller_count_capped"):return []
    callers=lead.get("literal_callers",[])
    if len(callers)!=1 or callers[0]["argument_source"]!="immediate_push":return []
    caller=callers[0];old=caller["selector_value"];new=lead["tested_selector"]
    if old==new or lead["equal_literal"]!=0x11 or lead["other_literal"]!=0x1e:return []
    if not minimal_helper(res,lead):return []
    fn=lead["function_va"];call=caller["call_va"]
    # No unaccounted indexed entry/reference to selector helper or branch
    # interiors. Unknown computed references are still not proven absent.
    if any(ref!=call for ref in res.xrefs.get(fn,[])):return []
    ins=res.disasm_function(fn)
    if any(v[0] in res.xrefs for v in ins[1:]):return []
    if any(v[0] in res.branch_destinations for v in ins[1:] if v[0] not in (lead["branch_vas"][-1],lead["join_va"])):return []
    try:
        _,target=direct_target(x,res,call)
        if target!=fn:return []
        stack_abi(res,fn,0)
        _,ct=direct_target(x,res,link["creation_call_va"])
        if api(res,ct)!="D3DDevice_CreateTexture":return []
        stack_abi(res,ct,28)
    except (PatchError,ValueError,KeyError):return []
    # Check the entire caller setup again; not a free-form edited immediate.
    parent=res.func_at(call)
    if not parent or not 0<parent.size<=MAX_CALLER_BYTES:return []
    actual=S.caller_argument(res.disasm_function(call),call,fn,lead["argument_index"],external_joins=res.branch_destinations)
    if actual!=caller:return []
    if any(v[0] in res.branch_destinations for v in res.disasm_function(call) if v[0]==caller["selector_push_va"]):return []
    if not _audit_ok(A.inspect(x,res,links),link):return []
    # Require exactly one recognized copy through this surface and the
    # original locked-rectangle pitch and pixel pointer, not a fixed pitch.
    if not copy.get("same_local_pitch_and_pointer_lead") or copy["conversion_value"]!=3:return []
    a=edit_push(x,res,caller["selector_push_va"],old,new)
    b=edit_push(x,res,copy["conversion_push_va"],3,10)
    if not a or not b or a[0]==b[0]:return []
    return [a,b]

def candidates(x,res):
    from .test_lab import Experiment
    edits=structural(x,res)
    if not edits:return []
    group=GROUP+f"{edits[0][0]:x}"
    ids=[group+"-selector",group+"-conversion"]
    recipes=tuple(Recipe(key,title,va,before,after,category=CATEGORY,group=group,depends_on=[ids[1-i]],confidence="probable")
        for i,(key,title,(va,before,after)) in enumerate(zip(ids,("Select native RGB565 texture","Select matching Bink RGB565 conversion"),edits)))
    return [Experiment(STAGE,"Original-resolution FMV texture format experiment",
        "Try an existing 16-bit texture mode with a coordinated decoder conversion; unchanged movie dimensions and original lock pitch.",
        "ready",("Unique minimal selector and linked decoder; selected literal resource references audited; same-length atomic edits.",),
        ("Experimental. Check full in-game movie, colours, audio and return to gameplay. Physical RAM, decoder compatibility and aliases unverified. Do not use for HD until separately qualified.",),
        recipes,"probable",(TOUCH,),(640,480))]

def baseline(s):
    """Only locally accepted native observations from matching original/hardware."""
    from .native_research import accepted,_healthy
    from .fmv_continuous import clean as clean_continuous
    for _,r in accepted(s):
        if not _healthy(r):continue
        if r.get("kind")==F.MODE:
            v=F.clean(r)
            if v and not v["coverage_fault"] and v["status"]=="selected_ordered_chain_observed" and not v["counts"]["creation_failures"] and v["compatible_32bit_copy_entries"]>0:
                return True
        elif r.get("kind")=="fmv_continuous_observation":
            v=clean_continuous(r)
            if v and not v["coverage_fault"] and not v["lifecycle_events_omitted"] and not v["counts"]["creation_failures"] and not v["counts"]["ambiguous_lifecycle_events"] and v.get("recent_compatible_32bit_pairs",0)>0:
                return True
    return False

def eligible(x,res,s):
    return candidates(x,res) if s.get("source_sha256")==x.sha256() and baseline(s) else []

def preflight(x,res,exp):
    rows=[r for r in exp.recipes if r.category==CATEGORY or (r.group or "").startswith(GROUP)]
    if not rows:return []
    if exp.key!=STAGE or len(rows)!=len(exp.recipes) or tuple(exp.touched)!=(TOUCH,):
        return ["FMV format experiment must remain independent of HD and other edits"]
    def signature(r):return (r.id,r.va,r.expected,r.new,r.category,r.group,tuple(sorted(r.depends_on)),tuple(r.conflicts_with))
    if not any(sorted(map(signature,e.recipes))==sorted(map(signature,rows)) for e in candidates(x,res)):
        return ["FMV format experiment differs from freshly reconstructed atomic pair"]
    return []

def outcome(s,obs):
    """No extra prompt; existing stage checklist distinguishes untested FMV."""
    if obs.get("outcome")!="works":return obs
    checks=(s.get("ui_checklists") or {}).get((s.get("current") or {}).get("directory"),[])
    if isinstance(checks,list) and {"gameplay","fmv"}.issubset(checks):return obs
    return {**obs,"outcome":"unknown"}
