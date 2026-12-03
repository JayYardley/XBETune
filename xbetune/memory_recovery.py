"""Targeted, original-byte memory recovery for failed resolution plans.

Do not guess heap limits. Only reduce a recognized presentation structure's
buffer count or documented multisample mode when the exact dimension edits
are present in the parent experiment. No change to the requested resolution.
"""
from dataclasses import replace
import struct
from .patch import Recipe
from .reports import plan_hash
from .research_patch import _checked_immediate
from . import test_lab as lab,plan

FAILURES={"black_screen","freeze","crash","slow","fmv"}
SAMPLES={"2x":2,"4x":4,"9x":9}

def observed_failure(report,history,source,hardware):
    """Only a sample tied to the exact local test identity is a priority hint."""
    from .reports import hardware_key
    if not isinstance(report,dict) or report.get("report_id")!=history.get("report_id"):return False
    if report.get("source_sha256")!=source or report.get("patched_sha256")!=history.get("sha256"):return False
    if report.get("plan_sha256")!=history.get("key","").removeprefix("plan:"):return False
    if report.get("baseline")!="yes" or hardware_key(report)!=hardware_key({"hardware":hardware}):return False
    sample=report.get("stage_probe")
    if not isinstance(sample,dict) or sample.get("mode")!="allocation":return False
    a,b,c=(sample.get(k) for k in ("entered","returned","null_returns"))
    return all(type(v)==int and 0<=v<=0xffffffff for v in (a,b,c)) and 0<c<=b<=a

def _site_recipe(xbe,site,new,label,parent):
    if not site or not _checked_immediate(xbe,site):return None
    old=struct.pack("<I",site["imm"]);raw=struct.pack("<I",new)
    if old==raw or xbe.read_va(site["imm_va"],4)!=old:return None
    if any(v.va<site["imm_va"]+4 and site["imm_va"]<v.va+len(v.new) for v in parent.recipes):return None
    return Recipe(f"memory-recovery:{site['imm_va']:x}:{label}","Reduce identified "+label,site["imm_va"],old,raw,
                  category="memory-recovery",confidence="probable",depends_on=[v.id for v in parent.recipes])

def variants(xbe,res,parent):
    if not parent.ready or not parent.recipes or parent.key.startswith("research-memory-recovery-"):return []
    if parent.target!=(1280,720):return []
    out=[];seen=set()
    # Only match the exact width/height writes of this parent, not a different
    # mode branch or other structure with coincidentally equal dimensions.
    edits={(v.va,v.expected,v.new) for v in parent.recipes}
    for f in getattr(res,"findings",()):
        if f.category!="resolution_setup":continue
        data=f.data;fields=data.get("fields") or {}
        if not data.get("linked") and (len(fields)<3 or fields.get("BackBufferFormat") not in (5,6,7,0x11,0x12,0x1e)):continue
        sites={v["role"]:v for v in data.get("sites",())}
        if not {"width","height"}<=sites.keys():continue
        valid=True;changed=False
        for role,target in zip(("width","height"),parent.target):
            site=sites[role]
            if not _checked_immediate(xbe,site):valid=False;break
            old=struct.pack("<I",site["imm"]);new=struct.pack("<I",target)
            if old!=new:
                changed=True
                if (site["imm_va"],old,new) not in edits:valid=False;break
        if not valid or not changed:continue
        additions={}
        b=sites.get("BackBufferCount")
        if b and b["imm"] in (2,3) and fields.get("BackBufferCount")==b["imm"]:
            recipe=_site_recipe(xbe,b,1,"backbuffers",parent)
            if recipe:additions["backbuffers"]=recipe
        m=sites.get("MultiSampleType")
        if m and m["imm"] in {plan.MSAA_CODES[k] for k in SAMPLES} and fields.get("MultiSampleType")==m["imm"]:
            recipe=_site_recipe(xbe,m,plan.MSAA_CODES["none"],"multisampling",parent)
            if recipe:additions["multisampling"]=recipe
        for kinds in (("backbuffers",),("multisampling",),("backbuffers","multisampling")):
            if not all(k in additions for k in kinds):continue
            extra=tuple(additions[k] for k in kinds)
            recipes=parent.recipes+extra
            key=plan_hash(recipes)
            if key in seen:continue
            exp=replace(parent,key="research-memory-recovery-"+key[:16],
                title="Experimental memory recovery · "+" + ".join(kinds),
                description="Retest the exact failed resolution plan with identified memory-cost settings reduced.",
                evidence=parent.evidence+("Matching original presentation structure; existing resolution changes preserved; "+" and ".join(kinds)+" reduced.",),
                warnings=parent.warnings+("Estimated reduction only; runtime memory availability and rendering behavior remain unverified.",),
                recipes=recipes,touched=tuple(sorted(set(parent.touched)|set(kinds))))
            if lab.preflight(xbe,res,exp)[0]:continue
            seen.add(key);out.append((len(kinds),exp))
            if len(out)>=12:return out
    return out
