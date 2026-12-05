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
COLOR_BPP={0x05:2,0x11:2,0x06:4,0x07:4,0x12:4,0x1e:4}
# Xbox depth formats; preserve format and stencil capability in all variants.
DEPTH_BPP={0x2a:4,0x2b:4,0x2c:2,0x2d:2,0x2e:4,0x2f:4,0x30:2,0x31:2}
SAMPLE_COUNTS={plan.MSAA_CODES["none"]:1,**{plan.MSAA_CODES[k]:n for k,n in SAMPLES.items()}}

def nominal_depth_savings(target,before,after):
    """One automatic depth surface, nominal bytes only, unchanged format."""
    if target!=(1280,720) or before[:2]!=after[:2]:return None
    enabled,fmt,old=before
    if enabled!=1 or fmt not in DEPTH_BPP:return None
    a,b=SAMPLE_COUNTS.get(old),SAMPLE_COUNTS.get(after[2])
    if a is None or b is None or a<b:return None
    return target[0]*target[1]*DEPTH_BPP[fmt]*(a-b)

def nominal_color_savings(target, before, after):
    """Unaligned color backbuffer bytes only; no claim about actual allocation."""
    def size(values):
        fmt,count,msaa=values
        bpp=COLOR_BPP.get(fmt)
        samples={plan.MSAA_CODES["none"]:1,**{plan.MSAA_CODES[k]:n for k,n in SAMPLES.items()}}.get(msaa)
        if bpp is None or count not in (1,2,3) or samples is None:return None
        return target[0]*target[1]*bpp*count*samples
    if target!=(1280,720) or before[0]!=after[0]:return None
    old,new=size(before),size(after)
    return old-new if old is not None and new is not None and old>new else None

def _effective_fields(xbe,fields,sites,recipes,roles=("BackBufferFormat","BackBufferCount","MultiSampleType")):
    """Require decoded, matching settings; account for exact immediate edits."""
    values=[]
    for role in roles:
        site=sites.get(role)
        if not site or fields.get(role)!=site.get("imm") or not _checked_immediate(xbe,site):return None
        va=site["imm_va"];old=struct.pack("<I",site["imm"])
        if xbe.read_va(va,4)!=old:return None
        value=site["imm"]
        for r in recipes:
            if r.va<va+4 and va<r.va+len(r.new):
                if r.va!=va or r.expected!=old or len(r.new)!=4:return None
                value=struct.unpack("<I",r.new)[0]
        values.append(value)
    return tuple(values)


def observed_failure(report,history,source,hardware):
    """Only a sample tied to the exact local test identity is a priority hint."""
    from .failure_diagnosis import matched
    diagnosis=matched(report,history,source,hardware)
    return bool(diagnosis and diagnosis["memory_priority"])

def _site_recipe(xbe,site,new,label,parent):
    if not site or not _checked_immediate(xbe,site):return None
    old=struct.pack("<I",site["imm"]);raw=struct.pack("<I",new)
    if old==raw or xbe.read_va(site["imm_va"],4)!=old:return None
    if any(v.va<site["imm_va"]+4 and site["imm_va"]<v.va+len(v.new) for v in parent.recipes):return None
    return Recipe(f"memory-recovery:{site['imm_va']:x}:{label}","Reduce identified "+label,site["imm_va"],old,raw,
                  category="memory-recovery",confidence="probable",depends_on=[v.id for v in parent.recipes])

def variants(xbe,res,parent,*,graduated=True,validate=True):
    if not parent.ready or not parent.recipes or parent.key.startswith("research-memory-recovery-"):return []
    if parent.target!=(1280,720):return []
    if any("-reset-coordinated" in (r.group or "") for r in parent.recipes):
        return coordinated_variants(xbe,res,parent,graduated=graduated,validate=validate)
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
            elif any(r.va<site["imm_va"]+4 and site["imm_va"]<r.va+len(r.new) for r in parent.recipes):
                valid=False;break
        if not valid or not changed:continue
        buffers=[];samples=[]
        b=sites.get("BackBufferCount")
        if b and b["imm"] in (2,3) and fields.get("BackBufferCount")==b["imm"]:
            for count in ([1,2] if graduated and b["imm"]==3 else [1]):
                recipe=_site_recipe(xbe,b,count,"backbuffers-"+str(count),parent)
                if recipe:buffers.append(recipe)
        m=sites.get("MultiSampleType")
        if m and m["imm"] in {plan.MSAA_CODES[k] for k in SAMPLES} and fields.get("MultiSampleType")==m["imm"]:
            for mode in (["none","2x"] if graduated and m["imm"] in (plan.MSAA_CODES["4x"],plan.MSAA_CODES["9x"]) else ["none"]):
                recipe=_site_recipe(xbe,m,plan.MSAA_CODES[mode],"multisampling-"+mode,parent)
                if recipe:samples.append(recipe)
        # Enumerate independent settings first, then bounded combinations.
        options=[(r,) for r in buffers+samples]+[(b,m) for b in buffers for m in samples]
        for extra in options:
            kinds=tuple(r.id.rsplit(":",1)[-1] for r in extra)
            recipes=parent.recipes+extra
            key=plan_hash(recipes)
            if key in seen:continue
            before=_effective_fields(xbe,fields,sites,parent.recipes)
            after=_effective_fields(xbe,fields,sites,recipes)
            savings=nominal_color_savings(parent.target,before,after) if before and after else None
            estimate=(f"Nominal color-backbuffer storage reduction: {savings} bytes (excluding pitch, tiling, depth, overhead and game heaps).",) if savings is not None else ()
            roles=("EnableAutoDepthStencil","AutoDepthStencilFormat","MultiSampleType")
            depth_before=_effective_fields(xbe,fields,sites,parent.recipes,roles)
            depth_after=_effective_fields(xbe,fields,sites,recipes,roles)
            depth=nominal_depth_savings(parent.target,depth_before,depth_after) if depth_before and depth_after else None
            if depth is not None:
                estimate+=(f"Nominal automatic depth storage reduction: {depth} bytes (same depth/stencil format; excludes alignment and overhead).",)
            exp=replace(parent,key="research-memory-recovery-"+key[:16],
                title="Experimental memory recovery · "+" + ".join(kinds),
                description="Retest the exact failed resolution plan with identified memory-cost settings reduced.",
                evidence=parent.evidence+("Matching original presentation structure; existing resolution changes preserved; "+" and ".join(kinds)+" reduced.",)+estimate,
                estimated_color_savings_bytes=savings,estimated_depth_savings_bytes=depth,
                warnings=parent.warnings+("Estimated reduction only; runtime memory availability and rendering behavior remain unverified.",),
                recipes=recipes,touched=tuple(sorted(set(parent.touched)|set(kinds))))
            # Reconstruction callers compare the exact entire plan; they must
            # not recursively enter lab.preflight again. Normal discovery validates.
            if validate and lab.preflight(xbe,res,exp)[0]:continue
            seen.add(key);out.append((len(kinds),exp))
            if len(out)>=12:return out
    return out


def coordinated_variants(xbe,res,parent,*,graduated=True,validate=True):
    """Reduce matching settings at every original init/reset fill atomically.

    Device generations are alternative configurations, not simultaneous
    allocations. Report nominal savings per configuration.
    """
    from .native_mode_candidate import candidate, _fields
    from .native_display_scope import display_group
    from .internal_resolution import pair,overlaps
    from .patch import PatchError
    def ident(r):return (r.id,r.va,r.expected,r.new,r.group,r.category,tuple(sorted(r.depends_on)))
    try:
        expected=candidate(xbe,res,target=parent.target,projection=parent.key.endswith("-projection"))
        if expected is None or parent.key!=expected.key or sorted(map(ident,parent.recipes))!=sorted(map(ident,expected.recipes)):return []
        displays=[f for f in res.findings if f.category=="resolution_setup" and f.data.get("linked")]
        scope=display_group(xbe,res,displays)
        if scope is None or not scope[2]:return []
        initial,resets,_=scope
        rows=[]
        for f in (initial,*resets):
            checked=_fields(xbe,f,allow_aa=True)
            if checked is None or not pair(xbe,f):return []
            rows.append((checked[0],{v["role"]:v for v in f.data["sites"]}))
        known=rows[0][0]
        if any(fields!=known for fields,_ in rows):return []
    except (PatchError,ValueError,TypeError,AttributeError,KeyError,RuntimeError):return []
    count=known["BackBufferCount"];aa=known["MultiSampleType"]
    counts=([1,2] if graduated and count==3 else [1]) if count in (2,3) else []
    modes=(["none","2x"] if graduated and aa==plan.MSAA_CODES["4x"] else ["none"]) if aa in (plan.MSAA_CODES["2x"],plan.MSAA_CODES["4x"]) else []
    buffers=[(("BackBufferCount",n,"backbuffers-"+str(n)),) for n in counts]
    samples=[(("MultiSampleType",plan.MSAA_CODES[m],"multisampling-"+m),) for m in modes]
    choices=buffers+samples+[b+m for b in buffers for m in samples]
    out=[];seen=set()
    for choice in choices:
        extra=[];valid=True
        for role,value,label in choice:
            for fields,sites in rows:
                r=_site_recipe(xbe,sites.get(role),value,label,parent)
                if r is None or overlaps([(r.va,r.va+4)],[(v.va,v.va+len(v.new)) for v in extra]):
                    valid=False;break
                extra.append(r)
            if not valid:break
        if not valid or not extra:continue
        all_ids=[r.id for r in (*parent.recipes,*extra)]
        group=parent.key+"-memory-"+"-".join(q[2] for q in choice)
        for r in extra:
            r.group=group;r.depends_on=[i for i in all_ids if i!=r.id]
        recipes=parent.recipes+tuple(extra)
        key=plan_hash(recipes)
        if key in seen:continue
        fields,sites=rows[0]
        before=_effective_fields(xbe,fields,sites,parent.recipes)
        after=_effective_fields(xbe,fields,sites,recipes)
        color=nominal_color_savings(parent.target,before,after) if before and after else None
        roles=("EnableAutoDepthStencil","AutoDepthStencilFormat","MultiSampleType")
        z0=_effective_fields(xbe,fields,sites,parent.recipes,roles)
        z1=_effective_fields(xbe,fields,sites,recipes,roles)
        depth=nominal_depth_savings(parent.target,z0,z1) if z0 and z1 else None
        kinds=tuple(q[2] for q in choice)
        estimate=tuple(f"Nominal {label} reduction per matching configuration: {n} bytes." for label,n in (("color",color),("depth",depth)) if n is not None)
        exp=replace(parent,key="research-memory-recovery-"+key[:16],title="Experimental coordinated memory recovery · "+" + ".join(kinds),
            description="Preserve native dimensions while reducing matching settings at every recognized init/reset fill.",
            evidence=parent.evidence+(f"Atomic reduction across {len(rows)} distinct presentation structures; generations are not additive.",)+estimate,
            estimated_color_savings_bytes=color,estimated_depth_savings_bytes=depth,
            warnings=parent.warnings+("Nominal savings per configuration only; transition peaks, actual allocation and reclamation remain unverified.",),
            recipes=recipes,touched=tuple(sorted(set(parent.touched)|set(kinds))))
        if validate and lab.preflight(xbe,res,exp)[0]:continue
        seen.add(key);out.append((len(kinds),exp))
    return out[:12]
