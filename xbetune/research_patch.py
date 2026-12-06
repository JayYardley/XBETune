"""Hypothesis-driven resolution experiments for unknown Xbox engines.

Semantic uncertainty is expected. Byte identity, instruction integrity, mapped
addresses, isolated changes and rollback are still mandatory. No patch database,
symbol match or prior successful test is required.
"""
from collections import defaultdict
from dataclasses import replace
import struct
from . import plan, test_lab as lab
from .patch import Recipe,PatchError
from .reports import plan_hash
from .xbe import Xbe

# Common framebuffer/video dimensions; exclude square textures and arbitrary pairs.
MODES={(320,240),(512,384),(640,480),(640,400),(640,512),(704,480),(704,576),
       (720,480),(720,576),(768,576),(800,600),(848,480),(854,480),(960,540),
       (1024,576),(1024,768),(1280,720),(1920,1080)}
MAX_HYPOTHESES=64

def _safe_recipes(xbe,recipes,kind):
    # Require exact original bytes at every site, including unchanged pair members.
    # An unchanged width or height doesn't need a journal entry.
    out=[];seen=set()
    for r in recipes:
        if not r.expected or len(r.expected)!=len(r.new) or xbe.read_va(r.va,len(r.expected))!=r.expected:return ()
        sec=xbe.section_of_va(r.va)
        if not sec or r.va+len(r.expected)>sec.vaddr+min(sec.vsize,sec.raw_size):return ()
        if r.expected==r.new:continue
        key=(r.va,r.expected,r.new)
        if key in seen:continue
        seen.add(key);out.append(replace(r,category=kind,confidence="speculative"))
    if not out:return ()
    # Each hypothesis is one indivisible mutation, not independent width/height writes.
    group="hypothesis:"+plan_hash(out)[:20]
    return tuple(replace(r,group=group,depends_on=[q.id for q in out if q.id!=r.id]) for r in out)

def _checked_immediate(xbe,site):
    """The site must really be an x86 immediate, never a pointer displacement."""
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    from capstone.x86_const import X86_OP_IMM
    va=site.get("insn_va");n=site.get("insn_len")
    if type(va)!=int or type(n)!=int or not 5<=n<=15:return False
    data=xbe.read_va(va,n)
    if not data:return False
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    ins=next(md.disasm(data,va,count=1),None)
    return bool(ins and ins.size==n and ins.mnemonic in ("mov","push") and ins.imm_size==4 and va+ins.imm_offset==site.get("imm_va") and any(o.type==X86_OP_IMM and o.imm==site.get("imm") for o in ins.operands))

def _row_pair(xbe,f,row):
    if not f.data.get("sites"):return ()
    sites={s["role"]:s for s in f.data["sites"]}
    if not {"width","height"}<=sites.keys():return ()
    if any(not _checked_immediate(xbe,sites[k]) for k in ("width","height")):return ()
    return row.build(row.proposed)

def _referenced_pairs(xbe,res):
    """Find two-dword dimensions even when no full mode table was recognised.

    Only mapped, non-executable data with decoded code references qualifies.
    This is a new hypothesis, not proof that the pair controls display output.
    """
    refs=getattr(res,"xrefs",{})
    seen=set()
    for va in sorted(refs):
        if va%4:continue
        for start in (va,va-4):
            if start in seen:continue
            seen.add(start)
            sec=xbe.section_of_va(start)
            if not sec or sec.executable or start+8>sec.vaddr+min(sec.vsize,sec.raw_size):continue
            raw=xbe.read_va(start,8)
            if not raw or len(raw)!=8:continue
            dims=struct.unpack("<II",raw)
            if dims not in MODES:continue
            callers=set(refs.get(start,()))|set(refs.get(start+4,()))
            fns={f.va for a in callers if (f:=res.func_at(a)) is not None}
            if not fns:continue
            yield start,dims,fns,len(callers)

def discover(xbe,res,target,*,limit=MAX_HYPOTHESES,ram_mb=64):
    if not (getattr(res,"findings",None) or getattr(res,"xrefs",None) or getattr(res,"computed_dimensions",None) or getattr(res,"surface_layouts",None)):return []
    # Real analyzer findings have IDs and concrete sites. Do not treat generic
    # UI rows or incomplete findings as patchable evidence.
    findings={f.id:f for f in res.findings if getattr(f,"id",None)}
    if not findings and not getattr(res,"xrefs",None) and not getattr(res,"computed_dimensions",None) and not getattr(res,"surface_layouts",None):return []
    opts=plan.PlanOptions(backbuffer=target,viewport=target,internal=target,scenario="any",include_speculative=True,scale_render_targets=True,buffers=1,msaa="none")
    rows=plan.build_plan(res,opts)
    by_finding=defaultdict(list)
    for row in rows:by_finding[row.finding_id].append(row)
    output=[];seen=set()
    graphics={f.func_va for f in findings.values() if f.func_va is not None and f.category in ("video_kernel","video_flags","d3d_callsite","d3d_symbol","viewport_setup","render_target","projection_matrix")}
    def add(kind,score,recipes,evidence,fn=None,dims=None):
        recipes=_safe_recipes(xbe,recipes,kind)
        if not recipes:return
        recipes=tuple(replace(v,rationale=(v.rationale+"; "+evidence if v.rationale and v.rationale!=evidence else evidence)) for v in recipes)
        key=plan_hash(recipes)
        if key in seen:return
        exp=lab.Experiment("research-"+kind+"-"+key[:16],"Experimental "+kind.replace("-"," "),
          "Controlled, unverified resolution hypothesis. Test on the same setup as the original.","ready",
          (evidence,),("Graphics role and hardware behavior are not proven.",),recipes,"speculative",(kind,),target)
        if lab.preflight(xbe,res,exp)[0]:return
        seen.add(key);output.append((score,exp,fn,dims))
    # Complete linear descriptor experiments before isolated width/height rows.
    from .surface_layout import targets_for,align
    from .allocation_layout import adjacent_allocation
    from bisect import bisect_right
    layout_sites=set()
    branch_targets=sorted(getattr(res,"branch_destinations",()))
    for fn,stores,bpp,alignments,end in getattr(res,"surface_layouts",()):
        dims=tuple(v.value for v in stores[:2])
        if dims not in MODES or dims==target:continue
        first=stores[0].site["insn_va"];i=bisect_right(branch_targets,first)
        if i<len(branch_targets) and branch_targets[i]<end:continue
        if not all(_checked_immediate(xbe,v.site) for v in stores):continue
        values=targets_for(stores,bpp,alignments,target,ram_mb)
        # Avoid width/height-only hypotheses on recognized linear descriptors even
        # when alignment ambiguity prevents us from generating a complete patch.
        layout_sites.update(v.site["imm_va"] for v in stores[:2])
        if values is None:continue
        recipes=[Recipe(f"research:layout:{v.site['imm_va']:x}",label,v.site["imm_va"],struct.pack("<I",v.site["imm"]),struct.pack("<I",n)) for v,n,label in zip(stores,values,("Surface width","Surface height","Linear row pitch","Surface byte count"))]
        allocation=adjacent_allocation(xbe,res,fn,stores)
        if allocation:
            new_pitch=next(iter({align(target[0]*bpp,v) for v in alignments}))
            new_bytes=new_pitch*target[1]
            if not _checked_immediate(xbe,allocation.site) or not allocation.permits(new_bytes,ram_mb):continue
            site=allocation.site
            recipes.append(Recipe(f"research:alloc:{site['imm_va']:x}","Contiguous allocation byte count",site["imm_va"],struct.pack("<I",site["imm"]),struct.pack("<I",new_bytes)))
            add("allocated-layout",101+10*(fn in graphics),recipes,
                f"Matching linear descriptor and immediately following kernel allocation ordinal {allocation.ordinal}: {site['imm']} -> {new_bytes} bytes; address range, alignment and protection unchanged. Ownership and available RAM not proven.",fn,dims)
        else:
            add("linear-layout",91+10*(fn in graphics),recipes,"Four adjacent dimension/pitch/byte-count stores satisfy a unique linear pixel-width relation. Adjusted together; not proof of allocator behavior or tiled layout.",fn,dims)
    for f in findings.values():
        if f.category not in ("resolution_setup","resolution_pair","viewport_setup","render_target","resolution_table"):continue
        if f.category=="resolution_table":
            # Test individual referenced entries; never overwrite every mode slot.
            for row in by_finding[f.id]:
                if row.kind!="mode-table":continue
                sec=xbe.section_of_va(row.va)
                if not sec or sec.executable or not f.data.get("xrefs"):continue
                from .video_table import isolated_row_reference
                if not isolated_row_reference(res,f,row.va):continue
                try:add("mode-table",52,row.build(row.proposed),"Directly referenced individual video-size row; selector and active runtime use still unverified.")
                except (ValueError,KeyError,PatchError):continue
            continue
        dims=(f.data.get("width"),f.data.get("height"))
        if dims not in MODES or dims==target:continue
        score=0;kind=""
        if f.category=="resolution_setup":
            fields=f.data.get("fields") or {}
            score=(70 if f.data.get("linked") else 15 if not fields else 35)+min(len(fields),8)*3+(12 if f.data.get("linked") else 0)
            kind="present-structure" if len(fields)>=2 else "size-structure"
        elif f.category=="viewport_setup":score,kind=78,"viewport"
        elif f.category=="render_target":score,kind=65,"render-surface"
        else:score,kind=10,"size-arguments"
        if f.func_va in graphics:score+=10
        if f.data.get("guard"):score+=4
        for row in by_finding[f.id]:
            if row.kind not in ("backbuffer","viewport","size-pair","rt-full","rt-frac","rt-fixed"):continue
            if f.category=="render_target" and row.kind=="rt-fixed":continue
            try:
                recipes=_row_pair(xbe,f,row)
                if not recipes or any(v.va in layout_sites for v in recipes):continue
                add(kind,score,recipes,(f.title+"; no linked graphics consumer and zero supporting presentation fields" if kind=="size-structure" and not f.data.get("linked") and not f.data.get("fields") else f.title),f.func_va,dims)
                if kind=="present-structure":
                    lean=[]
                    for other in by_finding[f.id]:
                        if other.kind not in ("buffers","msaa") or other.current==other.proposed:continue
                        role="BackBufferCount" if other.kind=="buffers" else "MultiSampleType"
                        site=next((v for v in f.data["sites"] if v["role"]==role),None)
                        if not site or not _checked_immediate(xbe,site):continue
                        if other.kind=="buffers" and not 1<int(other.current)<=3:continue
                        if other.kind=="msaa" and other.current not in plan.MSAA_CODES:continue
                        lean.extend(other.build(other.proposed))
                    if lean:add("lean-present",score-2,list(recipes)+lean,"Same proposed dimensions with fewer identified buffers or samples.",f.func_va,dims)
            except (ValueError,KeyError,PatchError,TypeError):continue
    # Arithmetic-derived dimensions, collected from decoded straight-line chains
    # in the normal analyzer sweep. Validate both original immediate encodings
    # and all final branch targets before proposing the solved seeds.
    from .computed_dimensions import seed_site
    from bisect import bisect_right
    branch_targets=sorted(getattr(res,"branch_destinations",()))
    for fn,w,h,end in getattr(res,"computed_dimensions",()):
        dims=(w.value,h.value)
        if dims not in MODES or dims==target:continue
        i=bisect_right(branch_targets,w.seed_va)
        if i<len(branch_targets) and branch_targets[i]<end:continue
        if not all(_checked_immediate(xbe,seed_site(c)) for c in (w,h)):continue
        if any(seed_site(c)["imm_va"] in layout_sites for c in (w,h)):continue
        seeds=[c.replacement(v) for c,v in zip((w,h),target)]
        if any(v is None for v in seeds):continue
        recipes=[Recipe(f"research:computed:{c.seed_va:x}","Calculated dimension seed",seed_site(c)["imm_va"],struct.pack("<I",c.seed),struct.pack("<I",v)) for c,v in zip((w,h),seeds)]
        add("computed-dimensions",72+10*(fn in graphics),recipes,
            "Adjacent dimension stores computed through bounded reversible arithmetic; exact replacement seeds solved without changing instruction lengths.",fn,dims)
    # Also search referenced width/height variables, including a single pair.
    if getattr(res,"xrefs",None):
        for va,dims,fns,n in _referenced_pairs(xbe,res):
            if dims==target:continue
            from .video_table import overlaps_dimension_table
            if overlaps_dimension_table(res,va,8):continue
            recipes=[Recipe(f"research:data:{va:x}:{i}","Referenced dimension",va+4*i,struct.pack("<I",old),struct.pack("<I",new)) for i,(old,new) in enumerate(zip(dims,target))]
            add("data-dimensions",46+10*bool(fns&graphics)+min(n,4),recipes,"Adjacent dimensions referenced from decoded code.")
            if len(output)>=MAX_HYPOTHESES*3:break
    # Combine distinct presentation and surface/viewport hypotheses only where
    # the original dimensions match and the decoded function relationship is direct.
    # Keep the component experiments available independently for fault isolation.
    seeds=sorted(output,key=lambda v:(-v[0],v[1].key))[:48]
    pairs=0
    for score,display,fn,dims in seeds:
        if not fn or not dims or display.touched[0] not in ("present-structure","lean-present"):continue
        for other_score,surface,other_fn,other_dims in seeds:
            if not other_fn or dims!=other_dims or surface.touched[0] not in ("viewport","render-surface","size-structure","computed-dimensions","linear-layout","allocated-layout"):continue
            related=fn==other_fn or fn in getattr(res,"callers",{}).get(other_fn,()) or other_fn in getattr(res,"callers",{}).get(fn,())
            if not related:continue
            # Never merge two interpretations of the same bytes, even if equal.
            if any(a.va<b.va+len(b.new) and b.va<a.va+len(a.new) for a in display.recipes for b in surface.recipes):continue
            before=len(output)
            add("coordinated",min(score,other_score)-8,display.recipes+surface.recipes,
                "Matching original dimensions in directly related presentation and surface/viewport structures; test together only after isolated hypotheses.",fn,dims)
            pairs+=len(output)-before
            if pairs>=12:break
        if pairs>=12:break
    output.sort(key=lambda v:(-v[0],v[1].key))
    # Reserve room for coherent combinations even in games with many isolated leads.
    isolated=[v for v in output if v[1].touched[0]!="coordinated"]
    coordinated=[v for v in output if v[1].touched[0]=="coordinated"]
    chosen=isolated[:max(0,limit-min(len(coordinated),limit//4))]+coordinated[:limit//4]
    return [(score,exp) for score,exp,_,_ in chosen[:limit]]


def weak_automatic_candidate(candidate):
    """Zero-support width/height pairs remain research leads, not automatic HD tests."""
    if candidate.kind!="generated":return False
    rows=getattr(candidate.value,"recipes",())
    return any(getattr(v,"category","")=="size-arguments" or "no linked graphics consumer and zero supporting presentation fields" in (getattr(v,"rationale","") or "") for v in rows)
