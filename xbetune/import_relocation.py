"""Reviewed direct absolute thunk-reference relocation.

The inventory is deliberately exhaustive for literal aligned slot addresses
in file-backed mapped bytes, including non-code and ambiguous matches.
It is not a proof of completeness for computed, encoded or hidden references.
Never auto-approve this inventory for a retail executable.
"""
import re,struct
from .xbe import Xbe,THUNK_KEYS
from .patch import PatchError,Recipe
from .runtime_structure import thunk_end,append_section
from .runtime_graphics import checked_session,u32

MAX_SCAN=64*1024*1024
MAX_REFS=8192

def inventory(x):
    end,n=thunk_end(x)
    if not n or n>378 or x.build_type not in ("retail","debug"):
        raise PatchError("Unsupported original import layout")
    slots={x.thunk_addr+4*i for i in range(n)}
    if set(x.kernel_imports)!=slots:raise PatchError("Original thunk inventory is incomplete")
    # The terminator address is included: code walking the table must not
    # be mistaken for a normal imported function call.
    lookup={u32(va):va for va in slots|{end}}
    pattern=re.compile(b"(?=("+b"|".join(re.escape(v) for v in sorted(lookup))+b"))")
    refs=[];structural=[];count=0
    # A section start equal to the first thunk address is loader-owned
    # section metadata, not an operand pointing at the imported function.
    section_starts={x.base+s.header_off+4:s.vaddr for s in x.sections}
    spans=[(x.base,bytes(x.data[:x.size_of_headers]),None)]
    for s in x.sections:
        if s.raw_size and s.raw_addr+s.raw_size>len(x.data):raise PatchError("Invalid original raw extent")
        spans.append((s.vaddr,x.section_bytes(s)[:min(s.vsize,s.raw_size)],s))
    for base,raw,sec in spans:
        count+=len(raw)
        if count>MAX_SCAN:raise PatchError("Import reference inventory exceeds scan limit")
        for hit in pattern.finditer(raw):
            i=hit.start();va=base+i;slot=lookup[hit[1]]
            if sec is None and section_starts.get(va)==slot:
                structural.append({"header_va":va,"section_start_va":slot});continue
            if x.thunk_addr<=va<end+4:raise PatchError("Unexpected embedded thunk table address")
            kind="ambiguous";instruction=None
            if sec is not None and sec.executable and slot!=end:
                if i>=2 and raw[i-2:i] in (b"\xff\x15",b"\xff\x25"):
                    kind="indirect_call" if raw[i-1]==0x15 else "indirect_jump";instruction=va-2
                elif i>=2 and raw[i-2]==0x8b and raw[i-1]&0xc7==0x05:
                    kind="absolute_load";instruction=va-2
                elif i>=2 and raw[i-2:i]==b"\xff\x35":
                    kind="absolute_push";instruction=va-2
                elif i>=1 and raw[i-1]==0xa1:
                    kind="absolute_load";instruction=va-1
            relative_target=None
            if kind=="ambiguous" and sec is not None and sec.executable and i+5<=len(raw) and raw[i]==0xe8:
                target=va+5+struct.unpack_from("<i",raw,i+1)[0]
                callee=x.section_of_va(target)
                if callee is not None and callee.executable:
                    kind="relative_call_collision";instruction=va;relative_target=target
            refs.append({"operand_va":va,"instruction_va":instruction,"slot_va":slot,
                         "ordinal":x.kernel_imports.get(slot),"kind":kind,
                         "section":sec.name if sec is not None else "<headers>","relative_target":relative_target})
            if len(refs)>MAX_REFS:raise PatchError("Too many import reference leads")
    refs.sort(key=lambda r:r["operand_va"])
    if any(a["operand_va"]+4>b["operand_va"] for a,b in zip(refs,refs[1:])):
        raise PatchError("Overlapping import reference leads")
    return {"schema":"xbetune-import-review-v1","source_sha256":x.sha256(),"thunk_va":x.thunk_addr,
            "slots":n,"references":refs,"ambiguous_count":sum(r["kind"] in ("ambiguous","relative_call_collision") for r in refs),
            "structural_header_matches":structural,"computed_references_verified":False,"review_required":True}

def review(original,approval,analysis=None):
    report=inventory(original)
    if not isinstance(approval,dict) or approval.get("source_sha256")!=report["source_sha256"] or approval.get("all_consumers_reviewed") is not True:
        raise PatchError("Exact original SHA-256 and explicit all-consumer import review required")
    values=approval.get("operand_vas")
    if not isinstance(values,list) or any(type(v)!=int for v in values) or len(values)!=len(set(values)):
        raise PatchError("Invalid approved import operands")
    if any(r["kind"]=="ambiguous" for r in report["references"]):raise PatchError("Ambiguous thunk references require a different relocation strategy")
    ignored=approval.get("relative_call_collisions",[])
    collisions=[r for r in report["references"] if r["kind"]=="relative_call_collision"]
    if not isinstance(ignored,list) or any(type(v)!=int for v in ignored) or len(set(ignored))!=len(ignored) or set(ignored)!={r["operand_va"] for r in collisions}:
        raise PatchError("Relative CALL collisions require separate explicit review")
    if collisions:
        if analysis is None:raise PatchError("Decoded relative CALL boundaries required")
        from .disasm import branch_target
        for r in collisions:
            va=r["instruction_va"]
            if not any(a==va and n==5 and mn=="call" and branch_target(mn,ops)==r["relative_target"] for a,n,mn,ops in analysis.disasm_function(va)):
                raise PatchError("Relative CALL collision lacks verified decoded instruction boundary")
    report["ignored_relative_calls"]=collisions
    report["references"]=[r for r in report["references"] if r["kind"]!="relative_call_collision"]
    if set(values)!={r["operand_va"] for r in report["references"]}:
        raise PatchError("Approved operands do not match complete literal reference inventory")
    if not values:raise PatchError("No direct import reference evidence")
    return report

def relocate(original,prepared,ordinals,metadata_va,approval,analysis,*,reviewed=False):
    if not reviewed:raise PatchError("Explicit import relocation review required")
    report=review(original,approval,analysis)
    # The only permitted preparation is section-table relocation; original
    # raw content, addresses, import table and entrypoint must match.
    if prepared.kernel_imports!=original.kernel_imports or prepared.thunk_addr!=original.thunk_addr or prepared.entry_point!=original.entry_point or len(prepared.sections)!=len(original.sections):
        raise PatchError("Prepared executable changed original import identity")
    for a,b in zip(original.sections,prepared.sections):
        if (a.name,a.vaddr,a.vsize,a.raw_addr,a.raw_size,a.flags)!=(b.name,b.vaddr,b.vsize,b.raw_addr,b.raw_size,b.flags) or original.section_bytes(a)!=prepared.section_bytes(b):
            raise PatchError("Prepared executable changed original sections")
    requested=list(dict.fromkeys(ordinals))
    if not requested or len(requested)>32 or any(type(v)!=int or not 1<=v<=378 for v in requested):
        raise PatchError("Invalid requested kernel imports")
    existing=[v for _,v in sorted(original.kernel_imports.items())]
    if len(set(existing))!=len(existing):raise PatchError("Duplicate original ordinal imports unsupported")
    missing=[v for v in requested if v not in existing]
    if not missing:raise PatchError("No missing kernel imports to relocate")
    # Every discovered direct xref must be represented by an approved
    # instruction; an analysis can be incomplete, hence manual review.
    by_slot={}
    for ref in report["references"]:by_slot.setdefault(ref["slot_va"],set()).add(ref["instruction_va"])
    for slot,sites in analysis.xrefs.items():
        if original.thunk_addr<=slot<=original.thunk_addr+4*len(existing) and any(site not in by_slot.get(slot,set()) for site in sites):
            raise PatchError("Discovered unapproved import reference")
    all_ordinals=existing+missing
    raw=struct.pack("<"+"I"*(len(all_ordinals)+1),*[0x80000000|v for v in all_ordinals],0)
    expanded,base=append_section(prepared,".xbtimp",len(raw),metadata_va,writable=True,reviewed=True)
    recipes=[Recipe("relocated-import-table","New loader-resolved ordinal table",base,bytes(len(raw)),raw)]
    for ref in report["references"]:
        old=ref["slot_va"];new=base+old-original.thunk_addr
        recipes.append(Recipe("import-ref-%08x"%ref["operand_va"],"Reviewed direct import operand",ref["operand_va"],u32(old),u32(new)))
    session=checked_session(expanded,recipes)
    data=bytearray(session.xbe.data)
    struct.pack_into("<I",data,0x158,base^THUNK_KEYS[original.build_type])
    out=Xbe(data)
    expected={base+4*i:v for i,v in enumerate(all_ordinals)}
    if out.kernel_imports!=expected or out.thunk_addr!=base or out.entry_point!=original.entry_point:
        raise PatchError("Relocated import table failed validation")
    # Verify old table bytes and each exact rewritten operand independently.
    n=(len(existing)+1)*4
    if out.read_va(original.thunk_addr,n)!=original.read_va(original.thunk_addr,n):
        raise PatchError("Original thunk table content changed")
    if any(out.read_va(r["operand_va"],4)!=u32(base+r["slot_va"]-original.thunk_addr) for r in report["references"]):
        raise PatchError("Relocated import operand failed validation")
    if any(out.read_va(r["instruction_va"],5)!=original.read_va(r["instruction_va"],5) for r in report["ignored_relative_calls"]):raise PatchError("Relative CALL collision was modified")
    return out,{"old_thunk_va":original.thunk_addr,"new_thunk_va":base,"original_ordinals":existing,
                "added_ordinals":missing,"rewritten_operands":len(report["references"]),
                "ignored_relative_calls":len(report["ignored_relative_calls"]),
                "reviewed":True,"runtime_verified":False}
