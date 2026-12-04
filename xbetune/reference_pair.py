"""Read-only comparison of same-layout XBE research pairs.

No verified-patch promotion, binary export or knowledge-base success event.
The input pair itself establishes deltas, not runtime correctness.
"""
from collections import Counter
from hashlib import sha256
import struct
from .xbe import Xbe
from .runtime_graphics import section_digest
from .reference_patch import ReferencePatchError

MAX_FILE=64*1024*1024
MAX_RANGES=16384

def _layout(x):
    return [(s.name,s.flags,s.vaddr,s.vsize,s.raw_addr,s.raw_size) for s in x.sections]

def _identity(x):
    return (x.cert.title_id,x.cert.version,x.cert.region,x.cert.disk_number) if x.cert else None

def _mode_rows(a,b,va,count):
    """Explicitly reviewed 12-byte SDK mode-record layout:
    DWORD flags, WORD width, WORD height, four opaque control bytes.
    Unknown control bytes are never named by guessing.
    """
    if type(count)!=int or not 1<=count<=4096:raise ReferencePatchError("Invalid mode record count")
    sec=a.section_of_va(va)
    if sec is None or va+12*count>sec.vaddr+min(sec.raw_size,sec.vsize):
        raise ReferencePatchError("Mode table not wholly backed by one section")
    old=a.read_va(va,12*count);new=b.read_va(va,12*count)
    if old is None or new is None or len(old)!=12*count or len(new)!=12*count:
        raise ReferencePatchError("Mode table not wholly file-backed")
    rows=[];transitions=Counter()
    for i in range(count):
        start=i*12; p=old[start:start+12];q=new[start:start+12]
        if p==q:continue
        f,w,h,*ctrl=struct.unpack("<IHH4B",p)
        g,v,z,*other=struct.unpack("<IHH4B",q)
        transitions[(w,h,v,z)]+=1
        rows.append({"index":i,"va":va+start,"dimensions_before":[w,h],"dimensions_after":[v,z],
                     "flags_changed":f!=g,"control_byte_indices_changed":[k for k,(x,y) in enumerate(zip(ctrl,other)) if x!=y]})
    return {"table_va":va,"record_count":count,"stride":12,"section":sec.name,
            "modified_records":len(rows),"control_fields_changed_records":sum(bool(r["control_byte_indices_changed"]) for r in rows),
            "dimension_transitions":[{"before":[w,h],"after":[v,z],"count":n} for (w,h,v,z),n in sorted(transitions.items())],
            "rows":rows,"semantics_verified_at_runtime":False,
            "dimension_change_patterns":{
                "width_only":sum(r["dimensions_before"][0]!=r["dimensions_after"][0] and r["dimensions_before"][1]==r["dimensions_after"][1] for r in rows),
                "height_only":sum(r["dimensions_before"][0]==r["dimensions_after"][0] and r["dimensions_before"][1]!=r["dimensions_after"][1] for r in rows),
                "both":sum(all(a!=b for a,b in zip(r["dimensions_before"],r["dimensions_after"])) for r in rows),
                "neither":sum(r["dimensions_before"]==r["dimensions_after"] for r in rows)},
            "review_note":"One-axis changes and opaque control edits require mode-specific review; unusual dimensions alone are not proof of invalidity."}

def study_pair(a,b,*,mode_table=None):
    if not _identity(a) or _identity(a)!=_identity(b) or a.sha256()==b.sha256():
        raise ReferencePatchError("Expected distinct same-title, same-version executable pair")
    if len(a.data)!=len(b.data) or len(a.data)>MAX_FILE or _layout(a)!=_layout(b) or a.base!=b.base or a.size_of_headers!=b.size_of_headers:
        raise ReferencePatchError("Pair requires matching file size and section layout; use structural research for expanded images")
    if len(a.sections)>1024:raise ReferencePatchError("Section count exceeds bounded comparison")
    original=bytes(a.data);derived=bytes(b.data)
    regions=[(0,a.size_of_headers,"header")]
    for s in a.sections:
        if s.raw_size:
            if s.raw_addr<a.size_of_headers or s.raw_addr+s.raw_size>len(original):
                raise ReferencePatchError("Invalid section file extent")
            regions.append((s.raw_addr,s.raw_addr+s.raw_size,s.name))
    regions.sort()
    if any(x[1]>y[0] for x,y in zip(regions,regions[1:])):raise ReferencePatchError("Overlapping section file extents")
    spans=[];counts=Counter();total=0
    # Partition at region boundaries so no changed range gets assigned to
    # the wrong section. Padding and overlay are explicit.
    pos=0
    for lo,hi,name in regions+[(len(original),len(original),"end")]:
        for start,end,label in ((pos,lo,"unmapped_or_padding"),(lo,hi,name)):
            begin=None
            for off in range(start,end):
                if original[off]!=derived[off]:
                    counts[label]+=1;total+=1
                    if begin is None:begin=off
                elif begin is not None:
                    spans.append({"offset":begin,"length":off-begin,"section":label,"va":a.off_to_va(begin)});begin=None
                    if len(spans)>MAX_RANGES:raise ReferencePatchError("Too many changed ranges")
            if begin is not None:spans.append({"offset":begin,"length":end-begin,"section":label,"va":a.off_to_va(begin)})
            if len(spans)>MAX_RANGES:raise ReferencePatchError("Too many changed ranges")
        pos=hi
    def stale(x):
        return [s.name for s in x.sections if section_digest(x.section_bytes(s))!=bytes(x.data[s.header_off+36:s.header_off+56])]
    out={"schema":"xbetune-reference-pair-v1","source_sha256":sha256(original).hexdigest(),"candidate_sha256":sha256(derived).hexdigest(),
         "title":a.cert.title_name,"title_id":a.cert.title_id,"file_bytes":len(original),"section_count":len(a.sections),
         "changed_bytes":total,"changed_ranges":len(spans),"changed_bytes_by_region":dict(counts),"ranges":spans,
         "source_invalid_section_digests":stale(a),"candidate_invalid_section_digests":stale(b),
         "entry_point_unchanged":a.entry_point==b.entry_point,"kernel_imports_unchanged":a.kernel_imports==b.kernel_imports,
         "init_flags":{"before":a.init_flags,"after":b.init_flags},
         "certificate":{"name_before":a.cert.title_name,"name_after":b.cert.title_name,"media_before":a.cert.allowed_media,"media_after":b.cert.allowed_media},
         "verified_in_game":False,"automatic_promotion_allowed":False,"binary_written":False,
         "limitations":["Same-layout comparison only; source originality is user-declared, not authenticated.",
                        "Executable section flags do not prove changed bytes are instructions.",
                        "Reference changes are research evidence, not verified patch recipes."]}
    if mode_table is not None:out["reviewed_mode_table"]=_mode_rows(a,b,*mode_table)
    return out
