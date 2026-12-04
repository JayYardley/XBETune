"""Analyze one externally measured physical free-page snapshot.

Virtual mappings, requested allocation sizes and aggregate free-page counts
do not reveal physical fragmentation. No console probing or patch writes
occur here. Range coordinates are local input; output contains only aggregates.
"""
import json

PAGE=4096
MAX_PHYSICAL=256*1024*1024
MAX_RANGES=MAX_PHYSICAL//PAGE
MAX_FILE=8*1024*1024

def uint(name,value,minimum,maximum):
    if type(value)!=int or not minimum<=value<=maximum:
        raise ValueError(f"Invalid {name}: expected integer in {minimum}..{maximum}")
    return value

def analyze(snapshot):
    if not isinstance(snapshot,dict) or snapshot.get("schema")!="xbetune-physical-free-v1":
        raise ValueError("Expected xbetune-physical-free-v1 JSON")
    if snapshot.get("address_space")!="physical" or snapshot.get("complete") is not True:
        raise ValueError("A complete physical free-page snapshot is required, not virtual mappings or partial observations")
    ram=uint("installed_bytes",snapshot.get("installed_bytes"),PAGE,MAX_PHYSICAL)
    if ram%PAGE:raise ValueError("Installed RAM must be page aligned")
    request=snapshot.get("request")
    if not isinstance(request,dict):raise ValueError("Missing allocation request")
    size=uint("request bytes",request.get("bytes"),1,0xffffffff)
    needed=(size+PAGE-1)//PAGE*PAGE
    low=uint("lowest physical byte",request.get("lowest",0),0,0xffffffff)
    high=uint("highest physical byte",request.get("highest",ram-1),0,0xffffffff)
    alignment=uint("alignment",request.get("alignment",0),0,0x80000000)
    if low>high:raise ValueError("Reversed physical bounds")
    if alignment and alignment&(alignment-1):raise ValueError("Alignment must be zero or a power of two")
    alignment=max(alignment,PAGE)
    ranges=snapshot.get("free_ranges")
    if not isinstance(ranges,list) or len(ranges)>MAX_RANGES:raise ValueError("Invalid physical range list")
    spans=[]
    for r in ranges:
        if not isinstance(r,list) or len(r)!=2:raise ValueError("Each range must contain [base, length] bytes")
        base=uint("free range base",r[0],0,ram-1)
        length=uint("free range length",r[1],PAGE,ram)
        if base%PAGE or length%PAGE or base+length>ram:raise ValueError("Physical free ranges must be in RAM and page aligned")
        spans.append((base,base+length))
    # Adjacent ranges are one contiguous span. Overlap means an invalid input,
    # not extra free memory; reject rather than silently double count.
    merged=[]
    for a,b in sorted(spans):
        if merged and a<merged[-1][1]:raise ValueError("Overlapping physical free ranges")
        if merged and a==merged[-1][1]:merged[-1]=(merged[-1][0],b)
        else:merged.append((a,b))
    total=sum(b-a for a,b in merged)
    largest=max((b-a for a,b in merged),default=0)
    # Bounds are inclusive byte addresses; only complete eligible pages count.
    lower=(low+PAGE-1)//PAGE*PAGE
    upper=min(ram,(high+1)//PAGE*PAGE)
    eligible=largest_eligible=largest_aligned=0
    fitting_runs=0;fitting_starts=0
    for a,b in merged:
        a=max(a,lower);b=min(b,upper)
        if b<=a:continue
        eligible+=b-a
        largest_eligible=max(largest_eligible,b-a)
        aligned=(a+alignment-1)//alignment*alignment
        largest_aligned=max(largest_aligned,max(0,b-aligned))
        if b-aligned>=needed:
            fitting_runs+=1
            fitting_starts+=1+(b-aligned-needed)//alignment
    if total<needed:classification="insufficient_total_free"
    elif eligible<needed:classification="physical_range_restriction"
    elif largest_eligible<needed:classification="fragmented_within_range"
    elif largest_aligned<needed:classification="alignment_restriction"
    else:classification="snapshot_has_candidate"
    return {"schema":"xbetune-fragmentation-summary-v1","installed_bytes":ram,
            "requested_bytes":size,"required_page_bytes":needed,
            "total_free_bytes":total,"largest_free_run_bytes":largest,
            "free_run_count":len(merged),"eligible_free_bytes":eligible,
            "largest_eligible_run_bytes":largest_eligible,
            "largest_aligned_run_bytes":largest_aligned,"alignment_bytes":alignment,
            "classification":classification,
            "fitting_run_count":fitting_runs,"aligned_candidate_start_count":fitting_starts,
            "minimum_request_reduction_bytes":max(0,needed-largest_aligned),
            "interpretation":"External snapshot only; not proof of the cause of a runtime failure, allocator eligibility, or a successful future allocation."}

def load(path):
    with open(path,"rb") as f:
        raw=f.read(MAX_FILE+1)
    if len(raw)>MAX_FILE:raise ValueError("Snapshot exceeds size limit")
    return analyze(json.loads(raw.decode("utf-8-sig")))

LABELS={
    "insufficient_total_free":"Total free memory is smaller than the page-rounded request.",
    "physical_range_restriction":"Enough total free memory, but not enough free pages within the requested address bounds.",
    "fragmented_within_range":"Enough eligible free pages in aggregate, but no single contiguous run fits.",
    "alignment_restriction":"A contiguous run is large enough, but none can satisfy the requested starting alignment.",
    "snapshot_has_candidate":"At least one run fits these arithmetic constraints. Kernel policy and runtime state may still prevent allocation.",
}

def describe(summary):
    keys=(("Installed RAM","installed_bytes"),("Requested size","requested_bytes"),
          ("Page-rounded request","required_page_bytes"),("Total free","total_free_bytes"),
          ("Largest free run","largest_free_run_bytes"),("Free within bounds","eligible_free_bytes"),
          ("Largest eligible run","largest_eligible_run_bytes"),("Largest aligned run","largest_aligned_run_bytes"))
    return "\n".join([LABELS[summary["classification"]],""]+
        [f"{label}: {summary[k]/1048576:.3f} MiB ({summary[k]:,} bytes)" for label,k in keys]+
        [f"Free runs: {summary['free_run_count']}",
         f"Runs fitting this request: {summary.get('fitting_run_count','unknown')}",
         f"Arithmetically eligible aligned starts: {summary.get('aligned_candidate_start_count','unknown')}",
         f"Page-rounded request reduction needed to fit largest aligned run: {summary.get('minimum_request_reduction_bytes',0):,} bytes (snapshot only)","",summary["interpretation"]])
