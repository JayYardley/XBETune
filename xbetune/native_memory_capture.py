"""Native read-only sampled memory timeline, independent of Companion.

Existing reconstructed diagnostic descriptors only. No new console hooks,
remote writes, synthetic producer timestamps or fake kernel build.
Boundary disk and full payload checks; selected memory chain checks per
poll. This cannot attest uninterrupted execution or runtime INI use.
"""
import json
import time
import uuid
from pathlib import Path
from statistics import median
from .xbdm_reader import DebugError
from . import native_live as L
from .companion_capture import digest,uint

SCHEMA="xbetune-native-memory-capture-v1"
STAGES=("gameplay_before","fmv","gameplay_after")
MAX_ROWS=720
MAX_SECONDS=360
MAX_GAP_MS=2500
MIN_ROWS=10
MIN_SPAN_MS=5000
MAX_BYTES=1024*1024
KINDS=("unified_observation","memory_timing_observation")

class Stream:
    """Created only by native_overlay.prepare_capture's exact reconstruction."""
    def __init__(self,source,candidate,kind,size,address,full,quick):
        if not digest(source) or not digest(candidate) or source==candidate or kind not in KINDS:
            raise DebugError("Invalid memory stream identity")
        if not full or not quick or any(not b for _,b in [*full,*quick]):
            raise DebugError("Missing reconstructed memory signatures")
        self.source=source;self.candidate=candidate;self.kind=kind
        self.size=size;self.address=address;self.full=full;self.quick=quick
        self.running=None;self.regions=None;self.monitor=None
    def _read(self,m,va,n,stopped):
        chunks=[]
        for i in range(0,n,64):
            if stopped():raise DebugError("Cancelled")
            b=m.read_probe_bytes(va+i,min(64,n-i),self.regions)
            if len(b)!=min(64,n-i):raise DebugError("Incomplete native read")
            chunks.append(b)
        return b"".join(chunks)
    def _verify(self,m,signatures,stopped):
        if m is not self.monitor or m.running_image()!=self.running:
            raise DebugError("Running native executable changed")
        if any(self._read(m,va,len(b),stopped)!=b for va,b in signatures):
            raise DebugError("Live memory diagnostic code differs")
    def _disk(self,m,stopped):
        if m.hash_running_xbe(self.running,self.size,stopped=stopped)!=self.candidate:
            raise DebugError("Running executable disk identity differs")
    def begin(self,m,*,stopped=lambda:False):
        if self.monitor is not None:raise DebugError("Memory stream already started")
        self.monitor=m;self.running=m.running_image()
        self.regions=m.readable_regions()
        self._disk(m,stopped);self._verify(m,self.full,stopped)
    def poll(self,m,*,stopped=lambda:False):
        self._verify(m,self.quick,stopped)
        a=self._read(m,self.address,L.METRICS_BYTES,stopped)
        b=self._read(m,self.address,L.METRICS_BYTES,stopped)
        self._verify(m,self.quick,stopped)
        # Same publication coherence as the existing native metrics reader.
        if (a[24:28]!=b[24:28] or a[36:52]!=b[36:52] or a[156:]!=b[156:]
            or any(v[4:8]!=bytes(4) for v in (a,b))):return None
        v=L.decode_metrics(b)
        if v.get("memory_sample_valid") is not True:return None
        return {k:v[k] for k in ("total_physical_pages","available_pages",
                "minimum_available_pages","memory_samples","presentation_entries")}
    def end(self,m,*,stopped=lambda:False):
        self._verify(m,self.full,stopped);self._disk(m,stopped)
        self._verify(m,self.full,stopped)

def validate(doc):
    required={"schema","run_id","source_sha256","patched_sha256",
            "kind","end_state","boundary_identity_verified","rows","missed_polls"}
    if not isinstance(doc,dict) or set(doc) not in (required,required|{"boundary_discards"}) or doc["schema"]!=SCHEMA:
        raise ValueError("Invalid native capture document")
    if not isinstance(doc["run_id"],str) or len(doc["run_id"])!=32 or any(c not in "0123456789abcdef" for c in doc["run_id"]):
        raise ValueError("Invalid native run ID")
    if not all(digest(doc[k]) for k in ("source_sha256","patched_sha256")) or doc["source_sha256"]==doc["patched_sha256"] or doc["kind"] not in KINDS:
        raise ValueError("Invalid native capture identity")
    if doc["end_state"] not in ("finished","cancelled","failed","capacity","incomplete") or type(doc["boundary_identity_verified"])!=bool:
        raise ValueError("Invalid native completion state")
    if doc["boundary_identity_verified"]!=(doc["end_state"]=="finished"):raise ValueError("Invalid native boundary verification")
    if not uint(doc["missed_polls"],MAX_ROWS) or not isinstance(doc["rows"],list) or len(doc["rows"])>MAX_ROWS:
        raise ValueError("Native capture exceeds bounds")
    boundaries=doc.get("boundary_discards",[])
    if not isinstance(boundaries,list) or len(boundaries)>2:raise ValueError("Invalid discarded transition reads")
    fields=("elapsed_ms","stage","total_physical_pages","available_pages",
            "minimum_available_pages","memory_samples","presentation_entries","missed_polls")
    previous=None;rows=[]
    for r in doc["rows"]:
        if not isinstance(r,dict) or set(r)!=set(fields) or r["stage"] not in STAGES:
            raise ValueError("Invalid native capture row")
        if not all(uint(r[k]) for k in fields if k!="stage") or r["elapsed_ms"]>MAX_SECONDS*1000:
            raise ValueError("Invalid native capture counters")
        t,f,m,n,e=(r[k] for k in fields[2:7])
        if not 0<t<=65536 or not 0<=m<=f<=t or not n or r["missed_polls"]>doc["missed_polls"]:
            raise ValueError("Invalid native memory sample")
        if previous:
            if (r["elapsed_ms"]<=previous["elapsed_ms"] or STAGES.index(r["stage"])<STAGES.index(previous["stage"])
                or t!=previous["total_physical_pages"] or m>previous["minimum_available_pages"]
                or n<=previous["memory_samples"] or e<previous["presentation_entries"]
                or r["missed_polls"]<previous["missed_polls"]):
                raise ValueError("Native counters or stage order regressed")
        previous=r;rows.append(dict(r))
    # A discarded read may explain one missing poll only at the immediately
    # surrounding observed stage change. It cannot hide other missing polls.
    seen=set()
    for event in boundaries:
        if not isinstance(event,dict) or set(event)!={"elapsed_ms","from","to","missed_poll"}:
            raise ValueError("Invalid discarded transition read")
        elapsed=event["elapsed_ms"];before=event["from"];after=event["to"];miss=event["missed_poll"]
        if (before not in STAGES or after not in STAGES or STAGES.index(after)!=STAGES.index(before)+1
            or before in seen or not uint(elapsed,MAX_SECONDS*1000) or not uint(miss,doc["missed_polls"]) or miss<1):
            raise ValueError("Invalid discarded transition identity")
        seen.add(before)
    return {**doc,"rows":rows}

def summarize(doc):
    d=validate(doc);segments=[];prior=None
    for stage in STAGES:
        rows=[r for r in d["rows"] if r["stage"]==stage]
        if not rows:continue
        first,last=rows[0],rows[-1]
        span=last["elapsed_ms"]-first["elapsed_ms"]
        gaps=[b["elapsed_ms"]-a["elapsed_ms"] for a,b in zip(rows,rows[1:])]
        if prior:gaps.append(first["elapsed_ms"]-prior["elapsed_ms"])
        missed=last["missed_polls"]-(prior["missed_polls"] if prior else 0)
        if stage==STAGES[-1]:missed+=d["missed_polls"]-last["missed_polls"]
        boundary_discard=0
        if prior:
            for event in d.get("boundary_discards",[]):
                if (event["from"]==prior["stage"] and event["to"]==stage
                    and prior["elapsed_ms"]<=event["elapsed_ms"]<=first["elapsed_ms"]
                    and prior["missed_polls"]<event["missed_poll"]<=first["missed_polls"]):
                    boundary_discard=1;break
        values=[r["available_pages"]*4096 for r in rows]
        segments.append({"stage":stage,"samples":len(rows),"span_ms":span,
            "max_observed_gap_ms":max(gaps,default=0),"missed_polls":missed,
            "boundary_discards":boundary_discard,"unexplained_missed_polls":missed-boundary_discard,
            "minimum_bytes":min(values),"median_bytes":median(values),
            "coverage":bool(d["end_state"]=="finished" and len(rows)>=MIN_ROWS
                            and span>=MIN_SPAN_MS and missed==boundary_discard and max(gaps,default=0)<=MAX_GAP_MS)})
        prior=last
    complete=[r["stage"] for r in segments]==list(STAGES) and all(r["coverage"] for r in segments)
    movie=None
    if complete:
        a,b,c=segments
        movie={"sampled_movie_minimum_bytes":b["minimum_bytes"],
               "pre_to_movie_dip_bytes":a["median_bytes"]-b["minimum_bytes"],
               "post_minus_pre_median_bytes":c["median_bytes"]-a["median_bytes"]}
    return {"schema":"xbetune-native-memory-summary-v1","run_id":d["run_id"],
        "end_state":d["end_state"],"segments":segments,"movie":movie,
        "stage_labels_host_attested":True,"same_run_independently_verified":False,
        "physical_memory_reclamation_verified":False,"patch_qualification_authorized":False}

def record(stream,monitor,*,stage,finish,stopped=lambda:False,clock=time.monotonic,
           sleep=time.sleep,progress=lambda _:None):
    """The worker owns the monitor; stage callback returns a monotonic host label."""
    rows=[];missed=0;boundaries=[];reason="incomplete";verified=False
    stream.begin(monitor,stopped=stopped)
    started=clock()
    error=None
    try:
        while not stopped() and not finish() and clock()-started<MAX_SECONDS and len(rows)+missed<MAX_ROWS:
            label=stage()
            v=stream.poll(monitor,stopped=stopped)
            elapsed=int((clock()-started)*1000)
            if elapsed>MAX_SECONDS*1000:break
            after=stage()
            if label!=after or v is None:
                missed+=1
                if (v is not None and label in STAGES and after in STAGES and STAGES.index(after)==STAGES.index(label)+1
                    and len(boundaries)<2 and not any(e["from"]==label for e in boundaries)):
                    boundaries.append({"elapsed_ms":elapsed,"from":label,"to":after,"missed_poll":missed})
            elif rows and v["memory_samples"]==rows[-1]["memory_samples"]:
                # A duplicate publication is not a second memory sample.
                if any(v[k]!=rows[-1][k] for k in ("total_physical_pages","available_pages","minimum_available_pages")):
                    raise DebugError("Memory publication changed without a new sample")
                missed+=1
            else:
                row={"elapsed_ms":elapsed,"stage":label,"missed_polls":missed,**v}
                if rows:
                    old=rows[-1]
                    if (v["memory_samples"]<old["memory_samples"] or v["presentation_entries"]<old["presentation_entries"]
                        or v["total_physical_pages"]!=old["total_physical_pages"]
                        or v["minimum_available_pages"]>old["minimum_available_pages"]):
                        raise DebugError("Native counters regressed; possible restart")
                rows.append(row)
            progress(f"Native memory: {len(rows)} samples, {missed} missed polls — {stage().replace('_',' ')}")
            # Bound sleep and cancellation latency; no guest pauses or input.
            for _ in range(10):
                if stopped() or finish():break
                sleep(.1)
        if stopped():reason="cancelled"
        elif finish():
            stream.end(monitor,stopped=stopped)
            reason="finished";verified=True
        else:reason="capacity"
    except (DebugError,OSError,ValueError) as exc:
        reason="cancelled" if stopped() else "failed";error=str(exc)[:200]
    doc=validate({"schema":SCHEMA,"run_id":uuid.uuid4().hex,"source_sha256":stream.source,
        "patched_sha256":stream.candidate,"kind":stream.kind,"end_state":reason,
        "boundary_identity_verified":verified,"rows":rows,"missed_polls":missed,"boundary_discards":boundaries})
    return {"schema":"xbetune-native-memory-result-v1","capture":doc,"summary":summarize(doc),"error":error}

def load(path):
    p=Path(path)
    with p.open("rb") as stream:raw=stream.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:raise ValueError("Native capture exceeds size limit")
    def unique(items):
        result={}
        for k,v in items:
            if k in result:raise ValueError("Duplicate native capture field")
            result[k]=v
        return result
    return validate(json.loads(raw,object_pairs_hook=unique))
