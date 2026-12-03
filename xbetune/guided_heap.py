"""Guided live checkpoint capture and local session state.

No remote execution or writes. Checkpoints are user identified. A fresh
successful existing kernel query must occur after capture starts.
"""
import json
import os
import tempfile
import time
from pathlib import Path
from datetime import datetime,timezone
from . import paired_pages as P,heap_comparison as C,stage_probe,heap_reduction
from .xbdm_reader import DebugError
from .xbe import Xbe

ORDER=tuple((run*len(C.STAGES)+i,role) for run in range(C.RUNS)
            for role in P.NAMES for i in range(len(C.STAGES)))
MAX_POLLS=5

def capture_live(pair,role,descriptor,monitor,*,pause=time.sleep):
    d,hook,code=stage_probe.validate_descriptor(descriptor)
    if d!=pair["diagnostics"][role]:raise DebugError("Diagnostic descriptor changed")
    sig=pair.get("role_signatures",{}).get(role)
    if not isinstance(sig,list) or len(sig)!=2:raise DebugError("Missing verified build-role signatures")
    x=Xbe.load(str(Path(descriptor).with_name(d["output_filename"])))
    if x.sha256()!=d["patched_sha256"]:raise DebugError("Local diagnostic changed")
    regions=monitor.readable_regions()
    def read(va,n):return b"".join(monitor.read_probe_bytes(va+i,min(64,n-i),regions) for i in range(0,n,64))
    def verify():
        if any(read(va,len(raw))!=raw for va,raw in sig):raise DebugError("Wrong running build: heap capacity instructions differ")
        if read(d["call"],len(hook))!=hook or read(d["cave"],len(code))!=code or read(d["call"]-15,21)!=x.read_va(d["call"]-15,21):
            raise DebugError("Running diagnostic code does not match")
    def observe():
        verify()
        result=P.P.capture(read,d["storage"])
        if result["fault_flags"]:raise DebugError("Memory observation invalidated; restart the diagnostic")
        verify()
        return result
    first=observe()["successful_queries"]
    for _ in range(MAX_POLLS):
        pause(1)
        s=observe()
        n=s["successful_queries"]
        if n<first:raise DebugError("Diagnostic restarted during capture")
        if n>first:
            result={"schema":"xbetune-stage-sample-v1","mode":"physical_pages",
                    "source_sha256":d["source_sha256"],"patched_sha256":d["patched_sha256"],
                    "utc":datetime.now(timezone.utc).isoformat(),**s}
            P.sample_value(pair,role,result)
            return result
    raise DebugError("No new successful memory query while capturing. Retry during active gameplay.")

class Session:
    def __init__(self,pair,environment="original_xbox"):
        if environment not in ("original_xbox","xemu"):raise ValueError("Unsupported environment")
        self.pair=pair;self.environment=environment
        self.rows=[{"run":i//len(C.STAGES)+1,"stage":s,"original_outcome":"unknown","reduced_outcome":"unknown"}
                   for i,s in enumerate(C.STAGES*C.RUNS)]
        self.captures={};self.position=0;self.decisions=[]
    @property
    def current(self):
        return ORDER[self.position] if self.position<len(ORDER) else None
    def record(self,outcome,sample=None):
        if self.current is None:raise ValueError("Session complete")
        if outcome not in C.RESULTS:raise ValueError("Unknown checkpoint outcome")
        i,role=self.current
        if (outcome=="works")!=(sample is not None):raise ValueError("Successful checkpoint needs a fresh validated capture")
        proposed=[dict(r) for r in self.rows];captures=dict(self.captures)
        proposed[i][role+"_outcome"]=outcome
        if sample is not None:captures[i,role]=sample
        # Revalidate accumulated evidence before changing the session.
        P.compare(self.pair,proposed,captures,environment=self.environment,attested=True)
        self.decisions=self.decisions+[{"row":i,"role":role,"outcome":outcome}]
        self.rows=proposed;self.captures=captures;self.position+=1
        # A failed run cannot supply later comparable checkpoints. Preserve
        # unknowns and continue with the next independent build/run.
        if outcome not in ("works","unknown"):
            while self.current and self.current[1]==role and self.current[0]//len(C.STAGES)==i//len(C.STAGES):
                self.position+=1
    def result(self):
        return P.compare(self.pair,self.rows,self.captures,environment=self.environment,attested=True)
    def snapshot(self):
        return {"schema":"xbetune-guided-heap-session-v2","position":self.position,"decisions":self.decisions,
                "complete":self.current is None,"comparison":self.result(),
                "captures":[{"row":i,"role":role,"sample":s} for (i,role),s in sorted(self.captures.items())]}
    @classmethod
    def restore(cls,pair,path):
        """Rebuild the session from bounded evidence, not saved verdicts.

        Every recorded checkpoint is replayed through record(), including
        skipped tails after failures. Reject altered progress and summaries.
        """
        data=heap_reduction.load_json(path)
        if data.get("schema") not in ("xbetune-guided-heap-session-v1","xbetune-guided-heap-session-v2"):
            raise ValueError("Not a guided heap session")
        pos=data.get("position");comparison=data.get("comparison");items=data.get("captures")
        if type(pos)!=int or not 0<=pos<=len(ORDER) or type(data.get("complete"))!=bool or data["complete"]!=(pos==len(ORDER)):
            raise ValueError("Invalid saved session progress")
        if not isinstance(comparison,dict) or not isinstance(items,list) or len(items)>len(ORDER):
            raise ValueError("Invalid saved evidence")
        rows=comparison.get("rows")
        if not isinstance(rows,list) or len(rows)!=len(C.STAGES)*C.RUNS:
            raise ValueError("Invalid saved checkpoints")
        captures={}
        for item in items:
            if not isinstance(item,dict) or set(item)!={"row","role","sample"} or type(item["row"])!=int or not 0<=item["row"]<len(rows) or item["role"] not in P.NAMES:
                raise ValueError("Invalid saved capture position")
            key=(item["row"],item["role"])
            if key in captures:raise ValueError("Duplicate saved capture")
            captures[key]=item["sample"]
        s=cls(pair,comparison.get("environment"))
        decisions=data.get("decisions")
        if data["schema"]=="xbetune-guided-heap-session-v1":
            # Legacy files cannot distinguish explicitly skipped checkpoints
            # from unvisited ones. Only replay unambiguous decisions.
            while s.position<pos:
                i,role=s.current
                row=rows[i]
                if not isinstance(row,dict) or row.get(role+"_outcome") in (None,"unknown"):
                    raise ValueError("Legacy session has ambiguous skip history; restart the affected test")
                s.record(row[role+"_outcome"],captures.get((i,role)))
        else:
            if not isinstance(decisions,list) or len(decisions)>len(ORDER):raise ValueError("Invalid checkpoint decision log")
            for entry in decisions:
                if not isinstance(entry,dict) or set(entry)!={"row","role","outcome"} or type(entry["row"])!=int or s.current!=(entry["row"],entry["role"]):
                    raise ValueError("Checkpoint decision does not match scheduled position")
                s.record(entry["outcome"],captures.get(s.current))
        if s.position!=pos or s.captures!=captures or s.result()!=comparison:
            raise ValueError("Saved session evidence or identity does not match reconstructed result")
        return s

    def restart_interrupted_run(self):
        """Return a new session retaining only completed build/run groups.

        Never assume the title is still in the same uninterrupted run.
        Keep the old file separately as an audit record.
        """
        keep=self.position-self.position%len(C.STAGES)
        s=Session(self.pair,self.environment)
        while s.position<keep:
            i,role=s.current
            s.record(self.rows[i][role+"_outcome"],self.captures.get((i,role)))
        if s.position!=keep:raise ValueError("Invalid completed run boundary")
        return s

    def record_saved(self,path,outcome,sample=None):
        # Persist before accepting progress in the active session.
        old=(self.rows,self.captures,self.position,self.decisions)
        self.record(outcome,sample)
        try:self.save(path)
        except Exception:
            self.rows,self.captures,self.position,self.decisions=old
            raise

    def save_new(self,path):
        path=Path(path)
        with path.open("x",encoding="utf-8") as f:
            try:
                json.dump(self.snapshot(),f,indent=2)
                f.flush();os.fsync(f.fileno())
            except Exception:
                f.close();path.unlink(missing_ok=True);raise

    def save(self,path):
        path=Path(path)
        fd,tmp=tempfile.mkstemp(prefix=path.name+".",suffix=".tmp",dir=path.parent)
        try:
            with os.fdopen(fd,"w",encoding="utf-8") as f:
                json.dump(self.snapshot(),f,indent=2);f.flush();os.fsync(f.fileno())
            os.replace(tmp,path)
        finally:Path(tmp).unlink(missing_ok=True)
