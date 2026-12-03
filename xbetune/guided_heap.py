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
from . import paired_pages as P,heap_comparison as C,stage_probe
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
        self.captures={};self.position=0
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
        self.rows=proposed;self.captures=captures;self.position+=1
        # A failed run cannot supply later comparable checkpoints. Preserve
        # unknowns and continue with the next independent build/run.
        if outcome not in ("works","unknown"):
            while self.current and self.current[1]==role and self.current[0]//len(C.STAGES)==i//len(C.STAGES):
                self.position+=1
    def result(self):
        return P.compare(self.pair,self.rows,self.captures,environment=self.environment,attested=True)
    def snapshot(self):
        return {"schema":"xbetune-guided-heap-session-v1","position":self.position,
                "complete":self.current is None,"comparison":self.result(),
                "captures":[{"row":i,"role":role,"sample":s} for (i,role),s in sorted(self.captures.items())]}
    def save(self,path):
        path=Path(path)
        fd,tmp=tempfile.mkstemp(prefix=path.name+".",suffix=".tmp",dir=path.parent)
        try:
            with os.fdopen(fd,"w",encoding="utf-8") as f:
                json.dump(self.snapshot(),f,indent=2);f.flush();os.fsync(f.fileno())
            os.replace(tmp,path)
        finally:Path(tmp).unlink(missing_ok=True)
