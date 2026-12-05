"""Reviewed local XBETune overlay connection heartbeat.

Only a reconstructed overlay on an exact local candidate is eligible. This
module deliberately exposes no arbitrary address or data input to the monitor.
A live probe match is not full running-image attestation.
"""
import struct
import time
from . import compact_overlay as C
from .xbe import Xbe
from .xbdm_reader import DebugError, validated_console_path
from .runtime_graphics import checked_session

def decode_telemetry(raw,mode):
    """Decode only validated compact overlay state, with unknown sentinels."""
    if mode not in C.LIMITS or len(raw)!=(64 if mode=="advanced" else 32):
        raise DebugError("Invalid overlay telemetry size")
    words=struct.unpack("<"+"I"*(len(raw)//4),raw)
    if words[C.LOCK//4]!=0:return None
    def value(offset,max_value):
        n=words[offset//4]
        return n if n<=max_value else None
    out={"presentation_calls_per_second":value(C.FPS,999),
         "kernel_free_ram_mib":value(C.FREE,256),
         "actual_displayed_fps_verified":False,
         "live_render_targets":None}
    if mode=="advanced":
        total=value(C.TOTAL,256);minimum=value(C.MINIMUM,256)
        free=out["kernel_free_ram_mib"]
        if total is not None and (free is not None and free>total or minimum is not None and minimum>total):
            raise DebugError("Inconsistent memory telemetry")
        out.update(kernel_total_ram_mib=total,minimum_sampled_free_ram_mib=minimum,
                   last_presentation_interval_ms=value(C.FRAME_MS,999),
                   estimated_framebuffer_mib=value(C.FB_EST,999),
                   selected_allocator_null_returns_capped=value(C.FAIL,999),
                   actual_cpu_usage_percent=None)
    return out

def memory_context(initial,overlay,ledger):
    """Compare measured initialization pages with a later coarse kernel sample.

    Free MiB is floor(page count / 256). This is a range of net changes
    across all title/system allocations, not physical GPU attribution.
    """
    if not isinstance(initial,dict) or not isinstance(overlay,dict):return None
    total=initial.get("total_pages");available=initial.get("available_pages")
    free=overlay.get("kernel_free_ram_mib");observed_total=overlay.get("kernel_total_ram_mib")
    if (any(type(v)!=int for v in (total,available,free)) or not 0<total<=65536
        or not 0<=available<=total or not 0<=free<=total//256
        or observed_total is not None and (type(observed_total)!=int or observed_total!=total//256)):return None
    low=free*256;high=min(total,low+255)
    return {"initial_total_pages":total,"initial_available_pages":available,
            "later_available_pages_range":[low,high],
            "net_used_bytes_change_range":[(available-high)*4096,(available-low)*4096],
            "nominal_tracked_surface_bytes":ledger.get("nominal_live_pixel_bytes") if isinstance(ledger,dict) and ledger.get("coverage_incomplete") is False else None,
            "simultaneous_samples":False,"physical_gpu_attribution_verified":False}

class ReviewedHeartbeat:
    def __init__(self, parent, candidate, analysis, *, call, cave, state, clear,
                 width, height, mode, console_path, reviewed=False,
                 origin_x=16, origin_y=16, scale=2, ledger_review=None, heartbeat=True, observability=False, gate_va=None, metrics_va=None,live_default=None,draw_after=0):
        if reviewed is not True:
            raise DebugError("Explicit review and heartbeat opt-in required")
        if not isinstance(parent,Xbe) or not isinstance(candidate,Xbe):
            raise DebugError("Exact local clean and instrumented XBEs required")
        self.console_path=validated_console_path(console_path,".xbe")
        # Regenerate all bytes and hook identities from the local clean XBE.
        recs=C.recipes(parent,analysis,call,cave,state,clear,origin_x,origin_y,
                       scale,C.COLOR_FLAGS,width,height,mode=mode,heartbeat=heartbeat,observability=observability,gate_va=gate_va,metrics_va=metrics_va,live_default=live_default,draw_after=draw_after)
        trial=checked_session(parent,recs)
        self.ledger_state=None
        ledger_recs=[]
        if ledger_review is not None:
            from . import surface_lifetime as L
            from .analysis import Analyzer
            keys={"call","release","surface_target","release_target","output_slot","cave","storage"}
            if not isinstance(ledger_review,dict) or set(ledger_review)!=keys or any(type(v)!=int for v in ledger_review.values()):
                raise DebugError("Invalid reviewed ledger descriptor")
            lx=trial.xbe
            lr=Analyzer(lx,learn=False).run()
            ledger_recs,actual=L.recipes(lx,lr,ledger_review["cave"],ledger_review["storage"],reviewed=True,continuous=True)
            if actual!=ledger_review:raise DebugError("Ledger reconstruction identity differs")
            trial=checked_session(lx,ledger_recs)
            L.validate(trial.xbe,{**actual,"mode":"surface_ledger"})
            self.ledger_state=actual["storage"]
        if bytes(trial.xbe.data)!=bytes(candidate.data):
            raise DebugError("Candidate differs from reconstructed heartbeat overlay")
        self.candidate_sha256=candidate.sha256()
        self.state=state;self.mode=mode
        self.mailbox=state+C.heartbeat_offset(origin_x,origin_y,scale,mode) if heartbeat else None
        self.observation_va=state+C.observation_offset(origin_x,origin_y,scale,mode,heartbeat) if observability else None
        if self.mailbox is not None:
            sec=candidate.section_of_va(self.mailbox)
            if (self.mailbox%4 or sec is None or sec.executable or not sec.writable
                    or not sec.flags&2 or candidate.read_va(self.mailbox,32)!=bytes(32)
                    or self.mailbox+32>sec.vaddr+min(sec.vsize,sec.raw_size)):
                raise DebugError("Invalid dedicated heartbeat storage")
        self.signatures=tuple((r.va,bytes(r.new)) for r in recs+ledger_recs if not r.id.endswith("-state"))
        # The immutable connection label geometry also binds the mailbox to
        # this specific generated state block; do not compare mutable counters.
        if self.mailbox is not None:
            geometry=self.mailbox+32
            size=16*len(C.heartbeat_rects(origin_x,origin_y,scale))
            self.signatures+=((geometry,candidate.read_va(geometry,size)),)
        self.live_mode_va=state+C.live_offset(origin_x,origin_y,scale,mode,heartbeat) if live_default is not None else None
        if self.live_mode_va is not None:
            va=self.live_mode_va;sec=candidate.section_of_va(va)
            if va%4 or sec is None or sec.executable or not sec.writable or not sec.flags&2 or va+12>sec.vaddr+min(sec.vsize,sec.raw_size) or candidate.read_va(va,12)!=struct.pack("<III",0xffffffff,0xffffffff,0):raise DebugError("Invalid live mode mailbox")
        self.last_refresh=None

    @classmethod
    def from_files(cls,parent_path,candidate_path,console_path,*,reviewed=False,cancel=lambda:False,read_only=False):
        from .diag_overlay_patcher import read_xbe,metadata
        from .analysis import Analyzer
        if reviewed is not True:raise DebugError("Explicit heartbeat opt-in required")
        parent=read_xbe(parent_path);candidate=read_xbe(candidate_path)
        info=metadata(candidate_path,candidate)
        if info and info.get("expanded_clean_sha256")==parent.sha256():
            from pathlib import Path
            from .expanded_overlay import load_parent
            parent=load_parent(Path(candidate_path).parent,parent,info.get("source_sha256"),workspace_bytes=info.get("workspace_bytes",32768))
        if not info or info.get("source_sha256")!=parent.sha256():
            raise DebugError("Select the clean parent and matching reviewed overlay export")
        heartbeat=info.get("heartbeat_reviewed") is True
        observability=info.get("overlay_observability") is True
        if not heartbeat and not (read_only and observability):raise DebugError("This export has no reviewed heartbeat; use read-only overlay inspection")
        fields=info.get("overlay_review") if observability else info.get("heartbeat_review")
        expected={"call","cave","state","clear","width","height","mode","scale","origin_x","origin_y"}
        if not isinstance(fields,dict) or set(fields)!=expected or fields["mode"] not in C.LIMITS or any(type(fields[k])!=int for k in expected-{"mode"}):
            raise DebugError("Invalid reviewed heartbeat descriptor")
        if not 320<=fields["width"]<=1920 or not 240<=fields["height"]<=1080:
            raise DebugError("Invalid reviewed target")
        analysis=Analyzer(parent,learn=False,cancel=cancel).run()
        if cancel():raise DebugError("Cancelled")
        obj=cls(parent,candidate,analysis,console_path=console_path,reviewed=True,ledger_review=info.get("ledger_review"),heartbeat=heartbeat,observability=observability,gate_va=info.get("overlay_gate_va"),metrics_va=info.get("overlay_metrics_va"),live_default=info.get("live_default"),draw_after=info.get("draw_after",0),**fields)
        # Shared diagnostic export includes a separately validated standard
        # runtime manifest. Bind its exact code and immutable descriptor.
        from pathlib import Path
        up=info.get("runtime_manifest_up",0)
        if type(up)!=int or not 0<=up<=32:raise DebugError("Invalid runtime control root")
        path=Path(candidate_path)
        if up>=len(path.parents):raise DebugError("Invalid runtime control ancestry")
        root=path.parents[up]
        manifest=root/"runtime-probe.json"
        if "runtime_manifest_up" in info and not manifest.is_file():
            raise DebugError("Matching runtime control manifest required")
        if manifest.exists():
            from .runtime_readback import load
            m,sigs,n=load(manifest)
            if (m["patched_sha256"]!=obj.candidate_sha256 or n not in (48,52,56) or m.get("overlay_enabled_va")!=info.get("overlay_gate_va") or m.get("overlay_metrics_va")!=info.get("overlay_metrics_va") or
                root.joinpath(*m["configuration"]["path"].split("/")).resolve()!=path.resolve()):
                raise DebugError("Shared runtime manifest differs from heartbeat candidate")
            obj.runtime_state=m["state_va"];obj.runtime_version=m.get("standard_debug_version",1);obj.runtime_size=n
            obj.signatures+=tuple(sigs)
        elif info.get("overlay_gate_va") is not None:raise DebugError("INI visibility gate requires matching runtime manifest")
        return obj

    def live_status(self,read):
        va=getattr(self,"live_mode_va",None)
        if va is None:return None
        raw=read(va,12)
        if raw!=read(va,12):return {"status":"changing"}
        from .live_overlay import decode
        return decode(raw)

    def set_overlay_mode(self,monitor,mode):
        """Only the reconstructed, dedicated command word is writable."""
        from .live_overlay import encode
        data=encode(mode);va=getattr(self,"live_mode_va",None)
        if va is None:raise DebugError("This XBE has no live mode control")
        def check():
            if monitor.running_image().casefold()!=self.console_path.casefold():raise DebugError("Running title differs from selected candidate")
        check();regions=monitor.readable_regions()
        def read(a,n):return b"".join(monitor.read_probe_bytes(a+i,min(64,n-i),regions) for i in range(0,n,64))
        for a,expected in self.signatures:
            if read(a,len(expected))!=expected:raise DebugError("Live overlay code differs")
        if not any(b<=va and va+12<=b+n and p&0xff==4 and not p&0x100 for b,n,p in regions):raise DebugError("Live overlay mailbox is not writable")
        check()
        try:
            monitor.sock.sendall(f"setmem addr=0x{va:08x} data={data.hex()}\r\n".encode("ascii"))
            code,_=monitor.status()
            if code!=200 or read(va,4)!=data:raise DebugError("Live overlay write refused or readback differs")
            check()
        except (OSError,DebugError):monitor.close();raise
        return {"requested_mode":mode,"write_readback_verified":True,"guest_applied":False}

    def observe(self,monitor):
        """Read-only use of the reconstructed heartbeat-enabled candidate.

        Never update the mailbox or infer connection from XBDM availability.
        """
        def check_path():
            if monitor.running_image().casefold()!=self.console_path.casefold():
                raise DebugError("Running title differs from selected candidate")
        check_path()
        regions=monitor.readable_regions()
        def read(va,n):
            return b"".join(monitor.read_probe_bytes(va+i,min(64,n-i),regions)
                            for i in range(0,n,64))
        def verify():
            for va,expected in self.signatures:
                if read(va,len(expected))!=expected:
                    raise DebugError("Live diagnostic hook or generated code differs")
        verify()
        def stable(va,n):
            raw=read(va,n)
            return raw if raw==read(va,n) else None
        telemetry=ledger=runtime=context=None
        raw=stable(self.state,64 if self.mode=="advanced" else 32)
        if raw is not None:telemetry=decode_telemetry(raw,self.mode)
        if self.ledger_state is not None:
            from .surface_ledger import SIZE,summarize
            from .patch import PatchError
            raw=stable(self.ledger_state,SIZE)
            if raw is not None:
                try:ledger=summarize(raw)
                except PatchError:pass
        if getattr(self,"runtime_state",None) is not None:
            from .runtime_readback import decode_state
            raw=stable(self.runtime_state,getattr(self,"runtime_size",48))
            if raw is not None:
                runtime=decode_state(raw,standard=True,memory=True,standard_version=self.runtime_version)
                context=memory_context(runtime.get("kernel_memory_at_initialization"),telemetry,ledger)
        execution=None
        if getattr(self,"observation_va",None) is not None:
            raw=stable(self.observation_va,12)
            if raw is not None:
                from .overlay_status import decode_execution
                execution=decode_execution(raw)
        control=self.live_status(read)
        verify();check_path()
        from .overlay_status import execution_assessment
        return {"overlay_control":control,"overlay_execution":execution,"execution_assessment":execution_assessment(execution,control),"candidate_sha256":self.candidate_sha256,"write_readback_verified":False,
                "guest_connected_verified":False,"full_running_image_hash_verified":False,
                "overlay_telemetry":telemetry,"surface_ledger":ledger,"runtime":runtime,
                "simultaneous_gpu_memory_verified":False,"kernel_memory_context":context}

    def refresh(self,monitor):
        """One opt-in refresh; caller owns the connection and scheduling.
        Revalidate exact path, generated hook/code bytes, and writable region
        on every write. No retries on refusal or unexpected responses.
        """
        if self.mailbox is None:raise DebugError("Read-only overlay has no heartbeat mailbox")
        now=time.monotonic()
        if self.last_refresh is not None and now-self.last_refresh<0.8:
            raise DebugError("Heartbeat refresh rate exceeds bound")
        self.last_refresh=now
        def check_path():
            if monitor.running_image().casefold()!=self.console_path.casefold():
                raise DebugError("Running title differs from selected candidate")
        check_path()
        regions=monitor.readable_regions()
        def read(va,n):
            return b"".join(monitor.read_probe_bytes(va+i,min(64,n-i),regions)
                            for i in range(0,n,64))
        for va,expected in self.signatures:
            if read(va,len(expected))!=expected:
                raise DebugError("Live heartbeat hook or generated code differs")
        if not any(base<=self.mailbox and self.mailbox+4<=base+size
                   and protect&0xff==4 and not protect&0x100
                   for base,size,protect in regions):
            raise DebugError("Heartbeat mailbox is not in a verified writable mapping")
        current,=struct.unpack("<I",read(self.mailbox,4))
        sequence=(current+1)&0xffffffff or 1
        check_path()
        # Only this aligned word, and only a fresh sequence, may be written.
        command=f"setmem addr=0x{self.mailbox:08x} data={struct.pack('<I',sequence).hex()}\r\n"
        try:
            monitor.sock.sendall(command.encode("ascii"))
            code,_=monitor.status()
            if code!=200 or read(self.mailbox,4)!=struct.pack("<I",sequence):
                raise DebugError("Heartbeat write refused or readback differs")
            observed=read(self.mailbox+C.HB_SEEN,4)
            status=read(self.mailbox+C.HB_STATUS,4)
            telemetry=None
            if hasattr(self,"state"):
                n=64 if self.mode=="advanced" else 32
                sample=read(self.state,n)
                if sample==read(self.state,n):telemetry=decode_telemetry(sample,self.mode)
            ledger=None
            if getattr(self,"ledger_state",None) is not None:
                from .surface_ledger import SIZE,summarize
                from .patch import PatchError
                raw=read(self.ledger_state,SIZE)
                if raw==read(self.ledger_state,SIZE):
                    try:ledger=summarize(raw)
                    except PatchError:pass
            context=None
            if getattr(self,"runtime_state",None) is not None:
                from .runtime_readback import decode_state
                initial_raw=read(self.runtime_state,getattr(self,"runtime_size",48))
                if initial_raw==read(self.runtime_state,getattr(self,"runtime_size",48)):
                    measured=decode_state(initial_raw,standard=True,memory=True,standard_version=self.runtime_version)
                    context=memory_context(measured.get("kernel_memory_at_initialization"),telemetry,ledger)
            execution=None
            if getattr(self,"observation_va",None) is not None:
                raw=read(self.observation_va,12)
                if raw==read(self.observation_va,12):
                    from .overlay_status import decode_execution
                    execution=decode_execution(raw)
            control=self.live_status(read)
            check_path()
        except (OSError,DebugError):
            monitor.close()
            raise
        guest=(observed==struct.pack("<I",sequence) and status==struct.pack("<I",1))
        return {"overlay_control":control,"overlay_execution":execution,"candidate_sha256":self.candidate_sha256,"sequence":sequence,
                "write_readback_verified":True,"guest_connected_verified":guest,
                "full_running_image_hash_verified":False,"overlay_telemetry":telemetry,"surface_ledger":ledger,
                "simultaneous_gpu_memory_verified":False,"kernel_memory_context":context}
