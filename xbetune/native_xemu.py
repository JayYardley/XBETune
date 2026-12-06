"""Run a selected original-resolution diagnostic in a private xemu instance.

QMP binds only to loopback; no guest networking. Evidence is emulator-only.
"""
import json,socket,subprocess,tempfile,time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from .process_utils import background_process_kwargs,background_windows,unattended_display_args
from .emulator_evidence import Evidence
from .guest_observer import observe,parse_hmp_bytes
from .xbdm_reader import DebugError

class QMP:
    def __init__(self,port,sha,size):
        self.port=port;self.sha=sha;self.size=size
    def __enter__(self):
        self.sock=socket.create_connection(("127.0.0.1",self.port),timeout=1)
        try:
            self.stream=self.sock.makefile("rwb")
            if "QMP" not in self.recv():raise DebugError("Invalid xemu monitor greeting")
            self.cmd("qmp_capabilities");return self
        except BaseException:
            self.__exit__();raise
    def __exit__(self,*_):
        if hasattr(self,"stream"):self.stream.close()
        self.sock.close()
    def recv(self):
        return json.loads(self.stream.readline(65536))
    def cmd(self,name,args=None):
        message={"execute":name}
        if args is not None:message["arguments"]=args
        self.stream.write(json.dumps(message).encode()+b"\n");self.stream.flush()
        for _ in range(16):
            reply=self.recv()
            if "error" in reply:
                error=reply["error"]
                raise DebugError("xemu monitor "+name+": "+str(error.get("class","error"))+": "+str(error.get("desc","unavailable"))[:240])
            if "return" in reply:return reply["return"]
        raise DebugError("No xemu monitor response")
    def read(self,va,n):
        return parse_hmp_bytes(self.cmd("human-monitor-command",{"command-line":f"x /{n}bx 0x{va:08x}"}),va,n)
    def running_image(self):
        return observe(self.read)
    def hash_running_xbe(self,path,size,*,stopped=lambda:False):
        # Disc readback was checked before launch. This is not a physical
        # monitor disk read; require the live CD boot path AND payload below.
        if path.casefold().replace(";","\\")!="\\device\\cdrom0\\default.xbe" or size!=self.size or stopped():raise DebugError("Diagnostic disc executable not running")
        return self.sha
    @contextmanager
    def coherent_read(self):
        # Only the private emulator, never physical hardware. Freeze briefly
        # for counter readback, not for gameplay timing measurements.
        if self.cmd("query-status").get("status")!="running":
            yield;return
        try:
            self.cmd("stop")
            if self.cmd("query-status").get("running") is True:raise DebugError("Guest did not pause for coherent read")
            yield
        finally:
            try:self.cmd("cont")
            except (OSError,ValueError):
                # Recover with a fresh monitor connection if this socket timed out.
                with QMP(self.port,self.sha,self.size) as retry:retry.cmd("cont")
    def readable_regions(self):return None
    def read_probe_bytes(self,va,n,regions):return self.read(va,n)
    probe_read_chunk=1024

def needs_full_game(source):
    p=Path(source)
    return not p.is_dir() and p.suffix.casefold() not in (".iso",".xiso",".cci")

def readiness(source,exe,firmware,packer,converter):
    """Explain every prerequisite that would otherwise prevent the automatic run."""
    if needs_full_game(source):return None,"Select the complete game folder or disc image to run xemu; a standalone XBE is insufficient."
    if not Path(source).exists():return None,"The original game folder or image is unavailable."
    if not exe or not Path(exe).is_file():return None,"Xemu is not installed or configured. Select Run diagnostic in xemu to set it up."
    if not packer or not Path(packer).is_file():return None,"The xdvdfs ISO-building tool is missing. Select Run diagnostic in xemu to set it up."
    if Path(source).suffix.casefold()==".cci" and not converter:return None,"CCI conversion tool is required; configure xverter in Settings → Extra tools."
    try:profile=firmware.validated()
    except ValueError as exc:return None,"Xemu firmware setup required: "+str(exc)
    return (str(source),exe,profile,packer,converter),""

def useful(result,kind=None):
    # An unrelated counter is not evidence for the requested probe.
    if kind=="unified_observation":return any(useful(v,v.get("kind")) for v in result.get("components",[]))
    if kind=="memory_timing_observation":return result.get("memory_sample_valid") is True or (result.get("presentation_calls_per_second") or 0)>0
    if kind=="allocation_metrics_observation":return result.get("memory_sample_valid") is True
    if kind=="allocation_lifetime_observation":return any(v.get("matched_releases",0)>0 and not v.get("fault_flags") for v in result.get("allocation_lifetime_ledgers",[]))
    if kind=="allocation_observation":return (result.get("observed_site_count") or 0)>0
    if kind=="display_mode_observation":return bool(result.get("last_completed_request"))
    if kind=="display_mode_entry_observation":return bool(result.get("last_entered_request"))
    if kind=="scanout_observation":return result.get("scanout_observed") is True
    if kind=="arena_highwater_observation":return result.get("peak_observed_bytes") is not None and result.get("observations",0)>0 and not result.get("fault_flags")
    if kind=="surface_graph_observation":return result.get("surface_event_count",0)>0 and not result.get("fault_flags")
    if kind=="loader_entry":return result.get("bootstrap_execution_observed") is True
    if kind=="private_scratch_selftest":return result.get("selftest_passed") is True
    return bool(result.get("bootstrap_execution_observed") is True or result.get("selftest_passed") is True or result.get("observed_site_count",0)>0 or result.get("memory_sample_valid") is True or (result.get("presentation_calls_per_second") or 0)>0 or result.get("last_completed_request") or result.get("last_entered_request") or result.get("scanout_observed") is True)

def sample_quality(result):
    # Compare coherent snapshots; never merge counters from separate boots.
    if result.get("kind")=="allocation_lifetime_observation":return (sum(v.get("matched_releases",0) for v in result.get("allocation_lifetime_ledgers",[])),sum(v.get("events",0) for v in result.get("allocation_lifetime_ledgers",[])))
    if result.get("kind")=="arena_highwater_observation":return (result.get("peak_observed_bytes") or 0,result.get("observations") or 0)
    if result.get("kind")=="surface_graph_observation":return (len(result.get("render_targets") or []),result.get("surface_event_count") or 0)
    av=result.get("display_mode_observations") or []
    return (int(bool(result.get("last_completed_request") or any(isinstance(v,dict) and v.get("last_completed_request") for v in av))),
            int(result.get("scanout_observed") is True),int(result.get("memory_sample_valid") is True),
            result.get("observed_site_count") or 0,
            sum(v.get("returns") or 0 for v in result.get("allocation_sites",[]) if isinstance(v,dict)),
            result.get("memory_samples") or 0)

def prepare_disc(work,s,row,packer,converter,*,progress,stopped,cache=None,suite=None):
    """One verified disc per exact candidate within a private retry scope."""
    from .auto_pipeline import source_game,checked_source
    from .bridge_xemu import build_test_xiso
    key=(str(Path(s["source"]).resolve()),s["source_sha256"],row["patched_sha256"],str(packer),str(converter))
    if stopped():raise DebugError("Cancelled")
    if cache is not None and cache.get("identity") is not None:
        if cache["identity"]!=key:raise DebugError("Diagnostic retry media identity changed")
        disc=cache["disc"]
        st=disc.stat()
        if disc.is_symlink() or not disc.is_file() or (st.st_size,st.st_mtime_ns)!=cache["stat"]:
            raise DebugError("Verified diagnostic disc changed before retry")
        progress("Reusing verified XISO for the same diagnostic executable")
        return disc,True
    work=cache["work"] if cache is not None else work
    identity=None
    if suite is not None:
        from . import diagnostic_disc_cache as D
        try:identity=(key[0],key[1],key[3],key[4],D.fingerprint(s["source"]))
        except (OSError,ValueError):pass
        if identity is not None:
            work=suite.work
            disc=work/"test.iso"
            if suite.identity==identity:
                try:
                    st=disc.stat()
                    if disc.is_symlink() or (st.st_size,st.st_mtime_ns)!=suite.stat:raise ValueError("Cached disc changed")
                    if suite.candidate!=row["patched_sha256"]:
                        D.swap(disc,packer,row["path"],suite.candidate,row["patched_sha256"],stopped,base_size=suite.base_size)
                    else:D.readback(disc,packer,row["patched_sha256"])
                    # Stale packer manifests describe the previous executable.
                    for name in ("test.iso.xbetune-xiso.json","manifest.json"):(suite.work/name).unlink(missing_ok=True)
                    st=disc.stat();suite.stat=(st.st_size,st.st_mtime_ns);suite.candidate=row["patched_sha256"]
                    if cache is not None:cache.update(identity=key,disc=disc,stat=suite.stat)
                    progress("Reusing game assets; verified diagnostic XBE is ready")
                    return disc,True
                except (OSError,ValueError,subprocess.SubprocessError):
                    suite.invalidate()
                    progress("Cached image cannot be reused; preparing a fresh verified disc")
            else:suite.invalidate()
        else:suite=None
    if stopped():raise DebugError("Cancelled")
    disc=work/"test.iso"
    with source_game(s["source"],packer,converter) as (original,media):
        checked_source(s,original)
        if media is None:return None,False
        manifest=work/"manifest.json"
        manifest.write_text(json.dumps({"schema":"xbetune-lab-v1","source_sha256":s["source_sha256"],"patched_sha256":row["patched_sha256"],"output_filename":row["path"].name}))
        def status(stage,n,total):
            if stopped():raise DebugError("Cancelled")
            progress(stage)
        result=build_test_xiso(media,row["path"],disc,packer,manifest_path=manifest,progress=status,baseline_confirmed=True)
        if not result.get("xbe_readback_verified"):raise DebugError("Diagnostic disc readback failed")
    st=disc.stat()
    if suite is not None:
        # Do not reuse a packed snapshot if game assets changed during packing.
        try:unchanged=D.fingerprint(s["source"])==identity[-1]
        except (OSError,ValueError):unchanged=False
        if not unchanged:
            suite.invalidate()
            raise DebugError("Game source changed while preparing diagnostic media")
        suite.identity=identity;suite.candidate=row["patched_sha256"];suite.stat=(st.st_size,st.st_mtime_ns);suite.base_size=st.st_size
    if cache is not None:
        cache.update(identity=key,disc=disc,stat=(st.st_size,st.st_mtime_ns))
    return disc,False

def run(folder,s,exe,firmware,packer,converter,*,progress=lambda _:None,stopped=lambda:False,seconds=45,media_cache=None,finish=lambda:False):
    from .diagnostic_disc_cache import scope
    with scope(folder,s) as suite:
        return _run(folder,s,exe,firmware,packer,converter,progress=progress,stopped=stopped,seconds=seconds,media_cache=media_cache,suite=suite,finish=finish)

def _run(folder,s,exe,firmware,packer,converter,*,progress,stopped,seconds,media_cache,suite,finish):
    from .native_continuation import selected
    from .native_overlay import prepare_capture
    from .xemu_firmware import private_config
    row=selected(folder,s,automatic=not (s.get("native_continuation") or {}).get("manual_retry"))
    if not exe or not packer:return {"status":"unavailable","reason":"xemu or XISO tool not configured"}
    if s.get("hardware",{}).get("ram_mb") not in (64,128):return {"status":"unavailable","reason":"Unsupported emulator RAM profile"}
    firmware=firmware.validated()
    profile=firmware.evidence()
    with tempfile.TemporaryDirectory(prefix="xbt-native-",dir=folder) as temp:
        work=Path(temp)
        from .patch import PatchError
        progress("Validating diagnostic code before starting xemu…")
        try:sample=prepare_capture(str(row["path"])+".xbetune-native.json",stopped=stopped)
        except (PatchError,ValueError,OSError,KeyError,TypeError) as exc:
            if stopped():return {"status":"cancelled"}
            return {"status":"probe_blocked","reason":str(exc)[:320],"failure_stage":"local_probe_validation","candidate_kind":row["kind"],"candidate_sha256":row["patched_sha256"],"firmware_profile":profile,"emulator_launched":False}
        disc,reused=prepare_disc(work,s,row,packer,converter,progress=progress,stopped=stopped,cache=media_cache,suite=suite)
        if disc is None:return {"status":"unavailable","reason":"Complete game folder or disc image required"}
        if stopped():return {"status":"cancelled"}
        if finish():return {"status":"not_started","user_finished":True,"reason":"Collection finished before next emulator launch","candidate_sha256":row["patched_sha256"],"emulator_launched":False}
        with private_config(firmware,disc,s["hardware"]["ram_mb"],executable=exe,hd_profile=True,stopped=stopped,progress=progress) as config:
            shotdir=work/"native-screens";shotdir.mkdir()
            config.write_text(config.read_text(encoding="utf-8").replace("[general]\n","[general]\nscreenshot_dir = "+json.dumps(str(shotdir))+"\n",1),encoding="utf-8")
            from .xemu_eeprom import video_profile
            video=video_profile((config.parent/"eeprom.bin").read_bytes())
            video.update(avpack="hdtv",surface_scale=1)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1",0));port=listener.getsockname()[1]
            args=[str(Path(exe).resolve()),"-config_path",str(config),"-dvd_path",str(disc),"-snapshot","-nic","none",*unattended_display_args(),"-qmp",f"tcp:127.0.0.1:{port},server=on,wait=off"]
            if finish():return {"status":"not_started","user_finished":True,"reason":"Collection finished before next emulator launch","candidate_sha256":row["patched_sha256"],"emulator_launched":False}
            progress("Running original-resolution diagnostics in xemu…")
            log=work/"emulator.log"
            try:evidence=Evidence(folder,row["patched_sha256"],profile,exploration=row["kind"] in ("arena_highwater_observation","surface_graph_observation","allocation_lifetime_observation","unified_observation"))
            except OSError:evidence=None
            with log.open("wb") as stream:
                from .xemu_navigation import Navigation
                from .xemu_keyboard import environment
                enabled=row["kind"] not in ("loader_entry","private_scratch_selftest","display_mode_entry_observation")
                proc=subprocess.Popen(args,**background_process_kwargs(),cwd=work,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT,env=environment())
                nav=Navigation(enabled=enabled,process=proc,keyboard=True)
                unified=row["kind"]=="unified_observation"
                from .sampling_policy import SamplingPolicy
                policy=SamplingPolicy(s.get("diagnostic_route")=="xemu_manual")
                manual=policy.manual
                if nav.pad is not None:
                    seconds=max(seconds,70)
                    progress("Player 1 keyboard ready — play the game yourself" if manual else "Player 1 keyboard exploration enabled (background, no driver)")
                elif nav.reason:progress("Controller exploration: "+nav.reason)
                try:
                    if not manual:background_windows(proc)
                    started=time.monotonic();until=started+seconds+45;last="No diagnostic counters observed"
                    from .diagnostic_coverage import Coverage,MAX_SECONDS,MIN_SECONDS
                    coverage=Coverage(row.get("components",[]),started) if unified else None
                    if coverage is not None:
                        until=started+MAX_SECONDS;seconds=MIN_SECONDS
                        progress("Unified diagnostics: explore menus, gameplay, pause, effects and level transitions. Automatic coverage remains limited.")
                    if manual:progress("Manual gameplay: no countdown. Finish gameplay when ready.")
                    hard_deadline=until
                    best=None;count=0;first=None;last_sample=None;next_progress=started+5;runtime_fault=False
                    errors=Counter();identity_reads=0;verified_reads=0;guest_status="unknown"
                    from .surface_sample_consensus import Consensus
                    consensus=Consensus()
                    while not policy.expired(time.monotonic(),until) and proc.poll() is None and not stopped() and not finish() and log.stat().st_size<32*1024*1024:
                        try:
                            with QMP(port,row["patched_sha256"],row["path"].stat().st_size) as monitor:
                                # Avoid replaying the expensive analyzer before the title starts.
                                guest_status=str(monitor.cmd("query-status").get("status","unknown"))
                                if evidence is not None and evidence.capture_due(time.monotonic()-started):
                                    # Use the current monitor connection; screenshot failure is optional.
                                    nav.observe_frame(evidence.capture(monitor,time.monotonic()-started,native=nav.pad if getattr(nav.pad,"name","")=="xemu-keyboard-win32" else None,native_folder=shotdir))
                                monitor.hash_running_xbe(monitor.running_image(),row["path"].stat().st_size)
                                identity_reads+=1
                                foreground=getattr(nav.pad,"foreground",lambda:False)()
                                if policy.observe(time.monotonic(),foreground,guest_status=="running"):
                                    manual=True
                                    if nav.pad is not None:nav.pad.send(None)
                                    progress("Manual gameplay detected: countdown disabled. Finish gameplay when ready.")
                                if guest_status=="running" and not manual and not foreground:nav.tick(time.monotonic())
                                obs=sample(monitor,stopped=lambda:stopped() or policy.expired(time.monotonic(),until) or proc.poll() is not None)
                                verified_reads+=1
                                nav.observe(obs.get("input_observation"))
                                if obs.get("fault_flags"):runtime_fault=True
                                if coverage is not None:coverage.observe(time.monotonic(),obs.get("components",[]),useful)
                                if row["kind"]=="surface_graph_observation":obs["surface_graph_stable_samples"]=consensus.observe(obs)
                                if useful(obs,row["kind"]):
                                    obs.pop("running_disk_identity_verified",None)
                                    count+=1;last_sample=time.monotonic()-started
                                    if first is None:
                                        first=last_sample
                                        if coverage is None:until=min(hard_deadline,started+first+seconds)
                                    if unified or row["kind"]=="surface_graph_observation" or best is None or sample_quality(obs)>=sample_quality(best):best=obs
                        except (OSError,ValueError,KeyError,TypeError) as exc:
                            last=str(exc)[:240];errors[last]+=1
                        if coverage is not None and policy.auto_complete(coverage.ready(time.monotonic())):break
                        if time.monotonic()>=next_progress:
                            elapsed=time.monotonic()-started
                            if coverage is not None:
                                stats=coverage.report(time.monotonic())
                                progress(f'Unified diagnostics · {stats["observed_components"]}/{stats["planned_components"]} components observed · {int(elapsed)} s · play, pause, use effects and change areas')
                            elif manual:
                                progress(f"Manual gameplay · {int(elapsed)} s · {count} useful samples · finish when ready")
                            elif first is None:
                                progress("Waiting for "+row["kind"].replace("_"," ")+" · "+str(int(elapsed))+" seconds · "+str(verified_reads)+" verified reads")
                            else:
                                progress("Collecting "+row["kind"].replace("_"," ")+" · "+str(min(seconds,int(elapsed-first)))+"/"+str(seconds)+" sampled seconds · "+str(count)+" useful samples")
                            next_progress=time.monotonic()+5
                        time.sleep(1.0 if unified else .5)
                    visual=evidence.finish(log,unattended_display_args()[-1],proc.poll()) if evidence is not None else {"screen_capture_status":"unavailable"}
                    progress("Emulator display evidence: "+visual["screen_capture_status"].replace("_"," "))
                    quality={"user_finished":bool(finish()),"manual_gameplay":manual,"emulator_launched":True,"runtime_fault_observed":runtime_fault or bool(coverage and coverage.reset),"navigation":nav.report(),"media_reused":reused,"media_candidate_sha256":row["patched_sha256"],"visual_evidence":visual,"candidate_kind":row["kind"],"candidate_sha256":row["patched_sha256"],"identity_reads":identity_reads,"verified_reads":verified_reads,"guest_status":guest_status,"sample_errors":dict(errors.most_common(8)),"run_seconds":round(time.monotonic()-started,2),"emulator_exit_code":proc.poll()}
                    if not stopped() and best is not None:
                        complete=(policy.expired(time.monotonic(),until) or (manual and finish())) and time.monotonic()-started-first>=seconds and proc.poll() is None and log.stat().st_size<32*1024*1024
                        if coverage is not None:
                            now=time.monotonic()
                            normal_end=(manual and finish() or not manual and (coverage.ready(now) or coverage.expired(now)) and not finish()) and proc.poll() is None and not runtime_fault
                            complete=coverage.ready(now) and normal_end and not coverage.reset
                            best["components"]=coverage.results(now,normal_end)
                            best["coverage"]=coverage.report(now)
                        if row["kind"] in ("arena_highwater_observation","surface_graph_observation","allocation_lifetime_observation"):
                            complete=complete and last_sample is not None and time.monotonic()-started-last_sample<=10
                        return {**quality,**best,"status":"observed","environment":"xemu","firmware_profile":profile,"disc_readback_verified":True,"useful":True,"physical_hardware_verified":False,"original_game_sha256":s["source_sha256"],"diagnostic_storage_parent_sha256":row["source_sha256"],"ram_profile_mib":s["hardware"]["ram_mb"],"video_profile":video,"sample_scope":"user-directed play requested; gameplay coverage unverified" if manual else "automated controller exploration; gameplay coverage unverified" if nav.actions else "unattended startup/intro; gameplay coverage unverified","sample_window_complete":complete,"sample_count":count,"first_sample_seconds":round(first,2),"last_sample_seconds":round(last_sample,2),"run_seconds":round(time.monotonic()-started,2),"emulator_exit_code":proc.poll()}
                    if proc.poll() is not None and not stopped():last="Xemu exited before useful diagnostic readback (exit code "+str(proc.returncode)+"). "+last
                    elif log.stat().st_size>=32*1024*1024:last="Xemu diagnostic log size limit reached."
                    if not stopped() and policy.expired(time.monotonic(),until):last="Diagnostic sampling window expired. "+last
                    return {**quality,"status":"cancelled" if stopped() else "inconclusive","reason":last,"firmware_profile":profile,"video_profile":video,"physical_hardware_verified":False}
                finally:
                    nav.close()
                    if proc.poll() is None:
                        proc.terminate()
                        try:proc.wait(timeout=4)
                        except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=4)
