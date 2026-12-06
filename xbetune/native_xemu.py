"""Run a selected original-resolution diagnostic in a private xemu instance.

QMP binds only to loopback; no guest networking. Evidence is emulator-only.
"""
import json,socket,subprocess,tempfile,time
from collections import Counter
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
            if "error" in reply:raise DebugError("xemu monitor command unavailable")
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
    def readable_regions(self):return None
    def read_probe_bytes(self,va,n,regions):return self.read(va,n)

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

def useful(result):
    return bool(result.get("bootstrap_execution_observed") is True or result.get("selftest_passed") is True or result.get("observed_site_count",0)>0 or result.get("memory_sample_valid") is True or (result.get("presentation_calls_per_second") or 0)>0 or result.get("last_completed_request") or result.get("last_entered_request") or result.get("scanout_observed") is True)

def sample_quality(result):
    # Compare coherent snapshots; never merge counters from separate boots.
    av=result.get("display_mode_observations") or []
    return (int(bool(result.get("last_completed_request") or any(isinstance(v,dict) and v.get("last_completed_request") for v in av))),
            int(result.get("scanout_observed") is True),int(result.get("memory_sample_valid") is True),
            result.get("observed_site_count") or 0,
            sum(v.get("returns") or 0 for v in result.get("allocation_sites",[]) if isinstance(v,dict)),
            result.get("memory_samples") or 0)

def run(folder,s,exe,firmware,packer,converter,*,progress=lambda _:None,stopped=lambda:False,seconds=45):
    from .native_continuation import selected
    from .auto_pipeline import source_game,checked_source
    from .bridge_xemu import build_test_xiso
    from .native_overlay import prepare_capture
    from .xemu_firmware import private_config
    row=selected(folder,s)
    if not exe or not packer:return {"status":"unavailable","reason":"xemu or XISO tool not configured"}
    if s.get("hardware",{}).get("ram_mb") not in (64,128):return {"status":"unavailable","reason":"Unsupported emulator RAM profile"}
    firmware=firmware.validated()
    profile=firmware.evidence()
    with tempfile.TemporaryDirectory(prefix="xbt-native-",dir=folder) as temp:
        work=Path(temp);disc=work/"test.iso"
        with source_game(s["source"],packer,converter) as (original,media):
            checked_source(s,original)
            if media is None:return {"status":"unavailable","reason":"Complete game folder or disc image required"}
            manifest=work/"manifest.json"
            manifest.write_text(json.dumps({"schema":"xbetune-lab-v1","source_sha256":s["source_sha256"],"patched_sha256":row["patched_sha256"],"output_filename":row["path"].name}))
            def status(stage,n,total):
                if stopped():raise DebugError("Cancelled")
                progress(stage)
            result=build_test_xiso(media,row["path"],disc,packer,manifest_path=manifest,progress=status,baseline_confirmed=True)
            if not result.get("xbe_readback_verified"):raise DebugError("Diagnostic disc readback failed")
        if stopped():return {"status":"cancelled"}
        progress("Validating diagnostic code before starting xemu…")
        sample=prepare_capture(str(row["path"])+".xbetune-native.json",stopped=stopped)
        if stopped():return {"status":"cancelled"}
        with private_config(firmware,disc,s["hardware"]["ram_mb"],executable=exe,hd_profile=True,stopped=stopped,progress=progress) as config:
            from .xemu_eeprom import video_profile
            video=video_profile((config.parent/"eeprom.bin").read_bytes())
            video.update(avpack="hdtv",surface_scale=1)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1",0));port=listener.getsockname()[1]
            args=[str(Path(exe).resolve()),"-config_path",str(config),"-dvd_path",str(disc),"-snapshot","-nic","none",*unattended_display_args(),"-qmp",f"tcp:127.0.0.1:{port},server=on,wait=off"]
            progress("Running original-resolution diagnostics in xemu…")
            log=work/"emulator.log"
            try:evidence=Evidence(folder,row["patched_sha256"],profile)
            except OSError:evidence=None
            with log.open("wb") as stream:
                proc=subprocess.Popen(args,**background_process_kwargs(),cwd=work,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT)
                background_windows(proc)
                try:
                    started=time.monotonic();until=started+seconds;last="No diagnostic counters observed"
                    best=None;count=0;first=None;last_sample=None;next_progress=started+5
                    errors=Counter();identity_reads=0;verified_reads=0;guest_status="unknown"
                    while time.monotonic()<until and proc.poll() is None and not stopped() and log.stat().st_size<32*1024*1024:
                        try:
                            with QMP(port,row["patched_sha256"],row["path"].stat().st_size) as monitor:
                                # Avoid replaying the expensive analyzer before the title starts.
                                guest_status=str(monitor.cmd("query-status").get("status","unknown"))
                                if evidence is not None and evidence.capture_due(time.monotonic()-started):
                                    # Use the current monitor connection; screenshot failure is optional.
                                    evidence.capture(monitor,time.monotonic()-started)
                                monitor.hash_running_xbe(monitor.running_image(),row["path"].stat().st_size)
                                identity_reads+=1
                                obs=sample(monitor,stopped=lambda:stopped() or time.monotonic()>=until or proc.poll() is not None)
                                verified_reads+=1
                                if useful(obs):
                                    obs.pop("running_disk_identity_verified",None)
                                    count+=1;last_sample=time.monotonic()-started
                                    if first is None:first=last_sample
                                    if best is None or sample_quality(obs)>=sample_quality(best):best=obs
                        except (OSError,ValueError,KeyError,TypeError) as exc:
                            last=str(exc)[:240];errors[last]+=1
                        if time.monotonic()>=next_progress:
                            progress("Collecting "+row["kind"].replace("_"," ")+" · "+str(min(seconds,int(time.monotonic()-started)))+"/"+str(seconds)+" seconds · "+str(count)+" useful samples")
                            next_progress=time.monotonic()+5
                        time.sleep(.5)
                    visual=evidence.finish(log,unattended_display_args()[-1],proc.poll()) if evidence is not None else {"screen_capture_status":"unavailable"}
                    progress("Emulator display evidence: "+visual["screen_capture_status"].replace("_"," "))
                    quality={"visual_evidence":visual,"candidate_kind":row["kind"],"candidate_sha256":row["patched_sha256"],"identity_reads":identity_reads,"verified_reads":verified_reads,"guest_status":guest_status,"sample_errors":dict(errors.most_common(8)),"run_seconds":round(time.monotonic()-started,2),"emulator_exit_code":proc.poll()}
                    if not stopped() and best is not None:
                        complete=time.monotonic()>=until and proc.poll() is None and log.stat().st_size<32*1024*1024
                        return {**quality,**best,"status":"observed","environment":"xemu","firmware_profile":profile,"disc_readback_verified":True,"useful":True,"physical_hardware_verified":False,"original_game_sha256":s["source_sha256"],"diagnostic_storage_parent_sha256":row["source_sha256"],"ram_profile_mib":s["hardware"]["ram_mb"],"video_profile":video,"sample_scope":"unattended startup/intro; gameplay coverage unverified","sample_window_complete":complete,"sample_count":count,"first_sample_seconds":round(first,2),"last_sample_seconds":round(last_sample,2),"run_seconds":round(time.monotonic()-started,2),"emulator_exit_code":proc.poll()}
                    if proc.poll() is not None and not stopped():last="Xemu exited before useful diagnostic readback (exit code "+str(proc.returncode)+"). "+last
                    elif log.stat().st_size>=32*1024*1024:last="Xemu diagnostic log size limit reached."
                    if not stopped() and time.monotonic()>=until:last="Diagnostic sampling window expired. "+last
                    return {**quality,"status":"cancelled" if stopped() else "inconclusive","reason":last,"firmware_profile":profile,"video_profile":video,"physical_hardware_verified":False}
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        try:proc.wait(timeout=4)
                        except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=4)
