"""Isolated Linux xemu run configuration and bounded process sampling.

No download of firmware or commercial game data. No implicit use of a
developer's normal xemu configuration. Only report observed evidence.
"""
import hashlib,json,os,shutil,signal,socket,subprocess,tempfile,time,sys
from .process_utils import quiet_process_kwargs
from pathlib import Path

class RunnerError(ValueError):pass

def _input(value,label):
    p=Path(value).expanduser().resolve(strict=True)
    if not p.is_file() or not p.stat().st_size:raise RunnerError("Missing "+label)
    return p

def _sha(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
    return h.hexdigest()

def config_text(mcpx,bios,hdd,eeprom,dvd=None,ram_mb=64):
    if ram_mb not in (64,128):raise RunnerError("xemu supports 64 or 128 MB profiles")
    values={"bootrom_path":mcpx,"flashrom_path":bios,"hdd_path":hdd,"eeprom_path":eeprom}
    if dvd is not None:values["dvd_path"]=dvd
    # A first-run welcome screen pauses an otherwise fully configured
    # guest in xemu 0.8.139. The user cannot dismiss it headlessly.
    return '[general]\nshow_welcome = false\n[general.updates]\ncheck = false\n[sys]\nmem_limit = "'+str(ram_mb)+'"\navpack = "hdtv"\n[display.quality]\nsurface_scale = 1\n[sys.files]\n'+"".join(k+" = "+json.dumps(str(v),ensure_ascii=False)+"\n" for k,v in values.items())

def query_status(address):
    """Bounded, read-only QMP query; does not resume paused guest."""
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(.4)
            sock.connect(str(address))
            with sock.makefile("rwb") as stream:
                hello=json.loads(stream.readline(65536))
                if "QMP" not in hello:return None
                for command in ("qmp_capabilities","query-status"):
                    stream.write(json.dumps({"execute":command}).encode()+b"\n")
                    stream.flush()
                    for _ in range(16):
                        reply=json.loads(stream.readline(65536))
                        if "error" in reply:return None
                        if "return" in reply:break
                    else:return None
                value=reply["return"]
                if not isinstance(value,dict) or not isinstance(value.get("running"),bool):return None
                status=value.get("status")
                if status not in ("running","prelaunch","paused","shutdown","internal-error","io-error","guest-panicked","suspended","debug","watchdog","inmigrate","postmigrate","finish-migrate","save-vm","restore-vm","colo"):status="other"
                return {"status":status,"running":value["running"]}
    except (OSError,ValueError,KeyError,TypeError):
        return None

def query_guest_image(address):
    """Read-only QMP: sample exactly the guest kernel loaded-image name."""
    from .guest_observer import observe,parse_hmp_bytes,summarize_path
    try:
        deadline=time.monotonic()+1.5
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(.3)
            sock.connect(str(address))
            with sock.makefile("rwb") as stream:
                def recv():
                    if time.monotonic()>=deadline:raise ValueError("Guest sample timeout")
                    return json.loads(stream.readline(65536))
                if "QMP" not in recv():return None
                def cmd(name,arguments=None):
                    msg={"execute":name}
                    if arguments is not None:msg["arguments"]=arguments
                    stream.write(json.dumps(msg).encode()+b"\n");stream.flush()
                    for _ in range(16):
                        reply=recv()
                        if "error" in reply:raise ValueError("Monitor request rejected")
                        if "return" in reply:return reply["return"]
                    raise ValueError("Too many asynchronous events")
                cmd("qmp_capabilities")
                if not cmd("query-status").get("running"):return None
                def read(va,n):
                    return parse_hmp_bytes(cmd("human-monitor-command",{"command-line":f"x /{n}bx 0x{va:08x}"}),va,n)
                return summarize_path(observe(read))
    except (OSError,ValueError,KeyError,TypeError,AttributeError):
        return None

def capture_x11(work,env):
    """Capture the actual virtual display, not a simulated guest image."""
    try:
        info=json.loads((work/"display.json").read_text(encoding="utf-8"))
        capture_env=dict(env,DISPLAY=info["display"],XAUTHORITY=info["auth"])
        output=work/"guest.png"
        subprocess.run([sys.executable,"-c","from PIL import ImageGrab; import sys; ImageGrab.grab().save(sys.argv[1])",str(output)],
                       **quiet_process_kwargs(),env=capture_env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=5)
        return output.read_bytes()
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):
        return None

def run(*,xemu,mcpx,bios,hdd,iso,seconds=30,display="xvfb",eeprom=None,ram_mb=64,screenshot=None):
    if os.name!="posix":raise RunnerError("Isolated runner requires Linux/POSIX")
    if type(seconds)!=int or not 1<=seconds<=300:raise RunnerError("Run duration must be 1..300 seconds")
    if display not in ("xvfb","none"):raise RunnerError("Unknown display mode")
    if ram_mb not in (64,128):raise RunnerError("xemu supports 64 or 128 MB profiles")
    shot=Path(screenshot).expanduser().absolute() if screenshot else None
    if shot is not None and (display!="xvfb" or shot.suffix.lower()!=".png" or shot.exists() or not shot.parent.is_dir()):
        raise RunnerError("Screenshot needs Xvfb and a new PNG filename")
    exe,rom,flash,disk,disc=[_input(v,k) for v,k in ((xemu,"xemu"),(mcpx,"MCPX"),(bios,"BIOS"),(hdd,"HDD"),(iso,"disc"))]
    if not os.access(exe,os.X_OK):raise RunnerError("xemu not executable")
    if disc.suffix.lower() not in (".iso",".xiso"):raise RunnerError("Expected ISO/XISO")
    xvfb=shutil.which("xvfb-run") if display=="xvfb" else None
    if display=="xvfb" and not xvfb:raise RunnerError("xvfb-run unavailable")
    from .xemu_telemetry import interpret_trace,_EVENTS
    with tempfile.TemporaryDirectory(prefix="xbt-isolated-") as temp:
        work=Path(temp)
        ee=work/"eeprom.bin"
        if eeprom:shutil.copyfile(_input(eeprom,"EEPROM"),ee)
        # Keep the original firmware and EEPROM untouched. HDD is
        # opened with QEMU snapshot backing, not as writable media.
        boot=work/"mcpx.bin";bios_copy=work/"bios.bin"
        shutil.copyfile(rom,boot);shutil.copyfile(flash,bios_copy)
        cfg=work/"xemu.toml";cfg.write_text(config_text(boot,bios_copy,disk,ee,disc,ram_mb),encoding="utf-8")
        event=work/"events";event.write_text("\n".join(_EVENTS)+"\n",encoding="ascii")
        env=dict(os.environ,HOME=str(work),XDG_CONFIG_HOME=str(work),XDG_DATA_HOME=str(work),XDG_CACHE_HOME=str(work),LIBGL_ALWAYS_SOFTWARE="1",SDL_AUDIODRIVER="dummy",APPIMAGE_EXTRACT_AND_RUN="1",TMPDIR=str(work))
        qmp=work/"qmp.sock"
        args=[str(exe),"-config_path",str(cfg),"-snapshot","-qmp","unix:"+str(qmp)+",server=on,wait=off","-trace","events="+str(event),"-nic","none"]
        if xvfb:
            # xvfb-run sets DISPLAY and XAUTHORITY privately. Record
            # them inside the private workdir for a screenshot helper.
            wrapper="import json,os,sys; open(sys.argv[1],'w').write(json.dumps({'display':os.environ['DISPLAY'],'auth':os.environ.get('XAUTHORITY','')})); os.execv(sys.argv[2],sys.argv[2:])"
            args=[xvfb,"-a","-s","-screen 0 1280x720x24",sys.executable,"-c",wrapper,str(work/"display.json")]+args
        else:args+=["-display","none"]
        log=work/"run.log";start=time.monotonic()
        timed=False;log_limit=False;status=None;running_seen=False;next_query=0;next_image=0;image_bytes=None
        images=[];image_samples=0;last_image=None;image_trace_truncated=False
        with log.open("wb") as stream:
            proc=subprocess.Popen(args,**quiet_process_kwargs(),env=env,cwd=work,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT,start_new_session=True)
            try:
                while proc.poll() is None:
                    if log.stat().st_size>32*1024*1024:
                        log_limit=True;break
                    now=time.monotonic()
                    if now-start>=seconds:
                        timed=True
                        if shot is not None:image_bytes=capture_x11(work,env)
                        break
                    if now>=next_query:
                        next_query=now+1
                        value=query_status(qmp)
                        if value is not None:
                            status=value
                            running_seen=running_seen or value["running"]
                    if now>=next_image and len(images)<256:
                        next_image=now+.5
                        image=query_guest_image(qmp)
                        if image is not None:
                            image_samples+=1
                            if image!=last_image:
                                images.append({**image,"elapsed_seconds":round(time.monotonic()-start,3)})
                                last_image=image
                    elif len(images)>=256:image_trace_truncated=True
                    time.sleep(.1)
            finally:
                # Terminate the entire group, including Xvfb and AppImage children.
                try:os.killpg(proc.pid,signal.SIGTERM)
                except ProcessLookupError:pass
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:os.killpg(proc.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    proc.wait(timeout=5)
                # A wrapper may have exited before its descendants.
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
        with log.open("rb") as f:
            f.seek(max(0,log.stat().st_size-16*1024*1024));raw=f.read(16*1024*1024)
        result=interpret_trace(raw.decode("utf-8","replace"))
        result["log_truncated"]=log.stat().st_size>16*1024*1024
        if image_bytes is not None:
            with shot.open("xb") as handle:handle.write(image_bytes)
        result.update({"runner":"isolated_linux_xemu","disc_sha256":_sha(disc),"emulator_sha256":_sha(exe),
                       "ram_mb":ram_mb,"qmp_status":status,"guest_cpu_running_observed":running_seen,
                       "screenshot_captured":image_bytes is not None,
                       "guest_image_samples":image_samples,"guest_images":images,
                       "guest_image_trace_truncated":image_trace_truncated,
                       "guest_image_observation":"kernel_export_326_read_only_qmp",
                       "display_mode":display,"run_seconds":round(time.monotonic()-start,2),
                       "sample_window_reached":timed,"log_limit_reached":log_limit,"exit_code":proc.returncode,
                       "boot_verified":False,"scene_rendering_verified":False,"native_720p_verified":False,
                       "state":("inconclusive_guest_not_running" if timed and status is not None and not running_seen else result["state"]) if timed else "inconclusive_emulator_exit_or_log_limit"})
        # Raw logs and file paths may expose private media; only return summary.
        return result
