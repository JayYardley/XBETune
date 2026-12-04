"""Isolated Linux xemu run configuration and bounded process sampling.

No download of firmware or commercial game data. No implicit use of a
developer's normal xemu configuration. Only report observed evidence.
"""
import hashlib,json,os,shutil,signal,subprocess,tempfile,time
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

def config_text(mcpx,bios,hdd,eeprom):
    values={"bootrom_path":mcpx,"flashrom_path":bios,"hdd_path":hdd,"eeprom_path":eeprom}
    return "[sys.files]\n"+"".join(k+" = "+json.dumps(str(v),ensure_ascii=False)+"\n" for k,v in values.items())

def run(*,xemu,mcpx,bios,hdd,iso,seconds=30,display="xvfb",eeprom=None):
    if os.name!="posix":raise RunnerError("Isolated runner requires Linux/POSIX")
    if type(seconds)!=int or not 1<=seconds<=300:raise RunnerError("Run duration must be 1..300 seconds")
    if display not in ("xvfb","none"):raise RunnerError("Unknown display mode")
    exe,rom,flash,disk,disc=[_input(v,k) for v,k in ((xemu,"xemu"),(mcpx,"MCPX"),(bios,"BIOS"),(hdd,"HDD"),(iso,"disc"))]
    if not os.access(exe,os.X_OK):raise RunnerError("xemu not executable")
    if disc.suffix.lower() not in (".iso",".xiso"):raise RunnerError("Expected ISO/XISO")
    xvfb=shutil.which("xvfb-run") if display=="xvfb" else None
    if display=="xvfb" and not xvfb:raise RunnerError("xvfb-run unavailable")
    from .xemu_telemetry import interpret_trace
    with tempfile.TemporaryDirectory(prefix="xbt-isolated-") as temp:
        work=Path(temp)
        ee=work/"eeprom.bin"
        if eeprom:shutil.copyfile(_input(eeprom,"EEPROM"),ee)
        cfg=work/"xemu.toml";cfg.write_text(config_text(rom,flash,disk,ee),encoding="utf-8")
        event=work/"events";event.write_text("nv2a_pgraph_surface_target\nnv2a_pgraph_surface_render_to_texture\n",encoding="ascii")
        env=dict(os.environ,HOME=str(work),XDG_CONFIG_HOME=str(work),XDG_DATA_HOME=str(work),XDG_CACHE_HOME=str(work),LIBGL_ALWAYS_SOFTWARE="1",SDL_AUDIODRIVER="dummy")
        args=[str(exe),"-config_path",str(cfg),"-snapshot","-dvd_path",str(disc),"-trace","events="+str(event),"-nic","none"]
        if xvfb:args=[xvfb,"-a","-s","-screen 0 1280x720x24"]+args
        else:args+=["-display","none"]
        log=work/"run.log";start=time.monotonic()
        timed=False;log_limit=False
        with log.open("wb") as stream:
            proc=subprocess.Popen(args,env=env,cwd=work,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT,start_new_session=True)
            try:
                while proc.poll() is None:
                    if log.stat().st_size>32*1024*1024:
                        log_limit=True;break
                    if time.monotonic()-start>=seconds:timed=True;break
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
        result.update({"runner":"isolated_linux_xemu","disc_sha256":_sha(disc),"emulator_sha256":_sha(exe),
                       "display_mode":display,"run_seconds":round(time.monotonic()-start,2),
                       "sample_window_reached":timed,"log_limit_reached":log_limit,"exit_code":proc.returncode,
                       "boot_verified":False,"scene_rendering_verified":False,"native_720p_verified":False,
                       "state":result["state"] if timed else "inconclusive_emulator_exit_or_log_limit"})
        # Raw logs and file paths may expose private media; only return summary.
        return result
