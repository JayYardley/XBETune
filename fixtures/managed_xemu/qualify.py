"""Live managed guest qualification. No commercial binaries or private firmware."""
import argparse,json,os,socket,struct,subprocess,tempfile,time
from pathlib import Path
from xbetune.managed_xemu import managed_firmware
from xbetune.native_xemu import QMP
from xbetune.xbe import Xbe
from xbetune.xemu_firmware import private_config

MARKER=struct.pack("<12I",0x4f425458,0x50534f58,*([0]*9),0x51454e44)

def run(exe,disc,xbe,firmware,ram):
    x=Xbe.load(str(xbe));matches=[]
    for sec in x.sections:
        data=x.section_bytes(sec)
        start=data.find(MARKER)
        if start>=0:
            if data.find(MARKER,start+1)>=0:raise ValueError("Ambiguous fixture record")
            matches.append(sec.vaddr+start)
    if len(matches)!=1:raise ValueError("Fixture record not found")
    with private_config(firmware,disc,ram,executable=exe,hd_profile=True,progress=print) as cfg:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0));port=listener.getsockname()[1]
        log=cfg.parent/"probe.log"
        with log.open("wb") as out:
            proc=subprocess.Popen([str(exe),"-config_path",str(cfg),"-dvd_path",str(disc),"-snapshot","-nic","none","-display","none","-qmp",f"tcp:127.0.0.1:{port},server=on,wait=off"],cwd=cfg.parent,stdout=out,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL)
            last="No guest result"
            try:
                until=time.monotonic()+90
                while proc.poll() is None and time.monotonic()<until and log.stat().st_size<16*1024*1024:
                    try:
                        with QMP(port,x.sha256(),xbe.stat().st_size) as monitor:
                            path=monitor.running_image()
                            if path.casefold().replace(";","\\")!="\\device\\cdrom0\\default.xbe":raise ValueError("Waiting for disc title")
                            data=monitor.read(matches[0],48)
                            fields=struct.unpack("<12I",data)
                            if fields[:2]!=(0x4f425458,0x50534f58) or fields[11]!=0x51454e44 or fields[10]!=0x58425421:raise ValueError("Waiting for executed fixture")
                            if monitor.read(matches[0],48)!=data or monitor.running_image()!=path:raise ValueError("Guest changed")
                            result={"ram_profile_mib":ram,"firmware_profile":firmware.evidence(),"live_fixture_executed":True,"memory_status":fields[2],"total_pages":fields[3],"available_pages":fields[4],"encoder_flags":fields[5],"sd_mode_set":bool(fields[6]),"hd_mode_set":bool(fields[7]),"reported_dimensions":list(fields[8:10]),"physical_hardware_verified":False,"native_game_rendering_verified":False}
                            result["qualified"]=fields[2]==0 and 8192<=fields[3]<=ram*256 and 0<fields[4]<=fields[3] and bool(fields[5]&0x20000) and bool(fields[6]) and bool(fields[7]) and fields[8:10]==(1280,720)
                            return result
                    except (OSError,ValueError,KeyError,TypeError) as exc:last=str(exc)[:240]
                    time.sleep(.5)
                return {"ram_profile_mib":ram,"firmware_profile":firmware.evidence(),"qualified":False,"reason":last,"exit_code":proc.poll(),"physical_hardware_verified":False}
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)

def main():
    p=argparse.ArgumentParser()
    for key in ("exe","disc","xbe","report"):p.add_argument("--"+key,required=True,type=Path)
    a=p.parse_args();rows=[]
    try:
        firmware=managed_firmware(progress=print)
        for ram in (64,128):
            try:rows.append(run(a.exe.resolve(),a.disc.resolve(),a.xbe.resolve(),firmware,ram))
            except Exception as exc:rows.append({"ram_profile_mib":ram,"qualified":False,"reason":str(exc)[:500]})
    finally:
        a.report.write_text(json.dumps(rows,indent=2))
        print(json.dumps(rows,indent=2))
    if len(rows)!=2 or not all(row["qualified"] for row in rows):raise SystemExit("Managed guest qualification inconclusive or failed")

if __name__=="__main__":main()
