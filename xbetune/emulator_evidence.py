"""Local-only bounded emulator evidence, independent of gameplay qualification."""
from pathlib import Path
from uuid import uuid4
from collections import Counter
import json,time,shutil
from PIL import Image

MAX_SCREEN=24*1024*1024
MAX_LOG=128*1024
MAX_PIXELS=4096*4096
CAPTURE_TIMES=(3,15,35)

class Evidence:
    def __init__(self,folder,candidate,profile,*,exploration=False):
        self.folder=Path(folder)/"emulator-evidence"/uuid4().hex[:16]
        self.folder.mkdir(parents=True,exist_ok=False)
        self.relative=self.folder.relative_to(Path(folder)).as_posix()
        self.candidate=candidate
        self.profile=profile
        self.screens=[];self.errors=[];self.attempts=0
        self.qmp_missing=False
        self.qmp_errors=[]
        self.capture_times=(3,15,25,35,45,55,65,80,95) if exploration else CAPTURE_TIMES

    def capture_due(self,elapsed):
        return self.attempts<len(self.capture_times) and elapsed>=self.capture_times[self.attempts]

    def capture(self,monitor,elapsed,*,native=None,native_folder=None):
        if not self.capture_due(elapsed):return
        self.attempts+=1
        # QMP screenshot may not be implemented by the display backend.
        # It is an optional observation and must not abort counter collection.
        output=self.folder/("screen-"+str(self.attempts)+".ppm")
        try:
            filename=str(output.resolve())
            # Older QEMU/xemu builds may reject the optional format argument.
            failures=[]
            method="qmp"
            if not self.qmp_missing:
                for name,args in (
                    ("screendump",{"filename":filename}),
                    ("screendump",{"filename":filename,"format":"ppm"}),
                    ("human-monitor-command",{"command-line":"screendump "+json.dumps(filename,ensure_ascii=False)}),
                ):
                    output.unlink(missing_ok=True)
                    try:
                        monitor.cmd(name,args)
                        if output.is_file():break
                        failures.append(name+": no output")
                    except Exception as exc:
                        failures.append(str(exc)[:240])
                        if name=="screendump" and "CommandNotFound" in str(exc):
                            self.qmp_missing=True;break
            if failures and len(self.qmp_errors)<8:self.qmp_errors.extend(failures[:8-len(self.qmp_errors)])
            if not output.is_file():
                if native is None or native_folder is None:raise ValueError("Screenshot command unavailable; "+ "; ".join(failures)[:200])
                # F12 invokes xemu's actual GPU screenshot action; never
                # capture desktop pixels or another window.
                directory=Path(native_folder)
                before={p.name for p in directory.glob("*.png")}
                try:
                    native.send("screenshot")
                    deadline=time.monotonic()+1.5
                except (OSError,ValueError) as exc:
                    self.errors.append("Native screenshot key: "+str(exc)[:180])
                    deadline=time.monotonic()
                while time.monotonic()<deadline:
                    found=[p for p in directory.glob("*.png") if p.name not in before and p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=MAX_SCREEN]
                    if len(found)==1:
                        try:
                            with Image.open(found[0]) as im:im.verify()
                            shutil.copyfile(found[0],output);break
                        except (OSError,ValueError):pass
                    time.sleep(.05)
                if not output.is_file():
                    # Exact owned HWND fallback, never a desktop or region grab.
                    # The window can contain emulator UI; it is not framebuffer proof.
                    capture=getattr(native,"capture_window",None)
                    if capture is None:raise ValueError("xemu native screenshot not received; runtime counters remain usable")
                    with capture() as image:
                        if image.width*image.height>MAX_PIXELS:raise ValueError("Oversized emulator window")
                        image.convert("RGB").save(output,format="PPM")
                    method="owned-xemu-window"
                else:method="xemu-native-f12"
            if not output.is_file() or output.stat().st_size>MAX_SCREEN:raise ValueError("Missing or oversized screen dump")
            with Image.open(output) as image:
                width,height=image.size
                if width<1 or height<1 or width*height>MAX_PIXELS:raise ValueError("Unexpected screenshot dimensions")
                rgb=image.convert("RGB")
                # Classify only the captured surface, never the guest's boot state.
                peak=max(v[1] for v in rgb.getextrema())
                name=output.with_suffix(".png")
                rgb.save(name)
                grid=list(rgb.convert("L").resize((16,9),Image.Resampling.BOX).getdata())
            self.screens.append({"file":name.name,"seconds":round(elapsed,2),"dimensions":[width,height],"near_black":peak<=8,"max_channel":peak,"capture_method":method})
            if method=="owned-xemu-window":return None
            return {"near_black":peak<=8,"luma_grid":grid}
        except Exception as exc:
            self.errors.append(str(exc)[:240])
        finally:output.unlink(missing_ok=True)

    def finish(self,log,display,exit_code):
        from .session_log import text
        log=Path(log)
        renderer={}
        selected=[]
        try:
            with log.open("rb") as stream:
                # Startup graphics identification is near the beginning.
                first=stream.read(MAX_LOG//2)
                stream.seek(max(0,log.stat().st_size-MAX_LOG//2))
                last=stream.read(MAX_LOG//2)
            local=first+b"\n--- bounded log tail ---\n"+last
            (self.folder/"emulator.log").write_bytes(local)
            for line in local.decode("utf-8","replace").splitlines():
                for key in ("GL_VENDOR","GL_RENDERER","GL_VERSION","GL_SHADING_LANGUAGE_VERSION"):
                    if line.startswith(key+":"):renderer[key]=text(line.split(":",1)[1].strip())
                low=line.lower()
                if any(word in low for word in ("opengl context","failed to create","guest has not initialized","gpu error","vulkan error","assertion failed","fatal error")):
                    if len(selected)<12:selected.append(text(line))
        except OSError as exc:self.errors.append(str(exc)[:240])
        guest=[v for v in self.screens if v.get("capture_method")!="owned-xemu-window"]
        state="window_only" if self.screens and not guest else "not_captured" if not guest else "all_near_black" if all(v["near_black"] for v in guest) else "nonblack_surface_observed"
        result={"directory":self.relative,"candidate_sha256":self.candidate,"firmware_profile":self.profile,
                "display_backend_requested":display,"screen_capture_status":state,
                "screenshots":self.screens,"capture_errors":[text(v) for v in self.errors],"qmp_capture_errors":[text(v) for v in self.qmp_errors],"capture_attempts":self.attempts,
                "graphics":renderer,"graphics_warnings":selected,"emulator_exit_code":exit_code,
                "gameplay_verified":False,"native_resolution_verified":False}
        try:(self.folder/"evidence.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
        except OSError:pass
        return result
