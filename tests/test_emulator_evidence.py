from pathlib import Path
from PIL import Image
from xbetune.emulator_evidence import Evidence
from xbetune import process_utils as P

def test_display_evidence_is_local_and_not_gameplay_proof(tmp_path):
    e=Evidence(tmp_path,"a"*64,{"kind":"oxos"})
    class Monitor:
        def cmd(self,name,args):
            assert name=="screendump"
            Image.new("RGB",(640,480),(0,0,0) if e.attempts==1 else (50,20,10)).save(args["filename"])
    e.capture(Monitor(),3);e.capture(Monitor(),15)
    log=tmp_path/"raw.log";log.write_text("GL_VENDOR: Intel\nGL_RENDERER: Test integrated GPU\nGL_VERSION: 4.6\n")
    result=e.finish(log,"xemu",None)
    assert result["screenshots"][0]["near_black"]
    assert not result["screenshots"][1]["near_black"]
    assert result["screen_capture_status"]=="nonblack_surface_observed"
    assert result["graphics"]["GL_RENDERER"]=="Test integrated GPU"
    assert not result["gameplay_verified"] and not result["native_resolution_verified"]
    assert (tmp_path/result["directory"]/"evidence.json").is_file()

def test_unsupported_screenshot_does_not_fail_run(tmp_path):
    e=Evidence(tmp_path,"a"*64,{})
    class Monitor:
        def cmd(self,*a):raise ValueError("unsupported")
    for seconds in (3,15,35,40):e.capture(Monitor(),seconds)
    result=e.finish(tmp_path/"missing","none",None)
    assert e.attempts==3 and result["screen_capture_status"]=="not_captured"
    assert not result["gameplay_verified"]

def test_display_mode_keeps_windows_rendering(monkeypatch):
    # Patch just the module's platform object, not global os.name.
    from types import SimpleNamespace
    monkeypatch.setattr(P,"os",SimpleNamespace(name="nt"))
    assert P.unattended_display_args()==["-display","xemu"]
    monkeypatch.setattr(P,"os",SimpleNamespace(name="posix"))
    assert P.unattended_display_args()==["-display","none"]

def test_legacy_screenshot_fallback(tmp_path):
    e=Evidence(tmp_path,"a"*64,{})
    calls=[]
    class Monitor:
        def cmd(self,name,args):
            calls.append(name)
            if name=="screendump":raise ValueError("unsupported QMP screenshot")
            import json
            filename=json.loads(args["command-line"].split(" ",1)[1])
            Image.new("RGB",(640,480),(50,20,10)).save(filename)
    e.capture(Monitor(),15)
    assert calls==["screendump","screendump","human-monitor-command"]
    assert len(e.screens)==1 and not e.screens[0]["near_black"]

def test_missing_qmp_uses_private_native_capture(tmp_path):
    e=Evidence(tmp_path,"a"*64,{})
    private=tmp_path/"native";private.mkdir()
    calls=[]
    class Monitor:
        def cmd(self,*a):
            calls.append(a);raise ValueError("CommandNotFound")
    class Pad:
        def send(self,action):
            assert action=="screenshot"
            Image.new("RGB",(320,240),(50,20,10)).save(private/(str(e.attempts)+".png"))
    e.capture(Monitor(),3,native=Pad(),native_folder=private)
    e.capture(Monitor(),15,native=Pad(),native_folder=private)
    assert len(calls)==1 and len(e.screens)==2
    assert all(v["capture_method"]=="xemu-native-f12" for v in e.screens)

def test_owned_window_is_not_framebuffer_evidence(tmp_path,monkeypatch):
    e=Evidence(tmp_path,"a"*64,{})
    private=tmp_path/"native";private.mkdir()
    class Monitor:
        def cmd(self,*a):raise ValueError("CommandNotFound")
    class Pad:
        def send(self,action):pass
        def capture_window(self):return Image.new("RGB",(320,240),(50,20,10))
    import xbetune.emulator_evidence as E
    ticks=iter((0,2))
    monkeypatch.setattr(E.time,"monotonic",lambda:next(ticks))
    assert e.capture(Monitor(),3,native=Pad(),native_folder=private) is None
    log=tmp_path/"raw.log";log.touch()
    result=e.finish(log,"xemu",None)
    assert result["screen_capture_status"]=="window_only"
    assert result["qmp_capture_errors"] and not result["gameplay_verified"]

def test_window_fallback_when_screenshot_key_is_rejected(tmp_path):
    e=Evidence(tmp_path,"a"*64,{})
    private=tmp_path/"native";private.mkdir()
    class Monitor:
        def cmd(self,*a):raise ValueError("CommandNotFound")
    class Pad:
        def send(self,action):raise OSError("No key delivery")
        def capture_window(self):return Image.new("RGB",(32,32),(50,20,10))
    e.capture(Monitor(),3,native=Pad(),native_folder=private)
    assert e.screens[0]["capture_method"]=="owned-xemu-window"
    assert any("No key delivery" in v for v in e.errors)
