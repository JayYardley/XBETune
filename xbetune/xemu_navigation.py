"""Bounded controller exploration for private offline xemu sessions.
Owned xemu keyboard messages on Windows; optional virtual pad backends.
Never send system-wide keyboard events.
"""
import sys

DEFAULT=((3,"start"),(5,"a"),(8,"a"),(11,"start"),(14,"a"),
         (18,"a"),(22,"forward"),(26,"a"),(30,"forward"),(34,"right"),
         (38,"forward"),(42,"a"),(46,"left"),(50,"forward"),(54,"a"),(58,"forward"))

class WindowsPad:
    name="vigem"
    def __init__(self):
        import vgamepad as v
        self.v=v;self.pad=v.VX360Gamepad()
    def send(self,action):
        self.pad.reset()
        if action in ("a","start"):
            self.pad.press_button(button=getattr(self.v.XUSB_BUTTON,"XUSB_GAMEPAD_"+action.upper()))
        elif action in ("forward","left","right"):
            x={"forward":0,"left":-22000,"right":22000}[action]
            self.pad.left_joystick(x_value=x,y_value=22000 if action=="forward" else 0)
        self.pad.update()
    def close(self):
        try:self.send(None)
        finally:self.pad=None

class LinuxPad:
    name="uinput"
    def __init__(self):
        from evdev import UInput,AbsInfo,ecodes as e
        self.e=e
        axis=AbsInfo(0,-32768,32767,0,0,0)
        trigger=AbsInfo(0,0,255,0,0,0)
        hat=AbsInfo(0,-1,1,0,0,0)
        self.pad=UInput({e.EV_KEY:[e.BTN_SOUTH,e.BTN_EAST,e.BTN_NORTH,e.BTN_WEST,e.BTN_TL,e.BTN_TR,e.BTN_SELECT,e.BTN_START,e.BTN_MODE,e.BTN_THUMBL,e.BTN_THUMBR],e.EV_ABS:[(v,axis) for v in (e.ABS_X,e.ABS_Y,e.ABS_RX,e.ABS_RY)]+[(e.ABS_Z,trigger),(e.ABS_RZ,trigger),(e.ABS_HAT0X,hat),(e.ABS_HAT0Y,hat)]},name="XBETune diagnostic controller",vendor=0x045e,product=0x028e,version=0x0110,bustype=0x03)
    def send(self,action):
        e=self.e
        for key,down in ((e.BTN_SOUTH,action=="a"),(e.BTN_START,action=="start")):self.pad.write(e.EV_KEY,key,int(down))
        self.pad.write(e.EV_ABS,e.ABS_X,{"left":-22000,"right":22000}.get(action,0))
        self.pad.write(e.EV_ABS,e.ABS_Y,-22000 if action=="forward" else 0)
        self.pad.syn()
    def close(self):
        try:self.send(None)
        finally:self.pad.close()

class Navigation:
    def __init__(self,backend=None,*,enabled=True,process=None,keyboard=False):
        self.pad=None;self.reason="";self.actions=[];self.index=0;self.started=None;self.release_at=None;self.backend=None;self.input_first=None;self.input_last=None
        if not enabled:self.reason="not requested for this diagnostic";return
        try:
            if backend:self.pad=backend()
            elif keyboard and process is not None and sys.platform=="win32":
                from .xemu_keyboard import WindowsKeyboard
                self.pad=WindowsKeyboard(process)
            elif keyboard:self.reason="Keyboard configured for Player 1; background transport unavailable on this host"
            else:self.pad=WindowsPad() if sys.platform=="win32" else LinuxPad() if sys.platform.startswith("linux") else None
            if self.pad is None and not self.reason:self.reason="No supported input backend"
            if self.pad is not None:self.backend=self.pad.name
        except Exception as exc:self.reason="Virtual controller unavailable: "+type(exc).__name__
    def tick(self,now):
        if self.pad is None:return
        if self.started is None:self.started=now
        try:
            if self.release_at is not None:
                if now<self.release_at:return
                self.pad.send(None);self.release_at=None
                return
            if self.index>=len(DEFAULT):return
            at,action=DEFAULT[self.index]
            if now-self.started<at:return
            self.pad.send(action)
            self.actions.append({"action":action,"seconds":round(now-self.started,2)})
            self.index+=1
            self.release_at=now+(1.8 if action in ("forward","left","right") else .35)
        except Exception as exc:
            self.reason="Controller exploration stopped: "+type(exc).__name__
            self.close()
    def close(self):
        if self.pad is not None:
            pad=self.pad;self.pad=None
            try:pad.close()
            except Exception:pass
    def observe(self,obs):
        if not isinstance(obs,dict) or type(obs.get("successful_polls"))!=int:return
        if self.input_first is None:self.input_first=dict(obs)
        self.input_last=dict(obs)
    def report(self):
        sent={a["action"] for a in self.actions}
        first,last=self.input_first or {},self.input_last or {}
        matches=[]
        for key in ("start","a","forward","left","right","backward"):
            n=key+"_polls"
            if key in sent and type(last.get(n))==int and last[n]>first.get(n,last[n]):matches.append(key)
        return {"backend":self.backend,"actions_sent":list(self.actions),"reason":self.reason,
                "guest_input_activity":last,"matching_guest_actions_observed":matches,
                "gameplay_verified":False,"input_consumption_verified":False}
