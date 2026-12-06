"""Private xemu keyboard binding and Windows HWND-targeted input.

Pinned xemu v0.8.139 config_spec.yml and ui/xemu-input.c document the
keyboard binding and SDL scancodes. SDL3's Windows keyboard hint disables
raw keyboard mode for the owned child only. No global input or focus changes.
A successful PostMessage is transport acceptance, not guest confirmation.
"""
import os
from threading import RLock,Timer

# Use xemu's default SDL keyboard mapping. Win32 VK + hardware scan codes
# for non-extended keys, independent of host keyboard layout.
KEYS={"screenshot":(0x7b,0x58),"start":(0x0d,0x1c),"a":(0x41,0x1e),"b":(0x42,0x30),
      "forward":(0x45,0x12),"left":(0x53,0x1f),"right":(0x46,0x21),
      "backward":(0x44,0x20),"look_left":(0x4a,0x24),"look_right":(0x4c,0x26)}
SCANCODES={"start":40,"a":4,"b":5,"lstick_up":8,"lstick_left":22,
           "lstick_right":9,"lstick_down":7,"rstick_left":13,"rstick_right":15}

def config():
    return ('\n[input]\nauto_bind = false\nbackground_input_capture = true\n'
            '[input.bindings]\nport1 = "keyboard"\nport2 = ""\nport3 = ""\nport4 = ""\n'
            '[input.keyboard_controller_scancode_map]\n'+
            ''.join(f'{k} = {v}\n' for k,v in SCANCODES.items()))

def environment():
    return {**os.environ,"SDL_WINDOWS_RAW_KEYBOARD":"0"}

def message(scan,down):
    return 1|(scan<<16)|(0 if down else (3<<30))

class WindowsKeyboard:
    name="xemu-keyboard-win32"
    def __init__(self,process):
        import ctypes
        from ctypes import wintypes as W
        self.process=process;self.pid=process.pid
        self.user=ctypes.WinDLL("user32",use_last_error=True)
        self.callback=ctypes.WINFUNCTYPE(W.BOOL,W.HWND,W.LPARAM)
        self.user.EnumWindows.argtypes=[self.callback,W.LPARAM]
        self.user.GetWindowThreadProcessId.argtypes=[W.HWND,ctypes.POINTER(W.DWORD)]
        self.user.GetWindowThreadProcessId.restype=W.DWORD
        self.user.IsWindowVisible.argtypes=[W.HWND];self.user.IsWindowVisible.restype=W.BOOL
        self.user.GetClassNameW.argtypes=[W.HWND,W.LPWSTR,ctypes.c_int];self.user.GetClassNameW.restype=ctypes.c_int
        self.user.GetForegroundWindow.restype=W.HWND
        self.user.GetWindow.argtypes=[W.HWND,W.UINT];self.user.GetWindow.restype=W.HWND
        self.user.PostMessageW.argtypes=[W.HWND,W.UINT,W.WPARAM,W.LPARAM];self.user.PostMessageW.restype=W.BOOL
        self.W=W;self.ctypes=ctypes;self.lock=RLock();self.held=None;self.timer=None;self.closed=False;self.generation=0

    def owned(self,hwnd):
        pid=self.W.DWORD()
        self.user.GetWindowThreadProcessId(hwnd,self.ctypes.byref(pid))
        return self.process.poll() is None and pid.value==self.pid

    def window(self):
        found=[]
        @self.callback
        def visit(hwnd,_):
            if self.owned(hwnd) and self.user.IsWindowVisible(hwnd) and not self.user.GetWindow(hwnd,4):
                name=self.ctypes.create_unicode_buffer(128)
                if self.user.GetClassNameW(hwnd,name,len(name)) and name.value=="SDL_app":found.append(hwnd)
            return True
        self.user.EnumWindows(visit,0)
        if len(found)!=1:raise OSError("No unique owned SDL xemu window")
        return found[0]

    def capture_window(self):
        # Pillow's HWND-specific capture must be supported; never substitute
        # a whole-screen capture or infer the game raster from the window.
        from PIL import ImageGrab
        hwnd=self.window()
        try:image=ImageGrab.grab(window=int(hwnd))
        except (TypeError,OSError) as exc:raise OSError("Owned xemu window capture unavailable") from exc
        if not self.owned(hwnd):
            image.close();raise OSError("Emulator window identity changed")
        return image

    def foreground(self):
        hwnd=self.user.GetForegroundWindow()
        return bool(hwnd and self.owned(hwnd))

    def post(self,hwnd,key,down):
        if not self.owned(hwnd):raise OSError("Emulator window identity changed")
        vk,scan=KEYS[key]
        if not self.user.PostMessageW(hwnd,0x100 if down else 0x101,vk,message(scan,down)):
            raise OSError("xemu key message rejected")

    def release(self,generation=None):
        with self.lock:
            if generation is not None and generation!=self.generation:return
            self.generation+=1
            if self.timer is not None:self.timer.cancel();self.timer=None
            if self.held is not None:
                hwnd,key=self.held
                try:self.post(hwnd,key,False)
                except OSError:pass
                self.held=None

    def send(self,action):
        with self.lock:
            self.release()
            if action is None:return
            if self.closed or action not in KEYS:raise ValueError("Unknown keyboard action")
            hwnd=self.window();self.post(hwnd,action,True);self.held=(hwnd,action)
            # Release independently of slow QMP memory reads. A timer never
            # presses another key and is cancelled during process cleanup.
            self.timer=Timer(1.8 if action in ("forward","left","right","backward","look_left","look_right") else .35,self.release,args=(self.generation,))
            self.timer.daemon=True;self.timer.start()

    def close(self):
        with self.lock:self.closed=True;self.release()
