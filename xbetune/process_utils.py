"""Windows child-process policy: no transient console windows in the GUI."""
import os
import subprocess


def quiet_process_kwargs():
    """Suppress a child console, not its GUI or captured stdout/stderr."""
    if os.name == "nt":
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


def background_process_kwargs():
    """Request a nonactivating startup for an unattended GUI child."""
    options=quiet_process_kwargs()
    if os.name=="nt":
        startup=subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow=4  # SW_SHOWNOACTIVATE, not minimized or hidden
        options["startupinfo"]=startup
    return options


def _background_windows(pid,seen):
    """Only touch visible, unowned top-level windows of the child PID."""
    import ctypes
    from ctypes import wintypes as W
    user=ctypes.WinDLL("user32",use_last_error=True)
    callback=ctypes.WINFUNCTYPE(W.BOOL,W.HWND,W.LPARAM)
    user.EnumWindows.argtypes=[callback,W.LPARAM]
    user.EnumWindows.restype=W.BOOL
    user.GetWindowThreadProcessId.argtypes=[W.HWND,ctypes.POINTER(W.DWORD)]
    user.GetWindowThreadProcessId.restype=W.DWORD
    user.IsWindowVisible.argtypes=[W.HWND];user.IsWindowVisible.restype=W.BOOL
    user.GetWindow.argtypes=[W.HWND,W.UINT];user.GetWindow.restype=W.HWND
    user.SetWindowPos.argtypes=[W.HWND,W.HWND,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_int,W.UINT]
    user.SetWindowPos.restype=W.BOOL
    @callback
    def visit(hwnd,_):
        owner=W.DWORD()
        user.GetWindowThreadProcessId(hwnd,ctypes.byref(owner))
        if owner.value==pid and hwnd not in seen and user.IsWindowVisible(hwnd) and not user.GetWindow(hwnd,4): # GW_OWNER
            # HWND_BOTTOM, SWP_NOMOVE | NOSIZE | NOACTIVATE | NOOWNERZORDER
            # Do not hide/minimize: that can stop host rendering.
            if user.SetWindowPos(hwnd,1,0,0,0,0,0x0013|0x0200):
                seen.add(hwnd)
        return True
    user.EnumWindows(visit,0)


def background_windows(process):
    """Best-effort Windows z-order correction for newly created child windows.

    Never change XBETune's topmost flag or steal focus from another app.
    Each window is moved once, so a deliberate click can bring xemu forward.
    The daemon exits with the child process; Linux/macOS remain unchanged.
    """
    if os.name!="nt":return
    import threading,time
    def watch():
        seen=set()
        while process.poll() is None:
            try:_background_windows(process.pid,seen)
            except Exception:return
            time.sleep(.15)
    threading.Thread(target=watch,name="xemu-background-windows",daemon=True).start()


def unattended_display_args():
    # The pinned xemu build has a dedicated XEMU display type. On Windows
    # keep it active behind the parent instead of requesting no display.
    # Other platforms retain their existing display-less mode.
    return ["-display","xemu" if os.name=="nt" else "none"]
