"""Read-only host readiness inspection. Does not install or boot xemu."""
import os
import platform
import shutil
from pathlib import Path

def _tool(explicit,names):
    if explicit:
        p=Path(explicit).expanduser()
        return str(p.resolve()) if p.is_file() and os.access(p,os.X_OK) else None
    for name in names:
        candidate=shutil.which(name)
        if candidate:return candidate
    return None

def _file(value):
    if not value:return {"present":False,"bytes":0}
    p=Path(value).expanduser()
    try:
        return {"present":p.is_file() and p.stat().st_size>0,"bytes":p.stat().st_size if p.is_file() else 0}
    except OSError:
        return {"present":False,"bytes":0}

def inspect(*,xemu=None,xdvdfs=None,mcpx=None,bios=None,hdd=None):
    tools={"xemu":_tool(xemu,("xemu","xemu.exe")),
           "xdvdfs":_tool(xdvdfs,("xdvdfs","xdvdfs-cli","xdvdfs.exe"))}
    media={"mcpx":_file(mcpx),"bios":_file(bios),"hdd":_file(hdd)}
    render_nodes=sorted(str(p) for p in Path("/dev/dri").glob("renderD*") if os.access(p,os.R_OK|os.W_OK))
    display={"existing_display":bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")),
             "xvfb":_tool(None,("Xvfb",)),"xvfb_run":_tool(None,("xvfb-run",)),
             "render_nodes":render_nodes,"kvm_access":os.access("/dev/kvm",os.R_OK|os.W_OK)}
    missing=[k for k,v in tools.items() if not v]+[k for k,v in media.items() if not v["present"]]
    return {"schema":"xbetune-xemu-host-v1","os":platform.system(),"architecture":platform.machine(),
            "tools":tools,"firmware_and_hdd":media,"display":display,"missing":missing,
            "inputs_present":not missing,"boot_verified":False,"rendering_verified":False,
            "note":"Readiness only. Firmware ownership, image validity, emulator build and graphics compatibility require separate validation. No game or firmware downloads."}
