"""Windows child-process policy: no transient console windows in the GUI."""
import os
import subprocess


def quiet_process_kwargs():
    """Suppress a child console, not its GUI or captured stdout/stderr."""
    if os.name == "nt":
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}
