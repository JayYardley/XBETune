"""Bounded, read-only launch evidence for a single deployed executable.

A reported running path and hash of its backing file are not a hash of live
RAM. Dashboard fallback after a crash is retained as uncertain evidence.
No paths, IPs or executable bytes are included in the public report.
"""
import re
from .xbdm_reader import Monitor, DebugError, validated_console_path

STATES=("not_checked","unavailable","different_path","different_disk_bytes",
        "running_path_disk_match","running_device_path_disk_match",
        "unmapped_device_path","running_patched_member_disk_match",
        "running_unchanged_member_disk_match")

def path_relation(expected,actual):
    expected=validated_console_path(expected,".xbe").casefold()
    actual=validated_console_path(actual,".xbe").casefold()
    if expected==actual:return "exact"
    # Do not assume partition-to-drive mappings on modified BIOSes.
    device=re.fullmatch(r"\\device\\(?:cdrom0|harddisk0\\partition[0-9]+)\\(.+)",actual)
    if device and re.fullmatch(r"[a-z]:\\.+",expected) and device.group(1)==expected[3:]:
        return "device"
    return "different"

def check(folder,s,host,*,progress=lambda _:None,stopped=lambda:False,monitor_factory=Monitor):
    from . import auto_pipeline as A
    c=s.get("current") or {};d=c.get("deployment") or {}
    if s.get("phase")!="test" or d.get("patched_sha256")!=c.get("sha256"):
        return "not_checked"
    if str(c.get("key","")).startswith("multi:"):
        # Root launchers and sibling/nested XBEs each have their own identity.
        # This remains an optional, point-in-time backing-file check only.
        from .running_xbe import inspect
        return inspect(folder,s,host,progress=progress,stopped=stopped,
                       monitor_factory=monitor_factory)["status"]
    p,m=A.current_manifest(folder,s)
    expected=d.get("remote_path","").rstrip("\\")+"\\"+d.get("launch_filename","default.xbe")
    if stopped():return "not_checked"
    progress("Checking running Xbox executable (read-only)…")
    try:
        with monitor_factory(host,timeout=2) as monitor:
            running=monitor.running_image()
            relation=path_relation(expected,running)
            if relation=="different":return "different_path"
            if stopped():return "not_checked"
            actual=monitor.hash_running_xbe(running,p.stat().st_size,stopped=stopped)
            # Recheck after reading so an intervening title change is not a pass.
            if monitor.running_image().casefold()!=running.casefold():return "unavailable"
            if actual!=m["patched_sha256"]:return "different_disk_bytes"
            return "running_path_disk_match" if relation=="exact" else "running_device_path_disk_match"
    except (OSError,ValueError,TimeoutError):return "unavailable"
