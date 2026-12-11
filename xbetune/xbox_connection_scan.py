"""One user-initiated local scan, two independent untrusted service leads.

FTP banner and XBD1 replies cannot authenticate the console or authorize
transfers/telemetry. Keep their reachability results and route identities
separate until an actual paired device-identity protocol exists.
"""
from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from . import xbox_discovery as ftp
from . import companion_discovery as companion

@dataclass(frozen=True)
class LocalScan:
    ftp: tuple[ftp.FtpLead, ...] = ()
    companion: tuple[companion.CompanionLead, ...] = ()
    failed_checks: tuple[str, ...] = ()

def find_local(adapters, *, stopped=lambda: False,
               ftp_scan=ftp.discover_all, companion_scan=companion.discover_all):
    """Two independently bounded checks, same explicitly eligible PC adapters.

    No connection, credentials, pairing, deployment, port opening or host-
    chosen network adaptation. A scan failure never erases a successful lead
    from the other capability.
    """
    adapters=tuple(adapters)
    if len(adapters)>ftp.MAX_LOCAL_ADAPTERS or not all(isinstance(a,ftp.LocalAdapter) for a in adapters):
        raise ValueError("Invalid local adapter plan")
    if not adapters or stopped():
        return LocalScan()
    def check(name,method):
        if stopped():
            return (),()
        try:
            found=method(adapters,stopped=stopped)
            if name=="Companion":
                return tuple(found.leads),tuple(f"Companion: {reason}" for reason in found.failed_interfaces)
            return tuple(found),()
        except (ValueError,OSError) as exc:
            return (), (f"{name}: {type(exc).__name__}",)
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs=[pool.submit(check,"FTP",ftp_scan),pool.submit(check,"Companion",companion_scan)]
        ftp_found,ftp_errors=jobs[0].result()
        companion_found,companion_errors=jobs[1].result()
    return LocalScan(ftp_found,companion_found,ftp_errors+companion_errors)

def summary(result):
    """Produce cautious user-facing copy without claiming connection security."""
    if not isinstance(result,LocalScan):
        raise ValueError("Invalid scan result")
    if result.ftp and result.companion:
        return f"{len(result.ftp)} possible dashboard FTP service(s), {len(result.companion)} Companion hint(s). Pairing is not yet available."
    if result.ftp:
        return f"{len(result.ftp)} possible dashboard FTP service(s). Companion was not detected."
    if result.companion:
        return f"{len(result.companion)} Companion hint(s); no dashboard FTP service found. Live pairing is not yet available."
    if result.failed_checks:
        return "Could not find your Xbox. Some local network checks failed; review the adapter details or enter its IP manually."
    return "No dashboard FTP or Companion service responded. Check the Xbox cable, dashboard, or game network support; you can enter the IP manually."
