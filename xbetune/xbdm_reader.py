"""Read-only Xbox Debug Monitor transport, independently implemented from RDCP documentation.

Requires a user-controlled console with a compatible debug monitor. Never writes
memory, changes execution state, bypasses authentication or discovers hosts.
"""
import ipaddress
import socket
import re
import time

class DebugError(ValueError):pass

def address(host):
    ip=ipaddress.ip_address(host.strip())
    if ip.version!=4 or not (ip.is_private or ip.is_loopback) or ip.is_unspecified or ip.is_multicast:
        raise DebugError("Use the IPv4 address of your own local debug-enabled Xbox")
    return str(ip)

class Monitor:
    def __init__(self,host,port=731,timeout=3):
        self.host=address(host)
        if not 1<=port<=65535 or not 0<timeout<=10:raise DebugError("Invalid connection settings")
        self.port=port;self.timeout=timeout;self.sock=None;self.stream=None
    def __enter__(self):
        try:
            self.sock=socket.create_connection((self.host,self.port),self.timeout)
            self.stream=self.sock.makefile("rb")
            code,msg=self.status()
            if code not in (200,201):raise DebugError("Unexpected monitor greeting: "+msg)
            return self
        except Exception:
            self.close();raise
    def close(self):
        if self.stream:self.stream.close();self.stream=None
        if self.sock:self.sock.close();self.sock=None
    def __exit__(self,*args):self.close()
    def line(self):
        raw=self.stream.readline(8193)
        if not raw or len(raw)>8192 or not raw.endswith(b"\n"):raise DebugError("Incomplete or oversized response")
        return raw.rstrip(b"\r\n").decode("ascii","replace")
    def status(self):
        line=self.line()
        m=re.fullmatch(r"(\d{3})- ?(.*)",line)
        if not m:raise DebugError("Invalid debug monitor status")
        return int(m.group(1)),m.group(2)
    def query(self,command):
        if command not in ("dmversion","modules","threads","pclist","walkmem"):raise DebugError("Only read-only documented queries are supported")
        self.sock.sendall(command.encode("ascii")+b"\r\n")
        code,msg=self.status()
        if code==200:return [msg]
        if code!=202:raise DebugError(f"{code}: {msg}")
        lines=[];deadline=time.monotonic()+self.timeout
        for _ in range(4096):
            if time.monotonic()>deadline:raise DebugError("Response deadline exceeded")
            line=self.line()
            if line==".":return lines
            lines.append(line)
        raise DebugError("Response too large")
    def inspect(self):
        out={}
        # Separate connections for unsupported queries are handled by caller.
        for command in ("dmversion","modules","threads","pclist"):
            try:out[command]=self.query(command)
            except DebugError as e:
                out[command]=["Unavailable: "+str(e)]
                # A framing/timeout error may desynchronize the stream; stop.
                break
        return out
