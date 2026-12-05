"""Read-only Xbox Debug Monitor transport, independently implemented from RDCP documentation.

Requires a user-controlled console with a compatible debug monitor. Never writes
memory, changes execution state, bypasses authentication or discovers hosts.
"""
import ipaddress
import socket
import re
import time
import struct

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
        if command not in ("dmversion","modules","threads","pclist","walkmem","xbeinfo running"):raise DebugError("Only read-only documented queries are supported")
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
        if "modules" in out and not any(s.startswith("Unavailable:") for s in out["modules"]):
            try:
                # Separate connection: unsupported kernel reads cannot break ordinary title telemetry.
                with Monitor(self.host,self.port,self.timeout) as m:out["runtime_kernel_version"]=m.kernel_version()
            except (ValueError,OSError):out["runtime_kernel_version"]=None
        return out

    def kernel_version(self):
        from .kernel_version import module_range,resolve
        base,size=module_range(self.query("modules"));regions=self.readable_regions()
        def read(rva,n):
            if not 0<=rva<=size-n:raise DebugError("Kernel module bounds")
            return self._read_mapped(base+rva,n,regions,upper=base+size,lower=base)
        return resolve(read,size)

    def read_probe_bytes(self,va,length,regions):
        """Only bounded title-space reads after explicit mapped-region validation.

        getmem uses RDCP multiline hexadecimal replies. Unsupported monitors,
        inaccessible pages, invalid replies or short reads fail closed.
        """
        return self._read_mapped(va,length,regions,lower=0x10000,upper=0x80000000)

    def _read_mapped(self,va,length,regions,*,lower,upper):
        if type(va)!=int or type(length)!=int or not lower<=va<upper or not 1<=length<=64 or va+length>upper:
            raise DebugError("Invalid bounded title memory read")
        if not any(base<=va and va+length<=base+size and protect&0xff in (2,4,8,0x20,0x40,0x80) and not protect&0x100 for base,size,protect in regions):
            raise DebugError("Probe address is not in a confirmed readable mapping")
        self.sock.sendall(f"getmem addr=0x{va:08x} length=0x{length:08x}\r\n".encode("ascii"))
        code,msg=self.status()
        if code!=202:raise DebugError(f"Unsupported or refused memory read ({code})")
        data=bytearray()
        for _ in range(65):
            line=self.line()
            if line==".":
                if len(data)!=length:raise DebugError("Short probe read")
                return bytes(data)
            raw="".join(line.split())
            if not raw or len(raw)%2 or not re.fullmatch("[0-9a-fA-F]+",raw):raise DebugError("Unreadable or unsupported memory response")
            data.extend(bytes.fromhex(raw))
            if len(data)>length:raise DebugError("Oversized probe read")
        raise DebugError("Too many response lines")

    def readable_regions(self):
        out=[]
        for line in self.query("walkmem"):
            fields={k.lower():int(v,16) for k,v in re.findall(r"\b(base|size|protect)=0x([0-9a-f]+)",line,re.I)}
            if fields.keys()>={"base","size","protect"} and fields["size"]>0:out.append((fields["base"],fields["size"],fields["protect"]))
        if not out:raise DebugError("Monitor did not provide recognised readable mappings")
        return out

    def running_image(self):
        """Read exact reported launch path; never infer it from module basename."""
        lines = self.query("xbeinfo running")
        paths = []
        for line in lines:
            paths.extend(re.findall(r'(?i)(?:^|\s)(?:name|launchpath)="([^"]+)"(?=\s|$)', line))
        if len(paths) != 1:
            raise DebugError("Monitor did not return a unique quoted running XBE path")
        return validated_console_path(paths[0], ".xbe")

    def _binary_exact(self, size, deadline):
        data = bytearray()
        while len(data) < size:
            if time.monotonic() >= deadline:
                raise DebugError("Binary response deadline exceeded")
            chunk = self.stream.read1(min(65536, size-len(data)))
            if not chunk:
                raise DebugError("Truncated binary response")
            data.extend(chunk)
        return bytes(data)

    def hash_running_xbe(self, path, expected_size, *, stopped=lambda:False):
        """Hash backing file for the currently reported launch path only.
        Bounded by local candidate size, 32 MiB and a transfer deadline.
        Does not imply that every in-memory instruction matches disk.
        """
        import hashlib
        path=validated_console_path(path,".xbe")
        if type(expected_size)!=int or not 1<=expected_size<=32*1024*1024:
            raise DebugError("Running XBE exceeds verification limit")
        if self.running_image().casefold()!=path.casefold():
            raise DebugError("Running title changed before file verification")
        try:
            self.sock.sendall(('getfile name="'+path+'"\r\n').encode("ascii"))
            code,_=self.status()
            if code!=203:raise DebugError("Running XBE retrieval refused or unsupported")
            deadline=time.monotonic()+20
            size=struct.unpack("<I",self._binary_exact(4,deadline))[0]
            if size!=expected_size:
                self.close()
                # No further commands on a stream with an unread payload.
                raise DebugError("Remote XBE length differs from local candidate")
            h=hashlib.sha256()
            while size:
                if stopped():raise DebugError("Verification stopped")
                chunk=self._binary_exact(min(size,65536),deadline)
                h.update(chunk);size-=len(chunk)
            return h.hexdigest()
        except (OSError,DebugError):
            self.close();raise

    def read_xbetune_ini(self, path, *, limit=4*1024*1024):
        """RDCP getfile, constrained to one generated INI and bounded bytes."""
        path = validated_console_path(path, ".ini")
        if not re.fullmatch(r"(?i)xbetune(?:-[1-9][0-9]{0,3})?\.ini", path.rsplit("\\",1)[-1]):
            raise DebugError("Only XBETune configuration files may be retrieved")
        if type(limit) != int or not 1 <= limit <= 4*1024*1024:
            raise DebugError("Invalid INI read limit")
        try:
            self.sock.sendall(('getfile name="'+path+'"\r\n').encode("ascii"))
            code, _ = self.status()
            if code != 203:
                raise DebugError("Remote INI retrieval refused or unsupported (%d)" % code)
            deadline = time.monotonic() + max(self.timeout, 10)
            size = struct.unpack("<I", self._binary_exact(4, deadline))[0]
            if size > limit:
                raise DebugError("Remote INI exceeds bounded read limit")
            return self._binary_exact(size, deadline)
        except (OSError, DebugError):
            # An incomplete binary response cannot be safely reused.
            self.close()
            raise


def validated_console_path(path, suffix):
    if not isinstance(path, str) or not 1 <= len(path) <= 1024 or any(
        ord(c)<32 or ord(c)>126 or c in '<>"|?*/' for c in path
    ):
        raise DebugError("Unsafe or unsupported console path")
    prefix = re.match(r"(?i)^(?:[a-z]:\\|\\Device\\(?:CdRom0|Harddisk0\\Partition[0-9]+)\\)", path)
    if not prefix:
        raise DebugError("Monitor must report an absolute Xbox path")
    parts = path[prefix.end():].split("\\")
    if any(p in ("", ".", "..") or ":" in p or p.endswith((" ", ".")) for p in parts):
        raise DebugError("Unsafe console path components")
    if not parts[-1].lower().endswith(suffix):
        raise DebugError("Unexpected console path type")
    return path
