"""Bounded HTTPS downloads from pinned GitHub releases.

Use Python HTTPS first, then Windows' system curl (Schannel/proxy support).
Both paths enforce TLS; neither disables certificate validation.
"""
import hashlib,os,subprocess,tempfile,time,urllib.parse,urllib.request,threading
from .process_utils import quiet_process_kwargs
from pathlib import Path

def official(url):
    u=urllib.parse.urlsplit(url)
    if (u.scheme!="https" or u.username or u.password or u.port not in (None,443)
        or not (u.hostname in ("github.com","api.github.com") or (u.hostname or "").endswith(".githubusercontent.com"))):
        raise ValueError("Unexpected release download host")
    return url

class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        official(newurl)
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def digest(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):h.update(block)
    return h.hexdigest()

def python_download(url,path,limit,progress,stopped,opener=None,accept="application/octet-stream",deadline=None):
    request=urllib.request.Request(official(url),headers={"User-Agent":"XBETune/portable","Accept":accept,"Cache-Control":"no-cache"})
    open_url=opener or urllib.request.build_opener(Redirect()).open
    deadline=deadline if deadline is not None else time.monotonic()+180;count=0
    remaining=deadline-time.monotonic()
    if remaining<=0:raise ValueError("Download timed out")
    with open_url(request,timeout=min(20,remaining)) as response,Path(path).open("wb") as out:
        official(response.geturl())
        while True:
            if stopped():raise ValueError("Download cancelled")
            if time.monotonic()>deadline:raise ValueError("Download timed out")
            data=response.read(64*1024)
            if not data:break
            count+=len(data)
            if count>limit:raise ValueError("Download exceeds permitted size")
            out.write(data);progress(count,limit)

def system_curl():
    if os.name!="nt":return None
    # Never execute a curl.exe found in an extracted game's directory.
    root=Path(os.environ.get("SystemRoot",r"C:\Windows"))
    p=root/"System32"/"curl.exe"
    return p if p.is_file() else None

def curl_download(url,path,limit,progress,stopped,accept="application/octet-stream",deadline=None):
    exe=system_curl()
    if not exe:raise ValueError("Windows system HTTPS fallback unavailable")
    official(url);path=Path(path);deadline=deadline if deadline is not None else time.monotonic()+180
    remaining=deadline-time.monotonic()
    if remaining<=0:raise ValueError("Download timed out")
    with tempfile.TemporaryFile() as result,tempfile.TemporaryFile() as error:
        args=[str(exe),"-q","--fail","--silent","--show-error","--location","--max-redirs","5",
              "--proto","=https","--proto-redir","=https","--connect-timeout",str(min(15,remaining)),"--max-time",str(min(175,remaining)),
              "--max-filesize",str(limit),"--user-agent","XBETune/portable","--header","Accept: "+accept,
              "--header","Cache-Control: no-cache","--output",str(path),"--write-out","%{url_effective}",url]
        p=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=result,stderr=error,**quiet_process_kwargs())
        try:
            while p.poll() is None:
                if stopped() or time.monotonic()>deadline:raise ValueError("Download cancelled or timed out")
                n=path.stat().st_size if path.exists() else 0
                if n>limit:raise ValueError("Download exceeds permitted size")
                progress(n,limit);time.sleep(.15)
            result.seek(0);error.seek(0)
            if p.returncode:raise ValueError("Windows HTTPS: "+error.read(1024).decode("utf-8","replace").strip())
            official(result.read(4096).decode("ascii").strip())
            n=path.stat().st_size
            if n>limit:raise ValueError("Download exceeds permitted size")
            progress(n,limit)
        finally:
            if p.poll() is None:p.kill();p.wait()

def _attempt(url,path,method,*,limit,verify,progress,stopped,opener,accept,deadline,idle_seconds):
    """Bound even DNS, proxy and socket reads that ignore Python timeouts.

    Every route owns a private temporary file. If abandoned, only that
    worker may clean it up; late results cannot modify the destination.
    """
    fd,name=tempfile.mkstemp(prefix=path.name+".route-",suffix=".part",dir=path.parent)
    os.close(fd);scratch=Path(name)
    cancel=threading.Event();finished=threading.Event();lock=threading.Lock()
    state={"bytes":0,"activity":time.monotonic(),"error":None,"abandoned":False}
    def received(n,total):
        with lock:
            if n>state["bytes"]:
                state["bytes"]=n;state["activity"]=time.monotonic()
    def run():
        try:
            if method=="Python HTTPS":
                python_download(url,scratch,limit,received,cancel.is_set,opener,accept,deadline=deadline)
            else:curl_download(url,scratch,limit,received,cancel.is_set,accept,deadline=deadline)
            if cancel.is_set():raise ValueError("Download cancelled")
            if not verify(scratch):raise ValueError("Official asset size or SHA-256 mismatch")
        except Exception as exc:
            with lock:state["error"]=exc
        finally:
            with lock:
                finished.set()
                if state["abandoned"]:
                    try:scratch.unlink(missing_ok=True)
                    except OSError:pass
    worker=threading.Thread(target=run,name="xbetune-https-route",daemon=True)
    worker.start()
    try:
        last=-1
        while True:
            if stopped():raise ValueError("Download cancelled")
            with lock:
                n=state["bytes"];activity=state["activity"];error=state["error"];done=finished.is_set()
            if n!=last:progress(n,limit);last=n
            now=time.monotonic()
            if now>=deadline:raise ValueError("Download route timed out")
            if done:
                if error is not None:raise error
                if stopped():raise ValueError("Download cancelled")
                os.replace(scratch,path)
                return
            if now-activity>=idle_seconds:raise ValueError("No download progress for "+str(idle_seconds)+" seconds")
            finished.wait(min(.1,max(0,deadline-now)))
    finally:
        cancel.set()
        with lock:
            state["abandoned"]=True
            if finished.is_set():
                try:scratch.unlink(missing_ok=True)
                except OSError:pass

def download(urls,path,*,limit,verify,progress=lambda *_:None,stopped=lambda:False,opener=None,accept="application/octet-stream",stage=lambda *_:None,deadline=None,attempt_seconds=None,idle_seconds=20,prefer_system=False):
    path=Path(path);errors=[]
    if idle_seconds<=0 or (attempt_seconds is not None and attempt_seconds<=0):
        raise ValueError("Invalid download deadline")
    routes=("Python HTTPS",)
    if opener is None and system_curl():
        routes=("Windows HTTPS","Python HTTPS") if prefer_system else ("Python HTTPS","Windows HTTPS")
    path.unlink(missing_ok=True)
    for url in dict.fromkeys(filter(None,urls)):
        for method in routes:
            if stopped():raise ValueError("Download cancelled")
            now=time.monotonic()
            if deadline is not None and now>=deadline:raise ValueError("Download timed out: "+"; ".join(errors))
            attempt_deadline=now+(attempt_seconds if attempt_seconds is not None else 180)
            if deadline is not None:attempt_deadline=min(attempt_deadline,deadline)
            stage(method);progress(0,limit)
            try:
                _attempt(url,path,method,limit=limit,verify=verify,progress=progress,
                         stopped=stopped,opener=opener,accept=accept,deadline=attempt_deadline,idle_seconds=idle_seconds)
                return
            except Exception as exc:
                import re
                reason=re.sub(r"https?://[^\\s]+","[release URL]",str(exc))[:300]
                errors.append(method+": "+reason)
                if stopped():raise ValueError("Download cancelled") from exc
    raise ValueError("; ".join(errors) or "No official download route available")
