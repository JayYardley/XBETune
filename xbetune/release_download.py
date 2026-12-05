"""Bounded HTTPS downloads from pinned GitHub releases.

Use Python HTTPS first, then Windows' system curl (Schannel/proxy support).
Both paths enforce TLS; neither disables certificate validation.
"""
import hashlib,os,subprocess,tempfile,time,urllib.parse,urllib.request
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

def python_download(url,path,limit,progress,stopped,opener=None,accept="application/octet-stream"):
    request=urllib.request.Request(official(url),headers={"User-Agent":"XBETune/portable","Accept":accept,"Cache-Control":"no-cache"})
    open_url=opener or urllib.request.build_opener(Redirect()).open
    deadline=time.monotonic()+180;count=0
    with open_url(request,timeout=20) as response,Path(path).open("wb") as out:
        official(response.geturl())
        while True:
            if stopped():raise ValueError("Download cancelled")
            if time.monotonic()>deadline:raise ValueError("Download timed out")
            data=response.read(256*1024)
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

def curl_download(url,path,limit,progress,stopped,accept="application/octet-stream"):
    exe=system_curl()
    if not exe:raise ValueError("Windows system HTTPS fallback unavailable")
    official(url);path=Path(path);deadline=time.monotonic()+180
    with tempfile.TemporaryFile() as result,tempfile.TemporaryFile() as error:
        args=[str(exe),"-q","--fail","--silent","--show-error","--location","--max-redirs","5",
              "--proto","=https","--proto-redir","=https","--connect-timeout","15","--max-time","175",
              "--max-filesize",str(limit),"--user-agent","XBETune/portable","--header","Accept: "+accept,
              "--header","Cache-Control: no-cache","--output",str(path),"--write-out","%{url_effective}",url]
        p=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=result,stderr=error,creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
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

def download(urls,path,*,limit,verify,progress=lambda *_:None,stopped=lambda:False,opener=None,accept="application/octet-stream",stage=lambda *_:None):
    path=Path(path);errors=[]
    for url in dict.fromkeys(filter(None,urls)):
        for method in ("Python HTTPS","Windows HTTPS") if opener is None and system_curl() else ("Python HTTPS",):
            if stopped():raise ValueError("Download cancelled")
            path.unlink(missing_ok=True)
            stage(method)
            try:
                if method=="Python HTTPS":python_download(url,path,limit,progress,stopped,opener,accept)
                else:curl_download(url,path,limit,progress,stopped,accept)
                if not verify(path):raise ValueError("Official asset size or SHA-256 mismatch")
                return
            except Exception as exc:
                # URLs in redirect exceptions can contain transient signed
                # query strings; do not expose them in UI diagnostics.
                import re
                reason=re.sub(r"https?://[^\s]+","[release URL]",str(exc))[:300]
                errors.append(method+": "+reason)
                if stopped():raise ValueError("Download cancelled") from exc
            finally:
                if stopped():path.unlink(missing_ok=True)
    path.unlink(missing_ok=True)
    raise ValueError("; ".join(errors) or "No official download route available")
