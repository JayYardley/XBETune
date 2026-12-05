"""Static media dependency evidence and mandatory preflight for test images.

Disc paths are distinct from save/cache paths. Strings and call references are
not a complete runtime filesystem trace. No arbitrary basename matching.
"""
from __future__ import annotations
from dataclasses import dataclass,asdict
from pathlib import Path
import os,re,struct,shutil
from .xbe import Xbe

FILE_ORDINALS={190:"NtCreateFile",202:"NtOpenFile",207:"NtQueryDirectoryFile",219:"NtReadFile"}
OPEN_ORDINALS={190,202,207}
EXTS=frozenset("xbe xpr xmv bink bik wmv wav wma ogg mp3 adx sfd pak pck dat bin map bsp wad zip arc big cab tga dds png jpg bmp ini cfg xml txt lua str xsb xwb xwb vob afs fsb rws dff txd col lvl loc pss mus sfx".split())
ASCII=re.compile(rb"[\x20-\x7e]{2,}")
WIDE=re.compile(rb"(?:[\x20-\x7e]\x00){2,}")
PATH=re.compile(r"^[A-Za-z0-9_ .!()+@&%$~,'#\-\[\]/\\:*?]+$")
class DependencyError(ValueError):
    def __init__(self,message,report=None):
        super().__init__(message);self.report=report

@dataclass(frozen=True)
class Reference:
    text:str
    path:str
    scope:str
    evidence:str
    offset:int
    va:int|None
    required:bool
    directory:bool=False

def explicit_disc_path(text):
    n=text.strip().strip('"').replace("\\","/").casefold()
    return n.startswith(("d:/","/device/cdrom0/","/??/d:/"))

def classify(text):
    text=text.strip().strip('"')
    if not PATH.fullmatch(text) or len(text)>240:return None
    n=text.replace("\\","/")
    lower=n.lower()
    explicit=False
    if lower.startswith("/device/cdrom0/"):
        n=n[len("/device/cdrom0/"):];explicit=True
    elif re.match(r"^d:/",lower):n=n[3:];explicit=True
    elif lower.startswith("/??/d:/"):n=n[7:];explicit=True
    elif re.match(r"^[a-z]:/",lower) or lower.startswith(("/device/","/??/")):
        return n,"system_or_external",False,False
    elif n.startswith("/"):return None
    directory=n.endswith("/") or n.endswith("/*") or n.endswith("/*.*")
    if directory:n=n.rstrip("/").removesuffix("/*.*").removesuffix("/*").rstrip("/")
    parts=n.split("/")
    if not n or any(p in ("",".","..") or ":" in p for p in parts):return None
    # Short punctuation/digit fragments followed by a slash are common in
    # machine code. Never interpret them as relative asset directories.
    if not explicit and any(not re.search(r"[A-Za-z0-9]",p) for p in parts):return None
    if not explicit and directory and (len(n)<3 or not re.search(r"[A-Za-z]",n)):return None
    if any(c in n for c in "%*?"):return n,"dynamic_media",False,False
    ext=n.rsplit(".",1)[-1].casefold() if "." in n.rsplit("/",1)[-1] else ""
    if not explicit and not directory and ext not in EXTS:return None
    if not explicit and directory and "/" not in text and "\\" not in text:return None
    if not explicit and (n.startswith(("http","www.")) or n.startswith("..")):return None
    return n,"disc_absolute" if explicit else "relative",explicit or (not directory and ("/" in n or ext=="xbe")),directory

def scan(xbe,analysis=None,limit=4096):
    refs={};truncated=False;weak_count=0;advisory_truncated=False
    code_buffers=[xbe.section_bytes(s) for s in xbe.sections if s.executable and s.raw_size]
    # Build a bounded index only for immediate pointers into this XBE.
    immediate_refs=None
    # Scan mapped sections, not certificate strings or trailing debug overlays.
    # A raw string alone is weaker evidence than a decoded xref.
    for sec in xbe.sections:
        if not sec.raw_size:continue
        raw=xbe.section_bytes(sec)
        for regex,enc in ((ASCII,"ascii"),(WIDE,"utf-16le")):
            for m in regex.finditer(raw):
                size=m.end()-m.start()
                terminator=b"\x00\x00" if enc=="utf-16le" else b"\x00"
                if size>(520 if enc=="utf-16le" else 260) or not raw.startswith(terminator,m.end()):continue
                text=m.group().decode(enc).strip()
                c=classify(text)
                if not c:continue
                path,scope,strong,directory=c
                offset=sec.raw_addr+m.start();va=xbe.off_to_va(offset)
                referenced=bool(analysis is not None and va in analysis.xrefs)
                # Bare asset names can be archive member names; only require them
                # when code references the actual literal. Standalone preflight
                # finds conservative push/mov immediate pointer evidence below.
                if not strong and scope=="relative" and not directory and va is not None and not referenced:
                    if immediate_refs is None:
                        immediate_refs=set()
                        # Bound the fallback to actual mapped section addresses;
                        # raw byte patterns are only corroborating evidence.
                        ranges=[(s.vaddr,s.vaddr+s.vsize) for s in xbe.sections if s.raw_size]
                        for data in code_buffers:
                            for match in re.finditer(rb"[\x68\xb8-\xbf]",data):
                                at=match.end()
                                if at+4>len(data):continue
                                val=struct.unpack_from("<I",data,at)[0]
                                if any(lo<=val<hi for lo,hi in ranges):
                                    immediate_refs.add(val)
                                if len(immediate_refs)>=250000:break
                            if len(immediate_refs)>=250000:break
                    referenced=va in immediate_refs
                # Relative directory literals may be format fragments, optional
                # folders or archive paths. They are observations, not hard
                # dependencies, even if a code reference was found.
                required=scope in ("disc_absolute","relative") and (strong or referenced) and (not directory or scope=="disc_absolute")
                ref=Reference(text,path,scope,"code_reference" if referenced else "literal_path",offset,va,required,directory)
                key=(scope,path.casefold())
                prev=refs.get(key)
                critical=ref.required or (ref.scope=="dynamic_media" and explicit_disc_path(ref.text))
                prev_critical=bool(prev and (prev.required or (prev.scope=="dynamic_media" and explicit_disc_path(prev.text))))
                if prev is None and not critical:
                    if weak_count>=min(256,max(0,limit//4)):
                        advisory_truncated=True;continue
                    weak_count+=1
                if prev is None or (critical,ref.required,referenced)>(prev_critical,prev.required,prev.evidence=="code_reference"):
                    if prev is not None and critical and not prev_critical:weak_count-=1
                    refs[key]=ref
                if len(refs)-weak_count>=limit:truncated=True;break
            if truncated:break
        if truncated:break
    imports=[name for ordinal,name in FILE_ORDINALS.items() if ordinal in xbe.kernel_imports.values()]
    return {"references":[asdict(r) for r in refs.values()],"file_imports":imports,"truncated":truncated,"advisory_truncated":advisory_truncated,
            "limitations":"Static references cannot prove runtime necessity or detect every dynamically constructed filename."}

def inventory(root):
    root=Path(root);paths={};dirs=set()
    for base,sub,files in os.walk(root,followlinks=False):
        for n in sub+files:
            p=Path(base)/n
            if p.is_symlink():raise DependencyError("Linked game asset: "+str(p))
            rel=p.relative_to(root).as_posix().casefold()
            if rel in paths or rel in dirs:raise DependencyError("Ambiguous case-insensitive media path: "+rel)
            if p.is_dir():dirs.add(rel)
            elif p.is_file():paths[rel]=p
            else:raise DependencyError("Special game asset: "+str(p))
            if len(paths)+len(dirs)>200000:raise DependencyError("Media inventory exceeds safety limit")
    return paths,dirs

def check(root,entry="default.xbe",*,overrides=None):
    """Check root boot executable plus transitively referenced local XBEs.
    Relative references may resolve from root or the original entry directory.
    Non-disc paths are reported, not mistaken for missing disc assets.
    """
    root=Path(root)
    if not root.is_dir():raise DependencyError("Provide complete extracted game media")
    paths,dirs=inventory(root)
    if overrides is not None:
        for name,path in overrides.items():
            if name not in paths or not name.endswith(".xbe"):raise DependencyError("Replacement executable not in original inventory")
            path=Path(path)
            if path.is_symlink() or not path.is_file():raise DependencyError("Invalid replacement executable")
            paths[name]=path
    start=entry.replace("\\","/").casefold()
    if start not in paths:raise DependencyError("Missing boot executable: "+entry)
    todo=[start];visited=set();missing=[];missing_paths=[];warnings=[];reports=[]
    while todo:
        rel=todo.pop()
        if rel in visited:continue
        if len(visited)>=256:raise DependencyError("Too many linked executables to verify")
        visited.add(rel)
        if paths[rel].stat().st_size>256*1024*1024:raise DependencyError("Executable too large to verify: "+rel)
        try:x=Xbe.load(str(paths[rel]))
        except Exception as e:raise DependencyError("Cannot inspect "+rel+": "+str(e)) from e
        report=scan(x);report["entry"]=rel;reports.append(report)
        if report["truncated"]:missing.append(rel+": dependency scan exceeded limit")
        if report.get("advisory_truncated"):warnings.append(rel+": optional path observations exceeded display limit")
        for r in report["references"]:
            if r["scope"]=="system_or_external":
                warnings.append(rel+": non-disc path "+r["text"]);continue
            if r["scope"]=="dynamic_media":
                warnings.append(rel+": dynamically constructed path "+r["text"])
                # If a literal directory prefix exists, enforce it even when
                # a filename is formatted dynamically.
                prefix=r["path"].rsplit("/",1)[0] if "/" in r["path"] else ""
                if explicit_disc_path(r["text"]) and prefix and not any(c in prefix for c in "%*?") and not r["path"].casefold().endswith(".xbe"):
                    if prefix.casefold() not in dirs:
                        message=rel+" -> "+prefix+"/ (dynamic path directory)";missing.append(message);missing_paths.append(message)
                continue
            if not r["required"]:
                if r["directory"]:
                    warnings.append(rel+": unconfirmed relative directory "+r["text"])
                continue
            name=r["path"].casefold()
            candidates=[name]
            parent=rel.rpartition("/")[0]
            if r["scope"]=="relative" and parent:candidates.insert(0,parent+"/"+name)
            # An extensionless absolute path may name either a file or a directory.
            extensionless="." not in name.rsplit("/",1)[-1]
            matches=[p for p in candidates if p in (dirs if r["directory"] else paths) or (extensionless and p in dirs)]
            if not matches:
                message=rel+" -> "+r["text"]
                if name.endswith(".xbe"):warnings.append("Referenced executable not found: "+message)
                else:missing.append(message);missing_paths.append(message)
            elif not r["directory"] and matches[0].endswith(".xbe"):todo.append(matches[0])
        # Standalone executables with no file-opening imports can legitimately
        # contain no supplementary data. An unresolved open/enumeration path
        # on a lone XBE is not safe to treat as self-contained.
        if len(paths)==1 and any(o in x.kernel_imports.values() for o in OPEN_ORDINALS):
            refs=report["references"]
            if not refs or any(r["scope"]=="dynamic_media" for r in refs) or not any(r["scope"]=="system_or_external" or r["required"] for r in refs):
                missing.append(rel+": file-open imports with unresolved paths; supply complete original media")
        if report["file_imports"]:warnings.append(rel+": runtime file calls may construct additional paths")
    return {"ready":not missing,"missing":sorted(set(missing)),"missing_paths":sorted(set(missing_paths)),"warnings":sorted(set(warnings)),"executables":reports,
            "assurance":"static_dependency_preflight_only"}

def require(root,entry="default.xbe"):
    report=check(root,entry)
    if not report["ready"]:raise DependencyError("Missing or unresolved game dependencies; packaging/testing blocked:\n"+"\n".join(report["missing"][:20]),report)
    return report

SIDECARS=(".xbetune-lab.json",".xbetune-patch.json",".xbetune-xiso.json")

def require_copy(root,original_root,*,changed_executables=()):
    """For an explicitly confirmed working original, compare copied media
    and tolerate only identical pre-existing unresolved static path leads.

    A working baseline is a user observation, not proof every game stage
    is playable. Keep warnings local and do not waive new missing files,
    ambiguous inventories, incomplete scans or standalone-XBE checks.
    """
    root=Path(root);original_root=Path(original_root)
    if root.resolve()==original_root.resolve():raise DependencyError("Test copy must be separate from original media")
    original,original_dirs=inventory(original_root);copied,copied_dirs=inventory(root)
    original={k:p for k,p in original.items() if not k.endswith(SIDECARS)}
    if set(original)!=set(copied) or original_dirs!=copied_dirs:
        raise DependencyError("Test copy does not preserve the original game file and directory inventory")
    for name,path in original.items():
        if name!="default.xbe" and name not in changed_executables and path.stat().st_size!=copied[name].stat().st_size:
            raise DependencyError("Copied game asset size differs: "+name)
    # A lone XBE is not evidence of a complete original game.
    if len(original)<=1:return require(root)
    try:return require(root)
    except DependencyError as exc:
        report=exc.report
        if report is None:raise
        before=check(original_root)
        existing=set(before["missing_paths"])
        # Do not allow an incomplete baseline scan to authorize a waiver.
        if set(before["missing"])-existing:raise
        tolerated=sorted(set(report["missing_paths"])&existing)
        if set(report["missing"])-set(tolerated):raise
        report["ready"]=True
        report["missing"]=[]
        report["preexisting_unresolved_paths"]=tolerated
        report["warnings"]=sorted(set(report["warnings"])|{"Pre-existing unresolved static reference: "+v for v in tolerated})
        report["assurance"]="matched_original_inventory_and_static_paths; baseline_self_reported"
        return report

def require_image(image,xdvdfs=None,cci_converter=None):
    """Inspect actual disc content, not merely a prior sidecar or filename."""
    from .game_coverage import staged_game
    tool=xdvdfs or shutil.which("xdvdfs") or shutil.which("xdvdfs-cli")
    if not tool:raise DependencyError("Install/configure xdvdfs to verify media dependencies before unattended testing")
    with staged_game(image,xdvdfs=tool,cci_converter=cci_converter) as root:return require(root)


def require_virtual(original_root,overrides,*,baseline_confirmed=False):
    """Check changed executables against the original inventory without copying assets."""
    after=check(original_root,overrides=overrides)
    if after["ready"]:return after
    if baseline_confirmed:
        before=check(original_root)
        existing=set(before["missing_paths"])
        tolerated=sorted(set(after["missing_paths"])&existing)
        if not (set(before["missing"])-existing or set(after["missing"])-set(tolerated)):
            after["ready"]=True;after["missing"]=[]
            after["preexisting_unresolved_paths"]=tolerated
            after["assurance"]="virtual_original_inventory_and_static_paths; baseline_self_reported"
            return after
    raise DependencyError("New or unresolved game dependencies; testing blocked:\n"+"\n".join(after["missing"][:20]),after)
