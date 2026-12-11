"""Optional complete-media entry test copy, never a bare XBE-only XISO.

Copies the *existing sealed prepared test's* entire game media tree
into the isolated entry qualification package. Any generated marker
candidate replaces only its original relative XBE path inside that
private copy. No emulator, FTP, game install or console write occurs.

A missing/incremental source never gets labelled a complete game.
All asset and executable bytes are independently compared, including
case-insensitive inventory and empty directory identity.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import shutil

from .game_coverage import _safe_tree
from .media_dependencies import inventory
from .overlay_companion import CompanionError

CHUNK=1024*1024
RESERVE_BYTES=64*1024*1024


class FullMediaUnavailable(ValueError):
    """The sparse entry controls remain usable without game media."""


def _root(session,folder):
    c=session.get("current") if isinstance(session,dict) else None
    c=c if isinstance(c,dict) else {}
    if c.get("incremental"):
        raise FullMediaUnavailable(
            "The current Xbox output contains changed files only; do not "
            "mistake it for the complete game. Keep the normal game assets.")
    if c.get("game_folder")!="game":
        raise FullMediaUnavailable(
            "The selected Suite test has no verified full game folder. "
            "Use the existing complete game copy, not an XBE-only ISO.")
    directory=c.get("directory")
    if (not isinstance(directory,str) or not directory.startswith("test-")
        or Path(directory).name!=directory):
        raise FullMediaUnavailable("Unsafe selected test folder")
    root=Path(folder)/directory/"game"
    if (root.is_symlink() or not root.is_dir()
        or any(p.is_symlink() for p in root.parents
               if p!=Path(folder) and Path(folder) in p.parents)):
        raise FullMediaUnavailable("Missing or linked full game folder")
    if not root.resolve().is_relative_to(Path(folder).resolve()):
        raise FullMediaUnavailable("Full game folder is outside the Suite session")
    return root


def _hash(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as file:
        for chunk in iter(lambda:file.read(CHUNK),b""):
            h.update(chunk)
    return h.digest()


def _paths(root):
    rows=_safe_tree(root)
    names,dirs=inventory(root)
    if len(rows)!=len(names):
        raise FullMediaUnavailable("Ambiguous case-insensitive game file names")
    by_name={p.relative_to(root).as_posix().casefold():p for p in rows}
    return by_name,dirs


def _check_source(root,targets):
    source,dirs=_paths(root)
    for t in targets:
        key=t.relative.casefold()
        if key not in source or _hash(source[key]).hex()!=t.executable_sha256:
            raise FullMediaUnavailable(
                "Game media differs from the selected prepared executable. "
                "Keep the original prepared test and do not mix candidate revisions.")
    return source,dirs


def _digest_inventory(paths,root):
    h=hashlib.sha256()
    for name in sorted(paths):
        p=paths[name]
        raw=_hash(p)
        rel=p.relative_to(root).as_posix().encode("utf-8")
        h.update(len(rel).to_bytes(2,"little"))
        h.update(rel)
        h.update(p.stat().st_size.to_bytes(8,"little"))
        h.update(raw)
    return h.hexdigest()


def stage(folder,session,temporary,targets,rows,*,progress,stopped):
    """Build full media only for an existing complete prepared Suite test.

    An absent game root or insufficient free disk is a documented
    *unavailable* result, never a success. Concurrent changes and
    cancellation abort the enclosing entry qualification transaction.
    """
    try:
        src=_root(session,folder)
        source,source_dirs=_check_source(src,targets)
    except (FullMediaUnavailable,OSError,ValueError) as exc:
        return {
            "status":"unavailable",
            "reason":str(exc)[:200],
            "files_copied":0,
            "gameplay_verified":False,
        }
    total=sum(p.stat().st_size for p in source.values())
    if shutil.disk_usage(temporary).free<total+RESERVE_BYTES:
        return {
            "status":"unavailable",
            "reason":"Insufficient free disk for a separate complete game copy.",
            "files_copied":0,
            "gameplay_verified":False,
        }
    dest=Path(temporary)/"game"
    dest.mkdir()
    try:
        # Preserve empty directories as well as every game data file.
        for name in sorted(source_dirs):
            if stopped():
                raise CompanionError("Complete game copy cancelled")
            (dest/name).mkdir(parents=True,exist_ok=True)
        progress(f"Copying complete game files ({len(source)} total)")
        for i,name in enumerate(sorted(source)):
            if stopped():raise CompanionError("Complete game copy cancelled")
            p=source[name];rel=p.relative_to(src)
            if p.is_symlink() or not p.is_file():
                raise CompanionError("A prepared game asset changed type or became linked")
            copy=dest/rel;copy.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(p,copy,follow_symlinks=False)
            # Compare bytes, not just file sizes; report no completed
            # media on a changed asset or partial disk copy.
            before=_hash(p);after=_hash(copy)
            if before!=after:
                raise CompanionError("Original game asset changed during independent copy")
            if i and i%100==0:
                progress(f"Verified {i+1}/{len(source)} complete game files")
        replaced=0
        for row in rows:
            if stopped():raise CompanionError("Complete game copy cancelled")
            if row["status"]!="generated_entry_only":
                continue
            key=row["path"].casefold()
            if key not in source:
                raise CompanionError("Prepared XBE is absent from complete game media")
            member=dest/source[key].relative_to(src)
            candidate=Path(temporary)/"candidates"/row["path"]
            if (_hash(member).hex()!=row["prepared_source_sha256"]
                or _hash(candidate).hex()!=row["candidate_sha256"]):
                raise CompanionError("Candidate differs from the complete prepared game")
            member.write_bytes(candidate.read_bytes())
            if _hash(member).hex()!=row["candidate_sha256"]:
                raise CompanionError("Complete game replacement copy differs")
            replaced+=1
        prepared,prepared_dirs=_paths(dest)
        if set(prepared)!=set(source) or prepared_dirs!=source_dirs:
            raise CompanionError("Complete game directory inventory changed")
        for name in prepared:
            expected=next((r["candidate_sha256"] for r in rows
                           if r["status"]=="generated_entry_only"
                           and r["path"].casefold()==name),None)
            if _hash(prepared[name])!=(bytes.fromhex(expected) if expected
                                      else _hash(source[name])):
                raise CompanionError("Complete game copy has unexpected bytes")
        return {
            "status":"copied_complete_selected_game",
            "relative_folder":"game",
            "file_count":len(source),
            "source_media_digest":_digest_inventory(source,src),
            "candidate_replacements":replaced,
            "all_files_verified":True,
            "gameplay_verified":False,
            "original_game_modified":False,
            "xiso_built":False,
        }
    except Exception:
        shutil.rmtree(dest,ignore_errors=True)
        raise


def verify_existing(folder,session,location,targets,rows,report):
    if not isinstance(report,dict):
        raise CompanionError("Existing game media report is invalid")
    if report.get("status")=="unavailable":
        if (Path(location)/"game").exists() or (Path(location)/"game").is_symlink():
            raise CompanionError("An unavailable full game copy unexpectedly exists")
        return
    if (report.get("status")!="copied_complete_selected_game"
        or report.get("relative_folder")!="game"
        or not report.get("all_files_verified")
        or report.get("gameplay_verified") is not False):
        raise CompanionError("Existing full game qualification metadata changed")
    try:
        src=_root(session,folder)
        source,dirs=_check_source(src,targets)
        dest=Path(location)/"game"
        if dest.is_symlink() or not dest.is_dir():
            raise CompanionError("Saved complete game copy is missing or linked")
        copied,copied_dirs=_paths(dest)
        if set(source)!=set(copied) or dirs!=copied_dirs:
            raise CompanionError("Saved complete game media inventory differs")
        if (_digest_inventory(source,src)!=report.get("source_media_digest")
            or len(copied)!=report.get("file_count")
            or report.get("candidate_replacements")!=sum(
                r["status"]=="generated_entry_only" for r in rows)):
            raise CompanionError("Prepared source game assets changed after qualification")
        changed={r["path"].casefold():r["candidate_sha256"] for r in rows
                 if r["status"]=="generated_entry_only"}
        for name,asset in copied.items():
            required=bytes.fromhex(changed[name]) if name in changed else _hash(source[name])
            if _hash(asset)!=required:
                raise CompanionError("Saved game copy or attached candidate changed")
    except (OSError,ValueError,KeyError,TypeError) as exc:
        if isinstance(exc,CompanionError):raise
        raise CompanionError("Saved full game copy could not be reverified") from exc
