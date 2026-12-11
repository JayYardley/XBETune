"""Expose only independently validated entry-candidate XBEs to XBI1 research.

A normal prepared game and its separate entry-only research copy have
different executable SHA-256 digests. The host must *never* accept the
old prepared SHA-256 for a running entry-candidate session, and must not
guess a child XBE based on a shared title ID or basename.

This is still an authenticated producer claim, not runtime code
attestation, pairing, a qualified retail sender or patch authorization.
"""
from __future__ import annotations

import json
from pathlib import Path

from .companion_boot_scope import current_prepared_targets
from .companion_boot_identity import PreparedTarget
from .companion_entry_qualification import (
    SCHEMA, _check_existing, MAX_MEMBERS
)
from .overlay_companion import CompanionError


def qualified_entry_targets(folder, session, location):
    """Read and independently validate the package against the CURRENT test.

    No filesystem writes, network calls, inventory guesses, or new
    candidate construction. Missing/changed/XBE-only packages fail
    before creating any research listener; a blocked member never
    gains an authorized telemetry identity just by matching a title.
    """
    try:
        root=Path(folder).resolve(strict=True)
    except OSError as exc:
        raise CompanionError("Select an existing saved Suite game session") from exc
    s=session if isinstance(session,dict) else {}
    current=s.get("current") if isinstance(s.get("current"),dict) else {}
    if not root.is_dir() or s.get("phase")!="test" or not current:
        raise CompanionError("Choose an active prepared XBETune test")
    package=Path(location)
    if (package.is_symlink() or not package.is_dir()
        or package.parent.resolve()!=root
        or not package.name.startswith("companion-entry-")):
        raise CompanionError("Research package is outside the active test session")
    report=package/"entry-qualification.json"
    if (report.is_symlink() or not report.is_file()
        or report.stat().st_size>1024*1024):
        raise CompanionError("Entry qualification report is missing or linked")
    try:
        manifest=json.loads(report.read_text(encoding="utf-8"))
        fingerprint=manifest["fingerprint"]
        if (type(fingerprint) is not str or len(fingerprint)!=64
            or any(c not in "0123456789abcdef" for c in fingerprint)
            or package.name!="companion-entry-"+fingerprint[:16]
            or manifest.get("schema")!=SCHEMA):
            raise CompanionError("Entry package identity is invalid")
        targets=current_prepared_targets(root,s)
        if not 1<=len(targets)<=MAX_MEMBERS:
            raise CompanionError("Prepared test has an unsafe executable inventory")
        verified=_check_existing(package,fingerprint,targets,root,s)
        scoped=[]
        for source,row in zip(targets,verified["members"]):
            if row["status"]!="generated_entry_only":
                continue
            if (row["path"]!=source.relative
                or row["title_id"]!=source.title_id
                or row["prepared_source_sha256"]!=source.executable_sha256
                or row["prepared_ini_sha256"]!=source.ini_sha256):
                raise CompanionError("Entry candidate no longer matches prepared source")
            scoped.append(PreparedTarget(
                relative=source.relative,
                title_id=source.title_id,
                executable_sha256=row["candidate_sha256"],
                ini_sha256=source.ini_sha256,
                role="entry_only",
            ))
        if not scoped or len(scoped)!=verified["generated"]:
            raise CompanionError("No independently verified entry candidate is available")
        return tuple(scoped)
    except (KeyError,TypeError,ValueError,OSError,UnicodeError) as e:
        if isinstance(e,CompanionError):
            raise
        raise CompanionError("Entry XBE research scope could not be verified") from e
