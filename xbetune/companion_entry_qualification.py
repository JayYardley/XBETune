"""Transactionally prepare per-XBE *entry-only* Companion qualification controls.

This intentionally does NOT inject Companion networking, open a socket,
replace a game's working executable or authorize an automatic patch.
It exercises the first dangerous loader-attachment step, using exactly
the reviewed XBE allocator, reversible journal and register-preserving
entry marker already in Suite. Each reachable prepared XBE is independent.

The dormant code atomically increments a private counter and immediately
tail-jumps to the original loader entry. It does not measure FPS, use INI,
pair with an Xbox, read arbitrary memory or survive XLaunchNewImage.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import tempfile

from .companion_boot_identity import path_digest
from .companion_boot_scope import current_prepared_targets
from .overlay_companion import CompanionError
from .patch import PatchError
from .xbe import Xbe, XbeError, ENTRY_KEYS
from . import xploder_adapter as X, native_bootstrap as B
from .workspace_reuse import reservation, verified_parent

SCHEMA = "xbetune-companion-entry-qualification-v1"
JOURNAL_SCHEMA = "xbetune-entry-rollback-v1"
MINIMAL_WORKSPACE = 2 * X.PAGE
MAX_MEMBERS = 128
MAX_XBE_BYTES = 256 * 1024 * 1024
COMPONENTS = (("entry-transfer", "code", 64),
              ("entry-counter", "data", 64))


def _require(ok, message):
    if not ok:
        raise CompanionError(message)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _file_sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _read_bounded(path):
    p = Path(path)
    _require(not p.is_symlink() and p.is_file()
             and 0 < p.stat().st_size <= MAX_XBE_BYTES,
             "Missing, linked or oversized prepared executable")
    return p.read_bytes()


def _dump_new(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as f:
        f.write(data)


def _json_new(path, data):
    _dump_new(path, (json.dumps(data,sort_keys=True,indent=2)+"\n").encode("utf-8"))


def restore_entry(candidate, journal):
    """Independently reverse both entry hook AND optional Xploder expansion.

    Only accepts a byte-exact candidate and a sealed original header
    journal. Never writes an XBE or trusts the filenames in a report.
    Used to verify every newly staged candidate before publication and
    every existing package before a second reuse.
    """
    _require(isinstance(journal,dict) and journal.get("schema")==JOURNAL_SCHEMA
             and type(candidate) is bytes
             and _sha(candidate)==journal.get("candidate_sha256"),
             "Entry qualification candidate or rollback journal changed")
    _require(journal.get("workspace_mode") in ("compact_new","reused_empty")
             and type(journal.get("counter_va")) is int
             and type(journal.get("entry_va")) is int
             and type(journal.get("boot_bytes")) is str
             and type(journal.get("original_entry_header")) is str,
             "Invalid entry qualification rollback fields")
    try:
        original_entry = bytes.fromhex(journal["original_entry_header"])
        boot = bytes.fromhex(journal["boot_bytes"])
        _require(len(original_entry)==4 and 0<len(boot)<=64,
                 "Unsafe entry rollback lengths")
        x = Xbe(candidate)
        _require(len(x.sections)>=2
                 and (x.sections[-2].name,x.sections[-2].flags)==(".xbtcod",6)
                 and (x.sections[-1].name,x.sections[-1].flags)==(".xbtdat",3)
                 and x.sections[-2].vaddr == journal["entry_va"]
                 and x.sections[-1].vaddr == journal["counter_va"]
                 and x.read_va(journal["entry_va"],len(boot))==boot,
                 "Entry rollback workspace was changed")
        _require(candidate[0x128:0x12c]
                 == struct.pack("<I",journal["entry_va"] ^
                                ENTRY_KEYS[x.build_type]),
                 "Entry rollback header differs")
        code = x.sections[-2]
        output = bytearray(candidate)
        output[0x128:0x12c] = original_entry
        pos = x.va_to_off(journal["entry_va"])
        _require(pos is not None and code.raw_addr == pos,
                 "Entry rollback raw position changed")
        output[pos:pos+len(boot)] = bytes(len(boot))
        output[code.header_off+36:code.header_off+56] = X.section_digest(
            bytes(output[code.raw_addr:code.raw_addr+code.raw_size]))
        _require(_sha(output)==journal.get("workspace_sha256"),
                 "Entry rollback changed other workspace bytes")
        if journal["workspace_mode"]=="compact_new":
            result = X.restore(bytes(output),journal["allocator_journal"])
        else:
            _require(journal.get("allocator_journal") is None,
                     "Reused workspace unexpectedly has an allocator journal")
            result = bytes(output)
        _require(_sha(result)==journal.get("prepared_source_sha256"),
                 "Entry qualification rollback did not restore the selected XBE")
        return result
    except (KeyError,TypeError,ValueError,IndexError,struct.error,
            XbeError,PatchError) as exc:
        if isinstance(exc,CompanionError):
            raise
        raise CompanionError("Entry rollback metadata is not independently verifiable") from exc


def _candidate(prepared, relative, expected_sha, helper, runner, stopped):
    """Build in memory only; caller must validate before ever writing."""
    _require(not stopped(), "Entry qualification cancelled")
    original = _read_bounded(prepared)
    _require(_sha(original)==expected_sha,
             "The selected executable changed during qualification")
    parsed = Xbe(original)
    existing = reservation(parsed)
    if existing is not None:
        # Without a known matching allocator rollback journal even two
        # perfectly named sections might be unrelated game-owned data.
        verified_parent(prepared, parsed)
        workspace, mode, allocator = original, "reused_empty", None
        code, data = existing
        _require(code.raw_size>=X.PAGE and data.raw_size>=X.PAGE,
                 "Reused diagnostic workspace is too small")
    else:
        workspace, evidence, allocator = X.shared_workspace(
            prepared, COMPONENTS, helper=helper, runner=runner,
            stopped=stopped, capacity=MINIMAL_WORKSPACE)
        _require(evidence.get("section_placement_verified")
                 and evidence["code_bytes"]==X.PAGE
                 and evidence["data_bytes"]==X.PAGE
                 and X.restore(workspace, allocator)==original,
                 "Compact allocation was not independently reversible")
        code, data = Xbe(workspace).sections[-2:]
        mode = "compact_new"
    _require(not stopped(), "Entry qualification cancelled")
    parent = Xbe(workspace)
    entry, stub = B.entry_session(parent,code.vaddr,data.vaddr)
    candidate = bytes(entry.xbe.data)
    _require(len(stub)<=64 and B.entry_payload(
        code.vaddr,data.vaddr,parent.entry_point)==stub,
        "Entry-only code differs from the reviewed original-entry transfer")
    proposed = Xbe(candidate)
    _require(proposed.cert==parsed.cert
             and proposed.entry_point==code.vaddr
             and proposed.build_type==parsed.build_type
             and proposed.kernel_imports==parsed.kernel_imports
             and proposed.thunk_addr==parsed.thunk_addr
             and proposed.libs==parsed.libs
             and candidate != original,
             "Loader entry candidate changed executable identity or no code")
    original_header = workspace[0x128:0x12c].hex()
    journal = {
        "schema":JOURNAL_SCHEMA,
        "relative_path_sha256":path_digest(relative).hex(),
        "prepared_source_sha256":expected_sha,
        "workspace_sha256":_sha(workspace),
        "candidate_sha256":_sha(candidate),
        "workspace_mode":mode,
        "entry_va":code.vaddr,
        "original_entry_va":parent.entry_point,
        "original_entry_header":original_header,
        "counter_va":data.vaddr,
        "boot_bytes":stub.hex(),
        "allocator_journal":allocator,
        "network_enabled":False,
    }
    _require(restore_entry(candidate,journal)==original,
             "Entry candidate does not restore exact prepared source")
    entry.rollback_all()
    _require(bytes(entry.xbe.data)==workspace,
             "Entry recipe rollback changed reserved section")
    _require(_file_sha(prepared)==expected_sha,
             "Prepared executable changed after qualification")
    return candidate,journal,{
        "status":"generated_entry_only",
        "source_sha256":expected_sha,
        "candidate_sha256":_sha(candidate),
        "entry_va":code.vaddr,
        "original_entry_va":parent.entry_point,
        "counter_va":data.vaddr,
        "workspace_mode":mode,
        "additional_file_backed_pages":(
            MINIMAL_WORKSPACE//X.PAGE if mode=="compact_new" else 0),
        "measured_runtime_overhead":False,
        "entry_runtime_tested":False,
        "network_enabled":False,
        "title_switch_survival":False,
    }


def _source_location(primary, multi, relative):
    if multi:
        from .multi_game import safe
        return safe(primary.parent,relative)
    return primary


def _fingerprint(session, targets, allocator_available, packer_digest):
    current=session["current"]
    record={
        "qualification_revision":5,
        "allocator_available":bool(allocator_available),
        "xiso_packer_sha256":packer_digest,
        "session":session.get("id"),
        "key":current.get("key"),
        "candidate":current.get("sha256"),
        "targets":[{
            "path":t.relative,
            "sha256":t.executable_sha256,
            "title_id":t.title_id,
            "ini":t.ini_sha256,
        } for t in targets],
    }
    return _sha(json.dumps(record,sort_keys=True,separators=(",",":")).encode())


def _check_existing(location, fingerprint, targets, source_folder, session):
    folder=Path(location)
    _require(folder.is_dir() and not folder.is_symlink(),
             "Existing entry qualification is not a safe directory")
    manifest_path=folder/"entry-qualification.json"
    _require(not manifest_path.is_symlink() and manifest_path.is_file()
             and manifest_path.stat().st_size<=1024*1024,
             "Existing qualification report is missing or oversized")
    manifest=json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_current=session.get("current") or {}
    _require(manifest.get("schema")==SCHEMA
             and manifest.get("fingerprint")==fingerprint
             and manifest.get("selected_test_id")==session.get("id")
             and manifest.get("selected_plan_identifier")==expected_current.get("key")
             and manifest.get("selected_test_sha256")==expected_current.get("sha256")
             and len(manifest.get("members",[]))==len(targets),
             "Existing qualification belongs to another prepared test")
    for i,(row,t) in enumerate(zip(manifest["members"],targets)):
        _require(row.get("path")==t.relative and
                 row.get("prepared_source_sha256")==t.executable_sha256,
                 "Existing candidate manifest changed its member identity")
        if row.get("status")=="generated_entry_only":
            relative = row["path"]
            candidate = folder/"candidates"/relative
            journal_file = folder/"proof"/f"{i:03d}.json"
            expected = folder/"boot-expectations"/f"{i:03d}.bin"
            _require(not any(p.is_symlink() or
                     not p.resolve().is_relative_to(folder.resolve())
                     or any(v.is_symlink() for v in p.parents if
                            v != folder and folder in v.parents)
                     for p in (candidate,journal_file,expected))
                     and candidate.is_file() and journal_file.is_file()
                     and expected.is_file()
                     and candidate.stat().st_size<=MAX_XBE_BYTES+MINIMAL_WORKSPACE
                     and 0<journal_file.stat().st_size<=512*1024
                     and expected.stat().st_size==100,
                     "Existing entry candidate file was removed or changed")
            j=json.loads(journal_file.read_text(encoding="utf-8"))
            raw=candidate.read_bytes()
            _require(_sha(raw)==row["candidate_sha256"],
                     "Existing entry candidate is invalid")
            _require(_sha(restore_entry(raw,j))==t.executable_sha256,
                     "Existing entry rollback does not match prepared XBE")
            expected_wire=(struct.pack("<I",t.title_id)
                           +bytes.fromhex(row["candidate_sha256"])
                           +path_digest(relative)
                           + (bytes.fromhex(t.ini_sha256) if t.ini_sha256
                              else bytes(32)))
            _require(expected.read_bytes()==expected_wire,
                     "Existing binary boot expectation changed")
        else:
            _require(row.get("status")=="blocked"
                     and not (folder/"candidates"/row["path"]).exists(),
                     "Existing blocked candidate is inconsistent")
    from .companion_entry_media import verify_existing
    verify_existing(source_folder,session,folder,targets,manifest["members"],
                    manifest.get("full_game_copy"))
    from .companion_entry_xiso import verify_existing as verify_xiso
    verify_xiso(folder,manifest.get("xiso"),manifest.get("full_game_copy"))
    return manifest


def prepare(folder,session,*,helper=None,runner=None,
            packer=None,xiso_runner=None,
            progress=lambda text:None,stopped=lambda:False):
    """Single action for all members. Never mutate the current test or game.

    A blocking or unsupported member remains unchanged. The resulting
    sparse qualification copy is NOT a full game and is NOT auto-FTP'ed.
    Native XBI1 expectation files are metadata for a future separately
    qualified guest sender, not valid proof of actual pairing or boot.
    """
    from . import auto_pipeline as A
    folder=Path(folder).resolve()
    _require(folder.is_dir() and not folder.is_symlink(),
             "Select a saved Suite game session")
    s=session if isinstance(session,dict) else {}
    _require(s.get("phase")=="test" and isinstance(s.get("current"),dict)
             and not stopped(), "A current saved test is required")
    targets=current_prepared_targets(folder,s)
    _require(1<=len(targets)<=MAX_MEMBERS,
             "The active test's executable inventory is not bounded")
    primary,_=A.current_manifest(folder,s)
    multi=str(s["current"].get("key","")).startswith("multi:")
    # A missing allocator is not a permanent dead end. If the bundled
    # helper is subsequently installed, a different output identity
    # permits automatic retry while retaining the old failure report.
    try:
        X.configured_helper(helper)
        allocator_available=True
    except PatchError:
        allocator_available=False
    try:
        from .companion_entry_xiso import TOOL_NAMES
        p=Path(packer) if packer else None
        packer_digest=_file_sha(p) if (p and not p.is_symlink()
              and p.is_file() and p.name.casefold() in TOOL_NAMES) else None
    except (OSError,ValueError):
        packer_digest=None
    fingerprint=_fingerprint(s,targets,allocator_available,packer_digest)
    location=folder/("companion-entry-"+fingerprint[:16])
    if location.exists() or location.is_symlink():
        checked=_check_existing(location,fingerprint,targets,folder,s)
        return {"folder":str(location),"members":checked["members"],
                "generated":checked["generated"],"blocked":checked["blocked"],
                "game_copy":checked["full_game_copy"],
                "xiso":checked["xiso"],
                "reused_existing":True,"network_enabled":False}
    temp=Path(tempfile.mkdtemp(prefix=".companion-entry-",dir=folder))
    members=[];generated=blocked=0
    try:
        for i,target in enumerate(targets):
            _require(not stopped(),"Entry qualification cancelled")
            relative=target.relative
            # This is an externally supplied target name, never an
            # arbitrary output path. Keep nested XBE identities separate.
            path_digest(relative)
            src=_source_location(primary,multi,relative)
            _require(_file_sha(src)==target.executable_sha256,
                     "Prepared executable changed during entry qualification")
            progress(f"Checking boot safety for executable {i+1}/{len(targets)}")
            row={
                "path":relative,
                "role":target.role,
                "title_id":target.title_id,
                "prepared_source_sha256":target.executable_sha256,
                "prepared_ini_sha256":target.ini_sha256,
                "status":"blocked",
            }
            try:
                candidate,journal,details=_candidate(
                    src,relative,target.executable_sha256,
                    helper,runner,stopped)
                _require(not stopped(),"Entry qualification cancelled")
                row.update(details)
                # Companion native --expect-boot-file is exactly 100 bytes,
                # not a parsed JSON tuple or a secret/pairing token.
                expected=(struct.pack("<I",target.title_id)
                          +bytes.fromhex(row["candidate_sha256"])
                          +path_digest(relative)
                          +(bytes.fromhex(target.ini_sha256)
                            if target.ini_sha256 else bytes(32)))
                _require(len(expected)==100,"Native boot expected tuple differs")
                _dump_new(temp/"candidates"/relative,candidate)
                _json_new(temp/"proof"/f"{i:03d}.json",journal)
                _dump_new(temp/"boot-expectations"/f"{i:03d}.bin",expected)
                _require(restore_entry(
                    (temp/"candidates"/relative).read_bytes(),
                    json.loads((temp/"proof"/f"{i:03d}.json").read_text())
                )==_read_bounded(src),"Staged entry rollback differs")
                generated+=1
            except (PatchError,XbeError,OSError,ValueError,IndexError,
                    TypeError,CompanionError) as exc:
                if stopped():raise CompanionError("Entry qualification cancelled") from exc
                # A single incompatible title must not prevent scanning
                # sibling or nested executables. No live XBE is modified.
                row["reason"]=str(exc)[:200] if isinstance(
                    exc,(PatchError,CompanionError)) else (
                        "Entry safety prerequisites not established ("
                        +type(exc).__name__+")")
                for partial in (
                    temp/"candidates"/relative,
                    temp/"proof"/f"{i:03d}.json",
                    temp/"boot-expectations"/f"{i:03d}.bin"):
                    partial.unlink(missing_ok=True)
                blocked+=1
            _require(_file_sha(src)==target.executable_sha256,
                     "Prepared source changed while qualification was running")
            members.append(row)
        if generated:
            from .companion_entry_media import stage as stage_game
            full_game_copy=stage_game(
                folder,s,temp,targets,members,
                progress=progress,stopped=stopped)
        else:
            full_game_copy={
                "status":"unavailable",
                "reason":"No eligible entry-only XBE; no duplicate full game copy was created.",
                "files_copied":0,
                "gameplay_verified":False,
            }
        if full_game_copy["status"]=="copied_complete_selected_game":
            from .companion_entry_xiso import pack_verified
            xiso=pack_verified(temp,packer,runner=xiso_runner,
                               progress=progress,stopped=stopped)
        else:
            xiso={"status":"unavailable",
                  "reason":"An independently verified full game is required before ISO packaging.",
                  "boot_verified":False}
        report={
            "schema":SCHEMA,
            "selected_test_id":s.get("id"),
            "selected_plan_identifier":s["current"].get("key"),
            "selected_test_sha256":s["current"].get("sha256"),
            "full_game_copy":full_game_copy,
            "xiso":xiso,
            "fingerprint":fingerprint,
            "generated":generated,
            "blocked":blocked,
            "members":members,
            "state":"static_entry_only_not_runtime_verified",
            "original_and_current_test_unchanged":True,
            "all_members_attached":False,
            "network_enabled":False,
            "console_paired":False,
            "loaded_code_independently_verified":False,
            "ini_consumed":False,
            "runtime_cost_measured":False,
            "automatic_deploy_allowed":False,
            "automatic_patch_authorised":False,
            "physical_hardware_qualified":False,
            "instructions":(
                "These are unbooted entry-only controls, not a working "
                "networked Companion. Your active game and tested XBE "
                "have not changed. If the separate game/ folder exists, "
                "all source assets were copied but gameplay was NOT "
                "qualified; otherwise only sparse XBE replacements "
                "were generated and those are not a complete game. "
                "Do not upload this folder or auto-install. Normal "
                "Suite XBE+INI/overlay/manual testing remains available."),
        }
        _json_new(temp/"entry-qualification.json",report)
        _require(not stopped(),"Entry qualification cancelled")
        # Recheck the complete source, private copied media and optional
        # XISO *again* immediately before the atomic publication. The
        # post-copy integrity window must not become a route to a
        # success-labelled changed or partially packed game.
        from .companion_entry_media import verify_existing as verify_game
        from .companion_entry_xiso import verify_existing as verify_disc
        verify_game(folder,s,temp,targets,members,full_game_copy)
        verify_disc(temp,xiso,full_game_copy)
        _require(not stopped(),"Entry qualification cancelled")
        if location.exists() or location.is_symlink():
            raise CompanionError("Entry qualification destination was created concurrently")
        os.rename(temp,location)
        return {"folder":str(location),"members":members,
                "generated":generated,"blocked":blocked,
                "game_copy":full_game_copy,
                "xiso":xiso,
                "reused_existing":False,"network_enabled":False}
    finally:
        if temp.exists():
            shutil.rmtree(temp)
