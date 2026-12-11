"""Turn a sealed Suite test into an exact XBI1 *prepared-file* allowlist.

All file reads are local. A matching identity frame remains an authenticated
producer declaration, not an independently verified running XBE or INI load.
Neither FTP receipts nor title certificates can authorize patches or pairing.
"""
from __future__ import annotations

from pathlib import Path

from .companion_boot_identity import PreparedTarget, path_digest
from .overlay_companion import CompanionError


def current_prepared_targets(folder, session):
    """Read-only snapshot of an exact test bundle's original/path/hash scope.

    This intentionally works for single and multi-executable candidates,
    including games with the same filename in separate directories.
    """
    from . import auto_pipeline as A, patch_config as C
    from .xbe import Xbe, XbeError

    s = session if isinstance(session, dict) else {}
    current = s.get("current") if isinstance(s.get("current"), dict) else {}
    if s.get("phase") != "test" or not current:
        raise CompanionError("Select an existing prepared test first")
    try:
        executable, manifest = A.current_manifest(folder, s)
        multi = str(current.get("key", "")).startswith("multi:")
        if multi:
            members = manifest.get("members")
            if not isinstance(members, list) or not 1 <= len(members) <= 128:
                raise CompanionError("Unsafe multi-XBE identity inventory")
            root = executable.parent
            config = manifest.get("configuration")
        else:
            path = current.get("configuration_path") or "default.xbe"
            members = [{
                "path": path,
                "status": ("patched" if manifest["patched_sha256"] !=
                           manifest["source_sha256"] else "unchanged"),
                "patched_sha256": manifest["patched_sha256"],
            }]
            root = executable.parent
            config = current.get("configuration") or manifest.get("configuration")

        expected_ini = None
        if config is not None:
            if not isinstance(config, dict):
                raise CompanionError("Invalid selected INI")
            # Validate the same sealed INI before making a claim scope.
            C.verify(root, config, members if multi else None)
            expected_ini = config["sha256"]

        selected = []
        seen = set()
        for row in members:
            if not isinstance(row, dict):
                raise CompanionError("Untrusted XBE manifest member")
            relative = row.get("path")
            token = path_digest(relative)
            if token in seen:
                raise CompanionError("Ambiguous XBE identity path")
            seen.add(token)
            if multi:
                from .multi_game import safe
                file = safe(root, relative)
            else:
                file = executable
            if file.is_symlink() or not file.is_file():
                raise CompanionError("Missing or linked candidate XBE")
            expected = row.get("patched_sha256")
            if A.digest(file) != expected:
                raise CompanionError("Prepared XBE differs from sealed member")
            xbe = Xbe.load(str(file))
            title = xbe.cert.title_id if xbe.cert else 0
            if not title:
                raise CompanionError("Prepared XBE certificate title ID unavailable")
            selected.append(PreparedTarget(
                relative=relative,
                title_id=title,
                executable_sha256=expected,
                ini_sha256=expected_ini,
                role=row.get("status", "patched"),
            ))
        return tuple(selected)
    except (OSError, ValueError, KeyError, TypeError, IndexError,
            XbeError) as exc:
        if isinstance(exc, CompanionError):
            raise
        raise CompanionError("Could not independently verify the local XBE/INI scope") from exc
