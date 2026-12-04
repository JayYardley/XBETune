"""Local debugger configuration scope, never a claim that the Xbox loaded it."""
import hashlib
import json
from pathlib import Path
from . import hardware_config as H, patch_config as P
from .runtime_config import CURRENT_READER_BYTES
from .ini_editor import NAME


def read(path):
    p = Path(path)
    if not NAME.fullmatch(p.name) or p.is_symlink() or not p.is_file():
        raise ValueError("Select the exact deployed XBETune INI or its local copy.")
    with p.open("rb") as stream:
        data = stream.read(P.MAX_BYTES + 1)
    if len(data) > P.MAX_BYTES:
        raise ValueError("INI exceeds the supported desktop limit.")
    return data


def matching(path, patched_sha, source_sha=None):
    """Return only exact manifest identities; never choose by basename/hash alone."""
    import configparser
    P.hash_value(patched_sha)
    if source_sha is not None:
        P.hash_value(source_sha)
    data = read(path)
    p = P.parser()
    p.optionxform = str
    try:
        p.read_string(data.decode("ascii"))
        if p.defaults() or p.get("xbetune", "schema", fallback="") != P.SCHEMA:
            raise ValueError("Expected a generated XBETune configuration.")
        if p.get("xbetune", "runtime_contract", fallback="") not in ("1", "2"):
            raise ValueError("Unsupported configuration contract.")
        matches = []
        for name in p.sections():
            if not name.startswith("xbe:"):
                continue
            entry = p[name]
            rel = json.loads(entry["filename_json"])
            original = P.hash_value(entry["source_sha256"])
            candidate = P.hash_value(entry["patched_sha256"])
            if name != P.section(rel, original):
                raise ValueError("Invalid executable section identity.")
            if candidate != patched_sha or (source_sha is not None and original != source_sha):
                continue
            section = H.section_for(rel, original, Path(path).name)
            declared = None
            if section in p:
                try:
                    declared = H.read_values(data, section)
                except ValueError:
                    pass
            consumer = p.get(section, "runtime_consumer", fallback="unknown")
            if consumer not in ("not_installed", "unknown"):
                consumer = "declared_in_ini_unverified"
            if len(data) > CURRENT_READER_BYTES:
                prediction = {"values": H.stock(), "source": "stock_fallback_reader_capacity"}
            else:
                prediction = H.resolve(data, section)
            matches.append({
                "schema": "xbetune-debug-configuration-v1",
                "ini_name": Path(path).name,
                "ini_sha256": hashlib.sha256(data).hexdigest(),
                "ini_bytes": len(data),
                "relative_xbe": rel,
                "source_sha256": original,
                "patched_sha256": candidate,
                "hardware_section": section,
                "declared_hardware": declared,
                "reference_reader_result": prediction,
                "runtime_consumer": consumer,
                "deployment_attested": True,
                "remote_ini_verified": False,
                "effective_runtime_hardware": None,
            })
        return matches
    except (UnicodeError, configparser.Error, KeyError, TypeError) as exc:
        raise ValueError("Invalid XBETune configuration identity or syntax.") from exc


def clean(scope, patched_sha):
    """Retain only checked local evidence; no host paths or measured-value claims."""
    if not isinstance(scope, dict) or scope.get("schema") != "xbetune-debug-configuration-v1":
        return None
    try:
        source = P.hash_value(scope["source_sha256"])
        candidate = P.hash_value(scope["patched_sha256"])
        ini_sha = P.hash_value(scope["ini_sha256"])
        rel, name = scope["relative_xbe"], scope["ini_name"]
        if candidate != patched_sha or not isinstance(name, str) or not NAME.fullmatch(name):
            return None
        if not isinstance(rel, str) or len(rel) > 1024 or any(ord(c)<32 or ord(c)>126 or c in '<>:"|?*' for c in rel):
            return None
        section = H.section_for(rel, source, name)
        if scope["hardware_section"] != section or scope.get("deployment_attested") is not True:
            return None
        size = scope["ini_bytes"]
        if type(size) is not int or not 0 <= size <= P.MAX_BYTES:
            return None
        declared = scope["declared_hardware"]
        if declared is not None:
            declared = H.validate(declared)
        prediction = {"values": H.stock(), "source": "stock_fallback_reader_capacity"} if size > CURRENT_READER_BYTES else (
            {"values": H.effective(declared), "source": "ini"} if declared is not None else
            {"values": H.stock(), "source": "stock_fallback"})
        consumer = scope["runtime_consumer"]
        if consumer not in ("not_installed", "unknown", "declared_in_ini_unverified"):
            return None
        remote = scope.get("remote_ini_verified", False)
        if type(remote) is not bool:return None
        if remote and scope.get("remote_evidence") != "xbdm_running_path_and_ini_sha256_before_after":return None
        result = {"schema": "xbetune-debug-configuration-v1", "ini_name": name,
                "ini_sha256": ini_sha, "ini_bytes": size, "relative_xbe": rel,
                "source_sha256": source, "patched_sha256": candidate,
                "hardware_section": section, "declared_hardware": declared,
                "reference_reader_result": prediction, "runtime_consumer": consumer,
                "deployment_attested": True, "remote_ini_verified": remote,
                "effective_runtime_hardware": None}
        if remote:result["remote_evidence"]="xbdm_running_path_and_ini_sha256_before_after"
        return result
    except (ValueError, KeyError, TypeError):
        return None


def verify_local(path, scope):
    if hashlib.sha256(read(path)).hexdigest() != scope["ini_sha256"]:
        raise ValueError("Local INI changed; start a new diagnostic run.")
    matches = matching(path, scope["patched_sha256"], scope["source_sha256"])
    local = dict(scope, remote_ini_verified=False)
    local.pop("remote_evidence", None)
    if local not in matches:
        raise ValueError("INI identity changed; start a new diagnostic run.")


def attach(result, scope):
    result = dict(result)
    if scope is None:
        result["configuration_status"] = "unknown"
    else:
        checked = clean(scope, result.get("patched_sha256"))
        if checked is None:
            raise ValueError("Captured probe does not match selected configuration.")
        result["configuration_status"] = ("remote_ini_hash_and_running_path_matched" if checked["remote_ini_verified"] else "local_revision_attested_not_remote_verified")
        result["debug_configuration"] = checked
    return result



def observe_remote(monitor, scope):
    """Validate the reported launch path and exact file bytes, not consumption."""
    from .runtime_config import descriptor, resolve_ini
    from .xbdm_reader import DebugError
    checked = clean(scope, scope.get("patched_sha256"))
    if checked is None:
        raise DebugError("Invalid selected configuration scope")
    loaded = monitor.running_image()
    identity = descriptor(checked["relative_xbe"], checked["source_sha256"],
                          H.PATCH_ID, checked["ini_name"])
    remote = resolve_ini(identity, loaded)
    data = monitor.read_xbetune_ini(remote)
    if len(data) != checked["ini_bytes"] or hashlib.sha256(data).hexdigest() != checked["ini_sha256"]:
        raise DebugError("Console INI differs from selected local revision. Retrieve the deployed file or deploy the intended revision; start a new run.")
    if monitor.running_image().casefold() != loaded.casefold():
        raise DebugError("Running executable changed during INI retrieval")
    return loaded.casefold()


def verified_remote(scope, before, after):
    if not before or before != after:
        raise ValueError("Running title changed during capture; configuration scope refused")
    result = dict(scope, remote_ini_verified=True,
                  remote_evidence="xbdm_running_path_and_ini_sha256_before_after")
    if clean(result, scope["patched_sha256"]) != result:
        raise ValueError("Invalid remote configuration evidence")
    return result
