"""Canonical per-executable INI contract for static patch bundles.

Static binary edits are not runtime INI readers. Never advertise editable
runtime settings unless a separately validated Xbox-side consumer exists.
"""
import configparser
import hashlib
import io
import json
import re
from pathlib import Path
from urllib.parse import quote

SCHEMA = "xbetune-patch-ini-v1"
MAX_BYTES = 4 * 1024 * 1024

class ConfigError(ValueError):
    pass

def hash_value(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ConfigError("Invalid executable checksum")
    return value

def section(path, source_sha256):
    if not isinstance(path, str) or not path or "\\" in path or ":" in path or any(p in ("", ".", "..") for p in path.split("/")) or not path.lower().endswith(".xbe"):
        raise ConfigError("Invalid game-relative executable filename")
    return "xbe:" + quote(path.casefold(), safe="/._-") + ":" + hash_value(source_sha256)

def patch_section(path, source_sha256, patched_sha256, patch_id):
    if not isinstance(patch_id, str) or not patch_id or len(patch_id) > 1024:
        raise ConfigError("Invalid patch identifier")
    return "patch:" + section(path, source_sha256)[4:] + ":" + hash_value(patched_sha256) + ":" + quote(patch_id, safe="._-")

def binding(path, meta):
    source, patched = hash_value(meta["source_sha256"]), hash_value(meta["patched_sha256"])
    ids = meta.get("patch_ids") or meta.get("options") or [meta.get("stage") or "binary-patch"]
    if not isinstance(ids, (list, tuple)) or len(ids) > 4096:
        raise ConfigError("Invalid patch identifiers")
    ids = list(dict.fromkeys(ids))
    return {"section": section(path, source), "patch_sections": [patch_section(path, source, patched, i) for i in ids],
            "patch_ids": ids, "stage": str(meta.get("stage", "")), "option_key": str(meta.get("option_key", "")),
            "target_resolution": list(meta.get("target_resolution") or []), "mode": "static"}

def parser():
    return configparser.ConfigParser(interpolation=None, strict=True)

def render(rows, ini_name=None, *, hardware_defaults=None, hardware_overrides=None):
    p = parser()
    p["xbetune"] = {"schema": SCHEMA, "mode": "static", "runtime_reader": "false"}
    if ini_name is not None:
        from .runtime_config import descriptor
        p["xbetune"]["runtime_contract"] = "2" if hardware_defaults is not None else "1"
    for row in sorted(rows, key=lambda r: r["path"].casefold()):
        path, src, dst = row["path"], row["source_sha256"], hash_value(row["patched_sha256"])
        name = section(path, src)
        if name in p:
            raise ConfigError("Duplicate executable section")
        changed = row["status"] == "patched"
        if changed != (src != dst):
            raise ConfigError("Inconsistent patch status")
        p[name] = {"filename_json": json.dumps(path, ensure_ascii=True), "source_sha256": src,
                   "patched_sha256": dst, "status": row["status"]}
        if changed:
            b = row["configuration"]
            if b != binding(path, {"source_sha256": src, "patched_sha256": dst, **b}):
                raise ConfigError("Patch configuration identity differs")
            for pid, key in zip(b["patch_ids"], b["patch_sections"]):
                p[key] = {"executable_section": name, "patch_id_json": json.dumps(pid, ensure_ascii=True),
                          "stage_json": json.dumps(b["stage"], ensure_ascii=True),
                          "option_key_json": json.dumps(b["option_key"], ensure_ascii=True),
                          "target_resolution_json": json.dumps(b["target_resolution"]), "application": "static"}
                if ini_name is not None:
                    runtime=descriptor(path,src,pid,ini_name)
                    p[key]["runtime_section"]=runtime["section"]
                    p[runtime["section"]]={"enabled":"0","relative_ini_json":json.dumps(runtime["relative_ini"],ensure_ascii=True)}
    if hardware_defaults is not None:
        if ini_name is None:raise ConfigError("Hardware contract requires a runtime INI filename")
        from .hardware_config import render_values
        render_values(p,rows,ini_name,hardware_defaults,hardware_overrides)
    elif hardware_overrides is not None:raise ConfigError("Hardware defaults required")
    out = io.StringIO()
    p.write(out)
    data = out.getvalue().encode("ascii")
    if len(data) > MAX_BYTES:
        raise ConfigError("Patch configuration too large")
    return data

def choose_name(media=None):
    existing = {p.name.casefold() for p in Path(media).iterdir()} if media is not None else set()
    for i in range(10000):
        name = "xbetune.ini" if not i else "xbetune-" + str(i) + ".ini"
        if name not in existing:
            return name
    raise ConfigError("No unused XBETune configuration filename")

def write(directory, rows, media=None, *, name=None, hardware=None):
    name = choose_name(media) if name is None else name
    if name != choose_name(media):raise ConfigError("Configuration filename no longer available")
    defaults=None
    if hardware is not None:
        from .hardware_config import defaults as hardware_values
        defaults=hardware_values(hardware)
    data = render(rows,name,hardware_defaults=defaults)
    with (Path(directory) / name).open("xb") as f:
        f.write(data)
    result={"name": name, "sha256": hashlib.sha256(data).hexdigest(), "runtime_contract":2 if defaults is not None else 1}
    if defaults is not None:result.update(hardware_defaults=defaults,hardware_overrides={})
    return result

def verify(directory, descriptor, rows=None):
    name = descriptor["name"]
    if not isinstance(name, str) or not re.fullmatch(r"xbetune(?:-[1-9][0-9]{0,3})?\.ini", name):
        raise ConfigError("Invalid configuration filename")
    path = Path(directory) / name
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise ConfigError("Missing or invalid patch configuration")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != hash_value(descriptor["sha256"]):
        raise ConfigError("Patch configuration changed")
    version=descriptor.get("runtime_contract")
    if version not in (None,1,2):raise ConfigError("Unsupported runtime contract")
    if rows is not None:
        kwargs={}
        if version==2:
            if "hardware_defaults" not in descriptor:raise ConfigError("Missing hardware defaults")
            kwargs={"hardware_defaults":descriptor["hardware_defaults"],"hardware_overrides":descriptor.get("hardware_overrides",{})}
        if data!=render(rows,name if version in (1,2) else None,**kwargs):raise ConfigError("Patch configuration changed")
    return data

def copy(source, destination, descriptor):
    data = verify(source, descriptor)
    if any(p.name.casefold() == descriptor["name"].casefold() for p in Path(destination).iterdir()):
        raise ConfigError("Original game configuration would be overwritten")
    with (Path(destination) / descriptor["name"]).open("xb") as f:
        f.write(data)

def single_row(path, meta):
    return {"path": path, "source_sha256": meta["source_sha256"], "patched_sha256": meta["patched_sha256"],
            "status": "unchanged" if meta["source_sha256"]==meta["patched_sha256"] else "patched", "configuration": binding(path, meta)}
