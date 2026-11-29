"""Read-only JMP patch archaeology for XBE graphics research.

The JMP file is a transformation recipe, not proof of runtime behaviour.  We
never modify the source XBE or automatically turn these observations into
'confirmed' knowledge.  A reconstructed image exists in memory for structural
comparison; there is deliberately no writer here.

Only the documented JMP constructs we can unambiguously parse are supported:
  0xFILE_OFFSET:HEX, APPEND:HEX, old-hex/new-hex search/replace pairs.
Other constructs are rejected instead of being silently ignored.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
import re
import struct
import zlib
from typing import Optional

from .xbe import Xbe, XbeError

MAX_PATCH_BYTES = 256 * 1024 * 1024
MAX_SEARCH_MATCHES = 1000
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_OFFSET = re.compile(r"^(?:0[xX])?([0-9a-fA-F]{1,8}):([0-9a-fA-F]+)$")


class ReferencePatchError(ValueError):
    pass


@dataclass
class JmpAction:
    kind: str
    line: int
    offset: Optional[int] = None
    data: bytes = b""
    old: bytes = b""
    note: str = ""


@dataclass
class JmpPatch:
    metadata: dict = field(default_factory=dict)
    actions: list[JmpAction] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    disabled: int = 0


def _bytes(value, line):
    if len(value) % 2 or not value or not _HEX.fullmatch(value):
        raise ReferencePatchError(f"line {line}: expected nonempty even-length hexadecimal bytes")
    if len(value) // 2 > MAX_PATCH_BYTES:
        raise ReferencePatchError(f"line {line}: a patch record exceeds the size limit")
    return bytes.fromhex(value)


def parse_jmp(source: str | bytes) -> JmpPatch:
    """Parse JMP text or an existing file path; tolerate CRLF and UTF-8 BOM."""
    if isinstance(source, bytes):
        text = source.decode("utf-8-sig")
    elif "\n" not in source and "\r" not in source and len(source) < 4096 and Path(source).is_file():
        text = Path(source).read_text(encoding="utf-8-sig")
    else:
        text = source
    out = JmpPatch()
    pending = None
    last_comment = ""
    disabled_next = False
    total = 0
    for index, original in enumerate(text.splitlines(), 1):
        line = original.strip()
        if not line:
            continue
        if line.startswith("#") or line.startswith(";"):
            last_comment = line.lstrip("#;").strip()
            # [-] disables the *next full patch record* (including both
            # search and replacement lines), not just the comment line.
            disabled_next |= "[-]" in last_comment
            continue
        if "=" in line and not line.startswith(("APPEND:", "append:")):
            key, value = line.split("=", 1)
            if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9-]*", key):
                out.metadata[key] = value
                continue
        match = _OFFSET.fullmatch(line)
        if match:
            if pending:
                raise ReferencePatchError(f"line {index}: unpaired search pattern from line {pending[0]}")
            data = _bytes(match[2], index)
            total += len(data)
            if disabled_next:
                out.disabled += 1
            else:
                out.actions.append(JmpAction("offset", index, int(match[1], 16), data, note=last_comment))
            disabled_next = False
        elif line.upper().startswith("APPEND:"):
            if pending:
                raise ReferencePatchError(f"line {index}: unpaired search pattern from line {pending[0]}")
            data = _bytes(line.split(":", 1)[1], index)
            total += len(data)
            if disabled_next:
                out.disabled += 1
            else:
                out.actions.append(JmpAction("append", index, data=data, note=last_comment))
            disabled_next = False
        elif _HEX.fullmatch(line):
            data = _bytes(line, index)
            if pending is None:
                pending = (index, data, disabled_next, last_comment)
                disabled_next = False
            else:
                pline, old, was_disabled, note = pending
                total += len(old) + len(data)
                if len(old) != len(data):
                    raise ReferencePatchError(f"line {index}: search/replacement lengths differ (line {pline})")
                if was_disabled:
                    out.disabled += 1
                else:
                    out.actions.append(JmpAction("search", pline, data=data, old=old, note=note))
                pending = None
        else:
            raise ReferencePatchError(f"line {index}: unsupported JMP directive: {line[:60]}")
        if total > MAX_PATCH_BYTES:
            raise ReferencePatchError("JMP patch data exceeds the 256 MiB safety cap")
    if pending:
        raise ReferencePatchError(f"line {pending[0]}: search pattern is missing its replacement")
    if not out.actions:
        raise ReferencePatchError("JMP has no enabled patch records")
    return out


def parse_ini(source: str | bytes | None) -> list[dict]:
    """Parse sectionless xbox HD INI without accepting executable expressions."""
    if source is None:
        return []
    if isinstance(source, bytes):
        text = source.decode("utf-8-sig", "replace")
    elif "\n" not in source and "\r" not in source and len(source) < 4096 and Path(source).is_file():
        text = Path(source).read_text(encoding="utf-8-sig")
    else:
        text = source
    entries = []
    comments = []
    for i, original in enumerate(text.splitlines(), 1):
        line = original.strip()
        if not line:
            continue
        if line.startswith((";", "#")):
            comments.append(line[1:].strip())
            if len(comments) > 30:
                comments = comments[-30:]
            continue
        if line.startswith("[") and line.endswith("]"):
            comments.clear()
            continue
        m = re.fullmatch(r"([a-zA-Z_][a-zA-Z_0-9]*)\s*=\s*(.*?)\s*", line)
        if m is None:
            raise ReferencePatchError(f"INI line {i}: unexpected syntax")
        val = m[2].split(";", 1)[0].strip()
        if val.lower() in ("true", "false"):
            value = val.lower() == "true"
        else:
            try:
                value = int(val, 0)
            except ValueError:
                try:
                    value = float(val)
                except ValueError:
                    value = val.strip('"\'')
        entries.append({"key": m[1], "value": value, "description": " ".join(comments[-8:])[:1200], "line": i})
        comments.clear()
    return entries


def _tag_record(xbe: Xbe, after: Xbe, offset: int, count: int, new: bytes) -> str:
    if new[:1] in (b"\xE8", b"\xE9") or (len(new) == 6 and new[0] == 0x68 and new[5] == 0xC3):
        section = next((s for s in xbe.sections if s.raw_addr <= offset and offset + count <= s.raw_addr + s.raw_size), None)
        if section and section.executable:
            return "code_detour"
    orig_table_start = xbe.sections_addr - xbe.base
    orig_table_end = orig_table_start + xbe.num_sections * 56
    new_table_start = after.sections_addr - after.base
    new_table_end = new_table_start + after.num_sections * 56
    if offset < xbe.size_of_headers:
        if (offset < new_table_end and offset + count > new_table_start) or (
            offset < orig_table_end and offset + count > orig_table_start
        ):
            return "section_table"
        if offset < 0x178:
            return "header"
        if 0 <= xbe.cert_addr - xbe.base <= offset < xbe.cert_addr - xbe.base + 0x200:
            return "certificate"
        return "header_data"
    sec = next((s for s in xbe.sections if s.raw_addr <= offset and offset + count <= s.raw_addr + s.raw_size), None)
    if sec is None:
        return "unmapped_or_padding"
    return "executable" if sec.executable else "data"


def _detour(xbe: Xbe, after: Xbe, offset: int, new: bytes) -> Optional[dict]:
    if len(new) == 6 and new[0] == 0x68 and new[5] == 0xC3:
        dest = struct.unpack_from("<I", new, 1)[0]
        opcode = "push imm32; ret"
    elif len(new) >= 5 and new[0] in (0xE8, 0xE9):
        site_va = xbe.off_to_va(offset)
        if site_va is None:
            return None
        dest = (site_va + 5 + struct.unpack_from("<i", new, 1)[0]) & 0xFFFFFFFF
        opcode = "call rel32" if new[0] == 0xE8 else "jmp rel32"
    else:
        return None
    s = after.section_of_va(dest)
    return {"file_offset": offset, "source_va": xbe.off_to_va(offset), "target_va": dest,
            "opcode": opcode, "target_section": s.name if s else None,
            "mapped_target": after.va_to_off(dest) is not None,
            "executable_target": bool(s and s.executable)}


def _config_warnings(cfg: dict, source_hints: bool) -> list[str]:
    warnings = []
    if cfg.get("Enable720pSupport") or cfg.get("Enable1080iSupport"):
        if source_hints:
            warnings.append("The Halo 2 HD upstream implementation requires a 128 MB RAM upgrade for 720p/1080i; the setting does not override the hardware checks. On 64 MB consoles it supports 480p wide only.")
    if cfg.get("OverclockGPU"):
        warnings.append("GPU overclocking is enabled. This may cause permanent hardware damage; external cooling/temperature validation is required.")
    if cfg.get("SetHddSpeed") and isinstance(cfg.get("HddSpeed"), (int, float)) and cfg["HddSpeed"] > 3:
        warnings.append("UDMA >3 is selected: the supplied configuration documents an 80-wire IDE cable requirement.")
    if cfg.get("Enable1080iSupport"):
        warnings.append("1080i may use a 1920x1080 internal render target, not 1920x540; check the actual render targets and memory cost.")
    if "DisableAnamorphicScaling" in cfg:
        warnings.append("Anamorphic scaling is an independent rendering concern: do not infer native widescreen projection solely from this switch.")
    if "OverclockGPU" in cfg and "GPUClockStep" in cfg:
        warnings.append("GPU clock estimate (MHz) = step * 16.6667 / 2; the estimate is not a stability guarantee.")
    return warnings


def _format_delta(before, after):
    return {"before": before, "after": after}


def _changed_spans(a: bytes, b: bytes) -> int:
    return sum(x != y for x, y in zip(a, b))


def study_reference(xbe: Xbe, patch: JmpPatch, ini: str | bytes | None = None,
                    patch_sha256: str | None = None, ini_sha256: str | None = None) -> dict:
    """Reconstruct and analyse a JMP transformation WITHOUT writing binary files."""
    source = bytes(xbe.data)
    reconstructed = bytearray(source)
    warnings = list(patch.warnings)
    spans = []
    rows = []
    append_start = len(reconstructed)
    append_data = bytearray()
    # Offset edits are against the ORIGINAL image, not a progressively modified one.
    for a in patch.actions:
        if a.kind == "append":
            append_data.extend(a.data)
        elif a.kind == "offset":
            if a.offset is None or a.offset < 0 or a.offset + len(a.data) > len(source):
                raise ReferencePatchError(f"line {a.line}: file-offset write exceeds original file bounds")
            spans.append((a.offset, a.offset + len(a.data), a.line, a))
    spans.sort()
    for last, curr in zip(spans, spans[1:]):
        if last[1] > curr[0]:
            raise ReferencePatchError(f"JMP writes overlap at lines {last[2]} and {curr[2]}; refusing ambiguous reconstruction")
    for start, end, line, a in spans:
        reconstructed[start:end] = a.data
    if len(append_data) > MAX_PATCH_BYTES or len(reconstructed) + len(append_data) > MAX_PATCH_BYTES:
        raise ReferencePatchError("Reconstructed XBE is larger than the safety cap")
    reconstructed.extend(append_data)

    for a in patch.actions:
        if a.kind != "search":
            continue
        if a.old == a.data:
            warnings.append(f"JMP line {a.line}: search/replacement bytes are identical; treated as a no-op sentinel")
            continue
        positions = []
        start = 0
        while len(positions) <= MAX_SEARCH_MATCHES:
            p = source.find(a.old, start)
            if p < 0:
                break
            positions.append(p)
            start = p + 1
        if len(positions) != 1:
            raise ReferencePatchError(f"line {a.line}: search pattern matches {len(positions)} sites (requires exactly one) in original XBE")
        pos = positions[0]
        if any(lo < pos + len(a.data) and pos < hi for lo, hi, _, _ in spans):
            raise ReferencePatchError(f"line {a.line}: search/replace conflicts with an offset patch")
        reconstructed[pos:pos + len(a.data)] = a.data
        spans.append((pos, pos + len(a.data), a.line, a))
    spans.sort()
    try:
        after = Xbe(reconstructed)
    except XbeError as exc:
        raise ReferencePatchError(f"reconstructed XBE header failed validation: {exc}") from exc

    section_changes = []
    for i in range(max(len(xbe.sections), len(after.sections))):
        old = xbe.sections[i] if i < len(xbe.sections) else None
        new = after.sections[i] if i < len(after.sections) else None
        props = lambda s: ({"name": s.name, "va": s.vaddr, "vsize": s.vsize,
                            "raw": s.raw_addr, "rawsize": s.raw_size, "flags": s.flags} if s else None)
        if props(old) != props(new):
            section_changes.append({"index": i, **_format_delta(props(old), props(new)),
                                    "change": "added" if old is None else "removed" if new is None else "modified"})

    for start, end, line, a in spans:
        original = source[start:end]
        new = bytes(reconstructed[start:end])
        kind = _tag_record(xbe, after, start, end-start, new)
        rows.append({"line": line, "offset": start, "va": xbe.off_to_va(start), "kind": kind,
                     "length": end-start, "changed_bytes": _changed_spans(original, new),
                     "old_preview": original[:24].hex(), "new_preview": new[:24].hex(), "note": a.note})
    if append_data:
        rows.append({"line": next(a.line for a in patch.actions if a.kind == "append"), "offset": append_start,
                     "va": after.off_to_va(append_start), "kind": "appended_payload", "length": len(append_data),
                     "changed_bytes": len(append_data), "old_preview": "", "new_preview": append_data[:24].hex(), "note": "Reconstructed in memory"})

    hooks = []
    for row in rows:
        if row["kind"] != "code_detour":
            continue
        new = bytes(reconstructed[row["offset"]:row["offset"]+row["length"]])
        hook = _detour(xbe, after, row["offset"], new)
        if hook:
            hooks.append(hook)
            if not hook["executable_target"]:
                warnings.append(f"Detour at 0x{row['offset']:X} does not resolve to a mapped executable section")

    max_new = max((s.vaddr + s.vsize - after.base) for s in after.sections)
    max_old = max((s.vaddr + s.vsize - xbe.base) for s in xbe.sections)
    if after.size_of_image < max_new:
        warnings.append(f"Reconstructed SizeOfImage is {max_new-after.size_of_image} bytes below the last section end (source deficit {max(0,max_old-xbe.size_of_image)} bytes); verify XBE loader semantics, do not assume invalidity")
    for s in after.sections:
        if s.raw_addr + s.raw_size > len(reconstructed):
            warnings.append(f"Section {s.name!r} extends beyond the reconstructed file")
    for s1, s2 in zip(sorted(after.sections, key=lambda s: s.raw_addr), sorted(after.sections, key=lambda s: s.raw_addr)[1:]):
        if s1.raw_addr + s1.raw_size > s2.raw_addr:
            warnings.append(f"Sections {s1.name!r} and {s2.name!r} overlap in file storage (possibly intentional, requires review)")

    config = parse_ini(ini)
    cfg = {item["key"]: item["value"] for item in config}
    # A key need not appear as a string in the injected payload: some parsers
    # store the CRC32 of the key in 12-byte {hash,type,default} records. Probe
    # four common CRC conventions and accept matches ONLY when the following
    # type word is a supported enum. Never treat a bare CRC hit as proof.
    raw_append = bytes(append_data)
    config_links = []
    types = {0: "int", 1: "float32", 2: "string_ptr", 3: "bool"}
    crc_algorithms = {
        "crc32-standard": lambda b: zlib.crc32(b) & 0xffffffff,
        "crc32-initial-ffffffff-final-0": lambda b: zlib.crc32(b, 0xffffffff) & 0xffffffff,
        "crc32-initial-ffffffff-final-ffffffff": lambda b: (zlib.crc32(b, 0xffffffff) ^ 0xffffffff) & 0xffffffff,
        "crc32-standard-inverted": lambda b: (zlib.crc32(b) ^ 0xffffffff) & 0xffffffff,
    }

    def probe_crc(key, algo):
        digest = algo(key.encode("ascii", "replace"))
        match = struct.pack("<I", digest)
        start = 0
        hits = []
        while True:
            idx = raw_append.find(match, start)
            if idx < 0:
                break
            if idx + 12 <= len(raw_append) and idx % 4 == 0:
                opt_type, raw_default = struct.unpack_from("<II", raw_append, idx+4)
                if opt_type in types:
                    hits.append((idx, opt_type, raw_default, digest))
            start = idx + 1
        return hits

    scores = {name: sum(bool(probe_crc(entry["key"], algo)) for entry in config)
              for name, algo in crc_algorithms.items()}
    best_name = max(scores, key=scores.get) if scores else None
    best_algo = crc_algorithms[best_name] if best_name and scores[best_name] >= 2 else None
    for item in config:
        key = item["key"]
        needles = [(key.encode("ascii", "replace") + b"\x00", "ascii"),
                   (key.encode("utf-16le") + b"\x00\x00", "utf-16le")]
        hits = []
        for needle, encoding in needles:
            start = 0
            while True:
                p = raw_append.find(needle, start)
                if p < 0:
                    break
                hits.append({"file_offset": append_start + p, "va": after.off_to_va(append_start + p), "encoding": encoding})
                start = p + 1
        hashes = probe_crc(key, best_algo) if best_algo else []
        # Only accept ONE well-typed CRC candidate. Multiple candidates can
        # indicate incidental constants rather than a configuration table.
        crc_record = None
        if len(hashes) == 1:
            idx, typ, raw_default, hash_value = hashes[0]
            default = struct.unpack("<f", struct.pack("<I", raw_default))[0] if typ == 1 else (
                bool(raw_default) if typ == 3 else raw_default)
            crc_record = {"hash": f"0x{hash_value:08X}", "type": types[typ],
                          "raw_default": f"0x{raw_default:08X}", "binary_default": default,
                          "file_offset": append_start + idx, "va": after.off_to_va(append_start+idx),
                          "default_differs_from_ini": default != item["value"],
                          "suspicious_float_encoding": bool(typ == 1 and raw_default not in (0,) and abs(default) < 1e-35)}
            if crc_record["suspicious_float_encoding"]:
                warnings.append(f"INI key {key}: float-typed default is raw 0x{raw_default:08X} ({default:.3g} as IEEE754), not a plausible FOV; the supplied INI may be necessary to override this value")
        group = "hardware" if re.search(r"gpu|fan|hdd|clock", key, re.I) else (
                "video_mode" if re.search(r"720|1080|resolution|video|display", key, re.I) else (
                "camera" if re.search(r"fov|fieldofview", key, re.I) else (
                "aspect_and_screen" if re.search(r"anamorphic|split|widescreen", key, re.I) else (
                "rendering" if re.search(r"fog|hud|debug", key, re.I) else "misc"))))
        config_links.append({**item, "semantic_group": group, "embedded_key_locations": hits,
                             "crc_table_entry": crc_record})
    embedded_config = sum(bool(row["embedded_key_locations"] or row["crc_table_entry"]) for row in config_links)
    if config and embedded_config == 0:
        warnings.append("No INI key strings or typed CRC32 records found in the append payload; configuration linkage remains speculative")

    # File path can be embedded even when option names are hashed.
    config_paths = []
    for m in re.finditer(rb"[A-Za-z]:\\[^\x00\r\n]{2,160}\.ini\x00", raw_append, flags=re.I):
        config_paths.append({"path": m.group()[:-1].decode("ascii", "replace"),
                             "file_offset": append_start + m.start(),
                             "va": after.off_to_va(append_start + m.start())})
    config_table = {"hash_algorithm": best_name if best_algo else None,
                    "hash_matches": scores.get(best_name, 0) if best_algo else 0,
                    "entry_bytes": 12 if best_algo else None,
                    "type_enum": {str(k): v for k, v in types.items()} if best_algo else None,
                    "embedded_ini_paths": config_paths}
    new_sections = [r["after"] for r in section_changes if r["change"] == "added"]
    if append_data and not any(sec["raw"] <= append_start and sec["raw"] + sec["rawsize"] >= len(reconstructed) for sec in new_sections):
        warnings.append("Appended payload is not wholly covered by a newly declared section; executable-space safety unknown")
    if new_sections:
        for sec in new_sections:
            if sec["flags"] & 1 and sec["flags"] & 4:
                warnings.append(f"New section {sec['name']} is both executable and writable; do not classify as a safe code cave for unrelated games")

    warnings += _config_warnings(cfg, "halo 2" in patch.metadata.get("game-title", "").lower())
    if xbe.init_flags & 4 and not after.init_flags & 4:
        warnings.append("XBE init bit 0x4 (XINIT_LIMIT_DEVKIT_MEMORY) is cleared; this does not physically add RAM to a 64 MB console")
    count_by_kind = dict(Counter(row["kind"] for row in rows))
    result = {
        "format": "xbetune-reference-study-v1", "analysis_level": "static_reconstruction_only",
        "verified_in_game": False, "patch_applied_to_disk": False,
        "source": {"sha256": sha256(source).hexdigest(), "bytes": len(source),
                   "title_id": xbe.cert.title_id if xbe.cert else None,
                   "title": xbe.cert.title_name if xbe.cert else None,
                   "version": xbe.cert.version if xbe.cert else None,
                   "first30": source[:30].hex(), "libraries": [l.label for l in xbe.libs]},
        "jmp": {"metadata": patch.metadata, "sha256": patch_sha256,
                "enabled_records": len(patch.actions), "disabled_records": patch.disabled,
                "offset_records": sum(a.kind == "offset" for a in patch.actions),
                "search_pairs": sum(a.kind == "search" for a in patch.actions),
                "append_records": sum(a.kind == "append" for a in patch.actions)},
        "ini": {"sha256": ini_sha256, "options": config_links, "linked_embedded_keys": embedded_config,
                "table": config_table},
        "reconstruction": {"sha256": sha256(reconstructed).hexdigest(), "bytes": len(reconstructed),
                           "appended_bytes": len(append_data), "changed_offset_bytes": sum(r["changed_bytes"] for r in rows if r["kind"] != "appended_payload"),
                           "source_image_size": xbe.size_of_image, "new_image_size": after.size_of_image,
                           "source_sections": len(xbe.sections), "new_sections": len(after.sections),
                           "size_of_headers": _format_delta(xbe.size_of_headers, after.size_of_headers),
                           "init_flags": _format_delta(xbe.init_flags, after.init_flags),
                           "entry_point": _format_delta(xbe.entry_point, after.entry_point),
                           "original_first30_same": source[:30] == bytes(reconstructed[:30])},
        "section_changes": section_changes,
        "header_flag_changes": {"set_bits": f"0x{(after.init_flags & ~xbe.init_flags):08X}",
                                "cleared_bits": f"0x{(xbe.init_flags & ~after.init_flags):08X}",
                                "xinit_limit_devkit_memory_cleared": bool(xbe.init_flags & 4 and not after.init_flags & 4)},
        "payload_profile": {"trailing_zero_bytes": len(append_data) - len(append_data.rstrip(b"\x00")),
                            "nonzero_bytes": sum(x != 0 for x in append_data),
                            "note": "Do not allocate from trailing zeros without analysing code/data xrefs"},
        "record_counts_by_kind": count_by_kind,
        "records": rows, "detours": hooks,
        "warnings": list(dict.fromkeys(warnings)),
        "hypotheses": [
            "Observe the branch from the original code detour into the appended section; this proves control-flow linkage, not that a particular feature activates.",
            "Probe the external INI reads at runtime: key strings establish possible settings, not necessarily the effective rendering state.",
            "Before adapting this patch to another engine, identify CreateDevice, render-target ownership, video-mode gating, texture and geometry caches, and runtime memory-allocation contracts.",
            "Measure actual RAM use and tile/depth allocations on 64 MB hardware; an XBE image-size increase is not a complete framebuffer budget.",
            "Preserve independent FOV, anamorphic aspect, split-screen layout, Bink playback and fog coordinate paths in any HD experiment.",
        ],
    }
    result["evidence_graph"] = make_evidence_graph(result)
    return result


def make_evidence_graph(report: dict) -> dict:
    """Build a portable, evidence-labelled graph from a *reconstructed* patch.

    The graph distinguishes direct byte/structure observations from tentative
    semantic interpretations. It is not a program call graph.
    """
    nodes, edges = {}, []
    def node(identity, label, kind, **details):
        nodes[identity] = {"id": identity, "label": label, "kind": kind, **details}
    def edge(src, dst, relation, evidence="static", **details):
        edges.append({"from": src, "to": dst, "relation": relation, "evidence": evidence, **details})
    title = report.get("source", {}).get("title") or "XBE"
    node("original", title + " (original XBE)", "xbe", sha256=report["source"]["sha256"])
    node("derived", "In-memory reconstruction", "candidate", verified_in_game=False)
    edge("original", "derived", "transformed_by_JMP", "simulated_only")
    sections = {}
    for change in report["section_changes"]:
        section = change.get("after")
        if section and change["change"] == "added":
            identity = "section:" + section["name"] + ":" + str(change["index"])
            node(identity, section["name"] + " at 0x%X" % section["va"], "added_section",
                 executable=bool(section["flags"] & 4), writable=bool(section["flags"] & 1))
            edge("derived", identity, "contains", "section_table_observed")
            sections[section["name"]] = identity
    for i, hook in enumerate(report["detours"]):
        identity = "detour:%d" % i
        node(identity, hook["opcode"] + " @ 0x%X" % (hook["source_va"] or hook["file_offset"]), "detour",
             source_va=hook["source_va"], target_va=hook["target_va"])
        edge("original", identity, "code_edit", "byte_observed")
        target = sections.get(hook["target_section"])
        if not target and hook["target_section"]:
            target = "existing_section:" + hook["target_section"]
            if target not in nodes:
                node(target, hook["target_section"] + " (existing section)", "existing_section")
        if target:
            edge(identity, target, "control_transfer", "instruction_decoded", target_va=hook["target_va"])
    for i, path in enumerate(report["ini"]["table"]["embedded_ini_paths"]):
        identity = "path:%d" % i
        node(identity, path["path"], "external_configuration_path", va=path["va"])
        edge("derived", identity, "contains_path_literal", "bytes_observed")
    for item in report["ini"]["options"]:
        name = item["key"]
        identity = "option:" + name
        node(identity, name, "ini_option", group=item["semantic_group"], effective_runtime_value="unverified")
        edge("derived", identity, "candidate_external_setting", "supplied_ini_only")
        rec = item["crc_table_entry"]
        if rec:
            edge("derived", identity, "contains_typed_crc_record", "hash_and_type_matched",
                 va=rec["va"], crc32=rec["hash"], binary_default=rec["binary_default"])
        for path_i in range(len(report["ini"]["table"]["embedded_ini_paths"])):
            edge("path:%d" % path_i, identity, "possible_configuration_input", "inferred_from_path_and_ini")
    for i, annotation in enumerate(report.get("source_annotations", [])):
        if not isinstance(annotation, dict):
            continue
        identity = "upstream_source:%d" % i
        node(identity, annotation.get("topic", "external source note"), "external_source_note",
             statement=annotation.get("statement", ""), source_url=annotation.get("source_url", ""))
        edge("original", identity, "may_relate_to", "upstream_source_only_unverified_on_this_binary")
    return {"schema": 1, "nodes": list(nodes.values()), "edges": edges,
            "note": "Structural evidence graph: a path or hash is not proof that a setting was used at runtime. External source claims are distinct from binary evidence."}


def evidence_dot(report: dict) -> str:
    """Graphviz DOT export: portable, dependency-free, escaped identifiers."""
    import json
    graph = report.get("evidence_graph") or make_evidence_graph(report)
    lines = ['digraph XBETuneReference {', '  rankdir=LR;', '  node [shape=box, style=rounded];']
    for n in graph["nodes"]:
        lines.append('  %s [label=%s];' % (json.dumps(n["id"]), json.dumps(n["label"])))
    for e in graph["edges"]:
        lines.append('  %s -> %s [label=%s];' % (
            json.dumps(e["from"]), json.dumps(e["to"]), json.dumps(e["relation"])))
    lines.append('}')
    return '\n'.join(lines) + '\n'


def validate_study_report(report: dict) -> None:
    """Never let an arbitrary JSON file masquerade as a first-party analysis."""
    if not isinstance(report, dict) or report.get("format") != "xbetune-reference-study-v1":
        raise ReferencePatchError("Not a supported XBETune reference-study report")
    src, jmp, rec = (report.get(k) for k in ("source", "jmp", "reconstruction"))
    if not all(isinstance(x, dict) for x in (src, jmp, rec)):
        raise ReferencePatchError("Study is missing source, patch or reconstruction metadata")
    for label, value in (("source", src.get("sha256")), ("reconstruction", rec.get("sha256"))):
        if not isinstance(value, str) or not re.fullmatch("[a-f0-9]{64}", value):
            raise ReferencePatchError("Invalid " + label + " SHA256")
    if not isinstance(report.get("ini"), dict) or not isinstance(report.get("detours"), list):
        raise ReferencePatchError("Study is missing INI or detour evidence")
    if report.get("verified_in_game") is not False or report.get("analysis_level") != "static_reconstruction_only":
        raise ReferencePatchError("Only unverified static-reference studies can be imported")


def study_paths(xbe_path: str, jmp_path: str, ini_path: str | None = None) -> dict:
    jmp_raw = Path(jmp_path).read_bytes()
    ini_raw = Path(ini_path).read_bytes() if ini_path else None
    return study_reference(Xbe.load(xbe_path), parse_jmp(jmp_raw), ini_raw,
                           sha256(jmp_raw).hexdigest(), sha256(ini_raw).hexdigest() if ini_raw else None)


def learn_reference(kb, result: dict) -> bool:
    """Record structural evidence only. Duplicate study SHA+patch SHA is idempotent."""
    validate_study_report(result)
    src = result["source"]
    jmp = result["jmp"]
    sha = src["sha256"]
    # A different external INI is a different experiment, even for the same XBE + JMP.
    ini_digest = result["ini"].get("sha256") or sha256(
        __import__("json").dumps(result["ini"].get("options", []), sort_keys=True).encode()).hexdigest()
    annotation_digest = sha256(__import__("json").dumps(
        result.get("source_annotations", []), sort_keys=True).encode()).hexdigest()
    token = sha256((sha + (jmp.get("sha256") or result["reconstruction"]["sha256"]) + ini_digest + annotation_digest).encode()).hexdigest()
    import json
    for (value,) in kb.conn.execute("SELECT value FROM events WHERE sha=? AND type='reference_patch_study'", (sha,)):
        if json.loads(value).get("study_token") == token:
            return False
    kb.register_xbe({"sha256": sha, "first30": src["first30"], "size": src["bytes"],
                     "title_name": src["title"], "title_id": src["title_id"],
                     "libs": src["libraries"]})
    kb.add_event("reference_patch_study", sha=sha, category="reference_patch",
                 study_token=token, jmp_sha256=jmp["sha256"], ini_sha256=result["ini"]["sha256"],
                 title_id=src["title_id"], title=src["title"], library_builds=src["libraries"],
                 section_names=[s["after"]["name"] for s in result["section_changes"] if s["after"]],
                 detours=[{"source_va": h["source_va"], "target_va": h["target_va"],
                           "opcode": h["opcode"], "target_section": h["target_section"]} for h in result["detours"]],
                 config_keys=[x["key"] for x in result["ini"]["options"]],
                 summary={"offset_records": jmp["offset_records"], "append_records": jmp["append_records"],
                          "payload_size": result["reconstruction"]["appended_bytes"],
                          "new_sections": result["reconstruction"]["new_sections"]},
                 evidence="structural; offline reconstruction only", runtime_verified=False,
                 hash_algorithm=result["ini"]["table"]["hash_algorithm"],
                 config_record_layout=result["ini"]["table"]["entry_bytes"],
                 config_evidence=[{"key": item["key"], "group": item["semantic_group"],
                                   "crc": (item["crc_table_entry"] or {}).get("hash"),
                                   "binary_default": (item["crc_table_entry"] or {}).get("binary_default"),
                                   "value_in_ini": item["value"],
                                   "va": (item["crc_table_entry"] or {}).get("va")}
                                  for item in result["ini"]["options"]],
                 warnings=result["warnings"],
                 source_annotations=[{
                     "topic": ann.get("topic", "unknown"),
                     "statement": ann.get("statement", ""),
                     "source_url": ann.get("source_url", ""),
                     "confidence": "external_source_only_not_binary_verified",
                 } for ann in result.get("source_annotations", []) if isinstance(ann, dict)][:100],
                 changed_sites=[{"offset": r["offset"], "va": r["va"], "kind": r["kind"],
                                 "old_preview": r["old_preview"], "new_preview": r["new_preview"]}
                                for r in result["records"]],
                 source="imported_jmp")
    kb.save()
    return True


def related_cases(kb, xbe: Xbe, limit: int = 10) -> list[dict]:
    """Find structural precedents. Same library != equivalent functions."""
    title = xbe.cert.title_id if xbe.cert else None
    libs = set(l.label for l in xbe.libs)
    matches = []
    for (val,) in kb.conn.execute("SELECT value FROM events WHERE type='reference_patch_study' ORDER BY id DESC LIMIT 2000"):
        import json
        e = json.loads(val)
        shared = sorted(libs.intersection(e.get("library_builds") or []))
        same_title = title is not None and title == e.get("title_id")
        if same_title or shared:
            matches.append({"title": e.get("title"), "sha256": e.get("sha"),
                            "match": "same title ID" if same_title else "shared library versions",
                            "libraries": shared, "evidence": "unverified static reference", "event_id": e["id"]})
            if len(matches) >= limit:
                break
    return matches
