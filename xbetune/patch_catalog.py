"""Read-only, provenance-aware index of community JMP patches.

This is a catalogue of CLAIMS and PATCH STRUCTURES, not verified render modes.
It never applies modifications, auto-learns 'confirmed' facts, or executes input.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
from html import unescape
from pathlib import Path
import json
import re
from urllib.parse import quote
from urllib.request import Request, urlopen
import zipfile

SCHEMA = "xbetune-patch-definitions-v1"
UPSTREAM = "JayYardley/Xbox-Magic-Patches-by-Jay"
SOURCE_URL = "https://github.com/" + UPSTREAM
ARCHIVE_URL = "https://codeload.github.com/" + UPSTREAM + "/zip/refs/heads/main"
MAX_JMP_BYTES = 2_000_000
MAX_ARCHIVE_BYTES = 64_000_000
MAX_FILES = 5000
MAX_UNCOMPRESSED = 100_000_000
PATCH_KINDS = ("offset", "search_replace", "append")
_KV = re.compile(r"^([a-z][a-z0-9_-]*)=(.*)$", re.I)
_OFF = re.compile(r"^(?:0x)?([0-9a-f]{1,8}):([0-9a-f]+)$", re.I)
_HEX = re.compile(r"^[0-9a-f]+$", re.I)
_TAG = re.compile(r"\{([^{}]+)\}")
_CRC = re.compile(r"\{([0-9a-f]{8})\}", re.I)
_ID = re.compile(r"\b([0-9a-f]{8})\s*\(", re.I)
_STRIP_TAGS = re.compile(r"<[^>]*>")


def clean_note(s: str, limit: int = 600) -> str:
    return unescape(_STRIP_TAGS.sub(" ", s.replace("<br>", " ").replace("<br/>", " "))).strip()[:limit]


def _properties(note: str, data: bytes) -> set[str]:
    """Produce weak static clues only; none proves actual rendering resolution."""
    s = note.lower()
    marks: set[str] = set()
    if any(w in s for w in ("viewport", "window view", "screen bounds", "window size", "window views")):
        marks.add("viewport_or_display_table")
    if any(w in s for w in ("backbuffer", "back buffer", "create device", "createdevice", "render target", "rendertarget", "rasterizer")):
        marks.add("render_setup_note")
    if any(w in s for w in ("fov", "field of view", "projection")):
        marks.add("projection_note")
    if any(w in s for w in ("cache", "allocate", "allocation", "128mb", "memory", "ram")):
        marks.add("memory_note")
    if any(w in s for w in ("widescreen", "16:9", "16x9", "anamorphic")):
        marks.add("aspect_note")
    if b"\x00\x05" in data and b"\xd0\x02" in data:
        marks.add("1280_and_720_values")
    if b"\x80\x07" in data and b"\x38\x04" in data:
        marks.add("1920_and_1080_values")
    if b"\x39\x8e\xe3\x3f" in data or b"\x39\x8e\xe3" in data:
        marks.add("aspect_16_9_bits")
    if b"\xab\xaa\xaa\x3f" in data:
        marks.add("aspect_4_3_bits")
    if data[:1] in (b"\xe8", b"\xe9") and len(data) >= 5:
        marks.add("possible_relative_branch")
    if len(data) >= 6 and data[0] == 0x68 and data[5] == 0xc3:
        marks.add("possible_absolute_detour")
    return marks


def _claimed_mode(path: str) -> str:
    name = Path(path).name
    m = _TAG.search(name)
    return m.group(1).strip() if m else "Uncategorised"


def parse_definition(path: str, payload: bytes | str, origin: str = SOURCE_URL) -> dict:
    """Index a JMP without keeping patch payloads. Tolerant of unusual records.

    Disabled comments apply to the *next entire record*, including both lines
    of a search/replacement pair; disabled data does not contribute to clues.
    """
    if isinstance(payload, bytes):
        if len(payload) > MAX_JMP_BYTES:
            raise ValueError("JMP exceeds catalogue source size cap")
        raw, text = payload, payload.decode("utf-8-sig", "replace")
    else:
        text = payload
        raw = text.encode("utf-8")
        if len(raw) > MAX_JMP_BYTES:
            raise ValueError("JMP exceeds catalogue source size cap")
    metadata: dict[str, str] = {}
    counts = Counter()
    hints = Counter()
    issues: list[str] = []
    active = disabled = 0
    pending: tuple[bytes, bool, str] | None = None
    disabled_next = False
    last_note = ""
    total_bytes = 0
    for line_no, original in enumerate(text.splitlines(), 1):
        line = original.strip()
        if not line:
            continue
        if line.startswith(("#", ";")):
            last_note = line.lstrip("#;").strip()
            # A [-] marker in a comment disables the following record. The
            # marker does not disable all subsequent records.
            disabled_next = "[-]" in last_note
            continue
        kv = _KV.fullmatch(line)
        if kv and kv.group(1).lower() in {"system", "game-title", "region", "version", "author", "notes"}:
            metadata[kv.group(1).lower()] = kv.group(2).strip()[:3000]
            continue
        m = _OFF.fullmatch(line)
        kind = None
        data = b""
        if m:
            kind = "offset"
            rawhex = m.group(2)
        elif line.upper().startswith("APPEND:"):
            kind = "append"
            rawhex = line.split(":", 1)[1]
        elif _HEX.fullmatch(line):
            kind = "search_replace"
            rawhex = line
        else:
            issues.append(f"line {line_no}: unsupported record")
            pending = None
            disabled_next = False
            continue
        if len(rawhex) % 2 or not rawhex or len(rawhex) > MAX_JMP_BYTES * 2:
            issues.append(f"line {line_no}: invalid hex length")
            pending = None
            disabled_next = False
            continue
        data = bytes.fromhex(rawhex)
        if kind == "search_replace":
            if pending is None:
                pending = (data, disabled_next, last_note)
                disabled_next = False
                continue
            before, is_disabled, note = pending
            pending = None
            if len(before) != len(data):
                issues.append(f"line {line_no}: unequal search/replace lengths")
                continue
            # Count both source and replacement bytes in diagnostics.
            total_bytes += len(before) + len(data)
        else:
            if pending is not None:
                issues.append(f"line {line_no}: unpaired search record")
                pending = None
            is_disabled = disabled_next
            note = last_note
            total_bytes += len(data)
            disabled_next = False
        if is_disabled:
            disabled += 1
            counts["disabled_" + kind] += 1
        else:
            active += 1
            counts[kind] += 1
            for mark in _properties(note, data):
                hints[mark] += 1
            if kind == "offset" and int(m.group(1), 16) < 0x1000:
                hints["low_offset_header_or_section"] += 1
        if len(issues) > 30:
            issues = issues[:30]
    if pending is not None:
        issues.append("unterminated search/replace record")
    if not active:
        issues.append("no active records")
    version = metadata.get("version", "")
    match_crc = _CRC.search(version)
    match_id = _ID.search(version)
    title_id = match_id.group(1).upper() if match_id else None
    crc = match_crc.group(1).upper() if match_crc else None
    declared = _claimed_mode(path)
    clue_set = set(hints)
    # Distinguish candidates from proof. These labels are *not* verified quality.
    if "upscale" in declared.lower() or "upscal" in metadata.get("notes", "").lower():
        assessment = "upscale_claim_or_warning"
    elif "720p" in declared.lower() and not ("1280_and_720_values" in clue_set or "render_setup_note" in clue_set):
        assessment = "720p_claim_without_structural_clue"
    elif "720p" in declared.lower() and "viewport_or_display_table" in clue_set and "render_setup_note" not in clue_set:
        assessment = "display_table_only_candidate"
    elif "720p" in declared.lower():
        assessment = "720p_candidate_unverified"
    elif "widescreen" in declared.lower() or "21x9" in declared.lower():
        assessment = "aspect_or_viewport_candidate"
    else:
        assessment = "other_patch_unverified"
    warnings = []
    if crc is None:
        warnings.append("No CRC32 identity in JMP version header")
    if counts["search_replace"]:
        warnings.append("Search/replace records need unique-match validation against an XBE")
    if counts["append"]:
        warnings.append("APPEND may depend on XBE header/section edits and executable mapping")
    if "720p" in declared.lower():
        warnings.append("720p filename and hex constants do not prove native 720p rendering")
    if assessment in ("display_table_only_candidate", "upscale_claim_or_warning"):
        warnings.append("Potential display-only/upscale behavior; inspect internal render target and screenshots")
    return {
        "path": path,
        "source_url": origin.rstrip("/") + "/blob/main/" + "/".join(quote(p, safe="") for p in path.split("/")),
        "sha256": sha256(raw).hexdigest(),
        "name": metadata.get("game-title") or Path(path).stem.split("{")[0].strip(),
        "category_claimed": declared,
        "author": metadata.get("author", ""),
        "region": metadata.get("region", ""),
        "version": version,
        "title_id": title_id,
        "crc32_expected": crc,
        "notes": clean_note(metadata.get("notes", ""), 800),
        "record_counts": {k: counts[k] for k in ("offset", "search_replace", "append", "disabled_offset", "disabled_search_replace", "disabled_append")},
        "active_records": active,
        "disabled_records": disabled,
        "total_record_payload_bytes": total_bytes,
        "structural_clues": dict(hints),
        "assessment": assessment,
        "verification": "untested_by_xbetune",
        "warnings": warnings,
        "parse_issues": issues[:30],
    }


def iter_sources(location: str | Path):
    """Enumerate a local directory or downloaded ZIP without extracting it."""
    location = Path(location)
    if location.is_dir():
        for f in sorted(location.rglob("*")):
            if f.is_file() and f.suffix.lower() == ".jmp":
                if f.stat().st_size <= MAX_JMP_BYTES:
                    yield f.relative_to(location).as_posix(), f.read_bytes()
    else:
        with zipfile.ZipFile(location) as z:
            records = [i for i in z.infolist() if i.filename.lower().endswith(".jmp") and not i.is_dir()]
            if len(z.infolist()) > MAX_FILES or sum(i.file_size for i in z.infolist()) > MAX_UNCOMPRESSED:
                raise ValueError("Archive too large for safe catalogue import")
            for i in records:
                if i.file_size > MAX_JMP_BYTES or i.flag_bits & 1:
                    continue
                bits = Path(i.filename).parts
                if any(v in (".", "..") for v in bits):
                    continue
                # GitHub ZIP files have a one-component repository-root prefix.
                # GitHub's codeload ZIP contains a synthetic repo-name root.
                # Ordinary user ZIPs may instead have author folders at root.
                is_github_root = bool(bits and (bits[0].endswith("-main") or re.search(r"-[0-9a-f]{40}$", bits[0])))
                name = "/".join(bits[1:]) if len(bits) > 1 and is_github_root else i.filename
                with z.open(i) as stream:
                    yield name, stream.read(MAX_JMP_BYTES + 1)


def build_catalog(location: str | Path, source_sha: str | None = None) -> dict:
    definitions = []
    errors = []
    seen = set()
    for name, raw in iter_sources(location):
        if name in seen:
            errors.append(f"Duplicate archive path: {name}")
            continue
        seen.add(name)
        try:
            definitions.append(parse_definition(name, raw))
        except (UnicodeError, ValueError) as exc:
            errors.append(f"{name}: {exc}")
    definitions.sort(key=lambda e: (e["name"].casefold(), e["path"].casefold()))
    return {
        "schema": SCHEMA,
        "source": SOURCE_URL,
        "source_commit": source_sha,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "count": len(definitions),
        "counts_by_claim": dict(Counter(d["category_claimed"] for d in definitions)),
        "definitions": definitions,
        "import_errors": errors,
        "important": "Static patch inventory only. Labels are author claims, not evidence of true HD rendering or a working patch.",
    }


def fetch_upstream_archive(destination: str | Path) -> Path:
    """Opt-in HTTPS fetch; caller chooses when to check for catalog updates."""
    destination = Path(destination)
    req = Request(ARCHIVE_URL, headers={"User-Agent": "XBETune-JMP-catalog/1"})
    with urlopen(req, timeout=45) as resp, destination.open("wb") as out:
        copied = 0
        while chunk := resp.read(1 << 20):
            copied += len(chunk)
            if copied > MAX_ARCHIVE_BYTES:
                raise ValueError("Upstream ZIP exceeds the 64 MB download limit")
            out.write(chunk)
    if not zipfile.is_zipfile(destination):
        raise ValueError("Upstream did not return a valid ZIP archive")
    return destination


def match_xbe(definitions: list[dict], title_id: int, crc32: int) -> list[dict]:
    """Exact title ID + XBE CRC required to call a patch an exact binary match."""
    title = f"{title_id:08X}"
    crc = f"{crc32:08X}"
    matches = []
    for d in definitions:
        if d.get("title_id") != title:
            continue
        e = dict(d)
        e["identity_match"] = "title_id_and_crc32" if d.get("crc32_expected") == crc else "title_id_only_unverified"
        e["safe_to_auto_apply"] = False
        matches.append(e)
    return sorted(matches, key=lambda x: x["identity_match"] != "title_id_and_crc32")


def main(argv=None):
    import argparse
    import tempfile
    parser = argparse.ArgumentParser(description="Read-only Xbox JMP patch catalogue builder")
    parser.add_argument("source", nargs="?", help="GitHub ZIP archive or local directory")
    parser.add_argument("-o", "--out", default="patch-definitions.json")
    parser.add_argument("--sync", action="store_true", help="Fetch the public Magic Patches repository now")
    args = parser.parse_args(argv)
    if args.sync:
        with tempfile.TemporaryDirectory() as tmp:
            archive = fetch_upstream_archive(Path(tmp) / "magic-patches.zip")
            result = build_catalog(archive)
    elif args.source:
        result = build_catalog(args.source)
    else:
        parser.error("provide a local JMP directory/ZIP or --sync")
    Path(args.out).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Indexed {result['count']} unverified JMP definitions, {len(result['import_errors'])} import errors -> {args.out}")


if __name__ == "__main__":
    main()
