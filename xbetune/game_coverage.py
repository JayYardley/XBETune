"""Whole-game XBE inventory and conservative executable-launch dependency hints.

An XBE's file name/path strings are potential references, NOT proof that its
code calls XLaunchNewImage. Runtime launch edges require guest execution traces.

Folder sources are read-only. ISO/XISO images are extracted into temporary
storage. CCI uses an *explicit* external converter and then the same ISO path;
there is no attempt to read a compressed CCI as an uncompressed ISO.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from hashlib import sha256
from pathlib import Path
import json
import os
import posixpath
import re
import shutil
import struct
import subprocess
import tempfile
from typing import Iterator

from .process_utils import quiet_process_kwargs
from .xbe import Xbe, XbeError

_ASCII = re.compile(rb'[\x20-\x7e]{1,180}\.xbe(?=\x00|[\x20\x22\x27])', re.I)
_UTF16 = re.compile(rb'(?:[\x20-\x7e]\x00){1,180}[xX]\x00[bB]\x00[eE]\x00(?=\x00\x00)', re.I)
_MAX_ENTRY_BYTES = 256 * 1024 * 1024
_MAX_FILES = 200_000


class GameSourceError(ValueError):
    pass


@dataclass
class LaunchReference:
    text: str
    encoding: str
    at_file_offset: int
    target: str | None = None
    state: str = 'missing_or_external'
    confidence: str = 'literal_reference_only'
    possible_callsite_va: str | None = None


@dataclass
class GameExecutable:
    path: str
    sha256: str
    bytes: int
    title_id: str | None
    title: str
    entry_point: str | None
    valid: bool
    boot_method: str
    references: list[LaunchReference] = field(default_factory=list)
    warning: str = ''


@dataclass
class GameCoverage:
    source: str
    source_kind: str
    executables: list[GameExecutable]
    missing_targets: list[str]
    summary: list[str]
    schema: str = 'xbetune-game-coverage-v1'

    def to_json(self) -> dict:
        return asdict(self)


def _safe_tree(root: Path) -> list[Path]:
    if not root.is_dir() or root.is_symlink():
        raise GameSourceError('Select a real extracted game folder')
    paths = []
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in (*dirs, *files):
            item = Path(directory) / name
            if item.is_symlink():
                raise GameSourceError(f'Game media contains a symlink: {item}')
        for name in files:
            item = Path(directory) / name
            if not item.is_file():
                raise GameSourceError(f'Game media contains a special file: {item}')
            paths.append(item)
            if len(paths) > _MAX_FILES:
                raise GameSourceError(f'Too many files for a safe inventory (max {_MAX_FILES})')
    return paths


def _run(argv: list[str], *, timeout: int = 3600) -> None:
    try:
        result = subprocess.run(argv, **quiet_process_kwargs(), shell=False, capture_output=True, text=True,
                                timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GameSourceError(f'Game-image conversion/extraction failed: {exc}') from exc
    if result.returncode:
        msg = (result.stderr or result.stdout or '')[-1200:]
        raise GameSourceError(f'Game-image conversion/extraction failed: {msg or result.returncode}')


def _require_tool(tool: str | None, expected: tuple[str, ...]) -> Path:
    if not tool:
        raise GameSourceError('Select the required image tool: ' + ', '.join(expected))
    found = shutil.which(str(tool)) or str(tool)
    path = Path(found).expanduser().resolve()
    if not path.is_file() or path.stem.lower() not in expected:
        raise GameSourceError('Unsupported image tool; choose ' + ', '.join(expected))
    return path


@contextmanager
def staged_game(source: str | Path, *, xdvdfs: str | None = None,
                cci_converter: str | None = None) -> Iterator[Path]:
    """Yield a read-only folder or temporary extracted media tree.

    xverter handles CCI (including split sets) with `convert input -o output`.
    xdvdfs handles ISO/XISO extraction with `unpack input folder`.
    No tool-supplied shell templates, automatic binary downloads or source writes.
    """
    original = Path(source).expanduser()
    if original.is_symlink():
        raise GameSourceError('Linked game sources are not supported')
    src = original.resolve(strict=True)
    if src.is_dir():
        _safe_tree(src)
        yield src
        return
    if not src.is_file():
        raise GameSourceError('Game source is not a file or a folder')
    ext = src.suffix.lower()
    if ext not in ('.iso', '.xiso', '.cci'):
        raise GameSourceError('Choose an extracted folder, ISO/XISO or CCI game image')
    extractor = _require_tool(xdvdfs, ('xdvdfs', 'xdvdfs-cli'))
    with tempfile.TemporaryDirectory(prefix='xbetune-game-inventory-') as workspace:
        temp = Path(workspace)
        disc = src
        if ext == '.cci':
            converter = _require_tool(cci_converter, ('xverter', 'xv-cci'))
            if converter.stem.lower() != 'xverter':
                raise GameSourceError('CCI conversion currently requires xverter (not xv-cci)')
            disc = temp / 'decompressed.iso'
            _run([str(converter), 'convert', str(src), '-o', str(disc)])
            if not disc.is_file() or disc.stat().st_size < 2048:
                raise GameSourceError('CCI converter did not produce a usable ISO')
        folder = temp / 'extracted'
        _run([str(extractor), 'unpack', str(disc), str(folder)])
        _safe_tree(folder)
        yield folder


def _references(data: bytes) -> list[LaunchReference]:
    found = set()
    refs = []
    for regex, encoding in ((_ASCII, 'ascii'), (_UTF16, 'utf16le')):
        for match in regex.finditer(data):
            raw = match.group()
            text = raw.decode('utf-16le' if encoding == 'utf16le' else 'ascii', 'replace').strip()
            # Cap captures and discard false positives from binary bytes.
            if not text or len(text) > 170 or any(ord(c) < 32 for c in text):
                continue
            # Avoid interpreting punctuation from adjacent code as a pathname.
            # Split a spurious prefix while preserving device and drive paths.
            start = max(text.rfind('"'), text.rfind("'"))
            if start >= 0:
                text = text[start + 1:]
            key = (text.casefold(), match.start())
            if key not in found:
                found.add(key)
                refs.append(LaunchReference(text=text, encoding=encoding, at_file_offset=match.start()))
            if len(refs) >= 128:
                return refs
    return refs


def _resolve_ref(entry: str, text: str, all_paths: dict[str, str]) -> tuple[str | None, str]:
    normalized = text.replace('\\', '/').strip().strip('"\'')
    # D: and the CD-ROM device refer to the game root, never the
    # launcher's containing subdirectory. Other explicit device/drive
    # paths are external leads, not matches by basename.
    disc_root = re.match(r'(?i)^(?:d:/|/Device/CdRom0[;/])', normalized)
    if disc_root:
        candidate = posixpath.normpath(normalized[disc_root.end():].replace(';','/')).casefold()
        if candidate in all_paths and not candidate.startswith('../'):
            return all_paths[candidate], 'present'
        return None, 'missing_or_external'
    if re.match(r'(?i)^(?:[a-z]:/|/Device/)', normalized):
        return None, 'missing_or_external'
    normalized = re.sub(r'^/Device/(CdRom0|Harddisk0/Partition\d+)/', '', normalized, flags=re.I)
    normalized = normalized.lstrip('/')
    if not normalized.lower().endswith('.xbe'):
        return None, 'unrecognized'
    source_dir = Path(entry).parent
    candidate = posixpath.normpath((source_dir / normalized).as_posix()).casefold()
    if candidate == '..' or candidate.startswith('../'):
        return None, 'missing_or_external'
    if candidate in all_paths:
        return all_paths[candidate], 'present'
    if normalized.casefold() in all_paths:
        return all_paths[normalized.casefold()], 'present'
    base = Path(normalized).name.casefold()
    matches = [actual for candidate, actual in all_paths.items()
               if Path(candidate).name.casefold() == base]
    if len(matches) == 1:
        return matches[0], 'present_by_filename'
    if len(matches) > 1:
        return None, 'ambiguous_multiple_matches'
    return None, 'missing_or_external'



def _correlate_code_xrefs(xbe: Xbe, refs: list[LaunchReference]) -> None:
    """Mark push/mov immediate pointers before a possible CALL instruction.

    This does NOT prove XLaunchNewImage was called: identifying its target
    requires a known symbol or verified dynamic guest trace.
    """
    executable = [s for s in xbe.sections if s.executable and s.raw_size]
    for ref in refs:
        va = xbe.off_to_va(ref.at_file_offset)
        if va is None:
            continue
        encoded = struct.pack('<I', va)
        for section in executable:
            buf = xbe.section_bytes(section)
            pos = 0
            while True:
                pos = buf.find(encoded,pos)
                if pos < 0:
                    break
                if pos >= 1 and buf[pos-1] in (0x68, *range(0xB8,0xC0)):
                    tail = buf[pos+4:pos+36]
                    if 0xE8 in tail or b'\xFF\x15' in tail or b'\xFF\xD0' in tail:
                        ref.confidence = 'possible_argument_near_call_not_verified'
                        ref.possible_callsite_va = f'0x{section.vaddr + pos - 1:08X}'
                        break
                pos += 4
            if ref.possible_callsite_va:
                break


def _correlate_indexed_paths(xbe: Xbe, refs: list[LaunchReference]) -> None:
    """Recognize mov reg,[index*4+table] with mapped path-pointer entries.

    The table can contain non-path string pointers as well. Require at
    least two distinct XBE pointers and a nearby push of the loaded
    register followed by a possible call. This remains static evidence;
    it does not establish the index bounds, call target or runtime edge.
    """
    by_va = {}
    for ref in refs:
        va = xbe.off_to_va(ref.at_file_offset)
        if va is not None:
            by_va[va] = ref
    if len(by_va) < 2:
        return
    # x86 MOV r32,r/m32 with mod=00, SIB, scale=4, no base (disp32).
    indexed = re.compile(rb'\x8b[\x04\x0c\x14\x1c\x24\x2c\x34\x3c][\x85\x8d\x95\x9d\xad\xb5\xbd].{4}', re.S)
    checked = 0
    for sec in xbe.sections:
        if not sec.executable or not sec.raw_size:
            continue
        buf = xbe.section_bytes(sec)
        for hit in indexed.finditer(buf):
            checked += 1
            if checked > 4096:
                return
            reg = (hit.group()[1] >> 3) & 7
            tail = buf[hit.end():hit.end()+64]
            push = bytes([0x50 + reg])
            if not any(tail[i:i+1] == push and (b'\xe8' in tail[i+1:i+17] or b'\xff\x15' in tail[i+1:i+17] or re.search(rb'\xff[\xd0-\xd7]', tail[i+1:i+17])) for i in range(len(tail))):
                continue
            base = struct.unpack_from('<I', hit.group(), 3)[0]
            table = xbe.section_of_va(base)
            if table is None:
                continue
            found = {}
            for i in range(32):
                slot = base + 4*i
                off = xbe.va_to_off(slot)
                if off is None or xbe.section_of_va(slot) is not table or xbe.va_to_off(slot+3) != off+3:
                    break
                ptr = struct.unpack_from('<I', xbe.data, off)[0]
                if ptr in by_va:
                    found[ptr] = by_va[ptr]
                    continue
                # Allow mapped non-XBE strings (e.g. a loader sentinel)
                # but not arbitrary numbers or unterminated data.
                start = xbe.va_to_off(ptr)
                target = xbe.section_of_va(ptr)
                if start is None or target is None:
                    break
                limit = min(start+181, target.raw_addr+target.raw_size)
                string = bytes(xbe.data[start:limit]).split(b'\x00', 1)
                if len(string)!=2 or not string[0] or not all(32<=c<=126 for c in string[0]):
                    break
            if len(found) >= 2:
                for ref in found.values():
                    if not ref.possible_callsite_va:
                        ref.confidence = 'possible_indexed_path_table_near_call_not_verified'
                        ref.possible_callsite_va = f'0x{sec.vaddr + hit.start():08X}'


def executable_references(xbe: Xbe) -> list[LaunchReference]:
    """Mapped path leads only; retain the exact pointer into a longer string.
    A path may begin inside an adjacent printable byte (e.g. C + D:\\game.xbe).
    Only promote a suffix if there is corroborating immediate/call evidence.
    """
    refs=[]
    for sec in xbe.sections:
        if not sec.raw_size:continue
        for ref in _references(xbe.section_bytes(sec)):
            ref.at_file_offset+=sec.raw_addr
            refs.append(ref)
            if len(refs)>=128:break
        if len(refs)>=128:break
    suffixes=[]
    for r in refs:
        match=re.search(r'(?i)[a-z]:[\\/]',r.text)
        if match and match.start()>0:
            start=match.start()
            suffixes.append((r,LaunchReference(r.text[start:],r.encoding,r.at_file_offset+start*(2 if r.encoding=='utf16le' else 1))))
    _correlate_code_xrefs(xbe,refs+[v for _,v in suffixes])
    _correlate_indexed_paths(xbe,refs+[v for _,v in suffixes])
    for original,suffix in suffixes:
        if suffix.possible_callsite_va and not original.possible_callsite_va:
            refs[refs.index(original)]=suffix
    return refs

def scan_game_folder(folder: str | Path, *, source_name: str | None = None,
                     source_kind: str = 'folder') -> GameCoverage:
    selected = Path(folder)
    if selected.is_symlink():
        raise GameSourceError('Linked game folders are not supported')
    root = selected.resolve(strict=True)
    files = _safe_tree(root)
    xbe_paths = sorted((p for p in files if p.suffix.casefold() == '.xbe'),
                       key=lambda p: (p.name.casefold() != 'default.xbe', str(p).casefold()))
    if not xbe_paths:
        raise GameSourceError('No XBE executables found in the supplied game media')
    known = {p.relative_to(root).as_posix().casefold(): p.relative_to(root).as_posix()
             for p in xbe_paths}
    if len(known)!=len(xbe_paths):raise GameSourceError("Ambiguous case-insensitive executable paths")
    entries = []
    missing = set()
    for file in xbe_paths:
        rel = file.relative_to(root).as_posix()
        size = file.stat().st_size
        if size > _MAX_ENTRY_BYTES:
            entries.append(GameExecutable(rel, '', size, None, '', None, False,
                                          'not_testable', warning='XBE is too large to inspect safely'))
            continue
        content = file.read_bytes()
        hashvalue = sha256(content).hexdigest()
        try:
            xbe = Xbe(content, str(file))
            tid = f'{xbe.cert.title_id:08X}' if xbe.cert else None
            title = xbe.cert.title_name if xbe.cert else ''
            entry_va = f'0x{xbe.entry_point:08X}'
            valid, warning = True, ''
        except (XbeError, ValueError, IndexError, struct.error) as exc:
            valid, tid, title, entry_va = False, None, '', None
            warning = f'Cannot parse executable: {exc}'
        refs = executable_references(xbe) if valid else []
        for ref in refs:
            target, state = _resolve_ref(rel, ref.text, known)
            ref.target, ref.state = target, state
            if state == 'missing_or_external':
                missing.add(f'{rel} -> {ref.text}')
        boot_method = ('standard_disc_boot' if rel.casefold() == 'default.xbe'
                       else 'alternate_entry_requires_boot_variant') if valid else 'not_testable'
        entries.append(GameExecutable(rel, hashvalue, size, tid, title, entry_va,
                                      valid, boot_method, refs, warning))
    summary = [f'{len(entries)} XBEs found; {sum(e.valid for e in entries)} parseable',
               'Every XBE is included in the test plan; alternate launchers need separate boot variants.',
               'Filename references are clues, not proven XLaunchNewImage calls. Dynamic paths cannot be ruled out.',
               'Missing assets, saves, title updates and launcher state can cause an inconclusive boot test.']
    if missing:
        summary.append(f'{len(missing)} unresolved XBE path references; game package may be incomplete.')
    return GameCoverage(source_name or str(root), source_kind, entries, sorted(missing), summary)


def inventory_game(source: str | Path, *, xdvdfs: str | None = None,
                   cci_converter: str | None = None) -> GameCoverage:
    ext = Path(source).suffix.lower()
    kind = 'folder' if Path(source).is_dir() else ('cci' if ext == '.cci' else 'disc_image')
    with staged_game(source, xdvdfs=xdvdfs, cci_converter=cci_converter) as root:
        return scan_game_folder(root, source_name=str(Path(source).resolve()), source_kind=kind)


def save_coverage(coverage: GameCoverage, destination: str | Path) -> None:
    with Path(destination).open('x', encoding='utf-8') as handle:
        json.dump(coverage.to_json(), handle, indent=2)
