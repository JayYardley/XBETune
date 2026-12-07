"""Read-only import of XBT1 diagnostic records; not a live network protocol.

Records lack a candidate digest and authenticated session binding. Never use
this module's observations to qualify a patch, reclaim memory or mark a
connection green. A caller must establish those facts independently.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import struct
from typing import BinaryIO

RECORD = struct.Struct("<4s15I")
VERSION_LENGTH = 0x00400001
MEMORY, CLOCK, FRAME, KERNEL, BOOTSTRAP = 1, 2, 4, 8, 16
MASK = MEMORY | CLOCK | FRAME | KERNEL | BOOTSTRAP
PAGE_BYTES = 4096
MAX_RECORDS = 65536
U32_MASK = 0xffffffff


class CompanionError(ValueError):
    pass


@dataclass(frozen=True)
class Sample:
    sequence: int
    title_id: int
    valid: int
    uptime_ms: int
    physical_pages: int
    free_pages: int
    minimum_free_pages: int
    image_pages: int
    pool_pages: int
    stack_pages: int
    cache_pages: int
    frame_us: int
    kernel_build: int
    runtime_bytes: int


def decode(raw: bytes) -> Sample:
    if len(raw) != RECORD.size:
        raise CompanionError("Incomplete or oversized XBT1 record")
    magic, version, *values = RECORD.unpack(raw)
    if magic != b"XBT1" or version != VERSION_LENGTH:
        raise CompanionError("Unsupported diagnostic record version")
    s = Sample(*values)
    if s.valid & ~MASK:
        raise CompanionError("Unknown diagnostic validity bits")
    pages = (s.free_pages, s.minimum_free_pages, s.image_pages, s.pool_pages,
             s.stack_pages, s.cache_pages)
    if s.valid & MEMORY:
        if (not s.physical_pages or max(pages) > s.physical_pages
                or s.minimum_free_pages > s.free_pages):
            raise CompanionError("Inconsistent memory counters")
    elif s.physical_pages or any(pages):
        raise CompanionError("Unavailable memory counters must be zero")
    if not s.valid & CLOCK and s.uptime_ms:
        raise CompanionError("Unavailable clock must be zero")
    if bool(s.valid & FRAME) != bool(s.frame_us):
        raise CompanionError("Contradictory frame validity")
    if bool(s.valid & KERNEL) != bool(s.kernel_build):
        raise CompanionError("Contradictory kernel validity")
    # v1 permits runtime_bytes regardless of BOOTSTRAP; do not reinterpret
    # this as a measured memory cost or as proof of a running bootstrap.
    return s


def summarize(stream: BinaryIO, *, expected_title_id: int | None = None) -> dict:
    """Consume a bounded, ordered, single-title file of fixed records.

    Sequence gaps are permitted and recorded. Duplicates, backwards/ambiguous
    sequences, title changes, truncation, and known kernel/physical-total
    changes reject the file. Modular ordering supports a single counter wrap.
    A file with coherent data is still not an authenticated runtime session.
    """
    if expected_title_id is not None and (
            type(expected_title_id) is not int or not 0 <= expected_title_id <= U32_MASK):
        raise CompanionError("Expected Title ID must be an unsigned 32-bit integer")
    count = missing = mem_count = frame_count = 0
    title = total = build = previous = None
    previous_clock = minimum = lowest_sample = last_free = None
    minimum_regressed = False
    first_sequence = None
    maximum_frame = None
    frame_sum = 0
    while True:
        raw = stream.read(RECORD.size)
        if not raw:
            break
        if count >= MAX_RECORDS:
            raise CompanionError("Diagnostic capture exceeds record limit")
        s = decode(raw)
        if title is None:
            title = s.title_id
            first_sequence = s.sequence
        if s.title_id != title or (expected_title_id is not None and s.title_id != expected_title_id):
            raise CompanionError("Diagnostic title mismatch")
        if previous is not None:
            delta = (s.sequence - previous) & U32_MASK
            if not 0 < delta < 0x80000000:
                raise CompanionError("Duplicate or backwards diagnostic sequence")
            missing += delta - 1
        previous = s.sequence
        if s.valid & CLOCK:
            if previous_clock is not None:
                elapsed = (s.uptime_ms - previous_clock) & U32_MASK
                if elapsed >= 0x80000000:
                    raise CompanionError("Clock moved backwards or is ambiguous")
            previous_clock = s.uptime_ms
        if s.valid & MEMORY:
            if total is not None and total != s.physical_pages:
                raise CompanionError("Physical page total changed within capture")
            total = s.physical_pages
            mem_count += 1
            if minimum is not None and s.minimum_free_pages > minimum:
                minimum_regressed = True
            minimum = s.minimum_free_pages if minimum is None else min(minimum, s.minimum_free_pages)
            lowest_sample = s.free_pages if lowest_sample is None else min(lowest_sample, s.free_pages)
            last_free = s.free_pages
        if s.valid & FRAME:
            frame_count += 1
            frame_sum += s.frame_us
            maximum_frame = s.frame_us if maximum_frame is None else max(maximum_frame, s.frame_us)
        if s.valid & KERNEL:
            if build is not None and build != s.kernel_build:
                raise CompanionError("Kernel build changed within capture")
            build = s.kernel_build
        count += 1
    if not count:
        raise CompanionError("Empty diagnostic capture")

    def as_bytes(pages):
        return None if pages is None else pages * PAGE_BYTES

    return {
        "schema": "xbetune-companion-xbt1-observation-v1",
        "state": "unbound_observation",
        "title_id": title, "title_id_matched": expected_title_id is not None,
        "record_count": count, "first_sequence": first_sequence,
        "last_sequence": previous, "missing_sequence_records": missing,
        "kernel_build": build,
        "memory": {
            "samples": mem_count, "physical_bytes": as_bytes(total),
            "last_free_bytes": as_bytes(last_free),
            "lowest_sampled_free_bytes": as_bytes(lowest_sample),
            "lowest_reported_free_bytes": as_bytes(minimum),
            "minimum_counter_regressed": minimum_regressed,
        },
        "frame": {
            "samples": frame_count,
            "mean_sampled_frame_us": frame_sum / frame_count if frame_count else None,
            "max_sampled_frame_us": maximum_frame,
        },
        "candidate_identity_verified": False,
        "live_connection_verified": False,
        "memory_reclamation_authorized": False,
        "native_720p_verified": False,
        "timing_compatibility_verified": False,
        "warnings": [
            "Title ID is not executable identity; record provenance is unverified.",
            "Physical counters may overlap; free memory is not a reclaimable heap.",
            "Frame samples are not proof of presentation rate or correct simulation.",
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="Binary file of complete XBT1 records")
    parser.add_argument("--title-id", type=lambda v: int(v, 0))
    args = parser.parse_args(argv)
    try:
        with args.capture.open("rb") as stream:
            report = summarize(stream, expected_title_id=args.title_id)
    except (OSError, CompanionError) as exc:
        parser.exit(2, f"Diagnostic import rejected: {exc}\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
