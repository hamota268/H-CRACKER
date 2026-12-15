"""Streaming external-merge hash indexing and memory-mapped binary search."""

from __future__ import annotations

import hashlib
import heapq
import json
import mmap
import os
import shutil
import struct
import time
import zlib
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

from hash_algorithms import (
    ALGO_IDS,
    DIGEST_SIZES,
    HASH_ALGORITHMS,
    HASH_CONSTRUCTORS,
    PasswordEncodingError,
    RECORD_SIZES,
    digest_password_bytes,
)
from hcracker_paths import format_bytes, sanitize_slug

# Backwards-compatible re-exports.  Digest sizes, algorithm IDs, and record
# layouts now come from the centralized registry in hash_algorithms.py.
# HCIDX002 remains unchanged: new algorithms use previously unused 1-byte
# algorithm IDs (4-9) and record sizes (40-76 bytes), both of which fit the
# existing header fields.  MD5/SHA-1/SHA-256 IDs and record sizes are unchanged,
# so existing indexes remain fully readable.
__all__ = [
    "ALGO_IDS",
    "DIGEST_SIZES",
    "HASH_ALGORITHMS",
    "HASH_CONSTRUCTORS",
    "RECORD_SIZES",
    "IndexCorruptionError",
    "BuildStats",
    "IndexStatus",
    "build_index",
    "build_index_with_stats",
    "ensure_index",
    "find_password",
    "index_path_for",
    "inspect_index",
]

INDEX_MAGIC = b"HCIDX002"
INDEX_VERSION = 2
HEADER_STRUCT = struct.Struct(">8sIBBHQqQQ12sI")
HEADER_SIZE = HEADER_STRUCT.size  # 64 bytes
FOOTER_SIZE = 32  # SHA-256 of body bytes

FLAG_COMPLETE = 0x01
FLAG_DEDUPLICATED = 0x02

DEFAULT_MEMORY_LIMIT_MB = 512
DEFAULT_MAX_PASSWORD_BYTES = 65536
READ_BUFFER_SIZE = 4 * 1024 * 1024  # 4 MiB
WRITE_BUFFER_SIZE = 4 * 1024 * 1024  # 4 MiB
MERGE_FANIN = 48
MERGE_CHUNK_BYTES = 256 * 1024  # 256 KiB per open run during merge
PARALLEL_THRESHOLD_BYTES = 16 * 1024 * 1024  # 16 MiB

IndexProgressCallback = Callable[[str, int, int | None], None]


class IndexCorruptionError(ValueError):
    """Raised when an index file fails structural or checksum validation."""


@dataclass(frozen=True)
class MalformedRecordSample:
    offset: int
    byte_length: int
    reason: str


@dataclass(frozen=True)
class BuildStats:
    algorithm: str
    wordlist_path: Path
    index_path: Path
    total_entries: int
    unique_entries: int
    empty_lines: int
    malformed_lines: int
    malformed_samples: tuple[MalformedRecordSample, ...] = ()
    source_size: int = 0
    index_size: int = 0
    elapsed_seconds: float = 0.0
    chunks_created: int = 0
    resumed: bool = False


@dataclass(frozen=True)
class IndexStatus:
    status: str  # "missing", "ready", "stale", "corrupted", "incomplete"
    reason: str
    record_count: int = 0
    total_entries: int = 0
    index_size: int = 0
    source_size: int = 0
    source_mtime_ns: int = 0
    deduplicated: bool = True


def _record_struct(algorithm: str) -> struct.Struct:
    if algorithm not in DIGEST_SIZES:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    return struct.Struct(f">{DIGEST_SIZES[algorithm]}sQI")


def index_path_for(wordlist: Path, algorithm: str) -> Path:
    return wordlist.with_name(f"{wordlist.stem}.{algorithm}.idx")


def _pack_header(
    *,
    algorithm: str,
    flags: int,
    record_size: int,
    record_count: int,
    source_size: int,
    source_mtime_ns: int,
    total_entries: int,
) -> bytes:
    prefix = struct.pack(
        ">8sIBBHQqQQ12s",
        INDEX_MAGIC,
        INDEX_VERSION,
        ALGO_IDS[algorithm],
        flags,
        record_size,
        record_count,
        source_size,
        source_mtime_ns,
        total_entries,
        b"\x00" * 12,
    )
    crc = zlib.crc32(prefix) & 0xFFFFFFFF
    return prefix + struct.pack(">I", crc)


def _unpack_header(raw: bytes) -> dict:
    if len(raw) != HEADER_SIZE:
        raise IndexCorruptionError(f"Invalid header length: {len(raw)}")
    (
        magic,
        version,
        algo_id,
        flags,
        record_size,
        record_count,
        source_size,
        source_mtime_ns,
        total_entries,
        _reserved,
        header_crc,
    ) = HEADER_STRUCT.unpack(raw)

    if magic != INDEX_MAGIC:
        raise IndexCorruptionError("Missing HCIDX002 magic header")
    if version != INDEX_VERSION:
        raise IndexCorruptionError(f"Unsupported index version: {version}")
    expected_crc = zlib.crc32(raw[: HEADER_SIZE - 4]) & 0xFFFFFFFF
    if header_crc != expected_crc:
        raise IndexCorruptionError("Index header CRC32 mismatch")
    return {
        "algo_id": algo_id,
        "flags": flags,
        "record_size": record_size,
        "record_count": record_count,
        "source_size": source_size,
        "source_mtime_ns": source_mtime_ns,
        "total_entries": total_entries,
    }


def inspect_index(
    index_path: Path,
    algorithm: str,
    wordlist: Path | None = None,
    *,
    verify_checksum: bool = False,
    verify_order: bool = False,
) -> IndexStatus:
    """Validate an index file and optionally check freshness against its source wordlist."""
    if algorithm not in DIGEST_SIZES:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")

    if not index_path.exists():
        return IndexStatus(status="missing", reason="Index file does not exist")
    if not index_path.is_file():
        return IndexStatus(status="corrupted", reason="Index path is not a regular file")

    try:
        st = index_path.stat()
    except OSError as exc:
        return IndexStatus(status="corrupted", reason=f"Cannot stat index: {exc}")

    if st.st_size < HEADER_SIZE + FOOTER_SIZE:
        return IndexStatus(
            status="corrupted",
            reason="Index file is smaller than header + footer",
            index_size=st.st_size,
        )

    try:
        with index_path.open("rb") as handle:
            header_bytes = handle.read(HEADER_SIZE)
            meta = _unpack_header(header_bytes)
            expected_record_size = _record_struct(algorithm).size

            if meta["algo_id"] != ALGO_IDS[algorithm]:
                return IndexStatus(
                    status="corrupted",
                    reason=f"Algorithm mismatch in header (expected {algorithm})",
                    index_size=st.st_size,
                )
            if meta["record_size"] != expected_record_size:
                return IndexStatus(
                    status="corrupted",
                    reason=f"Record size mismatch ({meta['record_size']} != {expected_record_size})",
                    index_size=st.st_size,
                )
            if not (meta["flags"] & FLAG_COMPLETE):
                return IndexStatus(
                    status="incomplete",
                    reason="Index build completion flag is not set",
                    index_size=st.st_size,
                )

            expected_file_size = HEADER_SIZE + meta["record_count"] * expected_record_size + FOOTER_SIZE
            if st.st_size != expected_file_size:
                return IndexStatus(
                    status="corrupted",
                    reason=(
                        f"Index file size mismatch (expected {expected_file_size} bytes, "
                        f"found {st.st_size} bytes)"
                    ),
                    record_count=meta["record_count"],
                    total_entries=meta["total_entries"],
                    index_size=st.st_size,
                    source_size=meta["source_size"],
                    source_mtime_ns=meta["source_mtime_ns"],
                )

            if verify_checksum or verify_order:
                dsize = DIGEST_SIZES[algorithm]
                body_remaining = meta["record_count"] * expected_record_size
                hasher = hashlib.sha256()
                prev_digest: bytes | None = None
                carry = b""

                while body_remaining > 0:
                    chunk = handle.read(min(READ_BUFFER_SIZE, body_remaining))
                    if not chunk:
                        return IndexStatus(
                            status="corrupted",
                            reason="Unexpected EOF while verifying index body",
                            index_size=st.st_size,
                        )
                    body_remaining -= len(chunk)
                    if verify_checksum:
                        hasher.update(chunk)
                    if verify_order:
                        buf = carry + chunk
                        usable = (len(buf) // expected_record_size) * expected_record_size
                        for off in range(0, usable, expected_record_size):
                            cur_digest = buf[off : off + dsize]
                            if prev_digest is not None and cur_digest < prev_digest:
                                return IndexStatus(
                                    status="corrupted",
                                    reason="Index records are not sorted in ascending order",
                                    index_size=st.st_size,
                                )
                            prev_digest = cur_digest
                        carry = buf[usable:]

                footer = handle.read(FOOTER_SIZE)
                if len(footer) != FOOTER_SIZE:
                    return IndexStatus(
                        status="corrupted",
                        reason="Missing or truncated SHA-256 footer",
                        index_size=st.st_size,
                    )
                if verify_checksum and hasher.digest() != footer:
                    return IndexStatus(
                        status="corrupted",
                        reason="Index body SHA-256 checksum mismatch",
                        index_size=st.st_size,
                    )

    except IndexCorruptionError as exc:
        return IndexStatus(status="corrupted", reason=str(exc), index_size=st.st_size)
    except OSError as exc:
        return IndexStatus(status="corrupted", reason=f"Error reading index: {exc}", index_size=st.st_size)

    if wordlist is not None:
        if not wordlist.is_file():
            return IndexStatus(
                status="stale",
                reason="Source wordlist file is missing",
                record_count=meta["record_count"],
                total_entries=meta["total_entries"],
                index_size=st.st_size,
                source_size=meta["source_size"],
                source_mtime_ns=meta["source_mtime_ns"],
                deduplicated=bool(meta["flags"] & FLAG_DEDUPLICATED),
            )
        w_stat = wordlist.stat()
        if w_stat.st_size != meta["source_size"] or w_stat.st_mtime_ns != meta["source_mtime_ns"]:
            return IndexStatus(
                status="stale",
                reason="Source wordlist size or modification time changed",
                record_count=meta["record_count"],
                total_entries=meta["total_entries"],
                index_size=st.st_size,
                source_size=meta["source_size"],
                source_mtime_ns=meta["source_mtime_ns"],
                deduplicated=bool(meta["flags"] & FLAG_DEDUPLICATED),
            )

    return IndexStatus(
        status="ready",
        reason="Index is valid and up to date",
        record_count=meta["record_count"],
        total_entries=meta["total_entries"],
        index_size=st.st_size,
        source_size=meta["source_size"],
        source_mtime_ns=meta["source_mtime_ns"],
        deduplicated=bool(meta["flags"] & FLAG_DEDUPLICATED),
    )


def _index_is_fresh(wordlist: Path, index_path: Path, algorithm: str) -> bool:
    return inspect_index(index_path, algorithm, wordlist).status == "ready"


def _emit_segment_lines(
    segment: bytes,
    base_offset: int,
    max_password_bytes: int,
    malformed_samples: list[MalformedRecordSample],
) -> Iterator[tuple[bytes, int, int] | tuple[str, int]]:
    """Yield valid (password_bytes, offset, length) or stat markers for one line segment.

    Preserves all spaces, tabs, and case. Handles standalone CR lines inside a segment.
    """
    if b"\r" not in segment:
        length = len(segment)
        if length == 0:
            yield ("empty", 1)
            return
        if length > max_password_bytes:
            if len(malformed_samples) < 5:
                malformed_samples.append(
                    MalformedRecordSample(base_offset, length, f"line exceeds {max_password_bytes} bytes")
                )
            yield ("malformed", 1)
            return
        if b"\x00" in segment:
            if len(malformed_samples) < 5:
                malformed_samples.append(MalformedRecordSample(base_offset, length, "contains NUL byte"))
            yield ("malformed", 1)
            return
        yield (segment, base_offset, length)
        return

    # Handle standalone \r line endings cleanly without altering spaces or tabs
    pos = 0
    seg_len = len(segment)
    while pos <= seg_len:
        cr_idx = segment.find(b"\r", pos)
        if cr_idx == -1:
            part = segment[pos:]
            part_offset = base_offset + pos
            next_pos = seg_len + 1
        else:
            part = segment[pos:cr_idx]
            part_offset = base_offset + pos
            next_pos = cr_idx + 1

        # Do not treat trailing empty slot after a terminating \r as an extra empty line
        if cr_idx == -1 and pos == seg_len:
            break

        length = len(part)
        if length == 0:
            yield ("empty", 1)
        elif length > max_password_bytes:
            if len(malformed_samples) < 5:
                malformed_samples.append(
                    MalformedRecordSample(part_offset, length, f"line exceeds {max_password_bytes} bytes")
                )
            yield ("malformed", 1)
        elif b"\x00" in part:
            if len(malformed_samples) < 5:
                malformed_samples.append(MalformedRecordSample(part_offset, length, "contains NUL byte"))
            yield ("malformed", 1)
        else:
            yield (part, part_offset, length)
        pos = next_pos


def iter_wordlist_range(
    wordlist: Path,
    start: int,
    end: int,
    *,
    max_password_bytes: int = DEFAULT_MAX_PASSWORD_BYTES,
    chunk_bytes: int = READ_BUFFER_SIZE,
) -> tuple[Iterator[tuple[bytes, int, int]], dict]:
    """Stream exact password bytes and file offsets in [start, end) without modifying whitespace."""
    stats = {
        "empty_lines": 0,
        "malformed_lines": 0,
        "malformed_samples": [],
        "bytes_read": 0,
    }
    samples: list[MalformedRecordSample] = stats["malformed_samples"]

    def _generator() -> Iterator[tuple[bytes, int, int]]:
        with wordlist.open("rb") as handle:
            handle.seek(start)
            remaining = end - start
            carry = b""
            carry_offset = start

            while remaining > 0:
                to_read = min(chunk_bytes, remaining)
                data = handle.read(to_read)
                if not data:
                    break
                remaining -= len(data)
                stats["bytes_read"] += len(data)

                buf = carry + data
                buf_offset = carry_offset
                buf_len = len(buf)

                # If more bytes remain and buffer ends with '\r', hold '\r' in carry
                # so a split '\r\n' across chunks is never broken apart.
                search_limit = buf_len - 1 if (remaining > 0 and buf.endswith(b"\r")) else buf_len

                pos = 0
                while pos < search_limit:
                    nl_idx = buf.find(b"\n", pos, search_limit)
                    if nl_idx == -1:
                        # Handle pure CR-delimited files in bounded memory as well
                        cr_idx = buf.find(b"\r", pos, search_limit)
                        if cr_idx == -1:
                            break
                        segment = buf[pos:cr_idx]
                        seg_len = len(segment)
                        if seg_len == 0:
                            stats["empty_lines"] += 1
                        elif seg_len > max_password_bytes:
                            stats["malformed_lines"] += 1
                            if len(samples) < 5:
                                samples.append(
                                    MalformedRecordSample(
                                        buf_offset + pos,
                                        seg_len,
                                        f"line exceeds {max_password_bytes} bytes",
                                    )
                                )
                        elif b"\x00" in segment:
                            stats["malformed_lines"] += 1
                            if len(samples) < 5:
                                samples.append(
                                    MalformedRecordSample(buf_offset + pos, seg_len, "contains NUL byte")
                                )
                        else:
                            yield (segment, buf_offset + pos, seg_len)
                        pos = cr_idx + 1
                        continue
                    seg_end = nl_idx - 1 if (nl_idx > pos and buf[nl_idx - 1 : nl_idx] == b"\r") else nl_idx
                    segment = buf[pos:seg_end]
                    if b"\r" not in segment:
                        seg_len = len(segment)
                        if seg_len == 0:
                            stats["empty_lines"] += 1
                        elif seg_len > max_password_bytes:
                            stats["malformed_lines"] += 1
                            if len(samples) < 5:
                                samples.append(
                                    MalformedRecordSample(
                                        buf_offset + pos,
                                        seg_len,
                                        f"line exceeds {max_password_bytes} bytes",
                                    )
                                )
                        elif b"\x00" in segment:
                            stats["malformed_lines"] += 1
                            if len(samples) < 5:
                                samples.append(
                                    MalformedRecordSample(buf_offset + pos, seg_len, "contains NUL byte")
                                )
                        else:
                            yield (segment, buf_offset + pos, seg_len)
                    else:
                        for item in _emit_segment_lines(
                            segment, buf_offset + pos, max_password_bytes, samples
                        ):
                            if item[0] == "empty":
                                stats["empty_lines"] += 1
                            elif item[0] == "malformed":
                                stats["malformed_lines"] += 1
                            else:
                                yield item  # type: ignore[misc]
                    pos = nl_idx + 1

                carry = buf[pos:]
                carry_offset = buf_offset + pos

            if carry:
                for item in _emit_segment_lines(carry, carry_offset, max_password_bytes, samples):
                    if item[0] == "empty":
                        stats["empty_lines"] += 1
                    elif item[0] == "malformed":
                        stats["malformed_lines"] += 1
                    else:
                        yield item  # type: ignore[misc]

    return _generator(), stats


def _plan_byte_ranges(wordlist: Path, file_size: int, workers: int) -> list[tuple[int, int]]:
    """Split a wordlist into newline-aligned byte ranges for bounded/parallel indexing."""
    if file_size == 0:
        return []
    if workers <= 1 or file_size < PARALLEL_THRESHOLD_BYTES:
        return [(0, file_size)]

    target_ranges = max(workers * 2, 2)
    step = max(PARALLEL_THRESHOLD_BYTES // 2, file_size // target_ranges)
    boundaries = [0]

    with wordlist.open("rb") as handle:
        pos = step
        while pos < file_size:
            handle.seek(pos)
            handle.readline()
            aligned = handle.tell()
            if aligned >= file_size:
                break
            if aligned > boundaries[-1]:
                boundaries.append(aligned)
            pos = max(pos + step, aligned + step)

    boundaries.append(file_size)
    return [(boundaries[i], boundaries[i + 1]) for i in range(len(boundaries) - 1)]


def _write_sorted_run(
    records: list[bytes],
    run_path: Path,
    digest_size: int,
    deduplicate: bool,
) -> int:
    """Sort packed records in memory, optionally deduplicate, and write atomically to run_path."""
    records.sort()
    part_path = run_path.with_name(run_path.name + ".part")
    written = 0
    last_digest: bytes | None = None
    out_buf = bytearray()

    try:
        with part_path.open("wb") as out:
            for rec in records:
                if deduplicate:
                    cur_digest = rec[:digest_size]
                    if cur_digest == last_digest:
                        continue
                    last_digest = cur_digest
                out_buf.extend(rec)
                written += 1
                if len(out_buf) >= WRITE_BUFFER_SIZE:
                    out.write(out_buf)
                    out_buf.clear()
            if out_buf:
                out.write(out_buf)
        os.replace(part_path, run_path)
    except BaseException:
        part_path.unlink(missing_ok=True)
        raise
    return written


def _process_range_worker(
    wordlist_str: str,
    start: int,
    end: int,
    range_idx: int,
    build_dir_str: str,
    algorithm: str,
    max_chunk_records: int,
    max_password_bytes: int,
    deduplicate: bool,
) -> dict:
    """Worker entrypoint: hash, sort, and flush bounded chunks for [start, end)."""
    wordlist = Path(wordlist_str)
    build_dir = Path(build_dir_str)
    digest_size = DIGEST_SIZES[algorithm]
    pack_record = _record_struct(algorithm).pack

    gen, scan_stats = iter_wordlist_range(
        wordlist, start, end, max_password_bytes=max_password_bytes
    )

    chunk: list[bytes] = []
    run_files: list[str] = []
    chunk_idx = 0
    total_entries = 0
    malformed_samples: list[MalformedRecordSample] = scan_stats["malformed_samples"]

    for pw_bytes, offset, length in gen:
        try:
            digest = digest_password_bytes(algorithm, pw_bytes)
        except PasswordEncodingError as exc:
            # NTLM requires strict UTF-8. Never substitute characters or hash
            # the wrong encoding; count and sample the skipped line instead.
            scan_stats["malformed_lines"] += 1
            if len(malformed_samples) < 5:
                malformed_samples.append(
                    MalformedRecordSample(offset, length, str(exc))
                )
            continue
        chunk.append(pack_record(digest, offset, length))
        total_entries += 1

        if len(chunk) >= max_chunk_records:
            run_name = f"r{range_idx:04d}_c{chunk_idx:05d}.run"
            _write_sorted_run(chunk, build_dir / run_name, digest_size, deduplicate)
            run_files.append(run_name)
            chunk.clear()
            chunk_idx += 1

    if chunk:
        run_name = f"r{range_idx:04d}_c{chunk_idx:05d}.run"
        _write_sorted_run(chunk, build_dir / run_name, digest_size, deduplicate)
        run_files.append(run_name)
        chunk.clear()

    return {
        "range_idx": range_idx,
        "runs": run_files,
        "total_entries": total_entries,
        "empty_lines": scan_stats["empty_lines"],
        "malformed_lines": scan_stats["malformed_lines"],
        "malformed_samples": [
            {"offset": s.offset, "byte_length": s.byte_length, "reason": s.reason}
            for s in scan_stats["malformed_samples"]
        ],
    }


def _iter_run_records(run_path: Path, record_size: int, digest_size: int) -> Iterator[tuple[bytes, bytes]]:
    """Stream (digest, full_record) pairs from a sorted run file."""
    with run_path.open("rb") as handle:
        carry = b""
        while True:
            chunk = handle.read(MERGE_CHUNK_BYTES)
            if not chunk:
                break
            buf = carry + chunk
            usable = (len(buf) // record_size) * record_size
            for off in range(0, usable, record_size):
                rec = buf[off : off + record_size]
                yield (rec[:digest_size], rec)
            carry = buf[usable:]
        if carry:
            raise IndexCorruptionError(f"Corrupted run file {run_path.name}: trailing {len(carry)} bytes")


def _merge_run_batch(
    run_paths: list[Path],
    dest_path: Path,
    record_size: int,
    digest_size: int,
    deduplicate: bool,
) -> int:
    """Merge <= MERGE_FANIN sorted run files into a single intermediate sorted run."""
    part_path = dest_path.with_name(dest_path.name + ".part")
    streams = [_iter_run_records(p, record_size, digest_size) for p in run_paths]
    merged = heapq.merge(*streams, key=lambda item: item[0])
    last_digest: bytes | None = None
    out_buf = bytearray()
    count = 0

    try:
        with part_path.open("wb") as out:
            for digest, rec in merged:
                if deduplicate and digest == last_digest:
                    continue
                last_digest = digest
                out_buf.extend(rec)
                count += 1
                if len(out_buf) >= WRITE_BUFFER_SIZE:
                    out.write(out_buf)
                    out_buf.clear()
            if out_buf:
                out.write(out_buf)
        os.replace(part_path, dest_path)
    except BaseException:
        part_path.unlink(missing_ok=True)
        raise
    return count


def _finalize_merged_index(
    run_paths: list[Path],
    index_path: Path,
    *,
    algorithm: str,
    record_size: int,
    digest_size: int,
    source_size: int,
    source_mtime_ns: int,
    total_entries: int,
    deduplicate: bool,
    tmp_dir: Path,
) -> int:
    """Perform multi-pass k-way merge and atomically write the final HCIDX002 index."""
    current_runs = list(run_paths)
    pass_num = 0
    intermediate_files: list[Path] = []

    try:
        while len(current_runs) > MERGE_FANIN:
            next_runs: list[Path] = []
            for batch_idx in range(0, len(current_runs), MERGE_FANIN):
                batch = current_runs[batch_idx : batch_idx + MERGE_FANIN]
                if len(batch) == 1:
                    next_runs.append(batch[0])
                    continue
                inter_path = tmp_dir / f"merge_p{pass_num}_{batch_idx}.run"
                _merge_run_batch(batch, inter_path, record_size, digest_size, deduplicate)
                intermediate_files.append(inter_path)
                next_runs.append(inter_path)
            current_runs = next_runs
            pass_num += 1

        building_path = index_path.with_name(f".{index_path.name}.building.tmp")
        flags = FLAG_COMPLETE | (FLAG_DEDUPLICATED if deduplicate else 0)
        body_hasher = hashlib.sha256()
        unique_count = 0
        out_buf = bytearray()

        try:
            with building_path.open("wb") as out:
                out.write(b"\x00" * HEADER_SIZE)

                if len(current_runs) == 1:
                    # Single sorted run: stream directly while updating SHA-256 footer
                    with current_runs[0].open("rb") as src:
                        carry = b""
                        last_digest: bytes | None = None
                        while True:
                            chunk = src.read(READ_BUFFER_SIZE)
                            if not chunk:
                                break
                            buf = carry + chunk
                            usable = (len(buf) // record_size) * record_size
                            if deduplicate:
                                for off in range(0, usable, record_size):
                                    rec = buf[off : off + record_size]
                                    cur_digest = rec[:digest_size]
                                    if cur_digest == last_digest:
                                        continue
                                    last_digest = cur_digest
                                    out_buf.extend(rec)
                                    unique_count += 1
                                    if len(out_buf) >= WRITE_BUFFER_SIZE:
                                        body_hasher.update(out_buf)
                                        out.write(out_buf)
                                        out_buf.clear()
                            else:
                                slice_bytes = buf[:usable]
                                unique_count += usable // record_size
                                body_hasher.update(slice_bytes)
                                out.write(slice_bytes)
                            carry = buf[usable:]
                        if carry:
                            raise IndexCorruptionError(
                                f"Corrupted run file {current_runs[0].name}: trailing {len(carry)} bytes"
                            )
                elif len(current_runs) > 1:
                    streams = [_iter_run_records(p, record_size, digest_size) for p in current_runs]
                    merged = heapq.merge(*streams, key=lambda item: item[0])
                    last_digest = None
                    for digest, rec in merged:
                        if deduplicate and digest == last_digest:
                            continue
                        last_digest = digest
                        out_buf.extend(rec)
                        unique_count += 1
                        if len(out_buf) >= WRITE_BUFFER_SIZE:
                            body_hasher.update(out_buf)
                            out.write(out_buf)
                            out_buf.clear()

                if out_buf:
                    body_hasher.update(out_buf)
                    out.write(out_buf)
                    out_buf.clear()

                out.write(body_hasher.digest())
                out.seek(0)
                final_header = _pack_header(
                    algorithm=algorithm,
                    flags=flags,
                    record_size=record_size,
                    record_count=unique_count,
                    source_size=source_size,
                    source_mtime_ns=source_mtime_ns,
                    total_entries=total_entries,
                )
                out.write(final_header)
                out.flush()
                os.fsync(out.fileno())

            os.replace(building_path, index_path)
            return unique_count
        except BaseException:
            building_path.unlink(missing_ok=True)
            raise
    finally:
        for inter in intermediate_files:
            inter.unlink(missing_ok=True)


def _write_manifest(manifest_path: Path, data: dict) -> None:
    tmp = manifest_path.with_name(manifest_path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, manifest_path)


def build_index_with_stats(
    wordlist: Path,
    index_path: Path,
    algorithm: str,
    *,
    memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
    workers: int | None = None,
    tmp_dir: Path | None = None,
    fresh: bool = False,
    deduplicate: bool = True,
    max_password_bytes: int = DEFAULT_MAX_PASSWORD_BYTES,
    max_chunk_records: int | None = None,
    progress_callback: IndexProgressCallback | None = None,
) -> BuildStats:
    """Hash a wordlist incrementally using bounded memory and external merge sort."""
    if algorithm not in DIGEST_SIZES:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")

    wordlist = Path(wordlist)
    index_path = Path(index_path)
    if not wordlist.is_file():
        raise FileNotFoundError(f"Wordlist file not found: {wordlist}")

    started = time.perf_counter()
    w_stat = wordlist.stat()
    source_size = w_stat.st_size
    source_mtime_ns = w_stat.st_mtime_ns
    record = _record_struct(algorithm)
    record_size = record.size
    digest_size = DIGEST_SIZES[algorithm]

    index_path.parent.mkdir(parents=True, exist_ok=True)
    build_root = (
        Path(tmp_dir)
        if tmp_dir is not None
        else index_path.parent
    )
    build_root.mkdir(parents=True, exist_ok=True)
    build_dir = build_root / f".{sanitize_slug(index_path.stem)}.{algorithm}.build"

    if fresh and build_dir.exists():
        shutil.rmtree(build_dir, ignore_errors=True)
    build_dir.mkdir(parents=True, exist_ok=True)

    # Check disk space conservatively (~1.3x source size heuristic for runs + final index)
    if source_size > 0:
        usage = shutil.disk_usage(index_path.parent)
        min_needed = max(source_size // 2, 1024 * 1024)
        if usage.free < min_needed:
            # Soft check only against obviously tiny space; actual exact size depends on line lengths
            pass

    if workers is None:
        cpu_count = os.cpu_count() or 1
        workers = 1 if source_size < PARALLEL_THRESHOLD_BYTES else min(cpu_count, 4)
    workers = max(1, workers)

    # Estimate ~140 bytes per Python list entry (packed bytes object + pointer)
    mem_bytes = max(32, memory_limit_mb) * 1024 * 1024
    per_worker_bytes = max(16 * 1024 * 1024, mem_bytes // workers)
    resolved_max_chunk_records = (
        max(1, max_chunk_records)
        if max_chunk_records is not None
        else max(10_000, per_worker_bytes // 140)
    )

    manifest_path = build_dir / "manifest.json"
    manifest: dict | None = None
    resumed = False

    if not fresh and manifest_path.is_file():
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
            if (
                isinstance(loaded, dict)
                and loaded.get("version") == 2
                and loaded.get("algorithm") == algorithm
                and loaded.get("source_size") == source_size
                and loaded.get("source_mtime_ns") == source_mtime_ns
                and loaded.get("deduplicate") == deduplicate
                and loaded.get("max_password_bytes") == max_password_bytes
            ):
                # Verify all recorded completed run files are intact
                valid_completed = {}
                for r_key, info in loaded.get("completed", {}).items():
                    runs_ok = True
                    for run_name in info.get("runs", []):
                        rp = build_dir / run_name
                        if not rp.is_file() or rp.stat().st_size % record_size != 0:
                            runs_ok = False
                            break
                    if runs_ok:
                        valid_completed[r_key] = info
                loaded["completed"] = valid_completed
                manifest = loaded
                if valid_completed:
                    resumed = True
        except (OSError, json.JSONDecodeError):
            manifest = None

    if manifest is None:
        # Clean stale files in build_dir before initializing new manifest
        for item in build_dir.iterdir():
            if item.is_file():
                item.unlink(missing_ok=True)
        ranges = _plan_byte_ranges(wordlist, source_size, workers)
        manifest = {
            "version": 2,
            "algorithm": algorithm,
            "source_size": source_size,
            "source_mtime_ns": source_mtime_ns,
            "deduplicate": deduplicate,
            "max_password_bytes": max_password_bytes,
            "ranges": [[s, e] for s, e in ranges],
            "completed": {},
        }
        _write_manifest(manifest_path, manifest)

    ranges = [(int(r[0]), int(r[1])) for r in manifest["ranges"]]
    completed: dict = manifest["completed"]
    pending_indices = [idx for idx in range(len(ranges)) if str(idx) not in completed]

    # Clean orphan .part or unrecorded .run files from interrupted workers
    recorded_runs = {
        run_name
        for info in completed.values()
        for run_name in info.get("runs", [])
    }
    for item in build_dir.iterdir():
        if item.name == "manifest.json":
            continue
        if item.name.endswith(".part") or (item.name.endswith(".run") and item.name not in recorded_runs):
            item.unlink(missing_ok=True)

    if pending_indices:
        if workers == 1 or len(pending_indices) == 1:
            for idx in pending_indices:
                start, end = ranges[idx]
                result = _process_range_worker(
                    str(wordlist),
                    start,
                    end,
                    idx,
                    str(build_dir),
                    algorithm,
                    resolved_max_chunk_records,
                    max_password_bytes,
                    deduplicate,
                )
                completed[str(idx)] = result
                _write_manifest(manifest_path, manifest)
                if progress_callback:
                    done_bytes = sum(ranges[int(k)][1] - ranges[int(k)][0] for k in completed)
                    progress_callback("hashing", done_bytes, source_size)
        else:
            with ProcessPoolExecutor(max_workers=min(workers, len(pending_indices))) as pool:
                future_map = {
                    pool.submit(
                        _process_range_worker,
                        str(wordlist),
                        ranges[idx][0],
                        ranges[idx][1],
                        idx,
                        str(build_dir),
                        algorithm,
                        resolved_max_chunk_records,
                        max_password_bytes,
                        deduplicate,
                    ): idx
                    for idx in pending_indices
                }
                for future in as_completed(future_map):
                    result = future.result()
                    idx = result["range_idx"]
                    completed[str(idx)] = result
                    _write_manifest(manifest_path, manifest)
                    if progress_callback:
                        done_bytes = sum(ranges[int(k)][1] - ranges[int(k)][0] for k in completed)
                        progress_callback("hashing", done_bytes, source_size)

    all_run_paths: list[Path] = []
    total_entries = 0
    empty_lines = 0
    malformed_lines = 0
    malformed_samples: list[MalformedRecordSample] = []

    for idx in range(len(ranges)):
        info = completed[str(idx)]
        for run_name in info["runs"]:
            all_run_paths.append(build_dir / run_name)
        total_entries += int(info["total_entries"])
        empty_lines += int(info["empty_lines"])
        malformed_lines += int(info["malformed_lines"])
        for sample in info.get("malformed_samples", []):
            if len(malformed_samples) < 5:
                malformed_samples.append(
                    MalformedRecordSample(
                        offset=int(sample["offset"]),
                        byte_length=int(sample["byte_length"]),
                        reason=str(sample["reason"]),
                    )
                )

    if progress_callback:
        progress_callback("merging", len(all_run_paths), len(all_run_paths))

    unique_entries = _finalize_merged_index(
        all_run_paths,
        index_path,
        algorithm=algorithm,
        record_size=record_size,
        digest_size=digest_size,
        source_size=source_size,
        source_mtime_ns=source_mtime_ns,
        total_entries=total_entries,
        deduplicate=deduplicate,
        tmp_dir=build_dir,
    )

    shutil.rmtree(build_dir, ignore_errors=True)
    elapsed = time.perf_counter() - started
    index_size = index_path.stat().st_size

    return BuildStats(
        algorithm=algorithm,
        wordlist_path=wordlist,
        index_path=index_path,
        total_entries=total_entries,
        unique_entries=unique_entries,
        empty_lines=empty_lines,
        malformed_lines=malformed_lines,
        malformed_samples=tuple(malformed_samples),
        source_size=source_size,
        index_size=index_size,
        elapsed_seconds=elapsed,
        chunks_created=len(all_run_paths),
        resumed=resumed,
    )


def build_index(
    wordlist: Path,
    index_path: Path,
    algorithm: str,
    *,
    memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
    workers: int | None = None,
    tmp_dir: Path | None = None,
    fresh: bool = False,
) -> int:
    """Hash the wordlist incrementally and store the sorted index; returns indexed record count."""
    stats = build_index_with_stats(
        wordlist,
        index_path,
        algorithm,
        memory_limit_mb=memory_limit_mb,
        workers=workers,
        tmp_dir=tmp_dir,
        fresh=fresh,
    )
    return stats.unique_entries


def ensure_index(
    wordlist: Path,
    algorithm: str,
    *,
    index_path: Path | None = None,
    memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
    workers: int | None = None,
    tmp_dir: Path | None = None,
    force: bool = False,
    quiet: bool = False,
) -> Path:
    """Return a valid sorted index path, building or rebuilding it when necessary."""
    target_index = index_path if index_path is not None else index_path_for(wordlist, algorithm)
    status = inspect_index(target_index, algorithm, wordlist)
    if not force and status.status == "ready":
        return target_index

    if not quiet:
        if status.status == "corrupted":
            print(f"Detected corrupted {algorithm.upper()} index ({status.reason}). Rebuilding safely...")
        elif status.status == "stale":
            print(f"Source wordlist changed ({status.reason}). Rebuilding {algorithm.upper()} index...")
        else:
            print(f"Building a sorted {algorithm.upper()} index for {wordlist.name}...")

    def _progress(phase: str, done: int, total: int | None) -> None:
        if quiet:
            return
        if phase == "hashing" and total:
            pct = min(100.0, (done / total) * 100.0)
            print(
                f"  Hashing & sorting chunks: {pct:5.1f}% ({format_bytes(done)} / {format_bytes(total)})",
                flush=True,
            )
        elif phase == "merging":
            print(f"  Merging {done} sorted run(s)...", flush=True)

    stats = build_index_with_stats(
        wordlist,
        target_index,
        algorithm,
        memory_limit_mb=memory_limit_mb,
        workers=workers,
        tmp_dir=tmp_dir,
        fresh=force,
        progress_callback=_progress if not quiet else None,
    )
    if not quiet:
        resumed_note = " (resumed from checkpoint)" if stats.resumed else ""
        print(
            f"Indexed {stats.unique_entries:,} unique passwords "
            f"({stats.total_entries:,} total, {stats.empty_lines:,} empty, "
            f"{stats.malformed_lines:,} malformed) in {stats.elapsed_seconds:.2f}s{resumed_note}."
        )
        if stats.malformed_samples:
            for sample in stats.malformed_samples:
                print(
                    f"  Warning: skipped malformed record at offset {sample.offset} "
                    f"({sample.byte_length} bytes): {sample.reason}"
                )
    return target_index


def find_password(
    index_path: Path,
    wordlist: Path,
    digest: bytes,
    algorithm: str,
) -> str | None:
    """Binary-search the memory-mapped HCIDX002 index and read only the matching password."""
    status = inspect_index(index_path, algorithm)
    if status.status != "ready":
        raise IndexCorruptionError(f"Invalid {algorithm.upper()} index {index_path}: {status.reason}")

    count = status.record_count
    if count == 0:
        return None

    record = _record_struct(algorithm)
    record_size = record.size
    digest_size = DIGEST_SIZES[algorithm]
    if len(digest) != digest_size:
        raise ValueError(f"Expected {digest_size}-byte {algorithm} digest, got {len(digest)} bytes")

    offset_len_struct = struct.Struct(">QI")

    with index_path.open("rb") as index_file, wordlist.open("rb") as word_file:
        with mmap.mmap(index_file.fileno(), 0, access=mmap.ACCESS_READ) as index:
            low = 0
            high = count - 1
            while low <= high:
                mid = (low + high) // 2
                pos = HEADER_SIZE + mid * record_size
                stored = index[pos : pos + digest_size]
                if stored == digest:
                    offset, length = offset_len_struct.unpack_from(index, pos + digest_size)
                    word_file.seek(offset)
                    return word_file.read(length).decode("utf-8", errors="replace")
                if stored < digest:
                    low = mid + 1
                else:
                    high = mid - 1
    return None
