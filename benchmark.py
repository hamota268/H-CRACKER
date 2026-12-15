"""Controlled indexing and mmap-lookup benchmark harness.

The benchmark uses a temporary dataset (synthetic passwords or a caller-provided
wordlist) and never indexes a registered production wordlist automatically.
Reported numbers are measurements from the current run, not performance claims.
"""

from __future__ import annotations

import os
import struct
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Iterable

from hash_algorithms import (
    DIGEST_SIZES,
    PasswordEncodingError,
    digest_password_bytes,
    resolve_algorithm,
)
from hash_index import (
    DEFAULT_MEMORY_LIMIT_MB,
    PARALLEL_THRESHOLD_BYTES,
    build_index_with_stats,
    find_password,
)
from hcracker_paths import format_bytes
from system_info import process_peak_memory_bytes

BenchmarkProgress = Callable[[str, str, int, int | None], None]


@dataclass(frozen=True)
class BenchmarkResult:
    """One algorithm's measured build and lookup results."""

    algorithm: str
    entries: int
    source_size_bytes: int
    index_size_bytes: int
    record_size_bytes: int
    upgraded_build_sec: float
    legacy_build_sec: float | None
    lookups_tested: int
    lookups_matched: int
    avg_lookup_ms: float
    lookup_seconds_total: float
    throughput_lookups_per_sec: float
    peak_memory_bytes: int | None
    memory_measurement: str
    dataset_kind: str
    workers_effective: int

    def to_dict(self) -> dict:
        return asdict(self)


def _legacy_in_memory_build(wordlist: Path, index_path: Path, algorithm: str) -> int:
    """Baseline v1 in-memory packing and sort, used only for comparison."""
    digest_size = DIGEST_SIZES[algorithm]
    record = struct.Struct(f">{digest_size}sQI")
    packed: list[bytes] = []
    with wordlist.open("rb") as source:
        while True:
            line_offset = source.tell()
            line = source.readline()
            if not line:
                break
            password = line.rstrip(b"\r\n")
            if not password or b"\x00" in password:
                continue
            try:
                digest = digest_password_bytes(algorithm, password)
            except PasswordEncodingError:
                continue
            password_offset = line_offset + line.find(password)
            packed.append(record.pack(digest, password_offset, len(password)))
    packed.sort()
    with index_path.open("wb") as out:
        out.writelines(packed)
    return len(packed)


def _effective_workers(workers: int | None, source_size: int) -> int:
    if workers is not None:
        return max(1, workers)
    cpu_count = os.cpu_count() or 1
    return 1 if source_size < PARALLEL_THRESHOLD_BYTES else min(cpu_count, 4)


def _write_synthetic_dataset(
    path: Path, count: int, lookups: int
) -> list[tuple[bytes, bytes]]:
    """Write deterministic synthetic passwords and return selected lookup samples."""
    samples: list[tuple[bytes, bytes]] = []
    step = max(1, count // max(1, lookups))
    with path.open("wb") as handle:
        for index in range(count):
            password = f"P@ssword_{index:08d}_bench".encode("ascii")
            handle.write(password + b"\n")
            if index % step == 0 and len(samples) < lookups:
                samples.append((password, password))
    return samples


def _sample_real_wordlist(
    path: Path, lookups: int
) -> list[tuple[bytes, bytes]]:
    samples: list[tuple[bytes, bytes]] = []
    with path.open("rb") as handle:
        for index, line in enumerate(handle):
            password = line.rstrip(b"\r\n")
            if password and index % 997 == 0 and len(samples) < lookups:
                samples.append((password, password))
    return samples


def run_benchmark(
    *,
    algorithms: Iterable[str],
    count: int = 200_000,
    wordlist: Path | None = None,
    memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
    workers: int | None = None,
    lookups: int = 100,
    skip_legacy: bool = False,
    progress_callback: BenchmarkProgress | None = None,
) -> list[BenchmarkResult]:
    """Measure index build, index size, and mmap lookup for each algorithm."""
    algorithm_names = [resolve_algorithm(name).name for name in algorithms]
    if not algorithm_names:
        raise ValueError("At least one algorithm is required for benchmarking.")
    count = max(1, int(count))
    lookups = max(1, int(lookups))

    with tempfile.TemporaryDirectory(prefix="hcracker_bench_") as tmp_str:
        tmp = Path(tmp_str)
        if wordlist is not None:
            wordlist_path = Path(wordlist).expanduser().resolve()
            if not wordlist_path.is_file():
                raise FileNotFoundError(f"Wordlist not found: {wordlist_path}")
            dataset_kind = "file"
            samples = _sample_real_wordlist(wordlist_path, lookups)
        else:
            dataset_kind = "synthetic"
            wordlist_path = tmp / "synthetic.txt"
            samples = _write_synthetic_dataset(wordlist_path, count, lookups)

        if not samples:
            raise ValueError(
                "The benchmark dataset produced no lookup samples. "
                "Choose a larger --count or a non-empty wordlist."
            )

        results: list[BenchmarkResult] = []
        for algorithm in algorithm_names:
            index_path = tmp / f"benchmark.{algorithm}.idx"
            if progress_callback:
                progress_callback(algorithm, "build-start", 0, None)

            smap = digest_password_bytes
            legacy_build_sec: float | None = None
            build_started = time.perf_counter()
            stats = build_index_with_stats(
                wordlist_path,
                index_path,
                algorithm,
                memory_limit_mb=memory_limit_mb,
                workers=workers,
                tmp_dir=tmp / "runs",
                fresh=True,
                progress_callback=(
                    (lambda phase, done, total: progress_callback(algorithm, phase, done, total))
                    if progress_callback
                    else None
                ),
            )
            build_seconds = time.perf_counter() - build_started

            if progress_callback:
                progress_callback(algorithm, "lookup-start", 0, len(samples))

            lookup_started = time.perf_counter()
            hits = 0
            for index, (password, _) in enumerate(samples, start=1):
                digest = smap(algorithm, password)
                found = find_password(index_path, wordlist_path, digest, algorithm)
                if found == password.decode("utf-8", errors="replace"):
                    hits += 1
                if progress_callback and (index % 25 == 0 or index == len(samples)):
                    progress_callback(algorithm, "lookup", index, len(samples))
            lookup_seconds = time.perf_counter() - lookup_started
            peak = process_peak_memory_bytes()

            if not skip_legacy and wordlist_path.stat().st_size <= 150 * 1024 * 1024:
                legacy_index = tmp / f"legacy.{algorithm}.idx"
                legacy_started = time.perf_counter()
                _legacy_in_memory_build(wordlist_path, legacy_index, algorithm)
                legacy_build_sec = time.perf_counter() - legacy_started

            results.append(
                BenchmarkResult(
                    algorithm=algorithm,
                    entries=stats.unique_entries,
                    source_size_bytes=stats.source_size,
                    index_size_bytes=stats.index_size,
                    record_size_bytes=DIGEST_SIZES[algorithm] + 12,
                    upgraded_build_sec=round(build_seconds, 4),
                    legacy_build_sec=(
                        round(legacy_build_sec, 4) if legacy_build_sec is not None else None
                    ),
                    lookups_tested=len(samples),
                    lookups_matched=hits,
                    avg_lookup_ms=round(
                        (lookup_seconds / max(1, len(samples))) * 1000.0, 4
                    ),
                    lookup_seconds_total=round(lookup_seconds, 4),
                    throughput_lookups_per_sec=round(
                        len(samples) / lookup_seconds, 2
                    ) if lookup_seconds > 0 else 0.0,
                    peak_memory_bytes=peak,
                    memory_measurement=(
                        "OS-reported peak resident memory for this process since "
                        "startup (includes the interpreter and memory-mapped pages)"
                    ),
                    dataset_kind=dataset_kind,
                    workers_effective=_effective_workers(workers, stats.source_size),
                )
            )
            if progress_callback:
                progress_callback(algorithm, "done", 1, 1)

        return results


def format_result_line(result: BenchmarkResult) -> str:
    """Format one result as a compact human-readable block for the CLI."""
    legacy = (
        f"{result.legacy_build_sec:.4f}s"
        if result.legacy_build_sec is not None
        else "skipped"
    )
    return (
        f"[{result.algorithm.upper()}] entries={result.entries:,} "
        f"source={format_bytes(result.source_size_bytes)} "
        f"index={format_bytes(result.index_size_bytes)}\n"
        f"  Upgraded build: {result.upgraded_build_sec:.4f}s | "
        f"Legacy in-memory build: {legacy}\n"
        f"  Lookup accuracy: {result.lookups_matched}/{result.lookups_tested} | "
        f"Avg mmap lookup: {result.avg_lookup_ms:.4f} ms | "
        f"Throughput: {result.throughput_lookups_per_sec:.1f} lookups/s\n"
        f"  Peak process memory (OS-reported): {format_bytes(result.peak_memory_bytes)}"
    )
