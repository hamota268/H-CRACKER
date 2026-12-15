"""Bounded-memory batch hash processing and streaming result export.

A batch file is scanned first (statistics and invalid-line samples only), then
streamed a second time into temporary per-algorithm spool files.  Results are
written incrementally as JSON Lines.  Only one line and one result at a time
are held in memory, so large hash lists are processed without loading them
into RAM.  Invalid lines are preserved in the export rather than discarded.
"""

from __future__ import annotations

import csv
import json
import os
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Iterator

from hash_algorithms import ALL_ALGORITHMS, CANDIDATES_BY_HEX_LENGTH, resolve_algorithm
from hash_identify import HashIdentification, identify_hash, resolve_algorithm_for_hash
from hash_index import (
    DEFAULT_MEMORY_LIMIT_MB,
    HEADER_SIZE,
    FOOTER_SIZE,
    IndexCorruptionError,
    inspect_index,
)
from hash_index import find_password
from version import __version__

BatchProgress = Callable[[str, str | None, int, int | None], None]

CSV_FIELDS = (
    "line",
    "input_hash",
    "algorithm",
    "status",
    "password",
    "wordlist",
    "elapsed_ms",
    "error",
)


@dataclass(frozen=True)
class BatchScan:
    """Statistics from the validation pass over a batch hash file."""

    path: Path
    file_size: int
    total_lines: int
    blank_lines: int
    valid_lines: int
    invalid_lines: int
    by_length: dict[int, int]
    ambiguous_lengths: tuple[int, ...]
    forced_algorithm: str | None
    invalid_samples: tuple[dict[str, object], ...] = ()

    @property
    def ambiguous_length_details(self) -> list[dict[str, object]]:
        details: list[dict[str, object]] = []
        for length in self.ambiguous_lengths:
            candidates = CANDIDATES_BY_HEX_LENGTH.get(length, ())
            preferred = candidates[0] if candidates else None
            details.append(
                {
                    "hex_length": length,
                    "count": self.by_length.get(length, 0),
                    "candidates": candidates,
                    "preferred": preferred,
                }
            )
        return details

    def to_dict(self) -> dict[str, object]:
        return {
            "path": str(self.path),
            "file_size": self.file_size,
            "total_lines": self.total_lines,
            "blank_lines": self.blank_lines,
            "valid_lines": self.valid_lines,
            "invalid_lines": self.invalid_lines,
            "by_length": {str(k): v for k, v in sorted(self.by_length.items())},
            "ambiguous_lengths": list(self.ambiguous_lengths),
            "forced_algorithm": self.forced_algorithm,
            "invalid_samples": list(self.invalid_samples),
        }


@dataclass
class BatchRun:
    """Summary and on-disk locations of one batch processing run."""

    input_path: Path
    scan: BatchScan
    forced_algorithm: str | None
    wordlist_names: tuple[str, ...]
    first_match: bool
    build_missing: bool
    algorithm_map: dict[int, str]
    total_lines: int
    blank_lines: int
    valid_lines: int
    invalid_lines: int
    found: int
    not_found: int
    errors: int
    skipped: int
    elapsed_seconds: float
    lookup_seconds: float
    by_algorithm: dict[str, dict[str, object]] = field(default_factory=dict)
    warnings: tuple[str, ...] = ()
    index_info: dict[str, list[dict[str, object]]] = field(default_factory=dict)
    results_path: Path = Path()
    invalid_path: Path = Path()
    work_dir: Path = Path()
    generated_at: str = ""

    @property
    def processed(self) -> int:
        return self.found + self.not_found + self.errors + self.skipped

    @property
    def hashes_per_second(self) -> float:
        return self.processed / self.elapsed_seconds if self.elapsed_seconds > 0 else 0.0

    @property
    def lookup_hashes_per_second(self) -> float:
        return self.processed / self.lookup_seconds if self.lookup_seconds > 0 else 0.0

    def to_summary_dict(self) -> dict[str, object]:
        return {
            "input_path": str(self.input_path),
            "input_size_bytes": self.scan.file_size,
            "forced_algorithm": self.forced_algorithm,
            "algorithm_selection": {
                str(length): algorithm
                for length, algorithm in sorted(self.algorithm_map.items())
            },
            "wordlists": list(self.wordlist_names),
            "first_match": self.first_match,
            "build_missing": self.build_missing,
            "total_lines": self.total_lines,
            "blank_lines": self.blank_lines,
            "valid_lines": self.valid_lines,
            "invalid_lines": self.invalid_lines,
            "processed": self.processed,
            "found": self.found,
            "not_found": self.not_found,
            "errors": self.errors,
            "skipped": self.skipped,
            "elapsed_seconds": round(self.elapsed_seconds, 4),
            "lookup_seconds": round(self.lookup_seconds, 4),
            "hashes_per_second": round(self.hashes_per_second, 2),
            "lookup_hashes_per_second": round(self.lookup_hashes_per_second, 2),
            "by_algorithm": self.by_algorithm,
            "index_info": self.index_info,
            "warnings": list(self.warnings),
            "generated_at": self.generated_at,
        }


def _clean_line(text: str, line_no: int) -> str:
    cleaned = text.strip()
    if line_no == 1 and cleaned.startswith("\ufeff"):
        cleaned = cleaned[1:].strip()
    return cleaned


def _preview(raw_line: str, limit: int = 120) -> str:
    cleaned = raw_line.rstrip("\r\n")
    if len(cleaned) > limit:
        cleaned = cleaned[:limit] + "..."
    return cleaned


def _classify_line(
    raw_line: str, line_no: int, forced_algorithm: str | None
) -> tuple[str, str, HashIdentification | str]:
    """Return (kind, cleaned, identification-or-reason) for one input line."""
    cleaned = _clean_line(raw_line, line_no)
    if not cleaned:
        return ("blank", cleaned, "")
    identification = identify_hash(cleaned)
    if not identification.valid_hex or not identification.supported:
        return ("invalid", cleaned, identification.error or identification.summary())
    if forced_algorithm:
        try:
            resolve_algorithm_for_hash(identification, forced_algorithm)
        except ValueError as exc:
            return ("invalid", cleaned, str(exc))
    return ("valid", identification.normalized, identification)


def scan_batch_file(
    path: Path | str, *, forced_algorithm: str | None = None, sample_limit: int = 10
) -> BatchScan:
    """Stream a batch file once to count valid/invalid lines and ambiguities."""
    input_path = Path(path).expanduser().resolve()
    if not input_path.is_file():
        raise FileNotFoundError(f"Batch hash file not found: {input_path}")
    if input_path.stat().st_size == 0:
        raise ValueError(f"Batch hash file is empty: {input_path}")

    forced = resolve_algorithm(forced_algorithm).name if forced_algorithm else None
    total_lines = 0
    blank_lines = 0
    valid_lines = 0
    invalid_lines = 0
    by_length: dict[int, int] = {}
    ambiguous_lengths: set[int] = set()
    samples: list[dict[str, object]] = []

    with input_path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            total_lines += 1
            kind, cleaned, result = _classify_line(raw_line, line_no, forced)
            if kind == "blank":
                blank_lines += 1
            elif kind == "invalid":
                invalid_lines += 1
                if len(samples) < sample_limit:
                    samples.append(
                        {
                            "line": line_no,
                            "input": _preview(raw_line),
                            "reason": str(result),
                        }
                    )
            else:
                assert isinstance(result, HashIdentification)
                valid_lines += 1
                by_length[result.hex_length] = by_length.get(result.hex_length, 0) + 1
                if result.ambiguous:
                    ambiguous_lengths.add(result.hex_length)

    if total_lines == 0:
        raise ValueError(f"Batch hash file is empty: {input_path}")

    return BatchScan(
        path=input_path,
        file_size=input_path.stat().st_size,
        total_lines=total_lines,
        blank_lines=blank_lines,
        valid_lines=valid_lines,
        invalid_lines=invalid_lines,
        by_length=by_length,
        ambiguous_lengths=tuple(sorted(ambiguous_lengths)),
        forced_algorithm=forced,
        invalid_samples=tuple(samples),
    )


def resolve_batch_algorithm(
    identification: HashIdentification,
    forced_algorithm: str | None,
    algorithm_map: dict[int, str] | None = None,
) -> str:
    """Choose the algorithm for a validated batch hash line."""
    if forced_algorithm:
        return resolve_algorithm(forced_algorithm).name
    if not identification.valid_hex or not identification.supported:
        raise ValueError(identification.error or "Unsupported hash format.")
    if not identification.ambiguous:
        return identification.candidates[0]
    selection = algorithm_map.get(identification.hex_length) if algorithm_map else None
    if selection:
        selected = resolve_algorithm(selection).name
        if selected not in identification.candidates:
            raise ValueError(
                f"Algorithm {selection!r} cannot produce a {identification.hex_length}-character hash."
            )
        return selected
    assert identification.preferred is not None
    return identification.preferred


def _iter_jsonl(path: Path) -> Iterator[dict]:
    if not path.is_file():
        return
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def _prepare_lookup_plan(
    manager,
    records: list,
    algorithm: str,
    *,
    build_missing: bool,
    memory_limit_mb: int,
    workers: int | None,
    warnings: list[str],
    progress_callback: BatchProgress | None,
) -> tuple[list[tuple[object, Path, Path, object]], list[dict[str, object]]]:
    """Ensure indexes exist for one algorithm and return usable lookup targets."""
    plan: list[tuple[object, Path, Path, object]] = []
    info: list[dict[str, object]] = []

    for record in records:
        wordlist_path = Path(record.path)
        if not wordlist_path.is_file():
            message = (
                f"[{record.name}] source wordlist file is missing: {wordlist_path}"
            )
            warnings.append(message)
            info.append(
                {
                    "wordlist": record.name,
                    "algorithm": algorithm,
                    "status": "missing_wordlist",
                    "path": "",
                    "record_count": 0,
                    "index_size": 0,
                }
            )
            continue

        index_path = (
            Path(record.indexes[algorithm].path)
            if algorithm in record.indexes
            else manager.index_path_for_wordlist(record.name, algorithm)
        )
        status = inspect_index(index_path, algorithm, wordlist_path)

        if status.status != "ready":
            if not build_missing:
                warnings.append(
                    f"[{record.name}] {algorithm.upper()} index {status.status}: "
                    f"{status.reason} (skipped; --no-build equivalent)"
                )
                info.append(
                    {
                        "wordlist": record.name,
                        "algorithm": algorithm,
                        "status": status.status,
                        "path": str(index_path),
                        "record_count": status.record_count,
                        "index_size": status.index_size,
                    }
                )
                continue
            if progress_callback:
                progress_callback(f"indexing-{algorithm}", record.name, 0, None)
            force = status.status in {"corrupted", "incomplete", "stale"}
            try:
                manager.build_wordlist_index(
                    record.name,
                    algorithm,
                    force=force,
                    memory_limit_mb=memory_limit_mb,
                    workers=workers,
                    quiet=True,
                    progress_callback=(
                        (lambda phase, done, total, name=record.name: progress_callback(
                            f"indexing-{algorithm}:{phase}", name, done, total
                        ))
                        if progress_callback
                        else None
                    ),
                )
            except Exception as exc:  # preserve other wordlists, record the failure
                warnings.append(
                    f"[{record.name}] could not build {algorithm.upper()} index: {exc}"
                )
                info.append(
                    {
                        "wordlist": record.name,
                        "algorithm": algorithm,
                        "status": "build_failed",
                        "path": str(index_path),
                        "record_count": 0,
                        "index_size": 0,
                    }
                )
                continue
            index_path = manager.index_path_for_wordlist(record.name, algorithm)
            status = inspect_index(index_path, algorithm, wordlist_path)

        if status.status == "ready":
            plan.append((record, wordlist_path, index_path, status))
            info.append(
                {
                    "wordlist": record.name,
                    "algorithm": algorithm,
                    "status": "ready",
                    "path": str(index_path),
                    "record_count": status.record_count,
                    "index_size": status.index_size,
                }
            )
        else:
            warnings.append(
                f"[{record.name}] {algorithm.upper()} index not ready after build: "
                f"{status.status} ({status.reason})"
            )
            info.append(
                {
                    "wordlist": record.name,
                    "algorithm": algorithm,
                    "status": status.status,
                    "path": str(index_path),
                    "record_count": status.record_count,
                    "index_size": status.index_size,
                }
            )
    return plan, info


def run_batch(
    manager,
    scan: BatchScan,
    *,
    algorithm_map: dict[int, str] | None = None,
    wordlist_names: Iterable[str] | None = None,
    first_match: bool = True,
    build_missing: bool = True,
    memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
    workers: int | None = None,
    progress_callback: BatchProgress | None = None,
) -> BatchRun:
    """Process a scanned batch file, streaming results to temporary JSONL files.

    The caller owns cleanup and should call :func:`cleanup_batch_run` after any
    exports finish.
    """
    started = time.perf_counter()
    input_path = scan.path
    forced = scan.forced_algorithm

    if wordlist_names:
        records = [manager.get_wordlist(name) for name in wordlist_names]
    else:
        records = [record for record in manager.list_wordlists() if record.enabled]
    if not records:
        raise ValueError(
            "No wordlists selected. Register or enable a wordlist, or select one explicitly."
        )

    resolved_map: dict[int, str] = {}
    for length, algorithm in (algorithm_map or {}).items():
        resolved_map[int(length)] = resolve_algorithm(algorithm).name

    work_dir = Path(tempfile.mkdtemp(prefix="batch-", dir=manager.tmp_dir))
    invalid_path = work_dir / "invalid.jsonl"
    results_path = work_dir / "results.jsonl"
    group_paths = {algorithm: work_dir / f"group-{algorithm}.txt" for algorithm in ALL_ALGORITHMS}

    try:
        if progress_callback:
            progress_callback("grouping", None, 0, scan.total_lines)

        group_counts: dict[str, int] = {}
        handles: dict[str, object] = {}
        valid_seen = 0
        invalid_seen = 0
        try:
            with input_path.open(
                "r", encoding="utf-8", errors="replace", newline=""
            ) as source, invalid_path.open("w", encoding="utf-8") as invalid_out:
                for line_no, raw_line in enumerate(source, start=1):
                    kind, cleaned, result = _classify_line(raw_line, line_no, forced)
                    if kind == "blank":
                        continue
                    if kind == "invalid":
                        invalid_seen += 1
                        invalid_out.write(
                            json.dumps(
                                {
                                    "line": line_no,
                                    "input": _preview(raw_line),
                                    "reason": str(result),
                                },
                                ensure_ascii=False,
                            )
                            + "\n"
                        )
                        continue
                    assert isinstance(result, HashIdentification)
                    try:
                        algorithm = resolve_batch_algorithm(
                            result, forced, resolved_map
                        )
                    except ValueError as exc:
                        invalid_seen += 1
                        invalid_out.write(
                            json.dumps(
                                {
                                    "line": line_no,
                                    "input": _preview(raw_line),
                                    "reason": str(exc),
                                },
                                ensure_ascii=False,
                            )
                            + "\n"
                        )
                        continue
                    handle = handles.get(algorithm)
                    if handle is None:
                        handle = group_paths[algorithm].open("w", encoding="utf-8")
                        handles[algorithm] = handle
                    handle.write(f"{line_no}\t{cleaned}\n")
                    group_counts[algorithm] = group_counts.get(algorithm, 0) + 1
                    valid_seen += 1
                    if progress_callback and (
                        line_no % 1000 == 0 or line_no == scan.total_lines
                    ):
                        progress_callback(
                            "grouping", None, line_no, scan.total_lines
                        )
        finally:
            for handle in handles.values():
                handle.close()

        warnings: list[str] = []
        by_algorithm: dict[str, dict[str, object]] = {}
        index_info: dict[str, list[dict[str, object]]] = {}
        found = not_found = errors = skipped = 0
        lookup_seconds = 0.0
        processed = 0

        results_file = results_path.open("w", encoding="utf-8")
        try:
            for algorithm in ALL_ALGORITHMS:
                group_total = group_counts.get(algorithm, 0)
                if group_total == 0:
                    continue
                plan, info = _prepare_lookup_plan(
                    manager,
                    records,
                    algorithm,
                    build_missing=build_missing,
                    memory_limit_mb=memory_limit_mb,
                    workers=workers,
                    warnings=warnings,
                    progress_callback=progress_callback,
                )
                index_info[algorithm] = info
                algo_started = time.perf_counter()
                algo_found = algo_not_found = algo_errors = algo_skipped = 0
                group_done = 0

                with group_paths[algorithm].open("r", encoding="utf-8") as group_in:
                    for raw in group_in:
                        line_no_str, _, hash_hex = raw.rstrip("\n").partition("\t")
                        line_no = int(line_no_str)
                        group_done += 1
                        processed += 1
                        digest = bytes.fromhex(hash_hex)
                        row: dict[str, object] = {
                            "line": line_no,
                            "input_hash": hash_hex,
                            "algorithm": algorithm,
                            "status": "not_found",
                            "password": None,
                            "wordlist": None,
                            "elapsed_ms": 0.0,
                            "error": None,
                        }

                        if not plan:
                            row["status"] = "skipped"
                            row["error"] = "no usable index for the selected wordlists"
                            algo_skipped += 1
                            skipped += 1
                        else:
                            lookup_started = time.perf_counter()
                            row_errors: list[str] = []
                            matches: list[dict[str, object]] = []
                            for record, wordlist_path, index_path, _status in plan:
                                try:
                                    password = find_password(
                                        index_path, wordlist_path, digest, algorithm
                                    )
                                except (IndexCorruptionError, OSError, ValueError) as exc:
                                    row_errors.append(f"[{record.name}] {exc}")
                                    continue
                                if password is not None:
                                    matches.append(
                                        {
                                            "wordlist": record.name,
                                            "display_name": record.display_name,
                                            "password": password,
                                        }
                                    )
                                    if first_match:
                                        break
                            elapsed_lookup = time.perf_counter() - lookup_started
                            lookup_seconds += elapsed_lookup
                            row["elapsed_ms"] = round(elapsed_lookup * 1000.0, 4)
                            if matches:
                                first = matches[0]
                                row["status"] = "found"
                                row["password"] = first["password"]
                                row["wordlist"] = first["wordlist"]
                                row["wordlist_display"] = first["display_name"]
                                row["matches"] = matches
                                algo_found += 1
                                found += 1
                            elif row_errors:
                                row["status"] = "error"
                                row["error"] = "; ".join(row_errors)
                                algo_errors += 1
                                errors += 1
                            else:
                                algo_not_found += 1
                                not_found += 1

                        results_file.write(json.dumps(row, ensure_ascii=False) + "\n")
                        if progress_callback and (
                            group_done % 100 == 0 or group_done == group_total
                        ):
                            progress_callback(
                                "lookup", algorithm, group_done, group_total
                            )

                by_algorithm[algorithm] = {
                    "algorithm": algorithm,
                    "hashes": group_total,
                    "found": algo_found,
                    "not_found": algo_not_found,
                    "errors": algo_errors,
                    "skipped": algo_skipped,
                    "elapsed_seconds": round(time.perf_counter() - algo_started, 4),
                }
        finally:
            results_file.close()

        elapsed = time.perf_counter() - started
        return BatchRun(
            input_path=input_path,
            scan=scan,
            forced_algorithm=forced,
            wordlist_names=tuple(record.name for record in records),
            first_match=first_match,
            build_missing=build_missing,
            algorithm_map=dict(resolved_map),
            total_lines=scan.total_lines,
            blank_lines=scan.blank_lines,
            valid_lines=valid_seen,
            invalid_lines=invalid_seen,
            found=found,
            not_found=not_found,
            errors=errors,
            skipped=skipped,
            elapsed_seconds=elapsed,
            lookup_seconds=lookup_seconds,
            by_algorithm=by_algorithm,
            warnings=tuple(warnings),
            index_info=index_info,
            results_path=results_path,
            invalid_path=invalid_path,
            work_dir=work_dir,
            generated_at=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        )
    except BaseException:
        shutil.rmtree(work_dir, ignore_errors=True)
        raise


def cleanup_batch_run(run: BatchRun) -> None:
    """Remove temporary grouping files and JSONL spools after export."""
    shutil.rmtree(run.work_dir, ignore_errors=True)


def iter_results(run: BatchRun) -> Iterator[dict]:
    return _iter_jsonl(run.results_path)


def iter_invalid(run: BatchRun) -> Iterator[dict]:
    return _iter_jsonl(run.invalid_path)


def export_batch_run(run: BatchRun, destination: Path | str, fmt: str) -> Path:
    """Stream export a completed batch run as JSON, CSV, or TXT."""
    output_format = fmt.strip().lower()
    if output_format not in {"json", "csv", "txt"}:
        raise ValueError("Export format must be 'json', 'csv', or 'txt'.")
    destination_path = Path(destination).expanduser()
    if destination_path.is_dir():
        raise ValueError(f"Export destination is a directory: {destination_path}")
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    summary = run.to_summary_dict()

    if output_format == "json":
        with destination_path.open("w", encoding="utf-8") as out:
            out.write("{\n")
            out.write(f'  "tool": {{"name": "H-CRACKER", "version": "{__version__}"}},\n')
            out.write('  "format": "hcracker-batch-1",\n')
            out.write(f'  "generated_at": {json.dumps(run.generated_at)},\n')
            out.write(f'  "summary": {json.dumps(summary, ensure_ascii=False, indent=4)},\n')
            out.write('  "results": [\n')
            first = True
            for row in iter_results(run):
                if not first:
                    out.write(",\n")
                out.write("    " + json.dumps(row, ensure_ascii=False))
                first = False
            out.write("\n  ],\n")
            out.write('  "invalid": [\n')
            first = True
            for row in iter_invalid(run):
                if not first:
                    out.write(",\n")
                out.write("    " + json.dumps(row, ensure_ascii=False))
                first = False
            out.write("\n  ]\n}\n")
        return destination_path

    if output_format == "csv":
        with destination_path.open("w", encoding="utf-8", newline="") as out:
            writer = csv.DictWriter(out, fieldnames=CSV_FIELDS)
            writer.writeheader()
            for row in iter_results(run):
                writer.writerow(
                    {
                        "line": row.get("line"),
                        "input_hash": row.get("input_hash"),
                        "algorithm": row.get("algorithm"),
                        "status": row.get("status"),
                        "password": row.get("password") or "",
                        "wordlist": row.get("wordlist") or "",
                        "elapsed_ms": row.get("elapsed_ms"),
                        "error": row.get("error") or "",
                    }
                )
            for row in iter_invalid(run):
                writer.writerow(
                    {
                        "line": row.get("line"),
                        "input_hash": row.get("input"),
                        "algorithm": run.forced_algorithm or "",
                        "status": "invalid",
                        "password": "",
                        "wordlist": "",
                        "elapsed_ms": "",
                        "error": row.get("reason") or "",
                    }
                )
        return destination_path

    with destination_path.open("w", encoding="utf-8") as out:
        out.write("H-CRACKER batch processing report\n")
        out.write(f"Generated: {run.generated_at}\n")
        out.write(f"Input file: {run.input_path}\n")
        out.write(f"Input size: {run.scan.file_size} bytes\n")
        out.write(
            f"Lines: total={run.total_lines} blank={run.blank_lines} "
            f"valid={run.valid_lines} invalid={run.invalid_lines}\n"
        )
        out.write(
            f"Results: found={run.found} not_found={run.not_found} "
            f"errors={run.errors} skipped={run.skipped}\n"
        )
        out.write(
            f"Timing: elapsed={run.elapsed_seconds:.4f}s "
            f"lookup={run.lookup_seconds:.4f}s "
            f"hashes_per_second={run.hashes_per_second:.2f}\n"
        )
        out.write(
            f"Selection: wordlists={','.join(run.wordlist_names)} "
            f"first_match={run.first_match} build_missing={run.build_missing}\n"
        )
        if run.warnings:
            out.write("Warnings:\n")
            for warning in run.warnings:
                out.write(f"  - {warning}\n")
        out.write("\n")
        for row in iter_results(run):
            status = str(row.get("status", "")).upper()
            if status == "FOUND":
                out.write(
                    f"[FOUND] line={row.get('line')} hash={row.get('input_hash')} "
                    f"algorithm={row.get('algorithm')} password={row.get('password')!r} "
                    f"wordlist={row.get('wordlist')} elapsed_ms={row.get('elapsed_ms')}\n"
                )
                extra_matches = row.get("matches") or []
                if len(extra_matches) > 1:
                    for match in extra_matches[1:]:
                        out.write(
                            f"    also found in wordlist={match.get('wordlist')} "
                            f"password={match.get('password')!r}\n"
                        )
            elif status == "ERROR":
                out.write(
                    f"[ERROR] line={row.get('line')} hash={row.get('input_hash')} "
                    f"algorithm={row.get('algorithm')} error={row.get('error')}\n"
                )
            elif status == "SKIPPED":
                out.write(
                    f"[SKIPPED] line={row.get('line')} hash={row.get('input_hash')} "
                    f"algorithm={row.get('algorithm')} reason={row.get('error')}\n"
                )
            else:
                out.write(
                    f"[NOT FOUND] line={row.get('line')} hash={row.get('input_hash')} "
                    f"algorithm={row.get('algorithm')} elapsed_ms={row.get('elapsed_ms')}\n"
                )
        for row in iter_invalid(run):
            out.write(
                f"[INVALID] line={row.get('line')} input={row.get('input')!r} "
                f"reason={row.get('reason')}\n"
            )
    return destination_path


def batch_summary_lines(run: BatchRun) -> list[str]:
    """Compact human-readable summary lines for the TUI."""
    lines = [
        f"Lines scanned: {run.total_lines:,} "
        f"(valid {run.valid_lines:,}, invalid {run.invalid_lines:,}, blank {run.blank_lines:,})",
        f"Found: {run.found:,} | Not found: {run.not_found:,} | "
        f"Errors: {run.errors:,} | Skipped: {run.skipped:,}",
        f"Elapsed: {run.elapsed_seconds:.3f}s | Lookup time: {run.lookup_seconds:.3f}s | "
        f"Throughput: {run.hashes_per_second:.1f} hashes/s",
    ]
    return lines
