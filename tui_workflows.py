"""TUI workflows: hash lookup, batch processing, and algorithm manager."""

from __future__ import annotations

import time
from pathlib import Path

from batch import (
    batch_summary_lines,
    cleanup_batch_run,
    export_batch_run,
    iter_invalid,
    iter_results,
    run_batch,
    scan_batch_file,
)
from hash_algorithms import ALGORITHMS, get_algorithm, resolve_algorithm
from hash_identify import identify_hash
from hash_index import inspect_index
from hcracker_paths import format_bytes
from password_list import normalize_wordlist_path
from tui_common import (
    build_progress_callback,
    choose_algorithms,
    choose_wordlists,
    index_info_rows,
    persist_settings,
    prepare_lookup_indexes,
)
from tui_types import TUIState


def run_hash_lookup(state: TUIState) -> None:
    """Interactive single-hash lookup using the existing search engine."""
    console = state.console
    console.section(
        "Hash Lookup", "Identify a digest, select an algorithm and wordlists, then lookup"
    )
    raw_hash = console.ask("Enter a hexadecimal hash")
    if not raw_hash:
        return
    identification = identify_hash(raw_hash)
    if not identification.valid_hex or not identification.supported:
        console.error(identification.error or identification.summary())
        console.pause()
        return

    console.kv(
        [
            ("Input hash", identification.normalized),
            ("Digest length", f"{identification.hex_length} hex characters"),
        ]
    )
    for note in identification.notes:
        console.info(note)

    if identification.ambiguous:
        console.warn(
            f"Ambiguous digest length: {', '.join(name.upper() for name in identification.candidates)}"
        )
        options = [
            (name, get_algorithm(name).display_name)
            for name in identification.candidates
        ]
        chosen = console.choose(
            "Select the algorithm to test against the indexes",
            options,
            default=identification.preferred,
        )
        if chosen is None:
            return
        algorithm = str(chosen)
    else:
        algorithm = identification.candidates[0]
        console.success(
            f"One supported algorithm uses {identification.hex_length} hex characters: "
            f"{algorithm.upper()}"
        )

    digest = bytes.fromhex(identification.normalized)
    wordlists = choose_wordlists(
        state,
        default_names=state.settings.default_wordlists,
        title="Hash Lookup - Select Wordlists",
    )
    if not wordlists:
        return

    mode = console.choose(
        "Lookup behavior",
        [
            ("first", "Stop at the first matching wordlist"),
            ("all", "Search every selected wordlist and report all matches"),
        ],
        default=state.settings.default_lookup_mode,
    )
    if mode is None:
        return
    first_match = mode == "first"
    build_missing = console.confirm(
        "Build missing or stale indexes automatically if needed?", default=True
    )

    usable, warnings = prepare_lookup_indexes(
        state, wordlists, algorithm, build_missing=build_missing
    )
    if not usable:
        console.error("No usable indexes are available for this lookup.")
        for warning in warnings:
            console.warn(warning)
        console.pause()
        return

    try:
        summary = state.manager.search_hash(
            digest,
            algorithm,
            wordlist_names=usable,
            first_match=first_match,
            build_missing=False,
            memory_limit_mb=state.settings.memory_limit_mb,
            workers=state.settings.workers or None,
            quiet=True,
        )
    except (KeyError, ValueError, RuntimeError, OSError) as exc:
        console.error(f"Lookup failed: {exc}")
        console.pause()
        return

    for name, reason in summary.skipped_wordlists:
        warnings.append(f"[{name}] {reason}")

    console.section("Lookup Result")
    console.kv(
        [
            ("Input hash", identification.normalized),
            ("Selected algorithm", algorithm.upper()),
            ("Selected wordlists", ", ".join(wordlists)),
            ("Searched wordlists", ", ".join(summary.searched_wordlists) or "-"),
            ("Search mode", "first match" if first_match else "all wordlists"),
            ("Match status", "FOUND" if summary.matches else "NOT FOUND"),
            ("Execution time", f"{summary.total_elapsed_seconds:.6f} s"),
        ]
    )
    console.write()
    if summary.matches:
        for match in summary.matches:
            console.success(f"Recovered password: {match.password}")
            console.write(
                f"    Wordlist: {match.display_name} [{match.wordlist_name}]  "
                f"lookup {match.elapsed_seconds * 1000.0:.4f} ms"
            )
    else:
        console.warn(
            "No matching password was found in the searched indexes. "
            "The password may not be present in the selected wordlists."
        )

    console.section("Index Information")
    console.table(
        ["WORDLIST", "STATUS", "RECORDS", "SIZE", "INDEX FILE"],
        index_info_rows(state, usable, algorithm),
    )
    if warnings:
        console.section("Warnings")
        for warning in warnings:
            console.warn(warning)
    console.pause()


def _batch_progress(state: TUIState):
    console = state.console

    def callback(phase: str, algorithm: str | None, done: int, total: int | None) -> None:
        if phase == "grouping":
            console.progress_update("grouping input lines", done, total)
        elif phase.startswith("indexing"):
            label = f"indexing {algorithm or ''}".strip()
            if phase.endswith((":hashing", ":merging")):
                suffix = phase.rsplit(":", 1)[1]
                console.progress_update(
                    f"{label} {suffix}", done, total
                )
            else:
                console.progress_update(label, 0, None, extra=str(algorithm or ""))
        elif phase == "lookup":
            console.progress_update(f"lookup {algorithm}", done, total)

    return callback


def _run_batch_export(state: TUIState, run) -> None:
    console = state.console
    while True:
        if not console.confirm("Export batch results to a file?", default=True):
            if console.confirm("Discard results without exporting?", default=False):
                return
            continue
        default_ext = {"text": "txt"}.get(state.settings.output_format, state.settings.output_format)
        fmt = default_ext
        while True:
            raw_fmt = console.ask("Export format (json/csv/txt)", default=default_ext)
            normalized = raw_fmt.strip().lower()
            if normalized in {"json", "csv", "txt"}:
                fmt = normalized
                break
            console.warn("Enter json, csv, or txt.")
        stamp = time.strftime("%Y%m%d-%H%M%S")
        default_dest = state.data_dir / "exports" / f"batch-{stamp}.{fmt}"
        dest_text = console.ask("Export destination path", default=str(default_dest))
        if not dest_text.strip():
            continue
        destination = Path(normalize_wordlist_path(dest_text)).expanduser()
        try:
            exported = export_batch_run(run, destination, fmt)
        except (OSError, ValueError) as exc:
            console.error(f"Export failed: {exc}")
            continue
        console.success(f"Exported batch results ({fmt.upper()}): {exported}")
        console.warn(
            "Exports can contain recovered plaintext passwords; store and share them securely."
        )
        if not console.confirm("Export another format for this batch?", default=False):
            return


def run_batch_processing(state: TUIState) -> None:
    """Stream a file of hashes, identify algorithms, and process with indexes."""
    console = state.console
    console.section(
        "Batch Hash Processing",
        "Validate, group by algorithm, look up, track every line, and export results",
    )
    path_text = console.ask("Path to batch hash file")
    if not path_text:
        return
    input_path = Path(normalize_wordlist_path(path_text)).expanduser().resolve()
    if not input_path.is_file():
        console.error(f"Batch file not found: {input_path}")
        console.pause()
        return

    console.kv(
        [
            ("Input file", input_path),
            ("File size", format_bytes(input_path.stat().st_size)),
        ]
    )
    forced: str | None = None
    forced_raw = console.ask(
        "Force one algorithm for every hash (or 'auto' for identification)", default="auto"
    )
    if forced_raw.strip().lower() not in {"", "auto"}:
        try:
            forced = resolve_algorithm(forced_raw).name
        except ValueError as exc:
            console.error(str(exc))
            console.pause()
            return

    try:
        scan = scan_batch_file(input_path, forced_algorithm=forced)
    except (OSError, ValueError) as exc:
        console.error(f"Could not read batch file: {exc}")
        console.pause()
        return

    console.section("Batch Scan")
    console.kv(
        [
            ("Total lines", f"{scan.total_lines:,}"),
            ("Blank lines", f"{scan.blank_lines:,}"),
            ("Valid supported hashes", f"{scan.valid_lines:,}"),
            ("Invalid / unsupported lines", f"{scan.invalid_lines:,}"),
            ("Hex length groups", ", ".join(f"{length}: {count}" for length, count in sorted(scan.by_length.items())) or "-"),
        ]
    )
    if scan.invalid_samples:
        console.warn(
            "Invalid lines are preserved in the export; showing a sample:"
        )
        console.table(
            ["LINE", "INPUT", "REASON"],
            [
                [sample["line"], sample["input"], sample["reason"]]
                for sample in scan.invalid_samples
            ],
        )

    algorithm_map: dict[int, str] = {}
    if forced is None:
        for detail in scan.ambiguous_length_details:
            candidates = detail["candidates"]
            length = detail["hex_length"]
            assert isinstance(candidates, tuple)
            options = [
                (name, get_algorithm(name).display_name) for name in candidates
            ]
            chosen = console.choose(
                f"{length}-character hashes ({detail['count']} lines): select algorithm",
                options,
                default=detail["preferred"],
            )
            if chosen is None:
                return
            algorithm_map[int(length)] = str(chosen)

    wordlists = choose_wordlists(
        state,
        default_names=state.settings.default_wordlists,
        title="Batch Hash Processing - Select Wordlists",
    )
    if not wordlists:
        return
    mode = console.choose(
        "Batch lookup behavior",
        [
            ("first", "Stop at the first matching wordlist per hash"),
            ("all", "Check every selected wordlist for each hash"),
        ],
        default=state.settings.default_lookup_mode,
    )
    if mode is None:
        return
    build_missing = console.confirm(
        "Build missing or stale indexes when needed?", default=True
    )
    console.info(
        "Processing streams input into temporary per-algorithm spools; only one line "
        "and one result are held in memory at a time."
    )

    run = None
    try:
        run = run_batch(
            state.manager,
            scan,
            algorithm_map=algorithm_map,
            wordlist_names=wordlists,
            first_match=(mode == "first"),
            build_missing=build_missing,
            memory_limit_mb=state.settings.memory_limit_mb,
            workers=state.settings.workers or None,
            progress_callback=_batch_progress(state),
        )
    except (KeyError, ValueError, OSError, RuntimeError) as exc:
        console.progress_finish()
        console.error(f"Batch processing failed: {exc}")
        console.pause()
        return
    finally:
        console.progress_finish()

    try:
        console.section("Batch Results")
        for line in batch_summary_lines(run):
            console.write("  " + line)
        if run.by_algorithm:
            console.write()
            console.table(
                ["ALGORITHM", "HASHES", "FOUND", "NOT FOUND", "ERRORS", "SKIPPED", "TIME (s)"],
                [
                    [
                        algorithm,
                        data["hashes"],
                        data["found"],
                        data["not_found"],
                        data["errors"],
                        data["skipped"],
                        f"{data['elapsed_seconds']:.3f}",
                    ]
                    for algorithm, data in sorted(run.by_algorithm.items())
                ],
                aligns=["l", "r", "r", "r", "r", "r", "r"],
            )
        console.write()
        console.kv(
            [
                ("Wordlists", ", ".join(run.wordlist_names)),
                ("Lookup behavior", "first match" if run.first_match else "all wordlists"),
                ("Hashes per second", f"{run.hashes_per_second:.2f} (wall clock)"),
                ("Lookup throughput", f"{run.lookup_hashes_per_second:.2f} hashes/s"),
            ]
        )
        sample_results = []
        for row in iter_results(run):
            sample_results.append(
                [
                    row.get("line"),
                    row.get("algorithm"),
                    row.get("status"),
                    row.get("password") or row.get("error") or "-",
                    row.get("wordlist") or "-",
                ]
            )
            if len(sample_results) >= 8:
                break
        if sample_results:
            console.write()
            console.info("First result rows (full details are in the export):")
            console.table(
                ["LINE", "ALGORITHM", "STATUS", "RESULT", "WORDLIST"], sample_results
            )
        invalid_examples = []
        for row in iter_invalid(run):
            invalid_examples.append([row.get("line"), row.get("input"), row.get("reason")])
            if len(invalid_examples) >= 5:
                break
        if invalid_examples:
            console.write()
            console.info("Invalid input rows (all are preserved in exports):")
            console.table(["LINE", "INPUT", "REASON"], invalid_examples)
        if run.warnings:
            console.section("Warnings")
            for warning in run.warnings:
                console.warn(warning)

        _run_batch_export(state, run)
    finally:
        cleanup_batch_run(run)
        console.info("Temporary batch files cleaned up.")
    console.pause()


def run_algorithm_manager(state: TUIState) -> None:
    """Display the centralized algorithm registry and per-algorithm details."""
    console = state.console
    while True:
        console.section(
            "Hash Algorithm Manager",
            "Central algorithm registry used by indexing, lookup, batch, and benchmarking",
        )
        console.table(
            ["NAME", "ALIASES", "HEX", "DIGEST", "RECORD", "BACKEND"],
            [
                [
                    algorithm.name,
                    ", ".join(algorithm.aliases) or "-",
                    algorithm.hex_length,
                    f"{algorithm.digest_size} B",
                    f"{algorithm.record_size} B",
                    algorithm.backend,
                ]
                for algorithm in ALGORITHMS
            ],
        )
        console.write()
        raw = console.ask(
            "Algorithm name or number for details (0 = back to dashboard)"
        )
        if raw.strip() in {"", "0"}:
            return
        if raw.strip().isdigit():
            index = int(raw.strip())
            if not 1 <= index <= len(ALGORITHMS):
                console.warn(f"Enter a number from 1 to {len(ALGORITHMS)}, or a name.")
                continue
            algorithm = ALGORITHMS[index - 1]
        else:
            try:
                algorithm = resolve_algorithm(raw)
            except ValueError as exc:
                console.warn(str(exc))
                continue

        _algorithm_detail_loop(state, algorithm)


def _algorithm_detail_loop(state: TUIState, algorithm) -> None:
    console = state.console
    while True:
        console.section(f"Algorithm: {algorithm.display_name}", algorithm.description)
        console.kv(
            [
                ("Canonical name", algorithm.name),
                ("Aliases", ", ".join(algorithm.aliases) or "-"),
                ("Digest size", f"{algorithm.digest_size} bytes ({algorithm.hex_length} hex chars)"),
                ("Index record size", algorithm.describe_index_record()),
                ("HCIDX002 algorithm ID", algorithm.algorithm_id),
                ("Backend", algorithm.backend),
                ("Input policy", algorithm.input_policy),
                ("Test vector ('password')", algorithm.digest_text("password").hex()),
            ]
        )
        console.write()
        choice = console.menu(
            f"{algorithm.display_name} actions",
            [
                ("1", "Compute digest for text", "Compute this algorithm's digest locally (not a lookup)"),
                ("2", "Set as default algorithm", "Save to H-CRACKER settings"),
                ("3", "Show indexes for this algorithm", "Inspect per-wordlist index status"),
                ("4", "Build missing indexes", "Build missing/stale indexes for selected wordlists"),
            ],
            back_label="Back to algorithm list",
        )
        if choice == "0":
            return
        if choice == "1":
            text = console.ask_line(
                "Password text to hash (not stored; leading/trailing spaces preserved)"
            )
            digest_hex = algorithm.digest_text(text).hex()
            console.success(f"{algorithm.display_name}: {digest_hex}")
            console.info(
                "This computes a digest only; it does not verify against any indexed wordlist."
            )
            console.pause()
        elif choice == "2":
            if not console.confirm(
                f"Set {algorithm.display_name} as the default algorithm in settings?",
                default=False,
            ):
                continue
            updated = state.settings.copy()
            updated.default_algorithm = algorithm.name
            try:
                persist_settings(state, updated)
            except (OSError, ValueError) as exc:
                console.error(f"Could not save settings: {exc}")
            else:
                console.success(
                    f"Default algorithm set to {algorithm.display_name}."
                )
            console.pause()
        elif choice == "3":
            records = state.manager.list_wordlists()
            if not records:
                console.warn("No wordlists registered.")
            else:
                rows = []
                for record in records:
                    wordlist_path = Path(record.path)
                    index_path = (
                        Path(record.indexes[algorithm.name].path)
                        if algorithm.name in record.indexes
                        else state.manager.index_path_for_wordlist(record.name, algorithm.name)
                    )
                    status = inspect_index(index_path, algorithm.name, wordlist_path)
                    rows.append(
                        [
                            record.name,
                            status.status,
                            f"{status.record_count:,}" if status.status == "ready" else "-",
                            format_bytes(status.index_size),
                            status.reason,
                        ]
                    )
                console.table(
                    ["WORDLIST", "STATUS", "RECORDS", "INDEX SIZE", "REASON"], rows
                )
            console.pause()
        elif choice == "4":
            names = choose_wordlists(
                state,
                default_names=state.settings.default_wordlists,
                title=f"Build {algorithm.display_name} Indexes - Select Wordlists",
            )
            if not names:
                continue
            usable, warnings = prepare_lookup_indexes(
                state, names, algorithm.name, build_missing=True
            )
            for warning in warnings:
                console.warn(warning)
            if usable:
                console.success(
                    f"{algorithm.display_name} indexes ready for: {', '.join(usable)}"
                )
            console.pause()
