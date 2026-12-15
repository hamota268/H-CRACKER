"""Shared TUI selection, index-preparation, and progress helpers."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Sequence

from hash_algorithms import ALL_ALGORITHMS, ALGORITHMS, resolve_algorithm
from hash_index import inspect_index
from hcracker_paths import format_bytes
from settings import (
    Settings,
    save_settings,
    write_bootstrap_data_dir,
)
from tui_types import TUIState


def persist_settings(state: TUIState, updated: Settings) -> Settings:
    """Validate, atomically save, and apply settings to the active session."""
    validated = updated.validated()
    data_dir_changed = validated.data_dir != state.settings.data_dir
    path = save_settings(validated, state.settings_path)
    if data_dir_changed:
        write_bootstrap_data_dir(validated.data_dir)
    applied = validated.with_runtime(path, ())
    state.settings = applied
    return applied


def print_wordlist_records(state: TUIState) -> None:
    console = state.console
    records = state.manager.list_wordlists()
    if not records:
        console.warn(
            "No wordlists are registered yet. Use Wordlist Manager to add one."
        )
        return
    rows = []
    for record in records:
        unique = (
            f"{record.num_unique_entries:,}"
            if record.num_unique_entries is not None
            else "-"
        )
        rows.append(
            [
                record.name,
                record.display_name,
                "yes" if record.enabled else "no",
                record.processing_status,
                format_bytes(record.file_size),
                unique,
                record.index_summary,
                format_bytes(record.total_index_size),
            ]
        )
    console.table(
        [
            "WORDLIST",
            "DISPLAY NAME",
            "ENABLED",
            "STATUS",
            "SIZE",
            "UNIQUE",
            "INDEXES",
            "IDX SIZE",
        ],
        rows,
    )


def _parse_wordlist_selection(
    state: TUIState, raw: str, records: list
) -> tuple[list[str] | None, str | None]:
    console = state.console
    text = raw.strip().lower()
    if text == "0":
        return None, None
    if text in {"a", "all", "*"}:
        enabled = [record.name for record in records if record.enabled]
        if not enabled:
            return None, "No wordlists are currently enabled."
        return enabled, None

    tokens = [token for token in text.replace(",", " ").split() if token]
    selected: list[str] = []
    for token in tokens:
        if token.isdigit():
            index = int(token)
            if not 1 <= index <= len(records):
                return None, f"Selection {token} is outside 1..{len(records)}."
            name = records[index - 1].name
        else:
            try:
                name = state.manager.get_wordlist(token).name
            except KeyError:
                return None, f"Unknown wordlist: {token}"
        if name not in selected:
            selected.append(name)
    if not selected:
        return None, "No wordlists selected."
    return selected, None


def choose_wordlists(
    state: TUIState,
    *,
    default_names: Sequence[str] | None = None,
    title: str = "Select Wordlists",
    prefer_enabled_defaults: bool = True,
) -> list[str] | None:
    """Let the user select one or more registered wordlists.

    Returns a list of canonical wordlist names, or ``None`` if cancelled.
    """
    console = state.console
    records = state.manager.list_wordlists()
    if not records:
        console.warn(
            "No wordlists registered. Register one from the Wordlist Manager first."
        )
        return None

    console.section(title)
    by_name = {record.name: record for record in records}
    numbered = [(str(index), record) for index, record in enumerate(records, start=1)]
    for key, record in numbered:
        state_text = "enabled" if record.enabled else "disabled"
        unique = (
            f"{record.num_unique_entries:,} unique"
            if record.num_unique_entries is not None
            else format_bytes(record.file_size)
        )
        console.write(
            f"  [{key:>2}] {record.name:<20} {record.display_name:<24} "
            f"{state_text:<8} {unique:<16} indexes: {record.index_summary}"
        )
    console.write("  [ a] All enabled wordlists")
    console.write("  [ 0] Cancel")
    console.write()

    default_list: list[str] = []
    if default_names:
        for name in default_names:
            try:
                resolved = state.manager.get_wordlist(name).name
            except KeyError:
                continue
            if resolved in by_name and (
                not prefer_enabled_defaults or by_name[resolved].enabled
            ):
                if resolved not in default_list:
                    default_list.append(resolved)
    if not default_list:
        default_list = [record.name for record in records if record.enabled]
    default_indices = ",".join(
        str(index)
        for index, record in enumerate(records, start=1)
        if record.name in default_list
    )
    default_input = default_indices or "a"

    while True:
        raw = console.ask(
            "Wordlists (numbers/names, comma-separated, 'a' = all enabled, 0 = cancel)",
            default=default_input,
        )
        selected, error = _parse_wordlist_selection(state, raw, records)
        if error:
            console.warn(error)
            continue
        return selected


def choose_algorithms(
    state: TUIState,
    *,
    default: Sequence[str],
    title: str = "Select Algorithms",
    allow_all: bool = True,
) -> list[str] | None:
    """Let the user choose one or more algorithms from the registry."""
    console = state.console
    console.section(title)
    console.table(
        ["ALGORITHM", "HEX LEN", "DIGEST", "RECORD", "BACKEND"],
        [
            [
                algorithm.name,
                algorithm.hex_length,
                f"{algorithm.digest_size} B",
                f"{algorithm.record_size} B",
                algorithm.backend,
            ]
            for algorithm in ALGORITHMS
        ],
    )
    console.write()
    all_hint = ", 'all' for every algorithm" if allow_all else ""
    console.write(f"  Enter comma-separated algorithm names{all_hint}; 0 cancels.")
    default_text = ",".join(default) if default else ALL_ALGORITHMS[0]
    while True:
        raw = console.ask("Algorithms", default=default_text)
        if raw.strip().lower() == "0":
            return None
        result: list[str] = []
        error: str | None = None
        for part in raw.split(","):
            name = part.strip()
            if not name:
                continue
            if name.lower() == "all":
                if not allow_all:
                    error = "'all' is not available here."
                    break
                candidates = list(ALL_ALGORITHMS)
            else:
                try:
                    candidates = [resolve_algorithm(name).name]
                except ValueError as exc:
                    error = str(exc)
                    break
            for candidate in candidates:
                if candidate not in result:
                    result.append(candidate)
        if error:
            console.warn(error)
            continue
        if not result:
            console.warn("Select at least one algorithm, or 0 to cancel.")
            continue
        return result


def build_progress_callback(state: TUIState, label: str):
    """Return an index-build progress callback that prints real progress."""
    console = state.console

    def callback(phase: str, done: int, total: int | None) -> None:
        if phase == "hashing" and total:
            console.progress_update(f"{label} hashing/sorting", done, total)
        elif phase == "merging":
            console.progress_update(
                f"{label} merging", done, None, extra=f"{done} sorted run(s)"
            )

    return callback


def prepare_lookup_indexes(
    state: TUIState,
    wordlist_names: Sequence[str],
    algorithm: str,
    *,
    build_missing: bool,
) -> tuple[list[str], list[str]]:
    """Ensure indexes exist for lookup, reusing the existing index engine.

    Returns ``(usable_wordlists, warnings)``.  Never deletes a valid index: a
    replacement is built by the existing atomic build path.
    """
    console = state.console
    usable: list[str] = []
    warnings: list[str] = []
    settings = state.settings
    workers = settings.workers or None

    for name in wordlist_names:
        record = state.manager.get_wordlist(name)
        wordlist_path = Path(record.path)
        if not wordlist_path.is_file():
            warnings.append(f"[{record.name}] wordlist file is missing: {wordlist_path}")
            continue
        index_path = (
            Path(record.indexes[algorithm].path)
            if algorithm in record.indexes
            else state.manager.index_path_for_wordlist(record.name, algorithm)
        )
        status = inspect_index(index_path, algorithm, wordlist_path)
        if status.status != "ready":
            if not build_missing:
                warnings.append(
                    f"[{record.name}] {algorithm.upper()} index {status.status}: "
                    f"{status.reason} (skipped because building is disabled)"
                )
                continue
            console.info(
                f"[{record.name}] Building {algorithm.upper()} index "
                f"({status.status}: {status.reason})..."
            )
            force = status.status in {"corrupted", "incomplete", "stale"}
            try:
                state.manager.build_wordlist_index(
                    record.name,
                    algorithm,
                    force=force,
                    memory_limit_mb=settings.memory_limit_mb,
                    workers=workers,
                    quiet=True,
                    progress_callback=build_progress_callback(
                        state, f"{record.name}:{algorithm}"
                    ),
                )
            except Exception as exc:  # report but continue other wordlists
                warnings.append(
                    f"[{record.name}] could not build {algorithm.upper()} index: {exc}"
                )
                console.progress_finish()
                continue
            console.progress_finish()
            index_path = state.manager.index_path_for_wordlist(record.name, algorithm)
            status = inspect_index(index_path, algorithm, wordlist_path)
        if status.status == "ready":
            usable.append(record.name)
        else:
            warnings.append(
                f"[{record.name}] {algorithm.upper()} index is not ready: "
                f"{status.status} ({status.reason})"
            )
    return usable, warnings


def index_info_rows(
    state: TUIState, wordlist_names: Iterable[str], algorithm: str
) -> list[list[object]]:
    """Collect index metadata rows for display after a lookup."""
    rows: list[list[object]] = []
    for name in wordlist_names:
        record = state.manager.get_wordlist(name)
        wordlist_path = Path(record.path)
        index_path = (
            Path(record.indexes[algorithm].path)
            if algorithm in record.indexes
            else state.manager.index_path_for_wordlist(record.name, algorithm)
        )
        status = inspect_index(index_path, algorithm, wordlist_path)
        rows.append(
            [
                record.name,
                status.status,
                f"{status.record_count:,}" if status.status == "ready" else "-",
                format_bytes(status.index_size),
                str(index_path),
            ]
        )
    return rows
