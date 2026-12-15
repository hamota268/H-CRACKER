"""TUI wordlist and index management workflows."""

from __future__ import annotations

from pathlib import Path

from hash_algorithms import ALGORITHMS
from hash_index import inspect_index
from hcracker_paths import format_bytes
from password_list import normalize_wordlist_path
from wordlist_manager import (
    DEFAULT_INDEX_ALGORITHMS,
    PRESET_WORDLISTS,
    WordlistManager,
)
from tui_common import (
    build_progress_callback,
    choose_algorithms,
    choose_wordlists,
    print_wordlist_records,
)
from tui_types import TUIState


def _pick_wordlist(
    state: TUIState, prompt: str = "Wordlist name or number"
):
    """Prompt for one registered wordlist and resolve it."""
    console = state.console
    records = state.manager.list_wordlists()
    if not records:
        console.warn("No wordlists are registered yet.")
        return None
    console.table(
        ["#", "NAME", "DISPLAY NAME", "STATE", "SIZE"],
        [
            [
                str(index),
                record.name,
                record.display_name,
                "enabled" if record.enabled else "disabled",
                format_bytes(record.file_size),
            ]
            for index, record in enumerate(records, start=1)
        ],
    )
    while True:
        raw = console.ask(f"{prompt} (0 = cancel)")
        text = raw.strip()
        if text in {"", "0"}:
            return None
        if text.isdigit():
            index = int(text)
            if 1 <= index <= len(records):
                return records[index - 1]
            console.warn(f"Enter a number from 1 to {len(records)}.")
            continue
        try:
            return state.manager.get_wordlist(text)
        except KeyError as exc:
            console.warn(str(exc))


def _ask_index_choice(
    state: TUIState, *, title: str, default: tuple[str, ...]
) -> list[str]:
    """Ask whether to build indexes now and which algorithms to use."""
    console = state.console
    if not console.confirm(
        f"{title} (choose algorithms next)?", default=False
    ):
        return []
    selected = choose_algorithms(state, default=default, title="Select Algorithms")
    return selected or []


def _show_record(console, record) -> None:
    console.kv(
        [
            ("Wordlist", f"{record.display_name} [{record.name}]"),
            ("Path", record.path),
            ("Enabled", "yes" if record.enabled else "no"),
            ("Status", record.processing_status),
            ("File size", format_bytes(record.file_size)),
            (
                "Total entries",
                f"{record.num_entries:,}" if record.num_entries is not None else "-",
            ),
            (
                "Unique entries",
                f"{record.num_unique_entries:,}"
                if record.num_unique_entries is not None
                else "-",
            ),
            (
                "Empty lines",
                f"{record.empty_lines:,}" if record.empty_lines is not None else "-",
            ),
            (
                "Malformed lines",
                f"{record.malformed_lines:,}"
                if record.malformed_lines is not None
                else "-",
            ),
            ("Source URL", record.source_url or "-"),
            ("Archive path", record.archive_path or "-"),
            ("SHA-256", record.sha256 or "-"),
            ("Imported", record.import_date),
            ("Last modified", record.last_modified or "-"),
            ("Indexes", record.index_summary),
        ]
    )


def _wordlist_add_local(state: TUIState) -> None:
    console = state.console
    console.section("Add Local Wordlist", "Register an existing wordlist file from this computer")
    raw = console.ask("Path to local wordlist file")
    if not raw.strip():
        return
    path = normalize_wordlist_path(raw)
    if not path.is_file():
        console.error(f"Wordlist file not found: {path}")
        console.pause()
        return
    if path.stat().st_size == 0:
        console.error(f"Wordlist file is empty: {path}")
        console.pause()
        return

    default_name = path.stem
    name = console.ask("Registry name (short slug)", default=default_name)
    display_name = console.ask("Display name", default=name or default_name)
    enabled = console.confirm("Enable for default multi-wordlist searches?", default=True)
    algorithms = _ask_index_choice(
        state,
        title="Build indexes immediately",
        default=DEFAULT_INDEX_ALGORITHMS,
    )

    try:
        record = state.manager.add_local_wordlist(
            path,
            name=name.strip() or default_name,
            display_name=display_name.strip() or name.strip() or default_name,
            enabled=enabled,
            algorithms=algorithms,
            memory_limit_mb=state.settings.memory_limit_mb,
            workers=state.settings.workers or None,
            quiet=True,
            progress_callback=(
                build_progress_callback(state, f"{name.strip() or default_name}")
                if algorithms
                else None
            ),
        )
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        console.progress_finish()
        console.error(f"Could not add wordlist: {exc}")
        console.pause()
        return
    console.progress_finish()
    console.success(
        f"Registered {record.name!r} ({record.display_name}): "
        f"{format_bytes(record.file_size)}, indexes: {record.index_summary}"
    )
    console.pause()


def _wordlist_add_remote(state: TUIState) -> None:
    console = state.console
    console.section(
        "Download Wordlist from URL",
        "Supports plain text, .zip, and .7z archives with safe extraction",
    )
    url = console.ask("HTTP/HTTPS URL to a wordlist or archive").strip()
    if not url:
        return
    if not url.lower().startswith(("http://", "https://")):
        console.error("Only http:// and https:// URLs are supported.")
        console.pause()
        return
    name = console.ask("Registry name (blank = derive from URL)", default="")
    display_name = console.ask("Display name (blank = registry name)", default="")
    sha256 = console.ask(
        "Expected SHA-256 checksum (optional, blank skips verification)", default=""
    )
    archive_member = ""
    if url.split("?", 1)[0].lower().endswith((".zip", ".7z")):
        archive_member = console.ask(
            "Expected filename inside the archive (optional)", default=""
        )

    console.warn(f"Network access: H-CRACKER will connect to {url}")
    console.warn("Download size is not known before the request; check disk space first.")
    if not console.confirm("Download and register this wordlist now?", default=False):
        console.info("Cancelled; nothing was downloaded.")
        return

    algorithms = _ask_index_choice(
        state,
        title="Build indexes after download",
        default=DEFAULT_INDEX_ALGORITHMS,
    )
    console.info("Downloading and extracting; progress output is suppressed in the TUI.")
    try:
        record = state.manager.install_from_url(
            url,
            name=name.strip() or None,
            display_name=display_name.strip() or None,
            expected_sha256=sha256.strip() or None,
            expected_member=archive_member.strip() or None,
            algorithms=algorithms,
            memory_limit_mb=state.settings.memory_limit_mb,
            workers=state.settings.workers or None,
            quiet=True,
        )
    except (OSError, ValueError, KeyError, RuntimeError, SystemExit) as exc:
        console.error(f"Download/import failed: {exc}")
        console.pause()
        return
    console.success(
        f"Registered {record.name!r} ({record.display_name}): "
        f"{format_bytes(record.file_size)}, indexes: {record.index_summary}"
    )
    console.pause()


def _wordlist_preset_flow(state: TUIState, preset_key: str | None = None) -> None:
    console = state.console
    if preset_key is None:
        console.section(
            "Install Built-in Preset",
            "Presets download from external hosts only after explicit confirmation",
        )
        keys = sorted(PRESET_WORDLISTS)
        console.table(
            ["PRESET", "NAME", "DESCRIPTION"],
            [
                [
                    key,
                    PRESET_WORDLISTS[key]["display_name"],
                    PRESET_WORDLISTS[key]["description"],
                ]
                for key in keys
            ],
        )
        chosen = console.choose(
            "Select a preset",
            [(key, f"{PRESET_WORDLISTS[key]['display_name']} - {PRESET_WORDLISTS[key]['description']}") for key in keys],
        )
        if chosen is None:
            return
        preset_key = str(chosen)
    preset = PRESET_WORDLISTS[preset_key]

    console.section(
        f"Install Preset: {preset['display_name']}",
        preset["description"],
    )
    console.kv(
        [
            ("Registry name", preset["name"]),
            ("Source URL", preset["source_url"]),
            ("Output file", preset["filename"]),
        ]
    )
    if preset_key in {"weakpass-breach", "rockyou"}:
        console.warn(
            "This is a large dataset. Downloading, extracting, and indexing can take "
            "a long time and significant disk space."
        )
    archive_hint = ""
    if preset["archive_filename"]:
        archive_hint = console.ask(
            "Path to an existing local archive (blank = download from URL)", default=""
        ).strip()
    console.warn(
        f"Network access: H-CRACKER will download {preset['display_name']} from "
        f"{preset['source_url']} unless a local archive was supplied."
    )
    if not console.confirm(
        f"Install {preset['display_name']} now?", default=False
    ):
        console.info("Cancelled; nothing was downloaded or changed.")
        return

    algorithms = _ask_index_choice(
        state,
        title="Build indexes after install",
        default=(state.settings.default_algorithm,),
    )
    archive_path = None
    if archive_hint:
        candidate = normalize_wordlist_path(archive_hint)
        if not candidate.is_file():
            console.error(f"Archive file not found: {candidate}")
            console.pause()
            return
        archive_path = candidate
    try:
        record = state.manager.install_preset(
            preset_key,
            archive_path=archive_path,
            algorithms=algorithms,
            memory_limit_mb=state.settings.memory_limit_mb,
            workers=state.settings.workers or None,
            quiet=True,
        )
    except (OSError, ValueError, KeyError, RuntimeError, SystemExit) as exc:
        console.error(f"Preset install failed: {exc}")
        console.pause()
        return
    console.success(
        f"Installed {record.name!r} ({record.display_name}): "
        f"{format_bytes(record.file_size)}, indexes: {record.index_summary}"
    )
    console.pause()


def _wordlist_toggle(state: TUIState) -> None:
    console = state.console
    console.section("Enable or Disable Wordlist")
    record = _pick_wordlist(state)
    if record is None:
        return
    if record.enabled:
        if not console.confirm(
            f"Disable {record.display_name} [{record.name}] for default searches?",
            default=True,
        ):
            return
        state.manager.set_enabled(record.name, False)
        console.success(f"Wordlist {record.name!r} is now disabled.")
    else:
        if not console.confirm(
            f"Enable {record.display_name} [{record.name}] for default searches?",
            default=True,
        ):
            return
        state.manager.set_enabled(record.name, True)
        console.success(f"Wordlist {record.name!r} is now enabled.")
    console.pause()


def _wordlist_verify(state: TUIState) -> None:
    console = state.console
    console.section("Verify Wordlists", "Check files, modification state, checksums, and indexes")
    names = choose_wordlists(
        state,
        default_names=None,
        title="Verify Wordlists - Select Wordlists",
        prefer_enabled_defaults=False,
    )
    if not names:
        return
    verify_checksum = console.confirm(
        "Recompute and verify SHA-256 checksums? (slower for large files)", default=False
    )
    verify_index = console.confirm(
        "Deep-verify index checksum footers and sort order? (slower)", default=False
    )
    try:
        results = state.manager.check_wordlists(
            names, verify_checksum=verify_checksum, verify_index=verify_index
        )
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        console.error(f"Verification failed: {exc}")
        console.pause()
        return

    rows = []
    has_issue = False
    for result in results:
        ready = sum(
            1
            for status in result.index_statuses.values()
            if status.status == "ready"
        )
        issue_text = "; ".join(result.notes) if result.notes else "none"
        if result.notes:
            has_issue = True
        rows.append(
            [
                result.name,
                "yes" if result.file_exists else "NO",
                "modified" if result.file_modified else "ok",
                result.processing_status,
                f"{ready}/{len(result.index_statuses)}",
                issue_text,
            ]
        )
    console.table(
        ["WORDLIST", "FILE", "SOURCE", "STATUS", "INDEXES", "NOTES"], rows
    )
    if has_issue:
        console.warn("Some checks reported notes; review them above before relying on indexes.")
    else:
        console.success("No problems were reported for the selected wordlists.")
    console.pause()


def _wordlist_remove(state: TUIState) -> None:
    console = state.console
    console.section(
        "Remove Wordlist",
        "Removes the registry entry; file deletion is optional and requires confirmation",
    )
    record = _pick_wordlist(state)
    if record is None:
        return
    _show_record(console, record)
    console.write()
    if not console.confirm(
        f"Remove {record.name!r} from the registry?", default=False
    ):
        console.info("Cancelled.")
        return

    delete_indexes = console.confirm(
        "Also delete generated index files for this wordlist?", default=False
    )
    delete_files = console.confirm(
        "Also delete the managed wordlist/archive files inside the data directory?",
        default=False,
    )
    if delete_files:
        console.warn(
            "Managed files inside the data directory will be permanently deleted: "
            f"{record.path} and any archive at {record.archive_path or '-'}"
        )
        if not console.confirm("Confirm permanent file deletion?", default=False):
            delete_files = False
            console.info("File deletion was cancelled; only the registry entry will be removed.")
    try:
        removed = state.manager.remove_wordlist(
            record.name,
            delete_files=delete_files,
            delete_indexes=delete_indexes,
        )
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        console.error(f"Could not remove wordlist: {exc}")
        console.pause()
        return
    console.success(
        f"Removed {removed.name!r} from the registry "
        f"(indexes deleted: {'yes' if delete_indexes else 'no'}, "
        f"files deleted: {'yes' if delete_files else 'no'})."
    )
    console.pause()


def _index_rows_for(state: TUIState, records) -> list[list[object]]:
    rows: list[list[object]] = []
    for record in records:
        wordlist_path = Path(record.path)
        exists = wordlist_path.is_file()
        for algorithm in ALGORITHMS:
            index_path = state.manager.index_path_for_wordlist(
                record.name, algorithm.name
            )
            status = inspect_index(
                index_path,
                algorithm.name,
                wordlist_path if exists else None,
            )
            rows.append(
                [
                    record.name,
                    algorithm.name,
                    status.status,
                    f"{status.record_count:,}" if status.status == "ready" else "-",
                    format_bytes(status.index_size) if status.index_size else "-",
                    status.reason,
                ]
            )
    return rows


def _index_inventory(state: TUIState) -> None:
    console = state.console
    console.section("Index Inventory", "Status of every registered wordlist and algorithm")
    records = state.manager.list_wordlists()
    if not records:
        console.warn("No wordlists are registered yet.")
        console.pause()
        return
    console.table(
        ["WORDLIST", "ALGORITHM", "STATUS", "RECORDS", "SIZE", "REASON"],
        _index_rows_for(state, records),
    )
    console.pause()


def _index_build_selected(
    state: TUIState, *, force: bool
) -> None:
    console = state.console
    title = "Rebuild Indexes" if force else "Build Missing/Stale Indexes"
    console.section(
        title,
        "Indexes are validated before building; valid ones are reused unless rebuilding",
    )
    names = choose_wordlists(
        state,
        default_names=None,
        title=f"{title} - Select Wordlists",
        prefer_enabled_defaults=False,
    )
    if not names:
        return
    algorithms = choose_algorithms(
        state,
        default=DEFAULT_INDEX_ALGORITHMS,
        title=f"{title} - Select Algorithms",
    )
    if not algorithms:
        return
    if force:
        console.warn(
            "Rebuilding replaces each existing index only after the new index is "
            "successfully written (atomic replacement). This can take a long time."
        )
        if not console.confirm(
            "Rebuild the selected indexes now?", default=False
        ):
            console.info("Cancelled.")
            return

    summary_rows = []
    reused = 0
    rebuilt = 0
    failed = 0
    for name in names:
        record = state.manager.get_wordlist(name)
        wordlist_path = Path(record.path)
        if not wordlist_path.is_file():
            failed += 1
            summary_rows.append([name, "*", "missing wordlist file"])
            console.error(f"[{name}] source wordlist file is missing: {wordlist_path}")
            continue
        for algorithm in algorithms:
            index_path = state.manager.index_path_for_wordlist(name, algorithm)
            status = inspect_index(index_path, algorithm, wordlist_path)
            need = force or status.status != "ready"
            if not need:
                reused += 1
                summary_rows.append(
                    [name, algorithm, "reused", f"{status.record_count:,}"]
                )
                continue
            console.info(
                f"[{name}] {'Rebuilding' if force else 'Building'} {algorithm.upper()} index "
                f"({status.status}: {status.reason})..."
            )
            try:
                stats = state.manager.build_wordlist_index(
                    name,
                    algorithm,
                    force=force or status.status in {"corrupted", "incomplete", "stale"},
                    memory_limit_mb=state.settings.memory_limit_mb,
                    workers=state.settings.workers or None,
                    quiet=True,
                    progress_callback=build_progress_callback(
                        state, f"{name}:{algorithm}"
                    ),
                )
            except Exception as exc:  # keep processing other targets
                console.progress_finish()
                failed += 1
                summary_rows.append([name, algorithm, "failed", str(exc)])
                console.error(f"[{name}] {algorithm.upper()} index failed: {exc}")
                continue
            console.progress_finish()
            if stats is None:
                reused += 1
                summary_rows.append(
                    [name, algorithm, "reused", f"{status.record_count:,}"]
                )
            else:
                rebuilt += 1
                malformed = (
                    f", {stats.malformed_lines:,} malformed skipped"
                    if stats.malformed_lines
                    else ""
                )
                console.success(
                    f"[{name}] {algorithm.upper()} index ready: "
                    f"{stats.unique_entries:,} unique / {stats.total_entries:,} total"
                    f"{malformed}, {format_bytes(stats.index_size)} "
                    f"in {stats.elapsed_seconds:.2f}s"
                )
                summary_rows.append(
                    [name, algorithm, "built", f"{stats.unique_entries:,} unique"]
                )

    console.section("Index Build Summary")
    console.table(["WORDLIST", "ALGORITHM", "RESULT", "DETAILS"], summary_rows)
    console.info(f"Built: {rebuilt} | Reused: {reused} | Failed: {failed}")
    console.pause()


def _index_verify(state: TUIState) -> None:
    console = state.console
    console.section(
        "Verify Index Integrity",
        "Checks HCIDX002 headers, exact file sizes, SHA-256 footers, and sort order",
    )
    names = choose_wordlists(
        state,
        default_names=None,
        title="Verify Indexes - Select Wordlists",
        prefer_enabled_defaults=False,
    )
    if not names:
        return
    algorithms = choose_algorithms(
        state,
        default=DEFAULT_INDEX_ALGORITHMS,
        title="Verify Indexes - Select Algorithms",
    )
    if not algorithms:
        return
    rows = []
    failures = 0
    for name in names:
        record = state.manager.get_wordlist(name)
        wordlist_path = Path(record.path)
        for algorithm in algorithms:
            index_path = state.manager.index_path_for_wordlist(name, algorithm)
            status = inspect_index(
                index_path,
                algorithm,
                wordlist_path if wordlist_path.is_file() else None,
                verify_checksum=True,
                verify_order=True,
            )
            if status.status == "ready":
                detail = "ok"
            else:
                failures += 1
                detail = status.reason
            rows.append(
                [
                    name,
                    algorithm,
                    status.status,
                    f"{status.record_count:,}" if status.status == "ready" else "-",
                    detail,
                ]
            )
    console.table(["WORDLIST", "ALGORITHM", "STATUS", "RECORDS", "DETAIL"], rows)
    if failures:
        console.error(f"{failures} selected index check(s) did not pass.")
    else:
        console.success("All selected indexes passed integrity verification.")
    console.pause()


def _index_metadata(state: TUIState) -> None:
    console = state.console
    console.section("Index Metadata", "Per-algorithm index details for one wordlist")
    record = _pick_wordlist(state)
    if record is None:
        return
    wordlist_path = Path(record.path)
    rows = []
    for algorithm in ALGORITHMS:
        index_path = state.manager.index_path_for_wordlist(
            record.name, algorithm.name
        )
        status = inspect_index(
            index_path,
            algorithm.name,
            wordlist_path if wordlist_path.is_file() else None,
            verify_checksum=True,
        )
        rows.append(
            [
                algorithm.name,
                status.status,
                f"{status.record_count:,}" if status.record_count else "-",
                format_bytes(status.index_size) if status.index_size else "-",
                status.reason,
                str(index_path),
            ]
        )
    _show_record(console, record)
    console.write()
    console.table(
        ["ALGORITHM", "STATUS", "RECORDS", "SIZE", "DETAIL", "INDEX FILE"], rows
    )
    console.pause()


def run_wordlist_manager(state: TUIState) -> None:
    """Wordlist manager submenu."""
    console = state.console
    while True:
        console.section("Wordlist Manager", "Register, inspect, enable, verify, and remove wordlists")
        print_wordlist_records(state)
        choice = console.menu(
            "Wordlist Manager actions",
            [
                ("1", "Add local wordlist", "Register an existing file on this computer"),
                ("2", "Download from URL", "HTTP/HTTPS text, .zip, or .7z (asks first)"),
                ("3", "Show wordlist details", "Metadata and per-algorithm index status"),
                ("4", "Install built-in preset", "Explicitly confirmed downloads only"),
                ("5", "Install Weakpass Breach", "Large dataset with explicit consent"),
                ("6", "Enable / disable wordlist", "Toggle default multi-wordlist participation"),
                ("7", "Verify wordlists", "Check files, checksums, and indexes"),
                ("8", "Remove wordlist", "Delete registry entry with optional cleanup"),
            ],
            back_label="Back to main menu",
        )
        if choice == "0":
            return
        if choice == "1":
            _wordlist_add_local(state)
        elif choice == "2":
            _wordlist_add_remote(state)
        elif choice == "3":
            console.section("Wordlist Details")
            record = _pick_wordlist(state)
            if record is None:
                continue
            _show_record(console, record)
            wordlist_path = Path(record.path)
            rows = []
            for algorithm in ALGORITHMS:
                index_path = state.manager.index_path_for_wordlist(
                    record.name, algorithm.name
                )
                status = inspect_index(
                    index_path,
                    algorithm.name,
                    wordlist_path if wordlist_path.is_file() else None,
                )
                rows.append(
                    [
                        algorithm.name,
                        status.status,
                        f"{status.record_count:,}" if status.record_count else "-",
                        format_bytes(status.index_size) if status.index_size else "-",
                        status.reason,
                    ]
                )
            console.write()
            console.table(
                ["ALGORITHM", "STATUS", "RECORDS", "SIZE", "REASON"], rows
            )
            console.pause()
        elif choice == "4":
            _wordlist_preset_flow(state)
        elif choice == "5":
            _wordlist_preset_flow(state, "weakpass-breach")
        elif choice == "6":
            _wordlist_toggle(state)
        elif choice == "7":
            _wordlist_verify(state)
        elif choice == "8":
            _wordlist_remove(state)


def run_index_manager(state: TUIState) -> None:
    """Index manager submenu."""
    console = state.console
    while True:
        console.section(
            "Index Manager",
            "Build, rebuild, verify, and inspect HCIDX002 hash indexes",
        )
        records = state.manager.list_wordlists()
        if records:
            console.table(
                ["WORDLIST", "STATUS", "READY INDEXES", "INDEX SIZE", "PATH"],
                [
                    [
                        record.name,
                        record.processing_status,
                        record.index_summary,
                        format_bytes(record.total_index_size),
                        record.path,
                    ]
                    for record in records
                ],
            )
        else:
            console.warn("No wordlists are registered yet.")
        choice = console.menu(
            "Index Manager actions",
            [
                ("1", "Index inventory", "Status of every wordlist/algorithm index"),
                ("2", "Build missing / stale indexes", "Reuse valid indexes, build only what is needed"),
                ("3", "Rebuild indexes", "Force-rebuild selected indexes (confirmation required)"),
                ("4", "Verify index integrity", "Deep-check SHA-256 footers and sort order"),
                ("5", "Index metadata", "Inspect one wordlist's index files"),
            ],
            back_label="Back to main menu",
        )
        if choice == "0":
            return
        if choice == "1":
            _index_inventory(state)
        elif choice == "2":
            _index_build_selected(state, force=False)
        elif choice == "3":
            _index_build_selected(state, force=True)
        elif choice == "4":
            _index_verify(state)
        elif choice == "5":
            _index_metadata(state)
