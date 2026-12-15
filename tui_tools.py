"""TUI tools: benchmark, diagnostics, settings, and help."""

from __future__ import annotations

from pathlib import Path

from benchmark import format_result_line, run_benchmark
from diagnostics import collect_diagnostics
from hash_algorithms import ALGORITHMS
from hcracker_paths import DEFAULT_DATA_DIR, format_bytes
from password_list import normalize_wordlist_path
from settings import (
    MAX_MEMORY_LIMIT_MB,
    MAX_WORKERS,
    MIN_MEMORY_LIMIT_MB,
    Settings,
)
from tui_common import choose_algorithms, persist_settings
from tui_types import TUIState

HELP_TOPICS: dict[str, tuple[str, str]] = {
    "overview": (
        "Overview and Quick Start",
        """\
H-CRACKER is an offline hash lookup and indexing workbench.

The interactive terminal dashboard launches when you run:
  python main.py
  python main.py tui
  python main.py --data-dir PATH tui

Typical first run:
  1. Wordlist Manager -> Add local wordlist (or install a preset after confirming).
  2. Index Manager -> Build missing / stale indexes (or let lookup build them).
  3. Hash Lookup -> enter a hexadecimal hash and choose the algorithm.
  4. Batch Hash Processing -> validate, group, process, and export a file of hashes.

Everything runs locally. Network access happens only when you explicitly confirm
a download from URL/preset/Weakpass. Nothing is sent to any remote service.""",
    ),
    "algorithms": (
        "Algorithms, Identification, and Index Format",
        """\
Supported algorithms:
  md5, sha1, sha224, sha256, sha384, sha512, ntlm, sha3-256, sha3-512.

Hash identification is based only on hexadecimal syntax and digest length:
  32 hex chars  -> md5 or ntlm (ambiguous; choose explicitly)
  40 hex chars  -> sha1
  56 hex chars  -> sha224
  64 hex chars  -> sha256 or sha3-256 (ambiguous; choose explicitly)
  96 hex chars  -> sha384
  128 hex chars -> sha512 or sha3-512 (ambiguous; choose explicitly)
Identification never claims certainty and never verifies a password by itself.

Password input policy:
  Standard algorithms hash the exact wordlist line bytes (no trimming/folding).
  NTLM is MD4(UTF-16LE(password)); wordlist lines must be strict UTF-8 and
  invalid lines are counted as malformed and skipped with samples reported.

Indexes use the HCIDX002 format and are algorithm-tagged; existing md5/sha1/sha256
indexes remain readable. Indexes are built with bounded-memory external merge
sort, finalized atomically, and searched with mmap binary search.""",
    ),
    "tui": (
        "Dashboard Guide",
        """\
Main menu:
  1 Hash Lookup              Single hash, algorithm choice, wordlist search
  2 Batch Hash Processing    Streaming batch validation, lookup, and export
  3 Hash Algorithm Manager   Registry list, details, test hashing, default choice
  4 Wordlist Manager         Add local/URL/preset, details, toggle, verify, remove
  5 Index Manager            Inventory, build, rebuild, verify, metadata
  6 Performance Benchmark    Controlled synthetic or wordlist benchmark
  7 System Diagnostics       Offline local environment and index report
  8 Settings                 View and explicitly save persistent defaults
  9 Help & Documentation     This help
  0 Exit                     Leave the dashboard cleanly

Every destructive or network action asks for explicit confirmation. Output uses
ANSI color only when supported; non-TTY, NO_COLOR, or color=never is plain text.""",
    ),
    "cli": (
        "CLI Quick Reference",
        """\
Common commands:
  python main.py --version
  python main.py tui [--data-dir PATH]
  python main.py interactive [--data-dir PATH]      (legacy one-hash workflow)
  python main.py lookup HASH [-a ALGORITHM] [-w NAME] [--all] [--json]
  python main.py list-wordlists [--sync-legacy] [--json]
  python main.py add-wordlist --path FILE [--index] [-a ALGO[,ALGO...]]
  python main.py add-wordlist --preset common-10k|rockyou|weakpass-breach
  python main.py add-wordlist --url URL [--sha256 HEX] [--archive-member NAME]
  python main.py install-weakpass [--archive-path FILE] [-a ALGO] [--skip-index]
  python main.py remove-wordlist NAME [--delete-files] [--keep-indexes]
  python main.py build-index [NAMES...] [--all] [-a ALGO]
  python main.py rebuild-index [NAMES...] [--all] [-a ALGO]
  python main.py wordlist-info NAME [--verify-checksum] [--verify-index]
  python main.py check-wordlists [NAMES...] [--verify-checksum] [--verify-index]
  python main.py enable-wordlist NAME | disable-wordlist NAME
  python main.py benchmark [-a ALGO] [--count N | --wordlist FILE] [--json]

--data-dir precedence: CLI flag > $HCRACKER_DATA_DIR > saved setting > ./data.
Add -a all to build/lookup with every registered algorithm. Legacy index defaults
for add-wordlist --index and build-index remain md5, sha1, sha256.""",
    ),
    "batch": (
        "Batch Processing and Exports",
        """\
Batch mode streams a text file containing one hexadecimal hash per line:
  - Lines are validated, blank lines counted, and invalid lines recorded with
    line number, safe preview, and reason (never silently dropped).
  - Valid hashes are grouped by algorithm into temporary spool files.
  - Ambiguous lengths prompt for the algorithm unless one was forced.
  - Each hash is looked up with the existing HCIDX002 mmap engine.
  - Progress reflects actual scan/group/build/lookup work.

Exports include every result and every invalid line:
  JSON  complete summary plus results[] and invalid[]
  CSV   one row per result and invalid/skipped entry
  TXT   human-readable report

Temporary batch files are removed after export. Exports can contain recovered
passwords; store them securely.""",
    ),
    "limits": (
        "Limitations and Legal Notice",
        """\
Limitations:
  - Identification is length-based and cannot distinguish MD5 from NTLM or
    SHA-2 from SHA-3 digests of the same length.
  - Lookup only finds a password that is present in a selected indexed wordlist.
  - NTLM skips wordlist lines that are not valid UTF-8; standard algorithms hash
    exact bytes without normalization.
  - Benchmark and diagnostics numbers are local OS/runtime measurements and
    vary by hardware and dataset; unavailable values are shown as unknown.
  - Large datasets (RockYou, Weakpass Breach) require substantial time/disk and
    are never downloaded automatically.

Legal: Use H-CRACKER only on hashes and systems you own or are explicitly
authorized to test. You are responsible for complying with applicable law.""",
    ),
}


def run_benchmark_tool(state: TUIState) -> None:
    """Prompt for controlled benchmark parameters and display measurements."""
    console = state.console
    console.section(
        "Performance Benchmark",
        "Controlled synthetic or local-file dataset; temporary files only",
    )
    algorithms = choose_algorithms(
        state, default=(state.settings.default_algorithm,), title="Benchmark Algorithms"
    )
    if not algorithms:
        return

    wordlist_raw = console.ask(
        "Optional local wordlist file to benchmark (blank = synthetic dataset)",
        default="",
    ).strip()
    wordlist_path: Path | None = None
    count = 50_000
    if wordlist_raw:
        wordlist_path = normalize_wordlist_path(wordlist_raw).expanduser().resolve()
        if not wordlist_path.is_file():
            console.error(f"Wordlist file not found: {wordlist_path}")
            console.pause()
            return
        console.info(f"Using existing wordlist file: {wordlist_path}")
    else:
        count = console.ask_int(
            "Synthetic password count",
            default=50_000,
            minimum=100,
            maximum=5_000_000,
        )
    lookups = console.ask_int(
        "Lookup samples per algorithm", default=100, minimum=1, maximum=10_000
    )
    skip_legacy = not console.confirm(
        "Include legacy in-memory build baseline for comparison?", default=True
    )
    if not console.confirm(
        "Run benchmark now? This uses CPU time and temporary disk files.", default=True
    ):
        console.info("Benchmark cancelled.")
        return

    def progress(algorithm: str, phase: str, done: int, total: int | None) -> None:
        if phase == "build-start":
            console.progress_update(f"{algorithm} build", 0, None)
            return
        if phase == "lookup-start":
            console.progress_update(f"{algorithm} lookups", 0, total)
            return
        if phase in {"hashing", "merging", "lookup"}:
            console.progress_update(f"{algorithm} {phase}", done, total)
        elif phase == "done":
            console.progress_update(f"{algorithm} done", 1, 1)

    results = []
    try:
        results = run_benchmark(
            algorithms=algorithms,
            count=count,
            wordlist=wordlist_path,
            memory_limit_mb=state.settings.memory_limit_mb,
            workers=state.settings.workers or None,
            lookups=lookups,
            skip_legacy=skip_legacy,
            progress_callback=progress,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        console.progress_finish()
        console.error(f"Benchmark failed: {exc}")
        console.pause()
        return
    finally:
        console.progress_finish()

    console.section("Benchmark Results")
    console.info(
        "Measurements come from this machine and run. Wall-clock timings and "
        "cached disk/memory behavior vary between runs and datasets."
    )
    for result in results:
        for line in format_result_line(result).splitlines():
            console.write(line)
        console.write()
    console.table(
        [
            "ALGORITHM",
            "ENTRIES",
            "SOURCE",
            "INDEX",
            "BUILD (s)",
            "LEGACY (s)",
            "AVG LOOKUP (ms)",
            "LOOKUPS/s",
            "PEAK MEMORY",
        ],
        [
            [
                result.algorithm,
                f"{result.entries:,}",
                format_bytes(result.source_size_bytes),
                format_bytes(result.index_size_bytes),
                f"{result.upgraded_build_sec:.4f}",
                (
                    f"{result.legacy_build_sec:.4f}"
                    if result.legacy_build_sec is not None
                    else "skipped"
                ),
                f"{result.avg_lookup_ms:.4f}",
                f"{result.throughput_lookups_per_sec:.1f}",
                format_bytes(result.peak_memory_bytes),
            ]
            for result in results
        ],
    )
    console.write()
    console.kv(
        [
            (
                "Memory measurement",
                "OS-reported peak resident memory of this process since startup; "
                "includes interpreter and memory-mapped pages",
            ),
            (
                "Dataset",
                ", ".join(sorted({result.dataset_kind for result in results})),
            ),
        ]
    )
    console.info(
        "Legacy baseline is an in-memory build for comparison only; the shipped "
        "engine uses the bounded-memory external merge path."
    )
    console.pause()


def _render_diagnostics(state: TUIState, report: dict) -> None:
    console = state.console
    application = report["application"]
    system = report["system"]
    data = report["data"]

    console.section("System Diagnostics", "Offline local report; nothing is transmitted")
    console.info("Application")
    console.kv(
        [
            ("Application", f"{application['name']} {application['version']}"),
            ("Python", application["python"]),
            ("Python executable", application["python_executable"]),
            (
                "Python 3.10+ requirement",
                "ok" if application["python_minimum_ok"] else "NOT MET",
            ),
        ]
    )

    console.write()
    console.info("System")
    console.kv(
        [
            ("Operating system", system["os"]),
            ("Platform", system["platform"]),
            ("CPU logical cores", system["cpu_count"] if system["cpu_count"] is not None else "unknown"),
            ("CPU model", system["cpu_model"] or "unknown"),
            (
                "Total memory",
                format_bytes(system["total_memory_bytes"])
                if system["total_memory_bytes"] is not None
                else "unknown",
            ),
            (
                "Available memory",
                format_bytes(system["available_memory_bytes"])
                if system["available_memory_bytes"] is not None
                else "unknown",
            ),
            (
                "Process memory",
                format_bytes(system["process_memory_bytes"])
                if system["process_memory_bytes"] is not None
                else "unknown",
            ),
            (
                "Process peak memory",
                format_bytes(system["process_peak_memory_bytes"])
                if system["process_peak_memory_bytes"] is not None
                else "unknown",
            ),
        ]
    )

    console.write()
    console.info("Data directory and indexes")
    console.kv(
        [
            ("Data directory", data["data_dir"]),
            ("Exists", "yes" if data["data_dir_exists"] else "no (created on first use)"),
            ("Writable", "yes" if data["data_dir_writable"] else "NO"),
            ("Selected by", data["data_dir_source"]),
            ("Environment override", f"${data['env_var']}"),
            ("Registry", data["registry_path"]),
            ("Registered wordlists", data["registered_wordlists"]),
            ("Enabled wordlists", data["enabled_wordlists"]),
            ("Missing wordlist files", len(data["missing_wordlist_files"])),
            ("Index files present", data["index_files_present"]),
            ("Ready indexes", data["ready_indexes"]),
            ("Stale indexes", data["stale_indexes"]),
            ("Missing index slots", len(data["missing_indexes"])),
            ("Invalid/corrupted indexes", len(data["invalid_indexes"])),
            ("Total index size", format_bytes(data["total_index_size"])),
            ("Total wordlist size", format_bytes(data["total_wordlist_size"])),
            (
                "Disk total / free",
                f"{format_bytes(data['disk']['total'])} / {format_bytes(data['disk']['free'])}"
                if data["disk"]["total"] is not None
                else "unknown",
            ),
        ]
    )
    if data["missing_wordlist_files"]:
        console.warn(
            "Missing wordlist files: " + ", ".join(data["missing_wordlist_files"])
        )
    if data["invalid_indexes"]:
        console.warn("Invalid or stale indexes:")
        for item in data["invalid_indexes"][:20]:
            console.write(
                f"    {item['wordlist']} [{item['algorithm']}]: "
                f"{item['status']} - {item['reason']}"
            )
        if len(data["invalid_indexes"]) > 20:
            console.write(f"    ... and {len(data['invalid_indexes']) - 20} more")

    console.write()
    console.info("Hash backends")
    console.table(
        ["ALGORITHM", "BACKEND", "AVAILABLE", "NOTE"],
        [
            [
                item["algorithm"],
                item["backend"],
                "yes" if item["available"] else "NO",
                item["note"],
            ]
            for item in report["hash_backends"]
        ],
    )

    dependencies = report["dependencies"]
    console.write()
    console.info("Dependencies and archive extractors")
    backend = dependencies["sevenzip_backend"]
    console.kv(
        [
            ("Runtime dependencies", "none (Python standard library only)"),
            (
                "py7zr (optional)",
                "installed" if dependencies["optional_packages"]["py7zr"] else "not installed",
            ),
            (
                "7-Zip backend",
                (
                    f"{backend.get('kind')} ({backend.get('executable') or 'found'})"
                    if backend.get("available")
                    else f"unavailable ({backend.get('error', 'not found')})"
                ),
            ),
            (
                "Extractors on PATH",
                ", ".join(
                    f"{name}={'yes' if found else 'no'}"
                    for name, found in dependencies["extractors"].items()
                ),
            ),
        ]
    )

    settings_info = report["settings"]
    console.write()
    console.info("Settings")
    console.kv(
        [
            ("Settings file", settings_info["path"] or "-"),
            ("Default algorithm", settings_info["default_algorithm"] or "-"),
            ("Default lookup mode", settings_info["default_lookup_mode"] or "-"),
            ("Workers", settings_info["workers"] if settings_info["workers"] is not None else "-"),
            ("Memory limit (MB)", settings_info["memory_limit_mb"] if settings_info["memory_limit_mb"] is not None else "-"),
        ]
    )
    for warning in settings_info["warnings"]:
        console.warn(warning)

    console.write()
    console.info("Detected issues")
    issues = report.get("issues", [])
    if issues:
        for issue in issues:
            console.warn(issue)
    else:
        console.write("  No issues detected.")

    console.write()
    console.info("Notes")
    for limitation in report["limitations"]:
        console.write(f"  - {limitation}")


def run_diagnostics_tool(state: TUIState) -> None:
    """Collect and display offline local diagnostics."""
    console = state.console
    console.section("System Diagnostics", "Collecting local environment information...")
    try:
        report = collect_diagnostics(
            state.manager,
            state.settings,
            cli_data_dir=state.cli_data_dir,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        console.error(f"Could not collect diagnostics: {exc}")
        console.pause()
        return
    _render_diagnostics(state, report)
    console.pause()


def _show_current_settings(state: TUIState) -> None:
    console = state.console
    settings = state.settings
    console.section("Current Settings", "Persistent TUI/application defaults")
    console.kv(
        [
            ("Settings file", state.settings_path),
            ("Default algorithm", settings.default_algorithm),
            (
                "Default wordlists",
                ", ".join(settings.default_wordlists) or "(none - choose at prompt)",
            ),
            ("Default lookup mode", settings.default_lookup_mode),
            ("Workers", f"{settings.workers} (0 = automatic)"),
            ("Memory limit (MB)", settings.memory_limit_mb),
            ("Output format", settings.output_format),
            ("Color mode", settings.color),
            ("Data directory override", settings.data_dir or "(default)"),
            ("Effective data directory", state.data_dir),
        ]
    )
    console.write()
    console.info(
        "Data directory precedence: --data-dir > $HCRACKER_DATA_DIR > saved setting " \
        "> ./data"
    )
    console.info(
        "Existing settings files are never silently overwritten: saving asks for "
        "confirmation, writes atomically, and backs up unreadable files first."
    )
    for warning in settings.warnings:
        console.warn(warning)
    console.pause()


def run_settings_tool(state: TUIState) -> None:
    """Settings submenu: view or edit-and-explicit-save."""
    console = state.console
    while True:
        console.section("Settings", "Configure TUI defaults; nothing is written until you confirm")
        _show_current_settings_summary(state)
        choice = console.menu(
            "Settings actions",
            [
                ("1", "Show current settings", "Full values, file path, and load warnings"),
                ("2", "Edit settings", "Review each value, confirm, then save explicitly"),
            ],
            back_label="Back to main menu",
        )
        if choice == "0":
            return
        if choice == "1":
            _show_current_settings(state)
        elif choice == "2":
            _edit_settings(state)


def _show_current_settings_summary(state: TUIState) -> None:
    settings = state.settings
    state.console.kv(
        [
            ("Settings file", state.settings_path),
            ("Default algorithm", settings.default_algorithm),
            (
                "Default wordlists",
                ", ".join(settings.default_wordlists) or "(none)",
            ),
            ("Lookup mode", settings.default_lookup_mode),
            ("Workers", f"{settings.workers} (0 = auto)"),
            ("Memory limit", f"{settings.memory_limit_mb} MB"),
            ("Output format", settings.output_format),
            ("Color", settings.color),
            ("Data directory override", settings.data_dir or "(default)"),
        ]
    )


def _edit_settings(state: TUIState) -> None:
    console = state.console
    current = state.settings
    console.section(
        "Edit Settings",
        "Press Enter to keep each shown default; changes are saved only after final confirmation",
    )
    default_algorithm = console.ask(
        "Default algorithm", default=current.default_algorithm
    ).strip()
    current_wordlists = ",".join(current.default_wordlists) or "none"
    wordlists_raw = console.ask(
        "Default wordlists (comma-separated registered names, 'none' for empty)",
        default=current_wordlists,
    )
    if wordlists_raw.strip().lower() in {"", "none"}:
        default_wordlists: list[str] = []
    else:
        default_wordlists = [
            part.strip() for part in wordlists_raw.split(",") if part.strip()
        ]

    lookup_mode = console.choose(
        "Default lookup mode",
        [
            ("first", "Stop at the first matching wordlist"),
            ("all", "Search every selected wordlist and report all matches"),
        ],
        default=current.default_lookup_mode,
    )
    if lookup_mode is None:
        return
    workers = console.ask_int(
        "Workers (0 = automatic)",
        default=current.workers,
        minimum=0,
        maximum=MAX_WORKERS,
    )
    memory_limit = console.ask_int(
        "Memory limit in MB",
        default=current.memory_limit_mb,
        minimum=MIN_MEMORY_LIMIT_MB,
        maximum=MAX_MEMORY_LIMIT_MB,
    )
    output_format = console.choose(
        "Default batch export format",
        [
            ("text", "Human-readable text report"),
            ("json", "Structured JSON"),
            ("csv", "Spreadsheet-friendly CSV"),
        ],
        default=current.output_format,
    )
    if output_format is None:
        return
    color = console.choose(
        "Color mode",
        [
            ("auto", "Use color only on a capable terminal"),
            ("always", "Always emit ANSI color sequences"),
            ("never", "Plain text only"),
        ],
        default=current.color,
    )
    if color is None:
        return
    current_data_dir = current.data_dir or "none"
    data_dir_raw = console.ask(
        "Data directory override (path, or 'none' for default)", default=current_data_dir
    ).strip()
    data_dir_value: str | None
    if data_dir_raw.lower() in {"", "none"}:
        data_dir_value = None
    else:
        data_dir_value = data_dir_raw

    candidate = Settings(
        default_algorithm=default_algorithm,
        default_wordlists=default_wordlists,
        default_lookup_mode=str(lookup_mode),
        workers=workers,
        memory_limit_mb=memory_limit,
        output_format=str(output_format),
        color=str(color),
        data_dir=data_dir_value,
    )
    try:
        validated = candidate.validated()
    except ValueError as exc:
        console.error(f"Settings were not saved: {exc}")
        console.pause()
        return

    old_dict = current.to_dict()
    new_dict = validated.to_dict()
    changes = [
        (key, old_dict.get(key), new_dict.get(key))
        for key in new_dict
        if key != "version" and old_dict.get(key) != new_dict.get(key)
    ]
    if not changes:
        console.info("No changes were made; the settings file was not touched.")
        return

    console.section("Review Changes")
    console.table(
        ["SETTING", "OLD VALUE", "NEW VALUE"],
        [[key, str(old), str(new)] for key, old, new in changes],
    )
    data_dir_changed = validated.data_dir != current.data_dir
    if data_dir_changed:
        console.warn(
            "The data directory override changes on the next launch. H-CRACKER "
            f"records the preference in {DEFAULT_DATA_DIR / 'settings.json'}; "
            "the current session keeps using " + str(state.data_dir) + "."
        )
    if not console.confirm(
        f"Save these changes to {state.settings_path}?", default=False
    ):
        console.warn(
            "Changes discarded. The existing settings file was not modified."
        )
        return
    try:
        applied = persist_settings(state, validated)
    except (OSError, ValueError) as exc:
        console.error(f"Could not save settings: {exc}")
        console.pause()
        return
    state.console.set_color_mode(applied.color)
    console.success(f"Settings saved atomically to {state.settings_path}")
    for warning in applied.warnings:
        console.warn(warning)
    console.pause()


def run_help_tool(state: TUIState) -> None:
    """Browse built-in help topics and point to the full README."""
    console = state.console
    keys = list(HELP_TOPICS)
    while True:
        console.section(
            "Help & Documentation",
            f"Full documentation: {console.help_path()}",
        )
        choice = console.menu(
            "Help topics",
            [
                (
                    str(index),
                    HELP_TOPICS[key][0],
                    "Read this topic",
                )
                for index, key in enumerate(keys, start=1)
            ],
            back_label="Back to main menu",
        )
        if choice == "0":
            return
        if choice.isdigit():
            index = int(choice)
            if 1 <= index <= len(keys):
                key = keys[index - 1]
                title, body = HELP_TOPICS[key]
                console.section(title)
                for line in body.splitlines():
                    console.write(line)
                console.pause()
