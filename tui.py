"""Standard-library interactive terminal dashboard for H-CRACKER."""

from __future__ import annotations

from pathlib import Path

from settings import load_settings, resolve_data_dir, settings_path as settings_file_for
from tui_common import persist_settings  # noqa: F401  (re-exported for convenience)
from tui_manage import run_index_manager, run_wordlist_manager
from tui_tools import (
    run_benchmark_tool,
    run_diagnostics_tool,
    run_help_tool,
    run_settings_tool,
)
from tui_types import TUIState
from tui_workflows import (
    run_algorithm_manager,
    run_batch_processing,
    run_hash_lookup,
)
from ui import Console, InputCancelled, TUIExit
from version import __version__
from wordlist_manager import WordlistManager

MAIN_MENU_ITEMS = (
    ("1", "Hash Lookup", "Single hash lookup with identification and algorithm choice"),
    ("2", "Batch Hash Processing", "Stream a hash file, group, lookup, and export"),
    ("3", "Hash Algorithm Manager", "Inspect algorithms, test hashing, set default"),
    ("4", "Wordlist Manager", "Add, inspect, toggle, verify, remove wordlists"),
    ("5", "Index Manager", "Build, rebuild, verify, inspect indexes"),
    ("6", "Performance Benchmark", "Controlled local indexing and lookup measurement"),
    ("7", "System Diagnostics", "Offline system and application diagnostics"),
    ("8", "Settings", "View and edit saved defaults"),
    ("9", "Help & Documentation", "Usage, algorithms, CLI reference, limits"),
    ("0", "Exit", "Leave H-CRACKER"),
)

_HANDLERS = {
    "1": run_hash_lookup,
    "2": run_batch_processing,
    "3": run_algorithm_manager,
    "4": run_wordlist_manager,
    "5": run_index_manager,
    "6": run_benchmark_tool,
    "7": run_diagnostics_tool,
    "8": run_settings_tool,
    "9": run_help_tool,
}


def _render_dashboard(state: TUIState) -> None:
    console = state.console
    console.banner()
    console.section("Dashboard", f"Offline Hash Workbench  |  v{state.version}")
    records = state.manager.list_wordlists()
    enabled = sum(1 for record in records if record.enabled)
    ready_indexes = sum(
        1
        for record in records
        for index in record.indexes.values()
        if index.status == "ready"
    )
    console.kv(
        [
            ("Data directory", state.data_dir),
            ("Registered wordlists", f"{len(records)} ({enabled} enabled)"),
            ("Recorded ready indexes", ready_indexes),
            ("Default algorithm", state.settings.default_algorithm.upper()),
            ("Lookup mode", state.settings.default_lookup_mode),
            (
                "Workers / memory",
                f"{state.settings.workers or 'auto'} / {state.settings.memory_limit_mb} MB",
            ),
        ]
    )


def run_tui(
    data_dir: Path | str | None = None,
    *,
    console: Console | None = None,
    manager: WordlistManager | None = None,
    settings=None,
    input_fn=None,
) -> None:
    """Launch the interactive H-CRACKER dashboard.

    ``data_dir`` is the command-line override.  Settings are loaded from the
    effective data directory before the console is created so the saved color
    mode is honored on first render.
    """
    cli_override = Path(data_dir).expanduser().resolve() if data_dir is not None else None
    effective_data_dir = (
        cli_override if cli_override is not None else resolve_data_dir(None)
    )
    if settings is None:
        settings = load_settings(effective_data_dir)
    if console is None:
        console = Console(color_mode=settings.color, input_fn=input_fn)
    if manager is None:
        manager = WordlistManager(data_dir=effective_data_dir)

    state = TUIState(
        console=console,
        manager=manager,
        settings=settings,
        settings_path=settings_file_for(effective_data_dir),
        data_dir=effective_data_dir,
        cli_data_dir=cli_override,
        version=__version__,
    )

    try:
        while True:
            console.clear()
            _render_dashboard(state)
            choice = console.menu(
                "Main Menu",
                MAIN_MENU_ITEMS,
                back_label="",
            )
            if choice == "0":
                break
            handler = _HANDLERS.get(choice)
            if handler is None:
                console.warn("Invalid selection.")
                continue
            try:
                handler(state)
            except (KeyError, ValueError, OSError, RuntimeError) as exc:
                console.progress_finish()
                console.error(f"Action failed: {exc}")
                console.pause()
            except (InputCancelled, TUIExit, KeyboardInterrupt):
                raise
            except Exception as exc:  # defensive: keep the dashboard usable
                console.progress_finish()
                console.error(f"Unexpected error: {exc}")
                console.pause()
        console.write()
        console.info("H-CRACKER closed. No data was transmitted.")
    except (InputCancelled, TUIExit, KeyboardInterrupt):
        console.write()
        console.info("H-CRACKER closed.")
    finally:
        console.progress_finish()
        console.restore()


__all__ = ["MAIN_MENU_ITEMS", "TUIState", "run_tui", "persist_settings"]
