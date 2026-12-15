"""Shared state object passed to TUI workflow functions."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from settings import Settings
from ui import Console
from wordlist_manager import WordlistManager


@dataclass
class TUIState:
    """Live objects owned by one TUI session."""

    console: Console
    manager: WordlistManager
    settings: Settings
    settings_path: Path
    data_dir: Path
    cli_data_dir: Path | None
    version: str
