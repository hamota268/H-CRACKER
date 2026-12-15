"""Path helpers and formatting utilities for H-CRACKER."""

from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LEGACY_WORDLIST_DIR = ROOT / "wordlists"
LEGACY_COMBINED_PATH = ROOT / "passwords.txt"
DEFAULT_DATA_DIR = ROOT / "data"

ENV_DATA_DIR = "HCRACKER_DATA_DIR"


def get_data_dir(data_dir: Path | str | None = None) -> Path:
    """Return the root local data directory for H-CRACKER."""
    if data_dir is not None:
        return Path(data_dir).expanduser().resolve()
    env_val = os.environ.get(ENV_DATA_DIR, "").strip()
    if env_val:
        return Path(env_val).expanduser().resolve()
    return DEFAULT_DATA_DIR


def get_archives_dir(data_dir: Path | str | None = None) -> Path:
    return get_data_dir(data_dir) / "archives"


def get_wordlists_dir(data_dir: Path | str | None = None) -> Path:
    return get_data_dir(data_dir) / "wordlists"


def get_indexes_dir(data_dir: Path | str | None = None) -> Path:
    return get_data_dir(data_dir) / "indexes"


def get_tmp_dir(data_dir: Path | str | None = None) -> Path:
    return get_data_dir(data_dir) / "tmp"


def get_registry_path(data_dir: Path | str | None = None) -> Path:
    return get_data_dir(data_dir) / "registry.json"


def ensure_data_layout(data_dir: Path | str | None = None) -> Path:
    """Ensure all standard data subdirectories exist and return data_dir."""
    base = get_data_dir(data_dir)
    for sub in ("archives", "wordlists", "indexes", "tmp"):
        (base / sub).mkdir(parents=True, exist_ok=True)
    return base


def format_bytes(num_bytes: int | None) -> str:
    """Format a byte count into a human-readable string."""
    if num_bytes is None:
        return "unknown"
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(size) < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{num_bytes} B"


def sanitize_slug(name: str) -> str:
    """Convert an arbitrary wordlist name into a safe filesystem identifier."""
    cleaned = []
    for ch in name.strip().lower():
        if ch.isalnum() or ch in ("-", "_"):
            cleaned.append(ch)
        elif ch in (" ", ".", "/"):
            cleaned.append("-")
    slug = "".join(cleaned).strip("-_")
    while "--" in slug:
        slug = slug.replace("--", "-")
    return slug or "wordlist"
