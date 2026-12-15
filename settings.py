"""Persistent TUI/application settings with explicit precedence rules.

Precedence for the data directory (highest first):

1. ``--data-dir`` on the command line
2. ``$HCRACKER_DATA_DIR``
3. the ``data_dir`` value saved in ``<default data dir>/settings.json``
4. ``./data`` next to the application

Other settings are used as defaults by the TUI and never override explicit
command-line flags.  Existing configuration is never silently overwritten: a
malformed file is backed up before a save, and saves are atomic.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from hash_algorithms import DEFAULT_ALGORITHM, resolve_algorithm
from hash_index import DEFAULT_MEMORY_LIMIT_MB
from hcracker_paths import (
    DEFAULT_DATA_DIR,
    ENV_DATA_DIR,
    ROOT,
    get_data_dir,
)

SETTINGS_VERSION = 1
COLOR_MODES = ("auto", "always", "never")
LOOKUP_MODES = ("first", "all")
OUTPUT_FORMATS = ("text", "json", "csv")
MIN_MEMORY_LIMIT_MB = 32
MAX_MEMORY_LIMIT_MB = 65_536
MAX_WORKERS = 1_024


@dataclass
class Settings:
    """User-editable defaults for the interactive terminal interface."""

    default_algorithm: str = DEFAULT_ALGORITHM
    default_wordlists: list[str] = field(default_factory=list)
    default_lookup_mode: str = "first"
    workers: int = 0  # 0 = automatic
    memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB
    output_format: str = "text"
    color: str = "auto"
    data_dir: str | None = None

    # Runtime metadata, never persisted.
    source: Path | None = field(default=None, compare=False, repr=False)
    warnings: tuple[str, ...] = field(default=(), compare=False, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": SETTINGS_VERSION,
            "default_algorithm": self.default_algorithm,
            "default_wordlists": list(self.default_wordlists),
            "default_lookup_mode": self.default_lookup_mode,
            "workers": self.workers,
            "memory_limit_mb": self.memory_limit_mb,
            "output_format": self.output_format,
            "color": self.color,
            "data_dir": self.data_dir,
        }

    def validated(self) -> Settings:
        """Return a validated copy or raise ValueError for invalid values."""
        algorithm = resolve_algorithm(self.default_algorithm).name

        if isinstance(self.default_wordlists, str):
            raise ValueError("default_wordlists must be a list of wordlist names.")
        names: list[str] = []
        for item in self.default_wordlists:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("default_wordlists entries must be non-empty strings.")
            name = item.strip()
            if name not in names:
                names.append(name)

        lookup_mode = self.default_lookup_mode.strip().lower()
        if lookup_mode not in LOOKUP_MODES:
            raise ValueError(f"default_lookup_mode must be one of: {', '.join(LOOKUP_MODES)}.")

        if not isinstance(self.workers, int) or isinstance(self.workers, bool):
            raise ValueError("workers must be an integer (0 = automatic).")
        if self.workers < 0 or self.workers > MAX_WORKERS:
            raise ValueError(f"workers must be between 0 (auto) and {MAX_WORKERS}.")

        if not isinstance(self.memory_limit_mb, int) or isinstance(self.memory_limit_mb, bool):
            raise ValueError("memory_limit_mb must be an integer.")
        if not MIN_MEMORY_LIMIT_MB <= self.memory_limit_mb <= MAX_MEMORY_LIMIT_MB:
            raise ValueError(
                f"memory_limit_mb must be between {MIN_MEMORY_LIMIT_MB} and "
                f"{MAX_MEMORY_LIMIT_MB}."
            )

        output_format = self.output_format.strip().lower()
        if output_format not in OUTPUT_FORMATS:
            raise ValueError(f"output_format must be one of: {', '.join(OUTPUT_FORMATS)}.")

        color = self.color.strip().lower()
        if color not in COLOR_MODES:
            raise ValueError(f"color must be one of: {', '.join(COLOR_MODES)}.")

        data_dir = self.data_dir
        if data_dir is not None:
            if not isinstance(data_dir, str):
                raise ValueError("data_dir must be a string or null.")
            data_dir = data_dir.strip() or None

        return replace(
            self,
            default_algorithm=algorithm,
            default_wordlists=names,
            default_lookup_mode=lookup_mode,
            output_format=output_format,
            color=color,
            data_dir=data_dir,
        )

    def copy(self) -> Settings:
        return replace(self, default_wordlists=list(self.default_wordlists), warnings=())

    def with_runtime(self, source: Path | None, warnings: tuple[str, ...]) -> Settings:
        return replace(self, source=source, warnings=warnings)


def settings_path(data_dir: Path | str) -> Path:
    return get_data_dir(data_dir) / "settings.json"


def _coerce_loaded(raw: dict[str, Any], *, source: Path) -> Settings:
    warnings: list[str] = []
    defaults = Settings()

    def _get(key: str, default: Any) -> Any:
        return raw.get(key, default) if key in raw else default

    candidate = Settings(
        default_algorithm=_get("default_algorithm", defaults.default_algorithm),
        default_wordlists=_get("default_wordlists", list(defaults.default_wordlists)),
        default_lookup_mode=_get("default_lookup_mode", defaults.default_lookup_mode),
        workers=_get("workers", defaults.workers),
        memory_limit_mb=_get("memory_limit_mb", defaults.memory_limit_mb),
        output_format=_get("output_format", defaults.output_format),
        color=_get("color", defaults.color),
        data_dir=_get("data_dir", None),
    )

    # Validate field-by-field so one bad value does not discard the rest.
    try:
        resolved_algo = resolve_algorithm(str(candidate.default_algorithm)).name
    except ValueError as exc:
        warnings.append(f"{exc} Using {defaults.default_algorithm}.")
        resolved_algo = defaults.default_algorithm
    candidate.default_algorithm = resolved_algo

    if not isinstance(candidate.default_wordlists, list):
        warnings.append("default_wordlists was not a list. Using an empty list.")
        candidate.default_wordlists = []
    else:
        cleaned: list[str] = []
        for item in candidate.default_wordlists:
            if isinstance(item, str) and item.strip() and item.strip() not in cleaned:
                cleaned.append(item.strip())
            else:
                warnings.append("Ignored an invalid default_wordlists entry.")
        candidate.default_wordlists = cleaned

    mode = str(candidate.default_lookup_mode).strip().lower()
    if mode not in LOOKUP_MODES:
        warnings.append(
            f"Invalid default_lookup_mode {candidate.default_lookup_mode!r}. Using 'first'."
        )
        mode = "first"
    candidate.default_lookup_mode = mode

    if not isinstance(candidate.workers, int) or isinstance(candidate.workers, bool):
        warnings.append("Invalid workers value. Using 0 (auto).")
        candidate.workers = 0
    elif not 0 <= candidate.workers <= MAX_WORKERS:
        warnings.append("workers out of range. Using 0 (auto).")
        candidate.workers = 0

    if not isinstance(candidate.memory_limit_mb, int) or isinstance(
        candidate.memory_limit_mb, bool
    ):
        warnings.append("Invalid memory_limit_mb value. Using default.")
        candidate.memory_limit_mb = defaults.memory_limit_mb
    elif not MIN_MEMORY_LIMIT_MB <= candidate.memory_limit_mb <= MAX_MEMORY_LIMIT_MB:
        warnings.append("memory_limit_mb out of range. Using default.")
        candidate.memory_limit_mb = defaults.memory_limit_mb

    output_format = str(candidate.output_format).strip().lower()
    if output_format not in OUTPUT_FORMATS:
        warnings.append(
            f"Invalid output_format {candidate.output_format!r}. Using 'text'."
        )
        output_format = "text"
    candidate.output_format = output_format

    color = str(candidate.color).strip().lower()
    if color not in COLOR_MODES:
        warnings.append(f"Invalid color mode {candidate.color!r}. Using 'auto'.")
        color = "auto"
    candidate.color = color

    if candidate.data_dir is not None:
        if isinstance(candidate.data_dir, str):
            candidate.data_dir = candidate.data_dir.strip() or None
        else:
            warnings.append("Invalid data_dir value ignored.")
            candidate.data_dir = None

    return candidate.with_runtime(source, tuple(warnings))


def load_settings(data_dir: Path | str | None = None) -> Settings:
    """Load settings for a data directory, falling back safely on errors."""
    path = settings_path(get_data_dir(data_dir))
    if not path.is_file():
        return Settings().with_runtime(path, ())
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return Settings().with_runtime(
            path,
            (f"Could not read settings file ({exc}); using built-in defaults.",),
        )
    if not isinstance(raw, dict):
        return Settings().with_runtime(
            path, ("Settings file does not contain a JSON object; using defaults.",)
        )
    return _coerce_loaded(raw, source=path)


def _backup_if_invalid(path: Path) -> Path | None:
    """Back up an existing unreadable settings file before replacing it."""
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return None
    except (OSError, json.JSONDecodeError):
        pass
    # Existing file is unreadable or not a JSON object: preserve it as backup.
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup = path.with_name(f"{path.name}.invalid-{stamp}.bak")
    counter = 1
    while backup.exists():
        backup = path.with_name(f"{path.name}.invalid-{stamp}-{counter}.bak")
        counter += 1
    try:
        path.replace(backup)
        return backup
    except OSError:
        return None


def save_settings(settings: Settings, path: Path | None = None) -> Path:
    """Validate and atomically save settings.

    If the destination exists but is not a JSON object, it is first moved to a
    timestamped ``.invalid-*.bak`` file so user configuration is never silently
    discarded.
    """
    validated = settings.validated()
    target = path if path is not None else (settings.source or (resolve_data_dir(None) / "settings.json"))
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    _backup_if_invalid(target)
    tmp = target.with_name(f"{target.name}.tmp")
    tmp.write_text(
        json.dumps(validated.to_dict(), indent=2) + "\n", encoding="utf-8"
    )
    os.replace(tmp, target)
    return target


def _bootstrap_data_dir() -> str | None:
    path = DEFAULT_DATA_DIR / "settings.json"
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    value = raw.get("data_dir")
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def resolve_data_dir(cli_value: Path | str | None = None) -> Path:
    """Resolve the effective data directory without creating it."""
    if cli_value is not None:
        return get_data_dir(cli_value)
    env_value = os.environ.get(ENV_DATA_DIR, "").strip()
    if env_value:
        return get_data_dir(env_value)
    saved = _bootstrap_data_dir()
    if saved:
        path = Path(saved).expanduser()
        if not path.is_absolute():
            path = ROOT / path
        return path.resolve()
    return DEFAULT_DATA_DIR


def data_dir_source(cli_value: Path | str | None = None) -> str:
    """Describe which configuration source selected the data directory."""
    if cli_value is not None:
        return "command-line --data-dir"
    if os.environ.get(ENV_DATA_DIR, "").strip():
        return f"environment variable ${ENV_DATA_DIR}"
    if _bootstrap_data_dir():
        return "saved setting"
    return "default data directory"


def write_bootstrap_data_dir(value: str | None) -> Path:
    """Persist the data directory choice in the default data directory.

    Other keys already in ``./data/settings.json`` are preserved.  A malformed
    existing file is backed up rather than overwritten.
    """
    target = DEFAULT_DATA_DIR / "settings.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {"version": SETTINGS_VERSION}
    if target.is_file():
        try:
            existing = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            existing = None
        if isinstance(existing, dict):
            payload = existing
            payload.setdefault("version", SETTINGS_VERSION)
        else:
            # Existing file is unreadable or not a JSON object: preserve it.
            _backup_if_invalid(target)
    payload["data_dir"] = value
    tmp = target.with_name(f"{target.name}.tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, target)
    return target
