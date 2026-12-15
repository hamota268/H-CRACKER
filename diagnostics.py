"""Read-only, offline system and application diagnostics.

Nothing in this module opens a network connection or writes project state.
Every value is gathered from the local machine and returned as plain data so
the CLI/TUI can render it and tests can inspect it deterministically.
"""

from __future__ import annotations

import hashlib
import importlib.util
import platform
import shutil
import sys
from pathlib import Path
from typing import Any

from downloader import ArchiveError, detect_7z_backend
from hash_algorithms import ALGORITHMS
from hash_index import DIGEST_SIZES, inspect_index
from hcracker_paths import ENV_DATA_DIR, format_bytes
from settings import Settings, data_dir_source
from system_info import (
    available_memory_bytes,
    cpu_count,
    cpu_model,
    executable_available,
    process_memory_bytes,
    process_peak_memory_bytes,
    python_summary,
    total_memory_bytes,
)
from version import __version__
from wordlist_manager import ALL_ALGORITHMS, WordlistManager


def _hash_backend_status() -> list[dict[str, Any]]:
    available = {name.lower() for name in hashlib.algorithms_available}
    rows: list[dict[str, Any]] = []
    for algorithm in ALGORITHMS:
        if algorithm.name == "ntlm":
            rows.append(
                {
                    "algorithm": algorithm.name,
                    "backend": algorithm.backend,
                    "available": True,
                    "note": "built in",
                }
            )
            continue
        hashlib_name = algorithm.name.replace("-", "_")
        is_available = hashlib_name in available or algorithm.name in available
        rows.append(
            {
                "algorithm": algorithm.name,
                "backend": algorithm.backend,
                "available": is_available,
                "note": "hashlib" if is_available else "not available in this Python/OpenSSL build",
            }
        )
    return rows


def _dependency_status() -> dict[str, Any]:
    extractor_checks = {
        name: executable_available(name) is not None
        for name in ("7z", "7za", "7zz", "bsdtar", "tar")
    }
    try:
        backend_kind, backend_exe = detect_7z_backend()
        backend: dict[str, Any] = {
            "available": True,
            "kind": backend_kind,
            "executable": Path(backend_exe).name if backend_exe else None,
        }
    except ArchiveError as exc:
        backend = {"available": False, "kind": None, "executable": None, "error": str(exc)}

    return {
        "python_minimum_ok": sys.version_info >= (3, 10),
        "stdlib_only_tui": True,
        "optional_packages": {
            "py7zr": importlib.util.find_spec("py7zr") is not None,
        },
        "extractors": extractor_checks,
        "sevenzip_backend": backend,
    }


def collect_diagnostics(
    manager: WordlistManager,
    settings: Settings | None = None,
    *,
    cli_data_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Collect local application, index, and system diagnostics."""
    data_dir = manager.data_dir
    records = manager.list_wordlists()

    missing_wordlist_files = [
        record.name for record in records if not Path(record.path).is_file()
    ]

    missing_indexes: list[dict[str, str]] = []
    invalid_indexes: list[dict[str, str]] = []
    ready_indexes = 0
    stale_indexes = 0
    index_size_total = 0

    for record in records:
        wordlist_path = Path(record.path)
        for algorithm in ALL_ALGORITHMS:
            index_path = manager.index_path_for_wordlist(record.name, algorithm)
            if wordlist_path.is_file():
                status = inspect_index(index_path, algorithm, wordlist_path)
            else:
                status = inspect_index(index_path, algorithm, None)
            if status.status == "ready":
                ready_indexes += 1
                index_size_total += status.index_size
            elif status.status == "missing":
                missing_indexes.append(
                    {"wordlist": record.name, "algorithm": algorithm}
                )
            elif status.status == "stale":
                stale_indexes += 1
                invalid_indexes.append(
                    {
                        "wordlist": record.name,
                        "algorithm": algorithm,
                        "status": status.status,
                        "reason": status.reason,
                    }
                )
            else:
                invalid_indexes.append(
                    {
                        "wordlist": record.name,
                        "algorithm": algorithm,
                        "status": status.status,
                        "reason": status.reason,
                    }
                )

    index_files = sorted(manager.indexes_dir.glob("*.idx"))
    wordlist_bytes = 0
    for record in records:
        path = Path(record.path)
        if path.is_file():
            try:
                wordlist_bytes += path.stat().st_size
            except OSError:
                pass

    disk: dict[str, int | None] = {"total": None, "used": None, "free": None}
    probe_dir = data_dir if data_dir.exists() else data_dir.parent
    try:
        usage = shutil.disk_usage(probe_dir)
        disk = {"total": usage.total, "used": usage.used, "free": usage.free}
    except OSError:
        pass

    return {
        "application": {
            "name": "H-CRACKER",
            "version": __version__,
            "python": python_summary(),
            "python_executable": sys.executable,
            "python_minimum_ok": sys.version_info >= (3, 10),
        },
        "system": {
            "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "platform": platform.platform(),
            "cpu_count": cpu_count(),
            "cpu_model": cpu_model(),
            "total_memory_bytes": total_memory_bytes(),
            "available_memory_bytes": available_memory_bytes(),
            "process_memory_bytes": process_memory_bytes(),
            "process_peak_memory_bytes": process_peak_memory_bytes(),
        },
        "data": {
            "data_dir": str(data_dir),
            "data_dir_exists": data_dir.is_dir(),
            "data_dir_source": data_dir_source(cli_data_dir),
            "env_var": ENV_DATA_DIR,
            "registry_path": str(manager.registry_path),
            "registry_exists": manager.registry_path.is_file(),
            "registered_wordlists": len(records),
            "enabled_wordlists": sum(1 for record in records if record.enabled),
            "missing_wordlist_files": missing_wordlist_files,
            "index_files_present": len(index_files),
            "ready_indexes": ready_indexes,
            "stale_indexes": stale_indexes,
            "missing_indexes": missing_indexes,
            "invalid_indexes": invalid_indexes,
            "total_index_size": index_size_total,
            "total_wordlist_size": wordlist_bytes,
            "disk": disk,
        },
        "dependencies": _dependency_status(),
        "algorithms": [
            {
                "name": algorithm.name,
                "display_name": algorithm.display_name,
                "digest_size": algorithm.digest_size,
                "hex_length": algorithm.hex_length,
                "record_size": algorithm.record_size,
                "backend": algorithm.backend,
            }
            for algorithm in ALGORITHMS
        ],
        "hash_backends": _hash_backend_status(),
        "settings": {
            "path": str(settings.source) if settings and settings.source else None,
            "warnings": list(settings.warnings) if settings else [],
            "default_algorithm": settings.default_algorithm if settings else None,
            "default_lookup_mode": settings.default_lookup_mode if settings else None,
            "workers": settings.workers if settings else None,
            "memory_limit_mb": settings.memory_limit_mb if settings else None,
        },
        "limitations": [
            "All values are local measurements or OS-reported values; unknown values are shown as 'unknown'.",
            "No system information is collected for or sent to any remote service.",
        ],
    }


def format_optional_bytes(value: int | None) -> str:
    return format_bytes(value) if value is not None else "unknown"


def algorithm_record_size(algorithm: str) -> int:
    return DIGEST_SIZES[algorithm] + 12
