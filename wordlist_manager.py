"""Scalable multi-wordlist registry, lifecycle management, and multi-wordlist lookup."""

from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from downloader import (
    compute_file_sha256,
    download_file,
    extract_archive_safely,
)
from hash_algorithms import ALL_ALGORITHMS as ALL_ALGORITHMS
from hash_algorithms import LEGACY_ALGORITHMS
from hash_index import (
    DEFAULT_MEMORY_LIMIT_MB,
    DIGEST_SIZES,
    BuildStats,
    IndexProgressCallback,
    IndexStatus,
    build_index_with_stats,
    find_password,
    inspect_index,
)
from hcracker_paths import (
    LEGACY_COMBINED_PATH,
    LEGACY_WORDLIST_DIR,
    ensure_data_layout,
    format_bytes,
    get_archives_dir,
    get_data_dir,
    get_indexes_dir,
    get_registry_path,
    get_tmp_dir,
    get_wordlists_dir,
    sanitize_slug,
)

DEFAULT_INDEX_ALGORITHMS = LEGACY_ALGORITHMS

PRESET_WORDLISTS: dict[str, dict[str, str]] = {
    "common-10k": {
        "name": "common-10k",
        "display_name": "Common-10k",
        "source_url": (
            "https://raw.githubusercontent.com/danielmiessler/SecLists/"
            "refs/heads/master/Passwords/Common-Credentials/10k-most-common.txt"
        ),
        "filename": "10k-most-common.txt",
        "archive_filename": "",
        "archive_member": "",
        "description": "SecLists 10k most common passwords",
    },
    "rockyou": {
        "name": "rockyou",
        "display_name": "RockYou",
        "source_url": (
            "https://github.com/josuamarcelc/common-password-list/"
            "raw/refs/heads/main/rockyou.txt/rockyou.txt.zip"
        ),
        "filename": "rockyou.txt",
        "archive_filename": "rockyou.zip",
        "archive_member": "rockyou.txt",
        "description": "Classic RockYou wordlist (~14.3M entries)",
    },
    "weakpass-breach": {
        "name": "weakpass-breach",
        "display_name": "Weakpass Breach",
        "source_url": "https://weakpass.com/download/2132/breach.txt.7z",
        "filename": "breach.txt",
        "archive_filename": "breach.txt.7z",
        "archive_member": "breach.txt",
        "description": "Weakpass breach.txt compilation (large dataset)",
    },
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _mtime_iso(mtime_ns: int) -> str:
    return datetime.fromtimestamp(mtime_ns / 1_000_000_000, tz=timezone.utc).replace(
        microsecond=0
    ).isoformat()


@dataclass
class IndexRecord:
    algorithm: str
    path: str
    status: str = "missing"
    size: int = 0
    record_count: int = 0
    built_at: str | None = None
    source_size: int = 0
    source_mtime_ns: int = 0
    build_duration_sec: float = 0.0

    @classmethod
    def from_dict(cls, data: dict) -> IndexRecord:
        return cls(
            algorithm=str(data["algorithm"]),
            path=str(data["path"]),
            status=str(data.get("status", "missing")),
            size=int(data.get("size", 0)),
            record_count=int(data.get("record_count", 0)),
            built_at=data.get("built_at"),
            source_size=int(data.get("source_size", 0)),
            source_mtime_ns=int(data.get("source_mtime_ns", 0)),
            build_duration_sec=float(data.get("build_duration_sec", 0.0)),
        )


@dataclass
class WordlistRecord:
    name: str
    display_name: str
    original_filename: str
    path: str
    source_url: str | None = None
    archive_path: str | None = None
    file_size: int | None = None
    num_entries: int | None = None
    num_unique_entries: int | None = None
    empty_lines: int | None = None
    malformed_lines: int | None = None
    import_date: str = field(default_factory=_utc_now_iso)
    last_modified: str | None = None
    mtime_ns: int | None = None
    sha256: str | None = None
    processing_status: str = "ready"
    enabled: bool = True
    indexes: dict[str, IndexRecord] = field(default_factory=dict)

    @property
    def total_index_size(self) -> int:
        return sum(idx.size for idx in self.indexes.values() if idx.status == "ready")

    @property
    def index_summary(self) -> str:
        ready = [algo.upper() for algo in ALL_ALGORITHMS if algo in self.indexes and self.indexes[algo].status == "ready"]
        if ready:
            return ", ".join(ready)
        return "none"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["index_status"] = self.index_summary
        data["index_size"] = self.total_index_size
        return data

    @classmethod
    def from_dict(cls, data: dict) -> WordlistRecord:
        raw_indexes = data.get("indexes", {})
        indexes = {
            algo: IndexRecord.from_dict(idx_dict)
            for algo, idx_dict in raw_indexes.items()
            if isinstance(idx_dict, dict)
        }
        return cls(
            name=str(data["name"]),
            display_name=str(data.get("display_name", data["name"])),
            original_filename=str(data.get("original_filename", Path(data["path"]).name)),
            path=str(data["path"]),
            source_url=data.get("source_url"),
            archive_path=data.get("archive_path"),
            file_size=data.get("file_size"),
            num_entries=data.get("num_entries"),
            num_unique_entries=data.get("num_unique_entries"),
            empty_lines=data.get("empty_lines"),
            malformed_lines=data.get("malformed_lines"),
            import_date=str(data.get("import_date", _utc_now_iso())),
            last_modified=data.get("last_modified"),
            mtime_ns=data.get("mtime_ns"),
            sha256=data.get("sha256"),
            processing_status=str(data.get("processing_status", "ready")),
            enabled=bool(data.get("enabled", True)),
            indexes=indexes,
        )


@dataclass(frozen=True)
class WordlistCheckResult:
    name: str
    file_exists: bool
    file_modified: bool
    checksum_verified: bool | None
    checksum_valid: bool | None
    processing_status: str
    index_statuses: dict[str, IndexStatus]
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class LookupMatch:
    wordlist_name: str
    display_name: str
    wordlist_path: Path
    index_path: Path
    algorithm: str
    password: str
    elapsed_seconds: float


@dataclass(frozen=True)
class SearchSummary:
    algorithm: str
    matches: tuple[LookupMatch, ...]
    searched_wordlists: tuple[str, ...]
    skipped_wordlists: tuple[tuple[str, str], ...]
    total_elapsed_seconds: float


class WordlistManager:
    """Manages multiple wordlists, metadata registry, indexing, and lookup."""

    def __init__(self, data_dir: Path | str | None = None) -> None:
        self.data_dir = ensure_data_layout(get_data_dir(data_dir))
        self.archives_dir = get_archives_dir(self.data_dir)
        self.wordlists_dir = get_wordlists_dir(self.data_dir)
        self.indexes_dir = get_indexes_dir(self.data_dir)
        self.tmp_dir = get_tmp_dir(self.data_dir)
        self.registry_path = get_registry_path(self.data_dir)
        self._records: dict[str, WordlistRecord] = {}
        self._load_registry()

    def _load_registry(self) -> None:
        if not self.registry_path.is_file():
            self._records = {}
            return
        try:
            raw = json.loads(self.registry_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self._records = {}
            return
        items = raw.get("wordlists", {}) if isinstance(raw, dict) else {}
        self._records = {
            name: WordlistRecord.from_dict(payload)
            for name, payload in items.items()
            if isinstance(payload, dict)
        }

    def _save_registry(self) -> None:
        self.registry_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "updated_at": _utc_now_iso(),
            "wordlists": {
                name: record.to_dict()
                for name, record in sorted(self._records.items())
            },
        }
        tmp_path = self.registry_path.with_name(self.registry_path.name + ".tmp")
        tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp_path, self.registry_path)

    def _resolve_name(self, name: str) -> str | None:
        if name in self._records:
            return name
        slug = sanitize_slug(name)
        if slug in self._records:
            return slug
        lower = name.strip().lower()
        for key, rec in self._records.items():
            if rec.display_name.lower() == lower:
                return key
        return None

    def list_wordlists(self) -> list[WordlistRecord]:
        return [self._records[k] for k in sorted(self._records)]

    def reload(self) -> None:
        """Reload the registry from disk (read-only refresh for the TUI)."""
        self._load_registry()

    def get_wordlist(self, name: str) -> WordlistRecord:
        resolved = self._resolve_name(name)
        if resolved is None:
            raise KeyError(f"Wordlist {name!r} is not registered.")
        return self._records[resolved]

    def sync_legacy_wordlists(self) -> list[str]:
        """Discover existing legacy H-CRACKER wordlists on disk without overwriting entries."""
        added: list[str] = []
        candidates = [
            ("common-10k", "Common-10k", LEGACY_WORDLIST_DIR / "10k-most-common.txt", PRESET_WORDLISTS["common-10k"]["source_url"], None),
            ("rockyou", "RockYou", LEGACY_WORDLIST_DIR / "rockyou.txt", PRESET_WORDLISTS["rockyou"]["source_url"], LEGACY_WORDLIST_DIR / "rockyou.zip"),
            ("passwords-combined", "Legacy Combined (passwords.txt)", LEGACY_COMBINED_PATH, None, None),
        ]
        for slug, display, path, url, archive in candidates:
            if slug in self._records:
                continue
            if path.is_file() and path.stat().st_size > 0:
                archive_str = str(archive) if (archive and archive.is_file()) else None
                self.add_local_wordlist(
                    path,
                    name=slug,
                    display_name=display,
                    source_url=url,
                    archive_path=archive_str,
                    compute_sha256=True,
                )
                added.append(slug)
        return added

    def index_path_for_wordlist(self, name: str, algorithm: str) -> Path:
        slug = sanitize_slug(name)
        return self.indexes_dir / f"{slug}.{algorithm}.idx"

    def add_local_wordlist(
        self,
        wordlist_path: Path | str,
        *,
        name: str | None = None,
        display_name: str | None = None,
        source_url: str | None = None,
        archive_path: Path | str | None = None,
        enabled: bool = True,
        algorithms: Iterable[str] = (),
        memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
        workers: int | None = None,
        force: bool = False,
        compute_sha256: bool = True,
        quiet: bool = False,
        progress_callback: IndexProgressCallback | None = None,
    ) -> WordlistRecord:
        """Register a local wordlist file and optionally build hash indexes."""
        path = Path(wordlist_path).expanduser().resolve()
        if not path.is_file():
            raise FileNotFoundError(f"Wordlist file not found: {path}")
        if path.stat().st_size == 0:
            raise ValueError(f"Wordlist file is empty: {path}")

        slug = sanitize_slug(name or path.stem)
        existing_key = self._resolve_name(slug)
        if existing_key is not None and not force:
            existing = self._records[existing_key]
            if Path(existing.path).resolve() != path:
                raise ValueError(
                    f"Wordlist {slug!r} already exists pointing to {existing.path}. "
                    "Use --force or choose a different --name."
                )

        stat = path.stat()
        sha256_hex = compute_file_sha256(path) if compute_sha256 else None

        existing_rec = self._records.get(slug)
        preserve_indexes = (
            existing_rec.indexes
            if existing_rec and Path(existing_rec.path).resolve() == path
            else {}
        )

        record = WordlistRecord(
            name=slug,
            display_name=display_name or (existing_rec.display_name if existing_rec else path.stem),
            original_filename=path.name,
            path=str(path),
            source_url=source_url,
            archive_path=str(Path(archive_path).resolve()) if archive_path else None,
            file_size=stat.st_size,
            num_entries=existing_rec.num_entries if existing_rec else None,
            num_unique_entries=existing_rec.num_unique_entries if existing_rec else None,
            empty_lines=existing_rec.empty_lines if existing_rec else None,
            malformed_lines=existing_rec.malformed_lines if existing_rec else None,
            import_date=existing_rec.import_date if existing_rec else _utc_now_iso(),
            last_modified=_mtime_iso(stat.st_mtime_ns),
            mtime_ns=stat.st_mtime_ns,
            sha256=sha256_hex,
            processing_status="ready",
            enabled=enabled,
            indexes=preserve_indexes,
        )
        self._records[slug] = record
        self._save_registry()

        for algo in algorithms:
            self.build_wordlist_index(
                slug,
                algo,
                force=force,
                memory_limit_mb=memory_limit_mb,
                workers=workers,
                quiet=quiet,
                progress_callback=progress_callback,
            )

        return self._records[slug]

    def install_preset(
        self,
        preset_name: str,
        *,
        url_override: str | None = None,
        archive_path: Path | str | None = None,
        expected_sha256: str | None = None,
        algorithms: Iterable[str] = (),
        memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
        workers: int | None = None,
        force: bool = False,
        resume: bool = True,
        show_progress: bool = True,
        quiet: bool = False,
    ) -> WordlistRecord:
        """Download (if needed), safely extract, register, and optionally index a preset wordlist."""
        key = sanitize_slug(preset_name)
        if key not in PRESET_WORDLISTS:
            raise ValueError(
                f"Unknown preset {preset_name!r}. Available: {', '.join(sorted(PRESET_WORDLISTS))}"
            )
        preset = PRESET_WORDLISTS[key]
        url = url_override or preset["source_url"]
        dest_wordlist = self.wordlists_dir / preset["filename"]
        archive_name = preset["archive_filename"]
        member_name = preset["archive_member"] or None

        if archive_name:
            target_archive = (
                Path(archive_path).expanduser().resolve()
                if archive_path is not None
                else self.archives_dir / archive_name
            )
            if not target_archive.is_file() or (force and archive_path is None):
                if not quiet:
                    print(f"Downloading {preset['display_name']} archive from {url} ...")
                download_file(
                    url,
                    target_archive,
                    expected_sha256=expected_sha256,
                    resume=resume,
                    show_progress=show_progress and not quiet,
                    label=preset["display_name"],
                )
            elif not quiet:
                print(f"Using existing archive: {target_archive}")

            if not dest_wordlist.is_file() or dest_wordlist.stat().st_size == 0 or force:
                if not quiet:
                    print(f"Safely extracting {member_name or target_archive.name} to {dest_wordlist} ...")
                extract_archive_safely(
                    target_archive,
                    dest_wordlist,
                    expected_filename=member_name,
                    overwrite=force or not dest_wordlist.exists() or dest_wordlist.stat().st_size == 0,
                )
            elif not quiet:
                print(f"Using existing extracted wordlist: {dest_wordlist}")
            resolved_archive = target_archive
        else:
            if not dest_wordlist.is_file() or dest_wordlist.stat().st_size == 0 or force:
                if not quiet:
                    print(f"Downloading {preset['display_name']} from {url} ...")
                download_file(
                    url,
                    dest_wordlist,
                    expected_sha256=expected_sha256,
                    resume=resume,
                    show_progress=show_progress and not quiet,
                    label=preset["display_name"],
                )
            elif not quiet:
                print(f"Using existing wordlist: {dest_wordlist}")
            resolved_archive = None

        return self.add_local_wordlist(
            dest_wordlist,
            name=preset["name"],
            display_name=preset["display_name"],
            source_url=url,
            archive_path=resolved_archive,
            algorithms=algorithms,
            memory_limit_mb=memory_limit_mb,
            workers=workers,
            force=force,
            quiet=quiet,
        )

    def install_weakpass(self, **kwargs) -> WordlistRecord:
        """Install Weakpass Breach (breach.txt.7z) safely on explicit request."""
        return self.install_preset("weakpass-breach", **kwargs)

    def install_from_url(
        self,
        url: str,
        *,
        name: str | None = None,
        display_name: str | None = None,
        expected_sha256: str | None = None,
        expected_member: str | None = None,
        algorithms: Iterable[str] = (),
        memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
        workers: int | None = None,
        force: bool = False,
        resume: bool = True,
        show_progress: bool = True,
        quiet: bool = False,
    ) -> WordlistRecord:
        """Download a wordlist (plain text, .zip, or .7z) from a URL and register it."""
        filename = Path(url.split("?", 1)[0]).name or "downloaded-wordlist.txt"
        lower_name = filename.lower()
        is_archive = lower_name.endswith((".7z", ".zip"))

        if is_archive:
            slug = sanitize_slug(name or filename.rsplit(".", 2)[0])
            archive_dest = self.archives_dir / f"{slug}{Path(filename).suffix}"
            if not archive_dest.is_file() or force:
                download_file(
                    url,
                    archive_dest,
                    expected_sha256=expected_sha256,
                    resume=resume,
                    show_progress=show_progress and not quiet,
                    label=display_name or slug,
                )
            target_txt = self.wordlists_dir / f"{slug}.txt"
            if not target_txt.is_file() or force:
                extract_archive_safely(
                    archive_dest,
                    target_txt,
                    expected_filename=expected_member,
                    overwrite=force or not target_txt.exists(),
                )
            return self.add_local_wordlist(
                target_txt,
                name=slug,
                display_name=display_name or slug,
                source_url=url,
                archive_path=archive_dest,
                algorithms=algorithms,
                memory_limit_mb=memory_limit_mb,
                workers=workers,
                force=force,
                quiet=quiet,
            )

        slug = sanitize_slug(name or Path(filename).stem)
        txt_dest = self.wordlists_dir / filename
        if not txt_dest.is_file() or force:
            download_file(
                url,
                txt_dest,
                expected_sha256=expected_sha256,
                resume=resume,
                show_progress=show_progress and not quiet,
                label=display_name or slug,
            )
        return self.add_local_wordlist(
            txt_dest,
            name=slug,
            display_name=display_name or slug,
            source_url=url,
            algorithms=algorithms,
            memory_limit_mb=memory_limit_mb,
            workers=workers,
            force=force,
            quiet=quiet,
        )

    def remove_wordlist(
        self,
        name: str,
        *,
        delete_files: bool = False,
        delete_indexes: bool = True,
    ) -> WordlistRecord:
        """Remove a wordlist from the registry and optionally delete managed files/indexes."""
        record = self.get_wordlist(name)
        if delete_indexes:
            for idx_rec in record.indexes.values():
                Path(idx_rec.path).unlink(missing_ok=True)
            for algo in ALL_ALGORITHMS:
                self.index_path_for_wordlist(record.name, algo).unlink(missing_ok=True)
                build_dir = self.tmp_dir / f".{sanitize_slug(record.name)}.{algo}.build"
                shutil.rmtree(build_dir, ignore_errors=True)

        if delete_files:
            # Only unlink wordlist/archive files inside managed data_dir to avoid deleting user files.
            data_root = self.data_dir.resolve()
            for candidate_str in (record.path, record.archive_path):
                if not candidate_str:
                    continue
                candidate = Path(candidate_str).resolve()
                if candidate.is_relative_to(data_root) and candidate.is_file():
                    candidate.unlink(missing_ok=True)

        removed = self._records.pop(record.name)
        self._save_registry()
        return removed

    def set_enabled(self, name: str, enabled: bool) -> WordlistRecord:
        record = self.get_wordlist(name)
        record.enabled = enabled
        self._save_registry()
        return record

    def build_wordlist_index(
        self,
        name: str,
        algorithm: str,
        *,
        force: bool = False,
        memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
        workers: int | None = None,
        quiet: bool = False,
        progress_callback: IndexProgressCallback | None = None,
    ) -> BuildStats | None:
        """Build or reuse an individual wordlist's index for one algorithm."""
        if algorithm not in DIGEST_SIZES:
            raise ValueError(f"Unsupported algorithm: {algorithm}")

        record = self.get_wordlist(name)
        wordlist_path = Path(record.path)
        if not wordlist_path.is_file():
            record.processing_status = "missing"
            self._save_registry()
            raise FileNotFoundError(
                f"Source file for wordlist {record.name!r} is missing: {wordlist_path}"
            )

        index_path = self.index_path_for_wordlist(record.name, algorithm)
        current_status = inspect_index(index_path, algorithm, wordlist_path)

        if not force and current_status.status == "ready":
            w_stat = wordlist_path.stat()
            record.file_size = w_stat.st_size
            record.mtime_ns = w_stat.st_mtime_ns
            record.last_modified = _mtime_iso(w_stat.st_mtime_ns)
            record.processing_status = "ready"
            if record.num_entries is None and current_status.total_entries:
                record.num_entries = current_status.total_entries
            if record.num_unique_entries is None and current_status.record_count:
                record.num_unique_entries = current_status.record_count
            record.indexes[algorithm] = IndexRecord(
                algorithm=algorithm,
                path=str(index_path),
                status="ready",
                size=current_status.index_size,
                record_count=current_status.record_count,
                built_at=record.indexes.get(algorithm, IndexRecord(algorithm, str(index_path))).built_at or _utc_now_iso(),
                source_size=w_stat.st_size,
                source_mtime_ns=w_stat.st_mtime_ns,
            )
            self._save_registry()
            if not quiet:
                print(
                    f"[{record.name}] Reusing valid {algorithm.upper()} index "
                    f"({current_status.record_count:,} entries, {format_bytes(current_status.index_size)})."
                )
            return None

        record.processing_status = "indexing"
        self._save_registry()

        if not quiet:
            action = "Rebuilding" if force or current_status.status in {"stale", "corrupted"} else "Building"
            print(f"[{record.name}] {action} {algorithm.upper()} index from {wordlist_path.name} ...")

        def _progress(phase: str, done: int, total: int | None) -> None:
            if progress_callback is not None:
                progress_callback(phase, done, total)
            if quiet:
                return
            if phase == "hashing" and total:
                pct = min(100.0, (done / total) * 100.0)
                print(
                    f"  [{record.name}:{algorithm.upper()}] {pct:5.1f}% "
                    f"({format_bytes(done)} / {format_bytes(total)})",
                    flush=True,
                )
            elif phase == "merging":
                print(f"  [{record.name}:{algorithm.upper()}] Merging {done} sorted run(s)...", flush=True)

        try:
            stats = build_index_with_stats(
                wordlist_path,
                index_path,
                algorithm,
                memory_limit_mb=memory_limit_mb,
                workers=workers,
                tmp_dir=self.tmp_dir,
                fresh=force,
                progress_callback=(
                    _progress if (not quiet or progress_callback is not None) else None
                ),
            )
        except BaseException:
            record.processing_status = "error"
            self._save_registry()
            raise

        w_stat = wordlist_path.stat()
        record.file_size = w_stat.st_size
        record.mtime_ns = w_stat.st_mtime_ns
        record.last_modified = _mtime_iso(w_stat.st_mtime_ns)
        record.num_entries = stats.total_entries
        record.num_unique_entries = stats.unique_entries
        record.empty_lines = stats.empty_lines
        record.malformed_lines = stats.malformed_lines
        record.processing_status = "ready"
        record.indexes[algorithm] = IndexRecord(
            algorithm=algorithm,
            path=str(index_path),
            status="ready",
            size=stats.index_size,
            record_count=stats.unique_entries,
            built_at=_utc_now_iso(),
            source_size=w_stat.st_size,
            source_mtime_ns=w_stat.st_mtime_ns,
            build_duration_sec=stats.elapsed_seconds,
        )
        self._save_registry()

        if not quiet:
            resumed_note = " (resumed)" if stats.resumed else ""
            print(
                f"[{record.name}] {algorithm.upper()} index ready{resumed_note}: "
                f"{stats.unique_entries:,} unique / {stats.total_entries:,} total, "
                f"{format_bytes(stats.index_size)} in {stats.elapsed_seconds:.2f}s"
            )
            if stats.malformed_samples:
                for sample in stats.malformed_samples:
                    print(
                        f"  Warning: skipped malformed record at offset {sample.offset} "
                        f"({sample.byte_length} bytes): {sample.reason}"
                    )
        return stats

    def check_wordlists(
        self,
        names: Iterable[str] | None = None,
        *,
        verify_checksum: bool = False,
        verify_index: bool = False,
    ) -> list[WordlistCheckResult]:
        """Inspect registered wordlists and indexes for missing, modified, or corrupted files."""
        target_records = (
            [self.get_wordlist(n) for n in names]
            if names
            else self.list_wordlists()
        )
        results: list[WordlistCheckResult] = []

        for record in target_records:
            w_path = Path(record.path)
            notes: list[str] = []
            file_exists = w_path.is_file()
            file_modified = False
            checksum_verified: bool | None = None
            checksum_valid: bool | None = None

            if not file_exists:
                record.processing_status = "missing"
                notes.append(f"Source file missing: {w_path}")
                index_statuses: dict[str, IndexStatus] = {}
                for algo in ALL_ALGORITHMS:
                    idx_path = self.index_path_for_wordlist(record.name, algo)
                    st = inspect_index(idx_path, algo, None)
                    index_statuses[algo] = st
                    if algo in record.indexes:
                        record.indexes[algo].status = "stale" if st.status == "ready" else st.status
                results.append(
                    WordlistCheckResult(
                        name=record.name,
                        file_exists=False,
                        file_modified=False,
                        checksum_verified=None,
                        checksum_valid=None,
                        processing_status=record.processing_status,
                        index_statuses=index_statuses,
                        notes=tuple(notes),
                    )
                )
                continue

            w_stat = w_path.stat()
            if (
                (record.file_size is not None and w_stat.st_size != record.file_size)
                or (record.mtime_ns is not None and w_stat.st_mtime_ns != record.mtime_ns)
            ):
                file_modified = True
                notes.append("Source file size or mtime changed since registration")

            if verify_checksum:
                checksum_verified = True
                actual_sha256 = compute_file_sha256(w_path)
                if record.sha256:
                    checksum_valid = actual_sha256 == record.sha256
                    if not checksum_valid:
                        file_modified = True
                        notes.append("Source file SHA-256 checksum mismatch")
                else:
                    record.sha256 = actual_sha256
                    checksum_valid = True

            record.processing_status = "modified" if file_modified else "ready"

            index_statuses = {}
            for algo in ALL_ALGORITHMS:
                idx_path = self.index_path_for_wordlist(record.name, algo)
                st = inspect_index(
                    idx_path,
                    algo,
                    w_path,
                    verify_checksum=verify_index,
                    verify_order=verify_index,
                )
                index_statuses[algo] = st
                if st.status != "missing" or algo in record.indexes:
                    record.indexes[algo] = IndexRecord(
                        algorithm=algo,
                        path=str(idx_path),
                        status=st.status,
                        size=st.index_size,
                        record_count=st.record_count,
                        built_at=record.indexes.get(algo, IndexRecord(algo, str(idx_path))).built_at,
                        source_size=st.source_size,
                        source_mtime_ns=st.source_mtime_ns,
                    )
                if st.status in {"corrupted", "incomplete", "stale"}:
                    notes.append(f"{algo.upper()} index {st.status}: {st.reason}")

            results.append(
                WordlistCheckResult(
                    name=record.name,
                    file_exists=True,
                    file_modified=file_modified,
                    checksum_verified=checksum_verified,
                    checksum_valid=checksum_valid,
                    processing_status=record.processing_status,
                    index_statuses=index_statuses,
                    notes=tuple(notes),
                )
            )

        self._save_registry()
        return results

    def search_hash(
        self,
        digest: bytes,
        algorithm: str,
        *,
        wordlist_names: Iterable[str] | None = None,
        first_match: bool = True,
        build_missing: bool = False,
        memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB,
        workers: int | None = None,
        quiet: bool = False,
    ) -> SearchSummary:
        """Search one, multiple, or all enabled wordlists for a raw hash digest."""
        if algorithm not in DIGEST_SIZES:
            raise ValueError(f"Unsupported algorithm: {algorithm}")

        total_started = time.perf_counter()
        if wordlist_names:
            targets = [self.get_wordlist(name) for name in wordlist_names]
        else:
            targets = [rec for rec in self.list_wordlists() if rec.enabled]

        matches: list[LookupMatch] = []
        searched: list[str] = []
        skipped: list[tuple[str, str]] = []

        for record in targets:
            w_path = Path(record.path)
            if not w_path.is_file():
                record.processing_status = "missing"
                skipped.append((record.name, f"wordlist file missing ({w_path})"))
                continue

            idx_path = (
                Path(record.indexes[algorithm].path)
                if algorithm in record.indexes
                else self.index_path_for_wordlist(record.name, algorithm)
            )
            status = inspect_index(idx_path, algorithm, w_path)

            if status.status != "ready":
                if build_missing:
                    self.build_wordlist_index(
                        record.name,
                        algorithm,
                        force=(status.status in {"corrupted", "incomplete", "stale"}),
                        memory_limit_mb=memory_limit_mb,
                        workers=workers,
                        quiet=quiet,
                    )
                    idx_path = self.index_path_for_wordlist(record.name, algorithm)
                else:
                    skipped.append((record.name, f"{algorithm.upper()} index {status.status} ({status.reason})"))
                    continue

            t0 = time.perf_counter()
            password = find_password(idx_path, w_path, digest, algorithm)
            dt = time.perf_counter() - t0
            searched.append(record.name)

            if password is not None:
                matches.append(
                    LookupMatch(
                        wordlist_name=record.name,
                        display_name=record.display_name,
                        wordlist_path=w_path,
                        index_path=idx_path,
                        algorithm=algorithm,
                        password=password,
                        elapsed_seconds=dt,
                    )
                )
                if first_match:
                    break

        self._save_registry()
        return SearchSummary(
            algorithm=algorithm,
            matches=tuple(matches),
            searched_wordlists=tuple(searched),
            skipped_wordlists=tuple(skipped),
            total_elapsed_seconds=time.perf_counter() - total_started,
        )
