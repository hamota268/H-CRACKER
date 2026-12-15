"""Resumable streaming downloader and safe archive extraction for H-CRACKER."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Callable

from hcracker_paths import format_bytes
from version import __version__

USER_AGENT = f"H-CRACKER/{__version__} (Offline Password Auditing Tool)"
SEVENZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"
ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06")
DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB
DISK_SAFETY_MARGIN = 16 * 1024 * 1024  # 16 MiB safety buffer

ProgressCallback = Callable[[int, int | None, float], None]

_TAR_TVF_RE = re.compile(
    r"^([\-dlcbpsh]\S+)\s+\d+\s+\S+\s+\S+\s+(\d+)\s+\S+\s+\S+\s+\S+\s+(.*)$"
)
_CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$", re.IGNORECASE)
_CONTENT_RANGE_416_RE = re.compile(r"^bytes\s+\*/(\d+)$", re.IGNORECASE)
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


class DownloadError(RuntimeError):
    """Raised when downloading or validating a remote file fails."""


class InsufficientDiskSpaceError(OSError):
    """Raised when free disk space is insufficient for download or extraction."""


class ArchiveError(RuntimeError):
    """Raised when an archive is invalid, unsupported, or corrupt."""


class ArchiveSecurityError(ArchiveError):
    """Raised when an archive contains unsafe paths, symlinks, or unexpected entries."""


@dataclass(frozen=True)
class DownloadResult:
    path: Path
    url: str
    final_url: str
    total_bytes: int
    resumed: bool
    sha256: str
    etag: str | None = None
    last_modified: str | None = None


@dataclass(frozen=True)
class ArchiveEntry:
    name: str
    size: int
    is_dir: bool = False
    is_symlink: bool = False
    is_special: bool = False


def compute_file_sha256(path: Path, chunk_size: int = DEFAULT_CHUNK_SIZE) -> str:
    """Streamingly compute the SHA-256 hex digest of a file."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def check_disk_space(target_dir: Path, required_bytes: int, margin: int = DISK_SAFETY_MARGIN) -> None:
    """Verify sufficient free disk space exists at target_dir."""
    if required_bytes <= 0:
        return
    target_dir.mkdir(parents=True, exist_ok=True)
    usage = shutil.disk_usage(target_dir)
    needed = required_bytes + margin
    if usage.free < needed:
        raise InsufficientDiskSpaceError(
            f"Insufficient disk space in {target_dir}: "
            f"free {format_bytes(usage.free)}, required at least {format_bytes(needed)}."
        )


def _validate_http_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise DownloadError(f"Unsupported or invalid URL (expected http/https): {url}")


def _read_download_meta(meta_path: Path) -> dict:
    if not meta_path.is_file():
        return {}
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _write_download_meta(meta_path: Path, data: dict) -> None:
    tmp = meta_path.with_suffix(meta_path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, meta_path)


def _default_progress_printer(label: str) -> ProgressCallback:
    last_print = 0.0
    is_tty = sys.stdout.isatty()

    def _callback(downloaded: int, total: int | None, speed_bps: float) -> None:
        nonlocal last_print
        now = time.monotonic()
        done = total is not None and downloaded >= total
        if not done and now - last_print < 0.25:
            return
        last_print = now

        speed_str = f"{format_bytes(int(speed_bps))}/s"
        if total and total > 0:
            pct = min(100.0, (downloaded / total) * 100.0)
            eta = (total - downloaded) / speed_bps if speed_bps > 0 else 0.0
            eta_str = f"{int(eta)}s" if eta < 3600 else f"{eta / 3600:.1f}h"
            msg = (
                f"{label}: {pct:5.1f}% "
                f"({format_bytes(downloaded)} / {format_bytes(total)}) "
                f"at {speed_str}, ETA {eta_str}"
            )
        else:
            msg = f"{label}: {format_bytes(downloaded)} at {speed_str}"

        if is_tty:
            end = "\n" if done else ""
            print(f"\r{msg:<78}", end=end, flush=True)
        else:
            print(msg, flush=True)

    return _callback


def download_file(
    url: str,
    dest_path: Path,
    *,
    expected_sha256: str | None = None,
    resume: bool = True,
    timeout: int = 30,
    retries: int = 3,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    show_progress: bool = True,
    progress_callback: ProgressCallback | None = None,
    label: str | None = None,
) -> DownloadResult:
    """Download a file with HTTP Range resume, disk checks, progress, and SHA-256 verification."""
    _validate_http_url(url)
    dest_path = Path(dest_path)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    part_path = dest_path.with_name(dest_path.name + ".part")
    meta_path = dest_path.with_name(dest_path.name + ".download.json")

    if progress_callback is None and show_progress:
        progress_callback = _default_progress_printer(label or dest_path.name)

    last_error: Exception | None = None
    for attempt in range(1, max(1, retries) + 1):
        meta = _read_download_meta(meta_path)
        existing_size = part_path.stat().st_size if (resume and part_path.is_file()) else 0
        if meta.get("url") and meta.get("url") != url and existing_size > 0:
            # Different source URL than previous partial file -> start fresh
            existing_size = 0
            part_path.unlink(missing_ok=True)

        headers = {"User-Agent": USER_AGENT}
        if existing_size > 0:
            headers["Range"] = f"bytes={existing_size}-"
            if meta.get("etag"):
                headers["If-Range"] = str(meta["etag"])
            elif meta.get("last_modified"):
                headers["If-Range"] = str(meta["last_modified"])

        request = urllib.request.Request(url, headers=headers)
        resumed = False

        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status = getattr(response, "status", 200)
                final_url = response.geturl()
                resp_headers = response.headers
                etag = resp_headers.get("ETag")
                last_modified = resp_headers.get("Last-Modified")
                content_length_raw = resp_headers.get("Content-Length")
                content_length = (
                    int(content_length_raw)
                    if content_length_raw and content_length_raw.isdigit()
                    else None
                )

                if status == 206:
                    content_range = resp_headers.get("Content-Range", "")
                    match = _CONTENT_RANGE_RE.match(content_range.strip())
                    if not match or int(match.group(1)) != existing_size:
                        raise DownloadError(
                            f"Invalid Content-Range header on resume: {content_range!r}"
                        )
                    total_group = match.group(3)
                    total_bytes = (
                        int(total_group)
                        if total_group != "*"
                        else (existing_size + content_length if content_length is not None else None)
                    )
                    remaining = (total_bytes - existing_size) if total_bytes is not None else (content_length or 0)
                    mode = "ab"
                    downloaded = existing_size
                    resumed = existing_size > 0
                elif status == 200:
                    total_bytes = content_length
                    remaining = total_bytes or 0
                    mode = "wb"
                    downloaded = 0
                    resumed = False
                else:
                    raise DownloadError(f"Unexpected HTTP status {status} for {url}")

                if remaining > 0:
                    check_disk_space(dest_path.parent, remaining)

                _write_download_meta(
                    meta_path,
                    {
                        "url": url,
                        "final_url": final_url,
                        "etag": etag,
                        "last_modified": last_modified,
                        "total_bytes": total_bytes,
                    },
                )

                started = time.monotonic()
                session_bytes = 0
                with part_path.open(mode) as out_handle:
                    while True:
                        chunk = response.read(chunk_size)
                        if not chunk:
                            break
                        out_handle.write(chunk)
                        downloaded += len(chunk)
                        session_bytes += len(chunk)
                        if progress_callback is not None:
                            elapsed = max(time.monotonic() - started, 1e-6)
                            progress_callback(downloaded, total_bytes, session_bytes / elapsed)

                if total_bytes is not None and downloaded != total_bytes:
                    raise DownloadError(
                        f"Incomplete download for {dest_path.name}: "
                        f"received {downloaded} of {total_bytes} bytes"
                    )

                actual_size = part_path.stat().st_size
                if actual_size == 0:
                    raise DownloadError(f"Downloaded file is empty: {url}")

                sha256_hex = compute_file_sha256(part_path, chunk_size=chunk_size)
                if expected_sha256 and sha256_hex.lower() != expected_sha256.strip().lower():
                    raise DownloadError(
                        f"SHA-256 mismatch for {dest_path.name}: "
                        f"expected {expected_sha256}, got {sha256_hex}"
                    )

                os.replace(part_path, dest_path)
                meta_path.unlink(missing_ok=True)
                return DownloadResult(
                    path=dest_path,
                    url=url,
                    final_url=final_url,
                    total_bytes=actual_size,
                    resumed=resumed,
                    sha256=sha256_hex,
                    etag=etag,
                    last_modified=last_modified,
                )

        except urllib.error.HTTPError as exc:
            if exc.code == 416 and existing_size > 0:
                cr = exc.headers.get("Content-Range", "") if exc.headers else ""
                m416 = _CONTENT_RANGE_416_RE.match(cr.strip())
                if m416 and int(m416.group(1)) == existing_size:
                    sha256_hex = compute_file_sha256(part_path, chunk_size=chunk_size)
                    if expected_sha256 and sha256_hex.lower() != expected_sha256.strip().lower():
                        part_path.unlink(missing_ok=True)
                        meta_path.unlink(missing_ok=True)
                        raise DownloadError(
                            f"SHA-256 mismatch on completed partial file {dest_path.name}"
                        ) from exc
                    os.replace(part_path, dest_path)
                    meta_path.unlink(missing_ok=True)
                    return DownloadResult(
                        path=dest_path,
                        url=url,
                        final_url=url,
                        total_bytes=existing_size,
                        resumed=True,
                        sha256=sha256_hex,
                        etag=meta.get("etag"),
                        last_modified=meta.get("last_modified"),
                    )
                # Server size changed or partial invalid -> restart from 0
                part_path.unlink(missing_ok=True)
                meta_path.unlink(missing_ok=True)
                last_error = exc
                continue
            if exc.code in {408, 429, 500, 502, 503, 504} and attempt < retries:
                last_error = exc
                time.sleep(min(2 ** attempt, 8))
                continue
            raise DownloadError(f"HTTP error {exc.code} downloading {url}: {exc.reason}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if isinstance(exc, InsufficientDiskSpaceError):
                raise
            last_error = exc
            if attempt < retries:
                time.sleep(min(2 ** attempt, 8))
                continue
            raise DownloadError(f"Failed downloading {url}: {exc}") from exc

    raise DownloadError(f"Failed downloading {url}: {last_error}")


def detect_archive_type(archive_path: Path) -> str:
    """Inspect magic bytes to determine archive format ('7z' or 'zip')."""
    if not archive_path.is_file():
        raise ArchiveError(f"Archive file does not exist: {archive_path}")
    with archive_path.open("rb") as handle:
        magic = handle.read(8)
    if magic.startswith(SEVENZIP_MAGIC):
        return "7z"
    if magic[:4] in ZIP_MAGICS:
        return "zip"
    raise ArchiveError(
        f"Unsupported or corrupted archive header in {archive_path.name}"
    )


def _find_7z_executable() -> str | None:
    for candidate in ("7z", "7za", "7zz"):
        found = shutil.which(candidate)
        if found:
            return found
    if os.name == "nt":
        for win_path in (
            Path(r"C:\Program Files\7-Zip\7z.exe"),
            Path(r"C:\Program Files (x86)\7-Zip\7z.exe"),
        ):
            if win_path.is_file():
                return str(win_path)
    return None


def _find_bsdtar_executable() -> str | None:
    for candidate in ("bsdtar", "tar"):
        found = shutil.which(candidate)
        if not found:
            continue
        try:
            proc = subprocess.run(
                [found, "--version"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except OSError:
            continue
        output = (proc.stdout + "\n" + proc.stderr).lower()
        if "bsdtar" in output or "libarchive" in output:
            return found
    return None


def detect_7z_backend() -> tuple[str, str | None]:
    """Return (backend_kind, executable_path) for 7z extraction."""
    sevenz = _find_7z_executable()
    if sevenz:
        return ("7z", sevenz)
    bsdtar = _find_bsdtar_executable()
    if bsdtar:
        return ("bsdtar", bsdtar)
    if importlib.util.find_spec("py7zr") is not None:
        return ("py7zr", None)
    raise ArchiveError(
        "No .7z extraction backend is available. Install 7-Zip (7z), bsdtar/libarchive, "
        "or the optional 'py7zr' Python package."
    )


def validate_member_path(member_name: str, staging_dir: Path) -> Path:
    """Validate an archive entry path against path traversal and unsafe characters."""
    if not member_name or "\x00" in member_name:
        raise ArchiveSecurityError(f"Invalid archive member name: {member_name!r}")
    if any(ord(ch) < 32 for ch in member_name):
        raise ArchiveSecurityError(f"Control characters in archive member: {member_name!r}")

    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or _DRIVE_PREFIX_RE.match(normalized):
        raise ArchiveSecurityError(f"Absolute or drive-qualified path in archive: {member_name!r}")

    posix_parts = PurePosixPath(normalized).parts
    if not posix_parts or any(part in {"", ".", ".."} for part in posix_parts):
        raise ArchiveSecurityError(f"Path traversal or invalid component in archive: {member_name!r}")

    resolved_root = staging_dir.resolve()
    resolved_target = (resolved_root / Path(*posix_parts)).resolve()
    if not resolved_target.is_relative_to(resolved_root):
        raise ArchiveSecurityError(f"Archive path escapes destination directory: {member_name!r}")
    return resolved_target


def _list_zip_entries(archive_path: Path) -> list[ArchiveEntry]:
    entries: list[ArchiveEntry] = []
    try:
        with zipfile.ZipFile(archive_path) as zf:
            for info in zf.infolist():
                mode_type = (info.external_attr >> 16) & 0o170000
                is_symlink = mode_type == 0o120000
                is_special = mode_type not in (0, 0o100000, 0o040000, 0o120000)
                entries.append(
                    ArchiveEntry(
                        name=info.filename,
                        size=info.file_size,
                        is_dir=info.is_dir(),
                        is_symlink=is_symlink,
                        is_special=is_special,
                    )
                )
    except (zipfile.BadZipFile, OSError) as exc:
        raise ArchiveError(f"Corrupted ZIP archive {archive_path.name}: {exc}") from exc
    return entries


def _list_7z_entries_7z_cli(exe: str, archive_path: Path) -> list[ArchiveEntry]:
    proc = subprocess.run(
        [exe, "l", "-slt", str(archive_path)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise ArchiveError(
            f"7z failed listing {archive_path.name}: {proc.stderr.strip() or proc.stdout.strip()}"
        )
    entries: list[ArchiveEntry] = []
    current: dict[str, str] = {}
    in_entries = False
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if line == "----------":
            in_entries = True
            continue
        if not in_entries:
            continue
        if not line:
            if "Path" in current:
                entries.append(_parse_7z_slt_record(current))
            current = {}
            continue
        if " = " in line:
            key, val = line.split(" = ", 1)
            current[key.strip()] = val.strip()
    if "Path" in current:
        entries.append(_parse_7z_slt_record(current))
    return entries


def _parse_7z_slt_record(record: dict[str, str]) -> ArchiveEntry:
    name = record.get("Path", "")
    size_str = record.get("Size", "0")
    size = int(size_str) if size_str.isdigit() else 0
    attrs = record.get("Attributes", "")
    mode = record.get("Mode", "")
    is_dir = record.get("Folder", "-") == "+" or "D" in attrs or mode.startswith("d")
    is_symlink = bool(record.get("Symbolic Link")) or "L" in attrs or mode.startswith("l")
    is_special = bool(record.get("Hard Link")) or (bool(mode) and mode[0] not in {"-", "d", "l"})
    return ArchiveEntry(
        name=name,
        size=size,
        is_dir=is_dir,
        is_symlink=is_symlink,
        is_special=is_special,
    )


def _list_7z_entries_bsdtar(exe: str, archive_path: Path) -> list[ArchiveEntry]:
    proc = subprocess.run(
        [exe, "-tvf", str(archive_path)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise ArchiveError(
            f"bsdtar failed listing {archive_path.name}: {proc.stderr.strip() or proc.stdout.strip()}"
        )
    entries: list[ArchiveEntry] = []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        match = _TAR_TVF_RE.match(line)
        if not match:
            raise ArchiveError(f"Unrecognized archive listing line: {line!r}")
        mode, size_str, raw_name = match.groups()
        kind = mode[0]
        is_dir = kind == "d"
        is_symlink = kind == "l"
        is_special = kind not in {"-", "d", "l"}
        if is_symlink and " -> " in raw_name:
            raw_name = raw_name.split(" -> ", 1)[0]
        elif is_special and " link to " in raw_name:
            raw_name = raw_name.split(" link to ", 1)[0]
        entries.append(
            ArchiveEntry(
                name=raw_name.rstrip("/"),
                size=int(size_str),
                is_dir=is_dir,
                is_symlink=is_symlink,
                is_special=is_special,
            )
        )
    return entries


def _list_7z_entries_py7zr(archive_path: Path) -> list[ArchiveEntry]:
    import py7zr  # type: ignore[import-not-found]

    entries: list[ArchiveEntry] = []
    try:
        with py7zr.SevenZipFile(archive_path, mode="r") as archive:
            for info in archive.list():
                entries.append(
                    ArchiveEntry(
                        name=info.filename,
                        size=int(getattr(info, "uncompressed", 0) or 0),
                        is_dir=bool(getattr(info, "is_directory", False)),
                        is_symlink=bool(getattr(info, "is_symlink", False)),
                        is_special=False,
                    )
                )
    except Exception as exc:
        raise ArchiveError(f"Corrupted 7z archive {archive_path.name}: {exc}") from exc
    return entries


def list_archive_entries(archive_path: Path) -> tuple[str, list[ArchiveEntry]]:
    """Inspect and return (archive_type, entries) for a .zip or .7z archive."""
    kind = detect_archive_type(archive_path)
    if kind == "zip":
        return kind, _list_zip_entries(archive_path)
    backend, exe = detect_7z_backend()
    if backend == "7z" and exe:
        return kind, _list_7z_entries_7z_cli(exe, archive_path)
    if backend == "bsdtar" and exe:
        return kind, _list_7z_entries_bsdtar(exe, archive_path)
    return kind, _list_7z_entries_py7zr(archive_path)


def extract_archive_safely(
    archive_path: Path,
    dest_path: Path,
    *,
    expected_filename: str | None = None,
    overwrite: bool = False,
) -> Path:
    """Safely validate and extract a single wordlist file from a .7z or .zip archive."""
    archive_path = Path(archive_path)
    dest_path = Path(dest_path)
    dest_path.parent.mkdir(parents=True, exist_ok=True)

    if dest_path.exists() and not overwrite:
        raise FileExistsError(f"Destination already exists: {dest_path}")

    kind, entries = list_archive_entries(archive_path)
    if not entries:
        raise ArchiveError(f"Archive contains no entries: {archive_path.name}")

    # Validate every entry in the archive before extracting anything.
    with tempfile.TemporaryDirectory(
        prefix=".extract_", dir=str(dest_path.parent)
    ) as staging_str:
        staging_dir = Path(staging_str)
        regular_files: list[ArchiveEntry] = []

        for entry in entries:
            if entry.is_symlink or entry.is_special:
                raise ArchiveSecurityError(
                    f"Archive contains unsafe symlink or special file: {entry.name!r}"
                )
            validate_member_path(entry.name, staging_dir)
            if not entry.is_dir:
                regular_files.append(entry)

        if not regular_files:
            raise ArchiveError(f"Archive contains no extractable files: {archive_path.name}")

        target_entry: ArchiveEntry | None = None
        if expected_filename:
            expected_lower = expected_filename.lower()
            exact = [e for e in regular_files if Path(e.name.replace("\\", "/")).name.lower() == expected_lower]
            if not exact:
                raise ArchiveSecurityError(
                    f"Expected file {expected_filename!r} not found in {archive_path.name}"
                )
            if len(exact) > 1:
                raise ArchiveSecurityError(
                    f"Multiple entries match {expected_filename!r} in {archive_path.name}"
                )
            target_entry = exact[0]
        else:
            if len(regular_files) != 1:
                raise ArchiveSecurityError(
                    f"Archive {archive_path.name} contains {len(regular_files)} files; "
                    "specify expected_filename to select one safely."
                )
            target_entry = regular_files[0]

        if target_entry.size > 0:
            check_disk_space(dest_path.parent, target_entry.size)

        if kind == "zip":
            try:
                with zipfile.ZipFile(archive_path) as zf:
                    bad_member = zf.testzip()
                    if bad_member is not None:
                        raise ArchiveError(
                            f"ZIP CRC check failed on member {bad_member!r} in {archive_path.name}"
                        )
                    extracted_target = validate_member_path(target_entry.name, staging_dir)
                    extracted_target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(target_entry.name) as src, extracted_target.open("wb") as dst:
                        shutil.copyfileobj(src, dst, length=DEFAULT_CHUNK_SIZE)
            except (zipfile.BadZipFile, OSError) as exc:
                if isinstance(exc, ArchiveError):
                    raise
                raise ArchiveError(f"Failed extracting {archive_path.name}: {exc}") from exc
        else:
            backend, exe = detect_7z_backend()
            if backend == "7z" and exe:
                test_proc = subprocess.run(
                    [exe, "t", str(archive_path)],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    check=False,
                )
                if test_proc.returncode != 0:
                    raise ArchiveError(
                        f"Archive integrity check failed for {archive_path.name}: "
                        f"{test_proc.stderr.strip() or test_proc.stdout.strip()}"
                    )
                ext_proc = subprocess.run(
                    [exe, "x", "-y", f"-o{staging_dir}", str(archive_path), "--", target_entry.name],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    check=False,
                )
                if ext_proc.returncode != 0:
                    raise ArchiveError(
                        f"7z extraction failed for {archive_path.name}: "
                        f"{ext_proc.stderr.strip() or ext_proc.stdout.strip()}"
                    )
            elif backend == "bsdtar" and exe:
                ext_proc = subprocess.run(
                    [exe, "-xf", str(archive_path), "-C", str(staging_dir), "--", target_entry.name],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    check=False,
                )
                if ext_proc.returncode != 0:
                    raise ArchiveError(
                        f"bsdtar extraction failed for {archive_path.name}: "
                        f"{ext_proc.stderr.strip() or ext_proc.stdout.strip()}"
                    )
            else:
                import py7zr  # type: ignore[import-not-found]

                try:
                    with py7zr.SevenZipFile(archive_path, mode="r") as archive:
                        if archive.testzip() is not None:
                            raise ArchiveError(f"Corrupted 7z archive: {archive_path.name}")
                        archive.extract(path=staging_dir, targets=[target_entry.name])
                except Exception as exc:
                    if isinstance(exc, ArchiveError):
                        raise
                    raise ArchiveError(f"py7zr extraction failed: {exc}") from exc

            extracted_target = validate_member_path(target_entry.name, staging_dir)

        if extracted_target.is_symlink() or not extracted_target.is_file():
            raise ArchiveSecurityError(
                f"Extracted target is missing or not a regular file: {target_entry.name!r}"
            )
        if extracted_target.stat().st_size == 0:
            raise ArchiveError(f"Extracted file is empty: {target_entry.name!r}")

        os.replace(extracted_target, dest_path)

    return dest_path
