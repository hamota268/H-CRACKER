#!/usr/bin/env python3
"""H CRACKER command-line hash lookup and multi-wordlist management."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import time
from pathlib import Path

from hash_index import (
    DEFAULT_MEMORY_LIMIT_MB,
    DIGEST_SIZES,
    HASH_ALGORITHMS,
    build_index_with_stats,
    ensure_index,
    find_password,
)
from hcracker_paths import format_bytes
from install import ensure_environment
from password_list import choose_wordlist
from wordlist_manager import ALL_ALGORITHMS, PRESET_WORDLISTS, WordlistManager

BANNER = r"""
 ██╗  ██╗    ██████╗██████╗  █████╗  ██████╗██╗  ██╗███████╗██████╗ 
 ██║  ██║   ██╔════╝██╔══██╗██╔══██╗██╔════╝██║ ██╔╝██╔════╝██╔══██╗
 ███████║   ██║     ██████╔╝███████║██║     █████╔╝ █████╗  ██████╔╝
 ██╔══██║   ██║     ██╔══██╗██╔══██║██║     ██╔═██╗ ██╔══╝  ██╔══██╗
 ██║  ██║   ╚██████╗██║  ██║██║  ██║╚██████╗██║  ██╗███████╗██║  ██║
 ╚═╝  ╚═╝    ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
""".strip("\n")

BANNER_TAGLINE = "▓▒░ H CRACKER by HAMOTA ░▒▓"

# ANSI colors (auto-disabled when output isn't a TTY)
_ANSI_GREEN = "\033[0;32m"
_ANSI_CYAN = "\033[1;36m"
_ANSI_RESET = "\033[0m"


def _render_banner() -> None:
    """Print the centered, colored H CRACKER banner."""
    import shutil

    use_color = sys.stdout.isatty()
    green = _ANSI_GREEN if use_color else ""
    cyan = _ANSI_CYAN if use_color else ""
    reset = _ANSI_RESET if use_color else ""

    term_width = shutil.get_terminal_size((80, 20)).columns
    art_lines = BANNER.splitlines()
    art_width = max((len(line) for line in art_lines), default=0)
    art_pad = max((term_width - art_width) // 2, 0)

    print()
    for line in art_lines:
        print(" " * art_pad + green + line + reset)
    tag_pad = max((term_width - len(BANNER_TAGLINE)) // 2, 0)
    print(" " * tag_pad + cyan + BANNER_TAGLINE + reset)


def _validate_hash_input(raw_hash: str, forced_algorithm: str | None = None) -> tuple[str, bytes]:
    cleaned = raw_hash.strip().lower()
    if any(ch not in "0123456789abcdef" for ch in cleaned):
        raise ValueError("Hash must contain only hexadecimal characters (0-9, a-f).")
    if forced_algorithm:
        algo = forced_algorithm.lower()
        if algo not in DIGEST_SIZES:
            raise ValueError(f"Unsupported algorithm: {forced_algorithm}")
        expected_hex_len = DIGEST_SIZES[algo] * 2
        if len(cleaned) != expected_hex_len:
            raise ValueError(
                f"{algo.upper()} hash must be {expected_hex_len} hex characters, got {len(cleaned)}."
            )
    else:
        if len(cleaned) not in HASH_ALGORITHMS:
            raise ValueError(
                "Enter a hexadecimal MD5 (32), SHA1 (40), or SHA256 (64) hash."
            )
        algo = HASH_ALGORITHMS[len(cleaned)]
    return algo, bytes.fromhex(cleaned)


def _parse_algorithms(raw_algos: list[str] | None, *, default: tuple[str, ...]) -> list[str]:
    if not raw_algos:
        return list(default)
    result: list[str] = []
    for item in raw_algos:
        for part in item.split(","):
            algo = part.strip().lower()
            if not algo:
                continue
            if algo == "all":
                for a in ALL_ALGORITHMS:
                    if a not in result:
                        result.append(a)
                continue
            if algo not in DIGEST_SIZES:
                raise ValueError(
                    f"Unsupported algorithm {part!r}. Supported: {', '.join(ALL_ALGORITHMS)} or 'all'."
                )
            if algo not in result:
                result.append(algo)
    return result or list(default)


def _interactive_lookup() -> None:
    _render_banner()
    print()
    if not ensure_environment():
        raise SystemExit(1)
    print()

    manager = WordlistManager()
    manager.sync_legacy_wordlists()
    registered = manager.list_wordlists()
    enabled = [w for w in registered if w.enabled and Path(w.path).is_file()]

    selected_names: list[str] | None = None
    fallback_wordlist: Path | None = None

    if enabled:
        print("Registered wordlists:")
        for idx, rec in enumerate(enabled, start=1):
            entries_str = (
                f"{rec.num_unique_entries:,} unique"
                if rec.num_unique_entries is not None
                else format_bytes(rec.file_size)
            )
            print(f"  {idx}) {rec.display_name} [{rec.name}] ({entries_str}, indexes: {rec.index_summary})")
        print("  A) Search all enabled wordlists (default)")
        print("  N) Add / download another wordlist")
        choice = input("Select wordlist(s) [A]: ").strip().lower()
        if choice in {"", "a", "all"}:
            selected_names = [w.name for w in enabled]
        elif choice in {"n", "new"}:
            fallback_wordlist = choose_wordlist()
        elif choice.isdigit() and 1 <= int(choice) <= len(enabled):
            selected_names = [enabled[int(choice) - 1].name]
        else:
            # Allow comma-separated numbers or names
            parts = [p.strip() for p in choice.split(",") if p.strip()]
            names: list[str] = []
            for p in parts:
                if p.isdigit() and 1 <= int(p) <= len(enabled):
                    names.append(enabled[int(p) - 1].name)
                else:
                    names.append(p)
            selected_names = names
    else:
        fallback_wordlist = choose_wordlist()

    user_hash = input("Enter an MD5, SHA1, or SHA256 hash: ").strip().lower()
    try:
        algorithm, digest = _validate_hash_input(user_hash)
    except ValueError as exc:
        print(str(exc))
        return

    if selected_names is not None:
        summary = manager.search_hash(
            digest,
            algorithm,
            wordlist_names=selected_names,
            first_match=True,
            build_missing=True,
        )
        if not summary.matches:
            print("Password not found")
        else:
            match = summary.matches[0]
            print(f"Password found: {match.password}")
            print(f"Matched wordlist: {match.display_name} [{match.wordlist_name}]")
        print(f"{algorithm.upper()} search took {summary.total_elapsed_seconds:.6f} seconds.")
        return

    assert fallback_wordlist is not None
    index_path = ensure_index(fallback_wordlist, algorithm)
    started = time.perf_counter()
    password = find_password(index_path, fallback_wordlist, digest, algorithm)
    elapsed = time.perf_counter() - started

    if password is None:
        print("Password not found")
    else:
        print(f"Password found: {password}")
    print(f"{algorithm.upper()} search took {elapsed:.6f} seconds.")


def _cmd_lookup(args: argparse.Namespace, manager: WordlistManager) -> int:
    try:
        algorithm, digest = _validate_hash_input(args.hash, args.algorithm)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    wordlist_names: list[str] | None = None
    if args.wordlist:
        wordlist_names = []
        for item in args.wordlist:
            for part in item.split(","):
                cleaned = part.strip()
                if cleaned:
                    wordlist_names.append(cleaned)

    try:
        summary = manager.search_hash(
            digest,
            algorithm,
            wordlist_names=wordlist_names,
            first_match=not args.all,
            build_missing=not args.no_build,
            memory_limit_mb=args.memory_limit,
            workers=args.workers,
            quiet=args.json,
        )
    except KeyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        payload = {
            "algorithm": summary.algorithm,
            "found": bool(summary.matches),
            "matches": [
                {
                    "wordlist": m.wordlist_name,
                    "display_name": m.display_name,
                    "password": m.password,
                    "elapsed_seconds": m.elapsed_seconds,
                }
                for m in summary.matches
            ],
            "searched_wordlists": list(summary.searched_wordlists),
            "skipped_wordlists": [
                {"wordlist": w, "reason": r} for w, r in summary.skipped_wordlists
            ],
            "total_elapsed_seconds": summary.total_elapsed_seconds,
        }
        print(json.dumps(payload, indent=2))
        return 0 if summary.matches else 1

    if summary.skipped_wordlists:
        for wname, reason in summary.skipped_wordlists:
            print(f"Skipped [{wname}]: {reason}", file=sys.stderr)

    if not summary.matches:
        print("Password not found")
        print(f"{algorithm.upper()} search took {summary.total_elapsed_seconds:.6f} seconds.")
        return 1

    for match in summary.matches:
        print(f"Password found: {match.password} (wordlist: {match.display_name} [{match.wordlist_name}])")
    print(f"{algorithm.upper()} search took {summary.total_elapsed_seconds:.6f} seconds.")
    return 0


def _cmd_list_wordlists(args: argparse.Namespace, manager: WordlistManager) -> int:
    if args.sync_legacy:
        manager.sync_legacy_wordlists()
    records = manager.list_wordlists()

    if args.json:
        print(json.dumps([r.to_dict() for r in records], indent=2))
        return 0

    if not records:
        print("No wordlists registered yet.")
        print("Use 'add-wordlist' or 'install-weakpass' to add wordlists.")
        return 0

    print(
        f"{'NAME':<20} {'ENABLED':<8} {'STATUS':<10} {'SIZE':<11} "
        f"{'UNIQUE':<12} {'INDEXES':<18} {'IDX SIZE':<10}"
    )
    print("-" * 96)
    for rec in records:
        unique_str = f"{rec.num_unique_entries:,}" if rec.num_unique_entries is not None else "-"
        print(
            f"{rec.name:<20} "
            f"{('yes' if rec.enabled else 'no'):<8} "
            f"{rec.processing_status:<10} "
            f"{format_bytes(rec.file_size):<11} "
            f"{unique_str:<12} "
            f"{rec.index_summary:<18} "
            f"{format_bytes(rec.total_index_size):<10}"
        )
    return 0


def _cmd_add_wordlist(args: argparse.Namespace, manager: WordlistManager) -> int:
    algos = _parse_algorithms(args.algorithms, default=ALL_ALGORITHMS if args.index else ())

    if args.preset:
        record = manager.install_preset(
            args.preset,
            archive_path=args.archive_path,
            expected_sha256=args.sha256,
            algorithms=algos,
            memory_limit_mb=args.memory_limit,
            workers=args.workers,
            force=args.force,
            quiet=args.json,
        )
    elif args.url:
        record = manager.install_from_url(
            args.url,
            name=args.name,
            display_name=args.display_name,
            expected_sha256=args.sha256,
            expected_member=args.archive_member,
            algorithms=algos,
            memory_limit_mb=args.memory_limit,
            workers=args.workers,
            force=args.force,
            quiet=args.json,
        )
    elif args.path:
        record = manager.add_local_wordlist(
            args.path,
            name=args.name,
            display_name=args.display_name,
            enabled=not args.disabled,
            algorithms=algos,
            memory_limit_mb=args.memory_limit,
            workers=args.workers,
            force=args.force,
            quiet=args.json,
        )
    else:
        print("Error: specify one of --path, --url, or --preset.", file=sys.stderr)
        return 2

    if args.disabled and record.enabled:
        record = manager.set_enabled(record.name, False)

    if args.json:
        print(json.dumps(record.to_dict(), indent=2))
    else:
        print(
            f"Registered wordlist {record.name!r} ({record.display_name}): "
            f"{format_bytes(record.file_size)}, indexes: {record.index_summary}"
        )
    return 0


def _cmd_install_weakpass(args: argparse.Namespace, manager: WordlistManager) -> int:
    algos = (
        []
        if args.skip_index
        else _parse_algorithms(args.algorithms, default=("sha256", "sha1", "md5"))
    )
    record = manager.install_weakpass(
        url_override=args.url,
        archive_path=args.archive_path,
        expected_sha256=args.sha256,
        algorithms=algos,
        memory_limit_mb=args.memory_limit,
        workers=args.workers,
        force=args.force,
        resume=not args.no_resume,
        quiet=args.json,
    )
    if args.json:
        print(json.dumps(record.to_dict(), indent=2))
    else:
        print(
            f"Weakpass Breach installed as {record.name!r}: "
            f"{format_bytes(record.file_size)}, indexes: {record.index_summary}"
        )
    return 0


def _cmd_remove_wordlist(args: argparse.Namespace, manager: WordlistManager) -> int:
    removed = manager.remove_wordlist(
        args.name,
        delete_files=args.delete_files,
        delete_indexes=not args.keep_indexes,
    )
    if args.json:
        print(json.dumps({"removed": removed.name, "delete_files": args.delete_files}, indent=2))
    else:
        print(f"Removed wordlist {removed.name!r} from registry.")
    return 0


def _resolve_target_names(args: argparse.Namespace, manager: WordlistManager) -> list[str]:
    if getattr(args, "all", False) or not args.names:
        return [w.name for w in manager.list_wordlists()]
    return list(args.names)


def _cmd_build_or_rebuild(
    args: argparse.Namespace, manager: WordlistManager, *, force: bool
) -> int:
    algos = _parse_algorithms(args.algorithms, default=ALL_ALGORITHMS)
    names = _resolve_target_names(args, manager)
    if not names:
        print("No wordlists registered.")
        return 1

    built_summary: list[dict] = []
    for name in names:
        for algo in algos:
            stats = manager.build_wordlist_index(
                name,
                algo,
                force=force or getattr(args, "fresh", False),
                memory_limit_mb=args.memory_limit,
                workers=args.workers,
                quiet=args.json,
            )
            if stats is not None:
                built_summary.append(
                    {
                        "wordlist": name,
                        "algorithm": algo,
                        "unique_entries": stats.unique_entries,
                        "total_entries": stats.total_entries,
                        "empty_lines": stats.empty_lines,
                        "malformed_lines": stats.malformed_lines,
                        "index_size": stats.index_size,
                        "elapsed_seconds": stats.elapsed_seconds,
                        "resumed": stats.resumed,
                    }
                )
            else:
                built_summary.append(
                    {"wordlist": name, "algorithm": algo, "reused": True}
                )

    if args.json:
        print(json.dumps(built_summary, indent=2))
    return 0


def _cmd_wordlist_info(args: argparse.Namespace, manager: WordlistManager) -> int:
    checks = manager.check_wordlists(
        [args.name],
        verify_checksum=args.verify_checksum,
        verify_index=args.verify_index,
    )
    rec = manager.get_wordlist(args.name)
    check = checks[0]

    if args.json:
        payload = rec.to_dict()
        payload["check"] = {
            "file_exists": check.file_exists,
            "file_modified": check.file_modified,
            "checksum_verified": check.checksum_verified,
            "checksum_valid": check.checksum_valid,
            "notes": list(check.notes),
        }
        print(json.dumps(payload, indent=2))
        return 0

    print(f"Wordlist:         {rec.display_name} [{rec.name}]")
    print(f"Enabled:          {'yes' if rec.enabled else 'no'}")
    print(f"Status:           {rec.processing_status}")
    print(f"Path:             {rec.path}")
    print(f"Original file:    {rec.original_filename}")
    print(f"Source URL:       {rec.source_url or '-'}")
    print(f"Archive path:     {rec.archive_path or '-'}")
    print(f"File size:        {format_bytes(rec.file_size)}")
    print(f"Total entries:    {f'{rec.num_entries:,}' if rec.num_entries is not None else '-'}")
    print(
        f"Unique entries:   "
        f"{f'{rec.num_unique_entries:,}' if rec.num_unique_entries is not None else '-'}"
    )
    print(f"Empty lines:      {f'{rec.empty_lines:,}' if rec.empty_lines is not None else '-'}")
    print(f"Malformed lines:  {f'{rec.malformed_lines:,}' if rec.malformed_lines is not None else '-'}")
    print(f"Import date:      {rec.import_date}")
    print(f"Last modified:    {rec.last_modified or '-'}")
    print(f"SHA-256:          {rec.sha256 or '-'}")
    print("Indexes:")
    for algo in ALL_ALGORITHMS:
        idx_st = check.index_statuses[algo]
        print(
            f"  {algo.upper():<6}  status={idx_st.status:<10} "
            f"records={idx_st.record_count:,} size={format_bytes(idx_st.index_size)} "
            f"({idx_st.reason})"
        )
    if check.notes:
        print("Notes:")
        for note in check.notes:
            print(f"  - {note}")
    return 0


def _cmd_check_wordlists(args: argparse.Namespace, manager: WordlistManager) -> int:
    names = args.names if args.names else None
    results = manager.check_wordlists(
        names,
        verify_checksum=args.verify_checksum,
        verify_index=args.verify_index,
    )
    if args.json:
        payload = [
            {
                "name": r.name,
                "file_exists": r.file_exists,
                "file_modified": r.file_modified,
                "checksum_verified": r.checksum_verified,
                "checksum_valid": r.checksum_valid,
                "processing_status": r.processing_status,
                "indexes": {
                    algo: {
                        "status": st.status,
                        "reason": st.reason,
                        "record_count": st.record_count,
                        "index_size": st.index_size,
                    }
                    for algo, st in r.index_statuses.items()
                },
                "notes": list(r.notes),
            }
            for r in results
        ]
        print(json.dumps(payload, indent=2))
        return 0

    if not results:
        print("No wordlists registered.")
        return 0

    issues = 0
    for r in results:
        idx_desc = ", ".join(f"{a.upper()}:{r.index_statuses[a].status}" for a in ALL_ALGORITHMS)
        print(f"[{r.name}] status={r.processing_status} ({idx_desc})")
        for note in r.notes:
            issues += 1
            print(f"  ! {note}")
    if issues == 0:
        print("All checked wordlists passed verification.")
    return 0


def _cmd_toggle_wordlist(args: argparse.Namespace, manager: WordlistManager, enabled: bool) -> int:
    rec = manager.set_enabled(args.name, enabled)
    state = "enabled" if rec.enabled else "disabled"
    print(f"Wordlist {rec.name!r} is now {state}.")
    return 0


def _legacy_in_memory_build(wordlist: Path, index_path: Path, algorithm: str) -> int:
    """Baseline original v1 in-memory packing & sort implementation for benchmarking."""
    import struct

    record = struct.Struct(f">{DIGEST_SIZES[algorithm]}sQI")
    packed = []
    with wordlist.open("rb") as source:
        while True:
            line_offset = source.tell()
            line = source.readline()
            if not line:
                break
            password = line.strip()
            if not password:
                continue
            digest = hashlib.new(algorithm, password).digest()
            password_offset = line_offset + line.find(password)
            packed.append(record.pack(digest, password_offset, len(password)))
    packed.sort()
    with index_path.open("wb") as out:
        out.writelines(packed)
    return len(packed)


def _cmd_benchmark(args: argparse.Namespace) -> int:
    algos = _parse_algorithms(args.algorithms, default=("sha256",))
    with tempfile.TemporaryDirectory(prefix="hcracker_bench_") as tmp_str:
        tmp = Path(tmp_str)
        if args.wordlist:
            wordlist_path = Path(args.wordlist).expanduser().resolve()
            if not wordlist_path.is_file():
                print(f"Wordlist not found: {wordlist_path}", file=sys.stderr)
                return 2
            sample_digests: list[tuple[str, bytes, bytes]] = []
            with wordlist_path.open("rb") as fh:
                for idx, line in enumerate(fh):
                    pw = line.rstrip(b"\r\n")
                    if pw and idx % 997 == 0 and len(sample_digests) < args.lookups:
                        sample_digests.append((algos[0], pw, hashlib.new(algos[0], pw).digest()))
        else:
            wordlist_path = tmp / "synthetic.txt"
            sample_digests = []
            with wordlist_path.open("wb") as fh:
                step = max(1, args.count // max(1, args.lookups))
                for i in range(args.count):
                    pw = f"P@ssword_{i:08d}_bench".encode("ascii")
                    fh.write(pw + b"\n")
                    if i % step == 0 and len(sample_digests) < args.lookups:
                        sample_digests.append((algos[0], pw, hashlib.new(algos[0], pw).digest()))

        results: list[dict] = []
        for algo in algos:
            up_idx = tmp / f"upgraded.{algo}.idx"
            t0 = time.perf_counter()
            stats = build_index_with_stats(
                wordlist_path,
                up_idx,
                algo,
                memory_limit_mb=args.memory_limit,
                workers=args.workers,
                tmp_dir=tmp / "runs",
                fresh=True,
            )
            up_build_sec = time.perf_counter() - t0

            lookup_t0 = time.perf_counter()
            hits = 0
            for _, pw_bytes, _ in sample_digests:
                digest = hashlib.new(algo, pw_bytes).digest()
                found = find_password(up_idx, wordlist_path, digest, algo)
                if found == pw_bytes.decode("utf-8"):
                    hits += 1
            up_lookup_sec = time.perf_counter() - lookup_t0

            legacy_build_sec: float | None = None
            if not args.skip_legacy and wordlist_path.stat().st_size <= 150 * 1024 * 1024:
                leg_idx = tmp / f"legacy.{algo}.idx"
                lt0 = time.perf_counter()
                _legacy_in_memory_build(wordlist_path, leg_idx, algo)
                legacy_build_sec = time.perf_counter() - lt0

            results.append(
                {
                    "algorithm": algo,
                    "entries": stats.unique_entries,
                    "source_size_bytes": stats.source_size,
                    "index_size_bytes": stats.index_size,
                    "upgraded_build_sec": round(up_build_sec, 4),
                    "legacy_build_sec": round(legacy_build_sec, 4) if legacy_build_sec is not None else None,
                    "lookups_tested": len(sample_digests),
                    "lookups_matched": hits,
                    "avg_lookup_ms": round((up_lookup_sec / max(1, len(sample_digests))) * 1000.0, 4),
                }
            )

        if args.json:
            print(json.dumps(results, indent=2))
            return 0

        for r in results:
            leg_str = f"{r['legacy_build_sec']:.4f}s" if r["legacy_build_sec"] is not None else "skipped"
            print(
                f"[{r['algorithm'].upper()}] entries={r['entries']:,} "
                f"source={format_bytes(r['source_size_bytes'])} index={format_bytes(r['index_size_bytes'])}\n"
                f"  Upgraded build: {r['upgraded_build_sec']:.4f}s | Legacy in-memory build: {leg_str}\n"
                f"  Lookup accuracy: {r['lookups_matched']}/{r['lookups_tested']} | "
                f"Avg mmap lookup: {r['avg_lookup_ms']:.4f} ms"
            )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="H-CRACKER",
        description="Fast offline hash lookup and multi-wordlist indexing tool.",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Override local H-CRACKER data directory (default: ./data or $HCRACKER_DATA_DIR).",
    )
    sub = parser.add_subparsers(dest="command")

    # lookup
    p_lookup = sub.add_parser("lookup", help="Look up an MD5, SHA1, or SHA256 hash.")
    p_lookup.add_argument("hash", help="Hexadecimal MD5 (32), SHA1 (40), or SHA256 (64) hash.")
    p_lookup.add_argument(
        "-w", "--wordlist", action="append", help="Target wordlist name(s) (repeatable or comma-separated)."
    )
    p_lookup.add_argument("-a", "--algorithm", choices=ALL_ALGORITHMS, help="Force hash algorithm.")
    p_lookup.add_argument("--all", action="store_true", help="Report matches across all selected wordlists.")
    p_lookup.add_argument(
        "--no-build",
        action="store_true",
        help="Skip wordlists without a ready index instead of building missing indexes.",
    )
    p_lookup.add_argument("--memory-limit", type=int, default=DEFAULT_MEMORY_LIMIT_MB)
    p_lookup.add_argument("--workers", type=int, default=None)
    p_lookup.add_argument("--json", action="store_true", help="Emit JSON output.")

    # list-wordlists
    p_list = sub.add_parser("list-wordlists", help="List registered wordlists and index status.")
    p_list.add_argument("--sync-legacy", action="store_true", help="Auto-register legacy repo wordlists if present.")
    p_list.add_argument("--json", action="store_true")

    # add-wordlist
    p_add = sub.add_parser("add-wordlist", help="Register a local, URL, or preset wordlist.")
    p_add.add_argument("--name", help="Registry slug name for the wordlist.")
    p_add.add_argument("--display-name", help="Human-friendly display name.")
    p_add.add_argument("--path", type=Path, help="Path to an existing local wordlist file.")
    p_add.add_argument("--url", help="HTTP/HTTPS URL to download a wordlist (.txt, .zip, .7z).")
    p_add.add_argument(
        "--preset",
        choices=sorted(PRESET_WORDLISTS.keys()),
        help="Install a built-in wordlist preset.",
    )
    p_add.add_argument("--archive-path", type=Path, help="Existing local archive to extract for a preset.")
    p_add.add_argument("--archive-member", help="Expected file name inside a URL archive.")
    p_add.add_argument("--sha256", help="Expected SHA-256 checksum of downloaded archive/file.")
    p_add.add_argument("--index", action="store_true", help="Build index(es) immediately after adding.")
    p_add.add_argument("-a", "--algorithms", action="append", help="Algorithms to index (md5, sha1, sha256, all).")
    p_add.add_argument("--memory-limit", type=int, default=DEFAULT_MEMORY_LIMIT_MB)
    p_add.add_argument("--workers", type=int, default=None)
    p_add.add_argument("--disabled", action="store_true", help="Register wordlist as disabled by default.")
    p_add.add_argument("--force", action="store_true", help="Overwrite/re-extract/rebuild existing files.")
    p_add.add_argument("--json", action="store_true")

    # install-weakpass
    p_wp = sub.add_parser(
        "install-weakpass",
        help="Download, safely extract, index, and register Weakpass Breach (breach.txt.7z).",
    )
    p_wp.add_argument("--url", default=None, help="Override Weakpass download URL.")
    p_wp.add_argument("--archive-path", type=Path, default=None, help="Use an already-downloaded breach.txt.7z.")
    p_wp.add_argument("--sha256", default=None, help="Optional expected SHA-256 checksum of breach.txt.7z.")
    p_wp.add_argument("-a", "--algorithms", action="append", help="Algorithms to index (default: all).")
    p_wp.add_argument("--skip-index", action="store_true", help="Register without building indexes yet.")
    p_wp.add_argument("--memory-limit", type=int, default=DEFAULT_MEMORY_LIMIT_MB)
    p_wp.add_argument("--workers", type=int, default=None)
    p_wp.add_argument("--no-resume", action="store_true", help="Disable HTTP Range resume.")
    p_wp.add_argument("--force", action="store_true", help="Re-download, re-extract, and rebuild.")
    p_wp.add_argument("--json", action="store_true")

    # remove-wordlist
    p_rm = sub.add_parser("remove-wordlist", help="Remove a wordlist from the registry.")
    p_rm.add_argument("name", help="Wordlist name to remove.")
    p_rm.add_argument("--delete-files", action="store_true", help="Also delete managed files inside data/.")
    p_rm.add_argument("--keep-indexes", action="store_true", help="Keep generated .idx files.")
    p_rm.add_argument("--json", action="store_true")

    # build-index
    p_build = sub.add_parser("build-index", help="Build missing/stale indexes for wordlists.")
    p_build.add_argument("names", nargs="*", help="Wordlist name(s) to index (omit or use --all for all).")
    p_build.add_argument("--all", action="store_true", help="Build indexes for all registered wordlists.")
    p_build.add_argument("-a", "--algorithms", action="append", help="Algorithms (md5, sha1, sha256, all).")
    p_build.add_argument("--memory-limit", type=int, default=DEFAULT_MEMORY_LIMIT_MB)
    p_build.add_argument("--workers", type=int, default=None)
    p_build.add_argument("--fresh", action="store_true", help="Discard any resumable build checkpoint.")
    p_build.add_argument("--json", action="store_true")

    # rebuild-index
    p_rebuild = sub.add_parser("rebuild-index", help="Force-rebuild indexes for specified wordlists.")
    p_rebuild.add_argument("names", nargs="*", help="Wordlist name(s) to rebuild.")
    p_rebuild.add_argument("--all", action="store_true", help="Rebuild all registered wordlists.")
    p_rebuild.add_argument("-a", "--algorithms", action="append", help="Algorithms (md5, sha1, sha256, all).")
    p_rebuild.add_argument("--memory-limit", type=int, default=DEFAULT_MEMORY_LIMIT_MB)
    p_rebuild.add_argument("--workers", type=int, default=None)
    p_rebuild.add_argument("--json", action="store_true")

    # wordlist-info
    p_info = sub.add_parser("wordlist-info", help="Show detailed metadata and index status for a wordlist.")
    p_info.add_argument("name", help="Wordlist name.")
    p_info.add_argument("--verify-checksum", action="store_true", help="Recompute and verify source SHA-256.")
    p_info.add_argument("--verify-index", action="store_true", help="Deep-verify index SHA-256 footer and sort order.")
    p_info.add_argument("--json", action="store_true")

    # check-wordlists
    p_check = sub.add_parser("check-wordlists", help="Check wordlists for missing, modified, or corrupted files.")
    p_check.add_argument("names", nargs="*", help="Optional specific wordlist name(s) to check.")
    p_check.add_argument("--verify-checksum", action="store_true", help="Recompute and verify source SHA-256.")
    p_check.add_argument("--verify-index", action="store_true", help="Deep-verify index SHA-256 footers and sort order.")
    p_check.add_argument("--json", action="store_true")

    # enable / disable
    p_en = sub.add_parser("enable-wordlist", help="Enable a wordlist for default multi-wordlist searches.")
    p_en.add_argument("name")
    p_dis = sub.add_parser("disable-wordlist", help="Disable a wordlist from default multi-wordlist searches.")
    p_dis.add_argument("name")

    # benchmark
    p_bench = sub.add_parser("benchmark", help="Benchmark indexing and mmap lookup performance.")
    p_bench.add_argument("--count", type=int, default=200_000, help="Synthetic password count if --wordlist omitted.")
    p_bench.add_argument("--wordlist", type=Path, default=None, help="Optional real wordlist file to benchmark.")
    p_bench.add_argument("-a", "--algorithms", action="append", help="Algorithms to benchmark.")
    p_bench.add_argument("--memory-limit", type=int, default=DEFAULT_MEMORY_LIMIT_MB)
    p_bench.add_argument("--workers", type=int, default=None)
    p_bench.add_argument("--lookups", type=int, default=100, help="Number of sample lookups to time.")
    p_bench.add_argument("--skip-legacy", action="store_true", help="Skip baseline in-memory comparison.")
    p_bench.add_argument("--json", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> None:
    args_list = sys.argv[1:] if argv is None else argv
    if not args_list:
        _interactive_lookup()
        return

    parser = build_parser()
    args = parser.parse_args(args_list)

    if not args.command:
        _interactive_lookup()
        return

    if args.command == "benchmark":
        raise SystemExit(_cmd_benchmark(args))

    manager = WordlistManager(data_dir=args.data_dir)
    handlers = {
        "lookup": _cmd_lookup,
        "list-wordlists": _cmd_list_wordlists,
        "add-wordlist": _cmd_add_wordlist,
        "install-weakpass": _cmd_install_weakpass,
        "remove-wordlist": _cmd_remove_wordlist,
        "build-index": lambda a, m: _cmd_build_or_rebuild(a, m, force=False),
        "rebuild-index": lambda a, m: _cmd_build_or_rebuild(a, m, force=True),
        "wordlist-info": _cmd_wordlist_info,
        "check-wordlists": _cmd_check_wordlists,
        "enable-wordlist": lambda a, m: _cmd_toggle_wordlist(a, m, True),
        "disable-wordlist": lambda a, m: _cmd_toggle_wordlist(a, m, False),
    }

    try:
        rc = handlers[args.command](args, manager)
    except (KeyError, ValueError, FileNotFoundError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    raise SystemExit(rc)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
        sys.exit(130)
