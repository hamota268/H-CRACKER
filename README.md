<div align="center">

```
                    ██╗  ██╗    ██████╗██████╗  █████╗  ██████╗██╗  ██╗███████╗██████╗ 
                    ██║  ██║   ██╔════╝██╔══██╗██╔══██╗██╔════╝██║ ██╔╝██╔════╝██╔══██╗
                    ███████║   ██║     ██████╔╝███████║██║     █████╔╝ █████╗  ██████╔╝
                    ██╔══██║   ██║     ██╔══██╗██╔══██║██║     ██╔═██╗ ██╔══╝  ██╔══██╗
                    ██║  ██║   ╚██████╗██║  ██║██║  ██║╚██████╗██║  ██╗███████╗██║  ██║
                    ╚═╝  ╚═╝    ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
                                        ▓▒░ H CRACKER by HAMOTA ░▒▓
```

### Fast, offline, multi-wordlist hash lookup from the command line

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-4E9BCD?style=for-the-badge&logo=linux&logoColor=white)](#-requirements)
[![License](https://img.shields.io/badge/License-GPL--3.0-yellow?style=for-the-badge)](LICENSE)
[![Dependencies](https://img.shields.io/badge/Dependencies-Stdlib%20Core-brightgreen?style=for-the-badge)](#-requirements)

**H CRACKER** is an offline security auditing and password-lookup CLI tool that resolves **MD5**, **SHA-1**, and **SHA-256** hashes against multiple independent wordlists — including **Common-10k**, **RockYou**, **Weakpass Breach (`breach.txt.7z`)**, and custom local wordlists — using bounded-memory external merge indexing and memory-mapped binary search.

</div>

---

## What's New in This Upgrade

- **Multi-Wordlist Registry (`data/registry.json`)**: Manage `common-10k`, `rockyou`, `weakpass-breach`, and custom wordlists independently with per-wordlist metadata, SHA-256 checksums, entry counts, and separate `.idx` files.
- **Weakpass Breach Integration (`breach.txt.7z`)**: Explicit, user-initiated download with HTTP `Range` resume support, live progress/ETA, pre-flight disk-space checks, and hardened `.7z` extraction (path-traversal, symlink, and option-injection protection).
- **Streaming External-Merge Indexing (`HCIDX002`)**: Processes arbitrarily large wordlists with bounded RAM (`--memory-limit`), multi-core byte-range workers (`--workers`), automatic deduplication, atomic index replacement, checkpointed recovery after interrupted builds, header CRC-32, and body SHA-256 integrity verification.
- **Exact Password Preservation**: Preserves leading/trailing spaces, tabs, and case; handles `\n`, `\r\n`, and `\r` line endings; skips empty lines; and reports malformed records (e.g., NUL bytes or overlong lines) without crashing.
- **Multi-Wordlist Lookup**: Search across all enabled wordlists, select one or multiple wordlists (`-w`), stop on first match (default), or find matches across every wordlist (`--all`).
- **Full CLI Management & Benchmarking**: Dedicated commands for adding, removing, listing, checking, enabling/disabling, building/rebuilding individual indexes, and benchmarking indexing vs. lookup performance.

---

## Supported Algorithms & Wordlists

| Algorithm | Hex Length | Raw Digest Size | Index Record Size (`digest + uint64 offset + uint32 len`) |
|---|---|---|---|
| **MD5** | 32 chars | 16 B | 28 B / unique entry |
| **SHA-1** | 40 chars | 20 B | 32 B / unique entry |
| **SHA-256** | 64 chars | 32 B | 44 B / unique entry |

### Supported Wordlist Sources

- **Common-10k (`common-10k`)**: SecLists `10k-most-common.txt`
- **RockYou (`rockyou`)**: `rockyou.txt.zip` (auto-extracted safely)
- **Weakpass Breach (`weakpass-breach`)**: `https://weakpass.com/download/2132/breach.txt.7z` (downloaded **only when explicitly requested**)
- **Custom Wordlists**: Any local UTF-8/raw-byte line-delimited wordlist or HTTP/HTTPS `.txt` / `.zip` / `.7z` URL

---

## Requirements

- **Python**: **3.10+** (pure Python standard library core — `requirements.txt` has no mandatory third-party packages)
- **`.7z` Extraction Backend** (for Weakpass `breach.txt.7z` or `.7z` URLs, detected automatically in order):
  1. `7z` / `7za` / `7zz` (recommended for maximum speed — [7-Zip](https://www.7-zip.org/) on Windows or `p7zip-full` / `7zip` on Linux)
  2. `bsdtar` / `tar` built with `libarchive` (built into **Windows 10/11** as `tar.exe`, or `libarchive-tools` on Linux)
  3. Optional Python package `py7zr` (`pip install py7zr`)

---

## Installation

### Windows (PowerShell)

```powershell
git clone https://github.com/hamota268/H-CRACKER.git
cd H-CRACKER
py -3 install.py
```

*(Optional, recommended for fastest `.7z` extraction of `breach.txt.7z`: install [7-Zip](https://www.7-zip.org/) or rely on Windows' built-in `tar.exe` / `bsdtar`.)*

### Linux / macOS (bash)

```bash
git clone https://github.com/hamota268/H-CRACKER.git
cd H-CRACKER
python3 install.py
# Recommended .7z extractor on Debian/Ubuntu:
sudo apt update && sudo apt install -y 7zip
```

---

## Quick Start

### Interactive Mode (Original Experience Preserved)

Running with no arguments launches the interactive prompt, syncs any existing legacy wordlists, lets you pick enabled wordlists or download/add new ones (including Weakpass Breach), and prompts for a hash:

```powershell
py -3 main.py      # Windows
python3 main.py    # Linux / macOS
```

### CLI Mode

```bash
# 1. Add a preset or local wordlist and build SHA-256 index
python3 main.py add-wordlist --preset common-10k --index -a sha256
python3 main.py add-wordlist --name custom --path /path/to/my_passwords.txt --index -a md5,sha1,sha256

# 2. Look up a hash across all enabled wordlists (stops on first match)
python3 main.py lookup 9f2feb0f1ef425b292f2f94bc8482494df430413
```

---

## Weakpass Breach (`breach.txt.7z`) Integration

Weakpass Breach is **never** downloaded automatically. You initiate installation explicitly:

```bash
# Download, safely extract, register, and index for all algorithms:
python3 main.py install-weakpass

# Or index only SHA-256 first with custom RAM budget (2 GB) and 4 workers:
python3 main.py install-weakpass -a sha256 --memory-limit 2048 --workers 4

# Or download + extract now and build indexes later:
python3 main.py install-weakpass --skip-index

# Or import an already-downloaded breach.txt.7z archive:
python3 main.py install-weakpass --archive-path /path/to/breach.txt.7z -a sha256
```

### Download & Extraction Safety Guarantees

- **Resumable downloads**: Interrupted transfers leave `<archive>.part` + `.download.json` metadata in `data/archives/` and resume cleanly using HTTP `Range` + `If-Range` (`ETag` / `Last-Modified`).
- **Integrity checks**: Verifies HTTP status codes (`200`/`206`), exact `Content-Length` / `Content-Range` size, `.7z` / `.zip` magic bytes, archive integrity test (`7z t` / `zipfile.testzip`), and optional `--sha256` verification.
- **Disk-space checks**: Checks available free space via `shutil.disk_usage` before downloading and before extracting.
- **Untrusted archive hardening**: Inspects every archive entry before extraction; rejects `..` traversal, absolute/drive paths, symlinks, hardlinks, special files, and unexpected entries; extracts into an isolated staging directory with `shell=False` subprocess arguments; and atomically replaces the target file only after validation succeeds.

---

## How the Upgraded Indexing Engine Works

```
  wordlist.txt (streamed in 4 MiB buffers; LF / CRLF / CR preserved)
       │
       ├──▶ Pass 1: Parallel byte-range workers (bounded by --memory-limit)
       │            hash raw bytes -> pack (digest|offset|len) -> sort -> dedup
       │            -> atomic sorted run files (.run) + checkpoint manifest.json
       │
       └──▶ Pass 2: Multi-pass k-way merge (heapq, bounded open files)
                    global deduplication -> stream body -> compute body SHA-256
                    -> write HCIDX002 header (CRC-32) + sorted body + SHA-256 footer
                    -> atomic os.replace() to data/indexes/<name>.<algo>.idx
```

### Why the First Index Build Takes Time & Disk Space

- **First build**: Every password in the wordlist is read from disk, hashed incrementally, sorted into bounded-memory chunks, merged, and written to a binary `HCIDX002` index file. For very large lists like Weakpass `breach.txt`, the initial index build can take **substantial time and disk space** (roughly the archive uncompressed text size + index file size + temporary `.run` chunks during Pass 1/Pass 2).
- **Subsequent lookups**: Once built, indexes are reused across restarts. Lookups open the `.idx` file with `mmap` and perform $O(\log_2 N)$ binary search directly on disk pages in sub-millisecond time — **without rehashing or loading the wordlist into RAM**.
- **Atomic replacement & recovery**: Builds write to a staging file and swap atomically via `os.replace`, so an interrupted rebuild **never destroys a previously valid index**. Pass 1 also checkpoints completed byte ranges in `data/tmp/`, allowing an interrupted build to resume from the last completed range.

### Disk Space Planning

- Compressed `breach.txt.7z`: ~1.58 GiB (`1,694,944,948` bytes reported by Weakpass server headers)
- Extracted `breach.txt`: significantly larger on disk (plan tens of GB free)
- Per-algorithm index size: `64 B header + (N_unique × record_size) + 32 B footer` (`28 B` MD5, `32 B` SHA-1, `44 B` SHA-256 per unique password), plus temporary external-sort `.run` space roughly equal to `1×` the index size during the merge step.

---

## CLI Command Reference

All commands accept `--data-dir <path>` (or `$HCRACKER_DATA_DIR`) to use a custom data directory (default: `./data`).

### 1. `lookup` — Search One or Multiple Wordlists

```bash
# Search all enabled wordlists (stops at first match)
python3 main.py lookup 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8

# Search specific wordlist(s)
python3 main.py lookup 5d41402abc4b2a76b9719d911017c592 -w common-10k -w rockyou

# Search all enabled wordlists and report EVERY wordlist that contains the password
python3 main.py lookup 9f2feb0f1ef425b292f2f94bc8482494df430413 --all

# Skip wordlists whose index isn't built yet (no automatic index build during lookup)
python3 main.py lookup 9f2feb0f1ef425b292f2f94bc8482494df430413 --no-build

# Machine-readable JSON output
python3 main.py lookup 9f2feb0f1ef425b292f2f94bc8482494df430413 --json
```

### 2. `list-wordlists` — List Registered Wordlists

```bash
python3 main.py list-wordlists
python3 main.py list-wordlists --sync-legacy   # Also discover legacy ./wordlists/ files
python3 main.py list-wordlists --json
```

### 3. `add-wordlist` — Register Local, URL, or Preset Wordlists

```bash
# Local file
python3 main.py add-wordlist --name corp-audit --path ./custom.txt --index -a sha256

# Built-in preset (common-10k, rockyou, weakpass-breach)
python3 main.py add-wordlist --preset rockyou --index -a md5,sha256

# Remote URL (.txt, .zip, or .7z) with optional SHA-256 verification
python3 main.py add-wordlist --name mylist --url https://example.com/list.txt --sha256 <hex>
```

### 4. `install-weakpass` — Download, Extract & Index Weakpass Breach

```bash
python3 main.py install-weakpass -a sha256 --memory-limit 2048 --workers 4
```

### 5. `build-index` / `rebuild-index` — Manage Individual Indexes

```bash
# Build missing or stale indexes for one wordlist (reuses valid indexes automatically)
python3 main.py build-index rockyou -a sha256

# Build all algorithms for all registered wordlists
python3 main.py build-index --all -a all

# Force-rebuild a specific wordlist and algorithm without touching other wordlists
python3 main.py rebuild-index weakpass-breach -a md5 --memory-limit 2048
```

### 6. `wordlist-info` — Inspect Metadata & Indexes

```bash
python3 main.py wordlist-info weakpass-breach
python3 main.py wordlist-info weakpass-breach --verify-checksum --verify-index
```

### 7. `check-wordlists` — Detect Missing, Modified, or Corrupted Files

```bash
# Fast metadata + index header/size check
python3 main.py check-wordlists

# Deep verification (recomputes source SHA-256 + index body SHA-256 + sort order)
python3 main.py check-wordlists --verify-checksum --verify-index
```

### 8. `enable-wordlist` / `disable-wordlist` / `remove-wordlist`

```bash
python3 main.py disable-wordlist common-10k
python3 main.py enable-wordlist common-10k

# Remove from registry and clean up generated indexes (optionally --delete-files for managed data/)
python3 main.py remove-wordlist corp-audit
python3 main.py remove-wordlist rockyou --delete-files
```

### 9. `benchmark` — Measure Indexing & `mmap` Lookup Speed

```bash
python3 main.py benchmark --count 1000000 -a md5,sha1,sha256 --lookups 500
python3 main.py benchmark --wordlist ./wordlists/rockyou.txt -a sha256 --skip-legacy
```

---

## Project Layout

```
H-CRACKER/
├── main.py                  # Interactive mode + full argparse CLI
├── wordlist_manager.py      # Multi-wordlist registry, presets, lifecycle, search
├── hash_index.py            # Streaming external-sort indexer, HCIDX002, mmap search
├── downloader.py            # Resumable HTTP downloader & hardened 7z/zip extractor
├── password_list.py         # Backward-compatible interactive wordlist chooser
├── hcracker_paths.py        # Cross-platform data directory & formatting helpers
├── install.py               # Python 3.10+ & stdlib runtime validator
├── requirements.txt         # Empty (core runs on Python standard library)
├── .gitignore               # Excludes data/, wordlists/, archives, indexes, caches
├── tests/                   # Automated unit and integration test suite
└── data/                    # Runtime directory (gitignored)
    ├── registry.json
    ├── archives/            # Downloaded .7z / .zip archives and .part files
    ├── wordlists/           # Extracted wordlists
    ├── indexes/             # Sorted HCIDX002 .idx files
    └── tmp/                 # Checkpointed external-sort runs
```

---

## Security & Offline Privacy

- **100% local processing**: Zero cloud APIs, zero telemetry, zero external hash submissions.
- **No recovered passwords in logs**: Registry JSON, index manifests, and status reports never store or log plaintext passwords.
- **No automatic execution**: Downloaded archives are treated as untrusted data and never executed.
- **Weakpass licensing & usage**: Before redistributing or bundling any third-party wordlist, review the upstream Weakpass dataset licensing and terms of use. Downloads are strictly user-initiated and gitignored.

---

## Troubleshooting & Known Limitations

- **No `.7z` backend found**: Install `7z` (`7-Zip` on Windows, `7zip` / `p7zip-full` on Linux) or `py7zr` (`pip install py7zr`). On Windows 10/11, built-in `tar.exe` (`bsdtar`) works out of the box, though dedicated `7z` is faster on multi-gigabyte archives.
- **Windows `python` / `py` alias error**: If Windows Store app execution aliases interfere with `python`, invoke the full Python interpreter path or disable the Windows App Execution Aliases for Python in Windows Settings.
- **Interrupted builds**: Re-running `build-index` resumes from the last completed byte-range checkpoint in `data/tmp/`. Use `build-index --fresh` or `rebuild-index` to discard checkpoints and start cleanly.
- **Memory usage**: Increase `--memory-limit` (e.g., `2048` or `4096` MB on a 32 GB machine) to reduce the number of external sort run files and speed up large builds; decrease it (e.g., `128` or `256` MB) on memory-constrained systems.
- **Known limitation — non-UTF-8 byte sequences**: Passwords are hashed as raw bytes exactly as stored on disk; when displaying a recovered non-UTF-8 password, invalid UTF-8 sequences are rendered with Unicode replacement characters (`U+FFFD`).

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
# or with pytest:
python3 -m pytest -v tests
```

---

## Legal & Ethical Notice

> **H CRACKER is intended solely for offline security auditing, research, education, and authorized password-security assessments.**
>
> Only test hashes you own or have explicit written authorization to audit.
