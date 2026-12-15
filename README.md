<div align="center">

```
                    ██╗  ██╗    ██████╗██████╗  █████╗  ██████╗██╗  ██╗███████╗██████╗
                    ██║  ██║   ██╔════╝██╔══██╗██╔══██╗██╔════╝██║ ██╔╝██╔════╝██╔══██╗
                    ███████║   ██║     ██████╔╝███████║██║     █████╔╝ █████╗  ██████╔╝
                    ██╔══██║   ██║     ██╔══██╗██╔══██║██║     ██╔═██╗ ██╔══╝  ██╔══██╗
                    ██║  ██║   ╚██████╗██║  ██║██║  ██║╚██████╗██║  ██╗███████╗██║  ██║
                    ╚═╝  ╚═╝    ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
                                        ▓▒░ H-CRACKER by HAMOTA ░▒▓
```

### H-CRACKER v2.0.0

**Offline, multi-wordlist hash lookup, batch auditing, and indexing workbench**

[![Version](https://img.shields.io/badge/version-2.0.0-blue?style=for-the-badge)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Platforms](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-4E9BCD?style=for-the-badge)](#supported-platforms)
[![Dependencies](https://img.shields.io/badge/Dependencies-Stdlib%20Only-brightgreen?style=for-the-badge)](#requirements)
[![License](https://img.shields.io/badge/License-GPL--3.0-yellow?style=for-the-badge)](LICENSE)

</div>

---

## Overview

**H-CRACKER v2.0.0** is an offline security-auditing tool that checks hashes against indexed wordlists. It does **not** perform brute-force or rainbow-table attacks. It computes hashes of candidate passwords from wordlists you supply, stores those hashes in sorted on-disk indexes, and looks up target digests with memory-mapped binary search.

H-CRACKER provides:

- An interactive terminal dashboard launched by default.
- Single-hash lookup from both the dashboard and the command line.
- Streaming batch processing from the dashboard with JSON, CSV, and TXT exports.
- Nine hash algorithms: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, NTLM, SHA3-256, and SHA3-512.
- Length-based hash identification that reports ambiguity instead of guessing.
- Multi-wordlist registration, presets, resumable downloads, safe archive extraction, and Weakpass Breach integration.
- Bounded-memory external-merge index builds, worker processes, deduplication, resumable checkpoints, and integrity verification.
- Offline diagnostics, controlled benchmarking, and persistent settings with clear precedence.
- Python standard library only: no mandatory third-party packages.

> **Important:** H-CRACKER looks up hashes against the wordlists available to it. Identifying a digest's algorithm does not recover its plaintext, and a “not found” result only means the password was not present in the searched indexes. If the original password is not in an indexed wordlist, H-CRACKER cannot recover it.

For release-by-release changes, see [CHANGELOG.md](CHANGELOG.md).

---

## Key Features

- **Interactive terminal dashboard** — ANSI/Unicode interface with graceful plain-text fallback, validated prompts, progress indicators, and confirmations for downloads, rebuilds, and deletions.
- **Hash lookup** — Search one or more wordlists, stop at the first match or report every wordlist containing the password, optionally build missing indexes, and emit human-readable or JSON results.
- **Expanded hash engine** — Centralized algorithm registry with aliases, digest validation, pure-Python MD4 for NTLM, and strict encoding handling.
- **Hash identification** — Uses hexadecimal syntax and digest length only; lists all plausible algorithms when lengths collide.
- **Batch processing** — Streams large hash lists line by line, groups digests by algorithm, reports invalid lines, preserves all results in exports, and cleans up temporary files.
- **Wordlist management** — Register local files, download URLs, use built-in presets, install Weakpass Breach on explicit request, verify checksums, enable/disable entries, and remove managed data safely.
- **Index management** — Build or rebuild per-wordlist/per-algorithm indexes, reuse valid indexes, inspect metadata, and deep-verify headers, footers, sizes, and sort order.
- **HCIDX002 compatibility** — Existing MD5, SHA-1, and SHA-256 indexes remain readable with their original algorithm IDs and record layouts.
- **Diagnostics and benchmarking** — Offline local health checks and controlled performance measurements with honest OS-reported memory values.
- **Settings** — Validated defaults stored atomically, corrupt-file backups, and explicit CLI/environment precedence.

---

## Supported Platforms

| Platform | Support | Notes |
|---|---|---|
| Windows 10/11 | Supported | PowerShell examples provided. `.7z` extraction can use 7-Zip (`7z.exe`/`7za.exe`/`7zz.exe`), `tar.exe` with libarchive support, or optional `py7zr`. |
| Linux | Supported | Bash examples provided. `.7z` extraction can use `7z`/`7za`/`7zz`, `bsdtar`, or optional `py7zr`. |
| macOS | Supported | Bash examples provided. `.7z` extraction can use `bsdtar`, `7z`/`7za`/`7zz`, or optional `py7zr`. |

The codebase uses cross-platform Python standard-library APIs. Release verification for v2.0.0 was executed on Windows with Python 3.15.2; Linux and macOS were not available for re-execution in that release environment.

---

## Requirements

- **Python 3.10 or newer**.
- **Mandatory third-party dependencies:** none. `requirements.txt` contains no third-party packages.
- **Optional `.7z` extraction backend** for `.7z` archives such as Weakpass `breach.txt.7z`. Detected automatically in this order:
  1. `7z`, `7za`, or `7zz` (7-Zip, `p7zip-full`, or `7zip`).
  2. `bsdtar` or `tar` with libarchive support (for example Windows 10/11 `tar.exe`).
  3. Optional Python package `py7zr`, if installed.
- `.zip` archives are extracted with the Python standard library.
- H-CRACKER never installs system software automatically.

---

## Installation

No installer is required.

### Windows (PowerShell)

```powershell
cd H-CRACKER
python main.py --version
```

### Linux / macOS

```bash
cd H-CRACKER
python3 main.py --version
```

Expected version output:

```text
H-CRACKER 2.0.0
```

Use `python3` on systems where `python` is not available, or invoke your Python 3.10+ interpreter directly. Optional extractors such as 7-Zip are only needed when working with `.7z` archives.

---

## Quick Start

### 1. Launch the interactive dashboard

```bash
python main.py
```

With no arguments, H-CRACKER opens the interactive terminal dashboard. Equivalent command:

```bash
python main.py tui
```

Choose a specific data directory for the session:

```bash
python main.py --data-dir ./data-audit tui
# or:
python main.py tui --data-dir ./data-audit
```

### 2. Legacy one-hash interactive prompt

The original interactive lookup workflow remains available:

```bash
python main.py interactive
```

### 3. Register a wordlist and build indexes

Create or use an existing line-delimited wordlist, then register it:

```bash
python main.py add-wordlist --name mylist --path ./wordlists/custom.txt --index -a md5,sha256
```

### 4. Look up a hash

If `./wordlists/custom.txt` contains the password `password`, look up its SHA-256 digest:

```bash
python main.py lookup 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8 -a sha256 -w mylist
```

### 5. Build every algorithm for a wordlist

```bash
python main.py build-index mylist -a all --workers 4 --memory-limit 256
```

### 6. Inspect and verify local data

```bash
python main.py check-wordlists --verify-checksum --verify-index
```

### 7. Run a controlled benchmark

```bash
python main.py benchmark -a sha256 --count 2000 --lookups 20 --workers 2
```

---

## Interactive Terminal Interface

Launch the dashboard with `python main.py` or `python main.py tui`. The interface uses only the standard library. Color is automatically disabled for non-TTY output, `NO_COLOR`, `TERM=dumb`, or when `color = never` is saved in settings. Tables truncate gracefully on narrow terminals, and Unicode output degrades where the output stream cannot encode it.

### Main Menu

| Option | Module | Purpose |
|---|---|---|
| `1` | **Hash Lookup** | Identify a digest, choose an algorithm when the length is ambiguous, select wordlists and lookup mode, optionally build missing indexes, and view matches with timing. |
| `2` | **Batch Hash Processing** | Load a file of hashes, validate and group them by algorithm, choose wordlists and lookup mode, watch progress, and export JSON, CSV, or TXT results. |
| `3` | **Hash Algorithm Manager** | Browse all supported algorithms, inspect details, compute local digests for test text, inspect per-wordlist index status, build indexes, and set the saved default algorithm. |
| `4` | **Wordlist Manager** | List registered wordlists; add local files; download URLs; install built-in presets or Weakpass Breach; view details; enable or disable; verify checksums/indexes; remove entries. |
| `5` | **Index Manager** | Inventory index status across wordlists and algorithms, build missing or stale indexes, force-rebuild after confirmation, deep-verify integrity, and inspect metadata. |
| `6` | **Performance Benchmark** | Select algorithms, use a synthetic dataset or a local wordlist file, configure memory/workers/lookups, optionally include the legacy in-memory baseline, and view results. |
| `7` | **System Diagnostics** | Collect an offline report covering Python/runtime, CPU/memory, storage, data directory, wordlist/index health, optional dependencies, hash backends, settings, and detected issues. |
| `8` | **Settings** | View current defaults and the settings file path, or edit values, review every change, and save only after explicit confirmation. |
| `9` | **Help & Documentation** | In-app quick reference for overview, algorithms/identification/index format, dashboard guide, CLI commands, batch exports, and limitations/legal notice. |
| `0` | **Exit** | Close the dashboard and restore terminal state. |

### Safety and Confirmations

- URL downloads, built-in presets, and Weakpass Breach are never downloaded automatically. The dashboard shows source context and requires explicit confirmation; large datasets display additional warnings.
- Rebuilding existing indexes requires confirmation.
- Removing a wordlist requires confirmation; deleting managed wordlist/archive files and indexes requires separate confirmations.
- Destructive deletion is limited to managed files inside the effective data directory.
- Settings are saved only after showing a change review and receiving confirmation.
- Invalid menu selections and cancelled operations return safely to the menu without crashing.

---

## Command-Line Usage

Global options apply before the subcommand. `--data-dir` is also accepted by `tui` and `interactive` after the subcommand.

```text
python main.py [--data-dir PATH] [--version] <command> [options]
```

`python main.py` with no arguments launches the TUI dashboard.

### Commands

#### `tui` / `interactive`

```bash
python main.py [--data-dir PATH] tui
python main.py [--data-dir PATH] interactive
```

`interactive` launches the legacy one-hash prompt. `tui` launches the dashboard.

#### `lookup`

```bash
python main.py lookup HASH [-w NAME ...] [-a ALGORITHM] [--all] [--no-build]
                           [--memory-limit MB] [--workers N] [--json]
```

- `-w/--wordlist`: repeatable or comma-separated wordlist names. Omit to search all enabled wordlists.
- `-a/--algorithm`: force MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, NTLM, SHA3-256, or SHA3-512. Common aliases such as `sha-256`, `sha3_256`, `sha-512`, `sha-3-512`, `md-5`, and `nt-hash` are accepted.
- `--all`: search every selected wordlist and report all matches. Default stops at the first match.
- `--no-build`: skip wordlists that do not have a ready index instead of building missing or stale indexes.
- `--memory-limit MB`: memory budget for building missing indexes (default `512`).
- `--workers N`: worker process count for index builds (default automatic).
- `--json`: structured JSON output including algorithm, matches, searched/skipped wordlists, and timing.
- Exit codes: `0` found, `1` not found, `2` usage or validation error.

#### `list-wordlists`

```bash
python main.py list-wordlists [--sync-legacy] [--json]
```

Lists name, enabled state, processing status, size, unique entries, index summary, and total index size. `--sync-legacy` registers legacy repository wordlists if present.

#### `add-wordlist`

```bash
python main.py add-wordlist --path FILE [--name NAME] [--display-name TEXT]
                            [--index] [-a ALGORITHM ...]
                            [--memory-limit MB] [--workers N]
                            [--disabled] [--force] [--json]

python main.py add-wordlist --url URL [--name NAME] [--display-name TEXT]
                            [--archive-member NAME] [--sha256 HEX]
                            [--index] [-a ALGORITHM ...] [--force] [--json]

python main.py add-wordlist --preset common-10k|rockyou|weakpass-breach
                            [--archive-path FILE] [--index] [-a ALGORITHM ...]
                            [--force] [--json]
```

- `--index` builds indexes immediately. When `-a` is omitted, the default algorithms remain `md5, sha1, sha256` for compatibility.
- `-a` accepts repeatable or comma-separated algorithm names, or `all`.
- `--disabled` registers the wordlist without enabling it for default searches.
- `--archive-member` selects the expected member for URL/preset archives.
- `--sha256` supplies an optional expected SHA-256 checksum.
- `--force` overwrites/re-extracts files or rebuilds indexes where applicable.

#### `install-weakpass`

```bash
python main.py install-weakpass [--url URL] [--archive-path FILE]
                                [--sha256 HEX] [-a ALGORITHM ...]
                                [--skip-index] [--memory-limit MB] [--workers N]
                                [--no-resume] [--force] [--json]
```

Downloads (or imports a local archive), validates and extracts `breach.txt`, registers it as `weakpass-breach`, and builds indexes. Default indexing algorithms are `sha256, sha1, md5`; `-a all` builds all nine. `--skip-index` registers the wordlist without building indexes. `--no-resume` disables HTTP Range resume. `--force` allows re-download/re-extraction/rebuild.

#### `build-index` / `rebuild-index`

```bash
python main.py build-index [NAMES ...] [--all] [-a ALGORITHM ...]
                           [--memory-limit MB] [--workers N] [--fresh] [--json]

python main.py rebuild-index [NAMES ...] [--all] [-a ALGORITHM ...]
                             [--memory-limit MB] [--workers N] [--json]
```

- With no names or with `--all`, targets all registered wordlists.
- `build-index` reuses valid indexes and builds only missing or stale ones.
- `rebuild-index` force-rebuilds the selected algorithms.
- Default algorithms without `-a` are `md5, sha1, sha256`; `-a all` targets every algorithm.
- `--fresh` discards a resumable build checkpoint.

#### `wordlist-info` / `check-wordlists`

```bash
python main.py wordlist-info NAME [--verify-checksum] [--verify-index] [--json]
python main.py check-wordlists [NAMES ...] [--verify-checksum] [--verify-index] [--json]
```

Reports metadata, per-algorithm index status, and notes. `--verify-checksum` recomputes the source wordlist SHA-256; `--verify-index` deep-verifies index headers, record sizes, SHA-256 footers, and sort order. Both commands are offline and read-only.

#### `enable-wordlist` / `disable-wordlist`

```bash
python main.py enable-wordlist NAME
python main.py disable-wordlist NAME
```

Controls whether a wordlist participates in default searches when `-w` is not supplied.

#### `remove-wordlist`

```bash
python main.py remove-wordlist NAME [--delete-files] [--keep-indexes] [--json]
```

Removes the registry entry and, by default, deletes generated indexes for that wordlist. `--keep-indexes` retains indexes. `--delete-files` also deletes managed wordlist/archive files inside the effective data directory; user files outside the data directory are not deleted.

#### `benchmark`

```bash
python main.py benchmark [-a ALGORITHM ...] [--count N | --wordlist FILE]
                         [--lookups N] [--memory-limit MB] [--workers N]
                         [--skip-legacy] [--json]
```

#### `--version`

```bash
python main.py --version
python main.py --help
```

---

## Supported Hash Algorithms

| Algorithm | Hex Length | Digest Size | Index Record Size | Backend | HCIDX002 ID |
|---|---:|---:|---:|---|---:|
| `md5` | 32 | 16 B | 28 B | Python `hashlib` | 1 |
| `sha1` | 40 | 20 B | 32 B | Python `hashlib` | 2 |
| `sha224` | 56 | 28 B | 40 B | Python `hashlib` | 4 |
| `sha256` | 64 | 32 B | 44 B | Python `hashlib` | 3 |
| `sha384` | 96 | 48 B | 60 B | Python `hashlib` | 5 |
| `sha512` | 128 | 64 B | 76 B | Python `hashlib` | 6 |
| `ntlm` | 32 | 16 B | 28 B | Built-in pure-Python MD4 | 7 |
| `sha3-256` | 64 | 32 B | 44 B | Python `hashlib` | 8 |
| `sha3-512` | 128 | 64 B | 76 B | Python `hashlib` | 9 |

Record size is `digest_size + 8-byte source offset + 4-byte length`, stored in the index header and repeated in every sorted record. Legacy algorithm IDs and record layouts for MD5, SHA-1, and SHA-256 are unchanged.

### Password Input Policy

- **Standard algorithms** (MD5, SHA-1, SHA-2 family, SHA-3 family) hash the exact wordlist line bytes. Leading/trailing spaces, tabs, case, and punctuation are preserved; no trimming or Unicode normalization is applied.
- **NTLM** computes `MD4(UTF-16LE(password))`. Wordlist lines are decoded with strict UTF-8 before UTF-16LE encoding. Lines containing invalid UTF-8 are counted and reported as malformed and skipped; replacement characters are never substituted silently. NTLM uses a built-in pure-Python MD4 implementation, so it requires no third-party library.
- **Line handling:** `\n`, `\r\n`, and `\r` line endings are supported. Empty lines are counted and skipped. NUL bytes and overlong lines are reported as malformed without crashing the build.

### Hash Identification vs. Verification

`hash_identify.py` identifies candidates from hexadecimal syntax and digest length only:

| Hex Characters | Candidate Algorithms | Preferred Default |
|---:|---|---|
| 32 | MD5, NTLM | MD5 |
| 40 | SHA-1 | SHA-1 |
| 56 | SHA-224 | SHA-224 |
| 64 | SHA-256, SHA3-256 | SHA-256 |
| 96 | SHA-384 | SHA-384 |
| 128 | SHA-512, SHA3-512 | SHA-512 |

- Identification never claims certainty when multiple algorithms share a digest length. It reports the ambiguity and lists every candidate.
- Preferred defaults preserve legacy CLI behavior for 32-, 64-, and 128-character digests. Use `-a` or the TUI prompt when the digest may be NTLM, SHA3-256, or SHA3-512.
- Identification is separate from verification. A digest is only verified when the lookup engine finds a matching password in an indexed wordlist.

---

## Hash Lookup Examples

Register a local wordlist and build indexes:

```bash
python main.py add-wordlist --name mylist --path ./wordlists/custom.txt --index -a md5,sha256
```

Look up an MD5 digest (32 hex characters):

```bash
python main.py lookup 5f4dcc3b5aa765d61d8327deb882cf99 -a md5 -w mylist
```

Look up an NTLM digest explicitly and emit JSON (32 hex characters are ambiguous between MD5 and NTLM):

```bash
python main.py lookup <ntlm-digest> -a ntlm -w mylist --json
```

Search two wordlists, report every match, and skip missing indexes instead of building them:

```bash
python main.py lookup 5f4dcc3b5aa765d61d8327deb882cf99 -a md5 -w mylist,rockyou --all --no-build
```

Search all enabled wordlists with a specific workers/memory configuration for any needed index build:

```bash
python main.py lookup 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8 -a sha256 --workers 4 --memory-limit 256
```

Use a separate data directory for an engagement or test:

```bash
python main.py --data-dir ./data-audit add-wordlist --name mylist --path ./wordlists/custom.txt --index
python main.py --data-dir ./data-audit lookup 5f4dcc3b5aa765d61d8327deb882cf99 -a md5 -w mylist
```

Replace placeholder values such as `<ntlm-digest>` with digests from your target system.

---

## Batch Processing

Batch processing is available from **Main Menu → 2 Batch Hash Processing**. It reuses the same index and lookup engine as single-hash lookup and is designed for large hash files.

### Workflow

1. **Streaming validation:** The input file is read line by line; the entire file is never loaded into memory. Each line is validated as hexadecimal, classified as valid, blank, or invalid, and grouped by digest length. Invalid lines are recorded with line number, safe preview, and reason.
2. **Ambiguity handling:** When a digest length maps to multiple algorithms (32, 64, or 128 hex characters), the interface prompts you to choose the algorithm for that length. Unsupported lengths remain invalid.
3. **Grouping and indexing:** Valid hashes are streamed into per-algorithm temporary spool files under `<data_dir>/tmp/`. Missing or stale indexes for selected wordlists are prepared with progress reporting.
4. **Lookup:** Each hash is checked using memory-mapped binary search. Select first-match or all-wordlists mode. Each result records line number, algorithm, status (`found`, `not_found`, `error`, or `skipped`), matched wordlist(s), password when found, and timing.
5. **Export:** Every result and every invalid input line is preserved:
   - **JSON** (`hcracker-batch-1`): summary, `results[]`, and `invalid[]`.
   - **CSV:** one row per result or invalid/skipped entry with line, status, algorithm, input hash, password, wordlist, elapsed time, and error reason.
   - **TXT:** human-readable report using `[FOUND]`, `[NOT FOUND]`, `[ERROR]`, `[SKIPPED]`, and `[INVALID]` markers.
6. **Cleanup:** Temporary batch spool directories are removed after export.

Default export format follows the saved `output_format` setting (`text`, `json`, or `csv`; `text` maps to TXT for batch files). The default destination is under `<data_dir>/exports/`.

### Example Input

```text
5f4dcc3b5aa765d61d8327deb882cf99
5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
not-a-valid-hash
```

In the TUI, choose **Batch Hash Processing**, provide the path to a file such as `./hashes.txt`, review the validation summary, select the algorithm for each ambiguous length, choose wordlists and lookup mode, and export the report. Exports may contain recovered plaintext passwords; store and share them securely.

> Batch processing is currently a TUI workflow. There is no dedicated batch CLI subcommand in v2.0.0.

---

## Wordlist Management

Wordlists are registered in `<data_dir>/registry.json` with metadata, SHA-256 checksums, enabled state, and per-algorithm `.idx` index status.

### Sources

- **Local files:** Register any line-delimited wordlist with `add-wordlist --path`.
- **URLs:** Download plain-text, `.zip`, or `.7z` sources with optional `--archive-member` and expected `--sha256`.
- **Built-in presets:** `common-10k`, `rockyou`, and `weakpass-breach`.
- **Weakpass Breach:** Dedicated `install-weakpass` command or **Wordlist Manager → Install Weakpass Breach**.

### Built-in Presets

| Preset | Display Name | Source |
|---|---|---|
| `common-10k` | Common-10k | SecLists `10k-most-common.txt` |
| `rockyou` | RockYou | `rockyou.txt.zip` |
| `weakpass-breach` | Weakpass Breach | `https://weakpass.com/download/2132/breach.txt.7z` |

### Common Operations

```bash
# List registered wordlists
python main.py list-wordlists

# Register a local wordlist without building indexes
python main.py add-wordlist --name custom --path ./wordlists/custom.txt --disabled

# Enable or disable a wordlist for default searches
python main.py enable-wordlist custom
python main.py disable-wordlist custom

# Inspect metadata and verify source checksum and index integrity
python main.py wordlist-info custom --verify-checksum --verify-index

# Check all registered wordlists
python main.py check-wordlists --verify-checksum --verify-index
```

### Download and Extraction Safety

- Downloads are user-initiated and explicit; large datasets are never downloaded automatically.
- HTTP downloads stream to disk with progress and support resumable `Range` requests unless `--no-resume` is set.
- Pre-flight checks warn about disk space and verify optional expected SHA-256 values.
- Archive extraction checks for path traversal, unsafe symlinks, and option injection; extracted files remain inside the managed data directory.
- `.7z` extraction requires 7-Zip (`7z`/`7za`/`7zz`), `bsdtar`/`tar` with libarchive, or optional `py7zr`.

---

## Weakpass Integration

Weakpass Breach is a large dataset. H-CRACKER never fetches it automatically; you must run `install-weakpass` explicitly or choose the install action in **Wordlist Manager** and confirm the prompt.

### Download and Install Directly

```bash
python main.py install-weakpass -a md5,sha256 --workers 4 --memory-limit 512 --json
```

This downloads `breach.txt.7z` from the configured Weakpass URL, extracts `breach.txt` safely into `<data_dir>/wordlists/`, registers it as `weakpass-breach`, and builds the requested indexes. Defaults without `-a` are `sha256, sha1, md5`.

### Use an Already-Downloaded Archive

```bash
python main.py install-weakpass --archive-path ./archives/breach.txt.7z -a all --workers 4
```

Supplying `--archive-path` skips the network download and extracts/indexes the local archive.

### Register First, Index Later

```bash
python main.py install-weakpass --archive-path ./archives/breach.txt.7z --skip-index
python main.py build-index weakpass-breach -a md5,sha256 --workers 4 --memory-limit 512
```

### Additional Options

- `--sha256 <hex>` verifies an expected archive checksum before extraction.
- `--no-resume` disables HTTP Range resume.
- `--force` allows re-downloading, re-extracting, and rebuilding.

`.7z` extraction needs one of the supported extractors listed under [Requirements](#requirements). Expect significant disk space and build time for large datasets, especially when building all nine algorithms. Index metadata records malformed/empty line counts, including non-UTF-8 lines skipped for NTLM.

---

## Index Generation and Management

H-CRACKER builds one sorted index per `(wordlist, algorithm)` pair using bounded-memory external merge sort.

### Build Architecture

- **Streaming input:** Wordlist lines are read incrementally. Digests and source offsets are packed into sorted run files sized according to `--memory-limit` (default 512 MB).
- **Parallel hashing:** Optional worker processes hash byte ranges (`--workers`, automatic by default) and combine per-range sorted runs.
- **Deduplication:** Duplicate passwords are collapsed by digest in the final index; original entry counts and malformed/empty counts remain in metadata.
- **Atomic replacement:** Completed indexes are written to a temporary file and atomically swapped into place. Interrupted builds leave resumable checkpoint state; `--fresh` discards checkpoints.
- **Integrity:** The 64-byte header includes magic/version, algorithm ID, flags, record size, record count, source metadata, and a header CRC-32. A 32-byte SHA-256 footer covers the index body. Each record is `digest + big-endian uint64 source offset + big-endian uint32 length`.
- **Lookup:** The engine validates index metadata, memory-maps the index, and binary-searches fixed-size digest records, reading only the matching password bytes from the source wordlist.

### Index Commands

```bash
# Build missing or stale indexes for all wordlists
python main.py build-index --all -a md5,sha256 --workers 4 --memory-limit 256

# Build every supported algorithm for one wordlist
python main.py build-index mylist -a all

# Discard checkpoints and start a build fresh
python main.py build-index mylist -a sha256 --fresh

# Force-rebuild selected indexes
python main.py rebuild-index mylist -a sha256 --json

# Deep-verify indexes and source checksums
python main.py wordlist-info mylist --verify-index --verify-checksum
```

### HCIDX002 Compatibility

The on-disk format version is unchanged. Existing indexes with algorithm IDs 1 (MD5), 2 (SHA-1), and 3 (SHA-256) remain readable with unchanged record layouts. New algorithms use IDs 4–9 and record sizes from 40 to 76 bytes, all of which fit the existing one-byte header fields. No existing index requires conversion; build a new `.idx` for an additional algorithm when needed.

If an index is stale after the source wordlist changes, rebuild it with `build-index` or `rebuild-index`. `check-wordlists --verify-index` reports header, footer, size, and sort-order failures.

---

## Benchmarking

`benchmark.py` runs controlled local measurements without network access:

```bash
python main.py benchmark -a sha256,sha3-256 --count 5000 --lookups 50 --workers 2 --memory-limit 128
```

- **Dataset:** By default, a synthetic wordlist of `--count` generated passwords (CLI default `200000`) is written to a temporary directory. With `--wordlist FILE`, an existing local file is used and `--count` is ignored.
- **Build measurement:** Times the bounded-memory external-merge build using `--memory-limit` and `--workers`, recording record size and resulting index size.
- **Lookup measurement:** Samples `--lookups` digests (CLI default `100`) from the dataset and times memory-mapped binary searches, reporting match accuracy, average lookup time, and lookup throughput.
- **Legacy baseline:** Unless `--skip-legacy` is set, also times the legacy in-memory packing/sort approach for comparison. Normal indexing never uses this baseline.
- **Memory reporting:** The reported memory value is the OS-reported peak resident memory for the process since startup. It includes the interpreter and memory-mapped pages, is not an isolated index allocation, and is shown as `unknown` when unavailable.
- **Variability:** Timings depend on CPU, disk, filesystem cache, Python build, and dataset shape.
- The TUI benchmark module (**Main Menu → 6 Performance Benchmark**) exposes the same measurements with progress reporting.

---

## Diagnostics

`diagnostics.py` produces a read-only, offline report, available from **Main Menu → 7 System Diagnostics**. Nothing is transmitted and no project state is written.

The report covers:

- Application name/version, Python version, interpreter path, and Python 3.10+ requirement status.
- Local OS, CPU count/model, total/available memory, and process/peak memory where the OS exposes them.
- Effective data directory source, existence, and writability; disk capacity and free space; low-space warnings.
- Registered/enabled wordlists, missing wordlist files, ready/stale/missing/corrupt indexes, and aggregate sizes.
- Runtime dependencies: standard-library-only status, optional `py7zr` availability, and detected extractors (`.7z` backend).
- Hash backend availability for all nine algorithms (NTLM is built in).
- Saved settings path, active defaults, and settings load warnings.
- A consolidated **Detected issues** list for environment, storage, wordlist, index, configuration, dependency, and backend problems.
- Known limitations.

Diagnostics are intended to help identify common setup problems such as an unsupported Python version, missing extractor for `.7z` archives, unwritable data directory, low disk space, missing wordlist files, stale/corrupt indexes, or invalid saved settings.

---

## Configuration and Settings

Settings are stored as JSON at `<effective_data_dir>/settings.json` and are edited from **Main Menu → 8 Settings**.

| Field | Default | Description |
|---|---|---|
| `default_algorithm` | `sha256` | Registered algorithm name/alias used as the TUI default. |
| `default_wordlists` | `[]` | Registered wordlist names preselected in TUI workflows. |
| `default_lookup_mode` | `first` | `first` or `all`. |
| `workers` | `0` | Worker process count; `0` means automatic (range 0–1024). |
| `memory_limit_mb` | `512` | Index build memory limit (range 32–65536). |
| `output_format` | `text` | `text`, `json`, or `csv`; TUI batch maps `text` to TXT. |
| `color` | `auto` | `auto`, `always`, or `never`. |
| `data_dir` | `null` | Optional saved default data directory override. |

### Data Directory Precedence

Highest to lowest:

1. `--data-dir PATH` on the command line.
2. `$HCRACKER_DATA_DIR` environment variable.
3. `data_dir` saved in the default data directory's `settings.json`.
4. `./data` next to the application.

Saved settings other than `data_dir` are TUI defaults and never override explicit CLI flags.

### Safe Persistence

- Validation rejects invalid values before writing.
- Saving is atomic: a temporary file is replaced into place.
- Existing unreadable or non-object settings files are never silently overwritten. Before replacement, they are backed up as `settings.json.invalid-<timestamp>.bak`.
- Loading a partially invalid settings file validates field by field, falls back per field, and reports load warnings without modifying the file.
- Changing `data_dir` in Settings writes the new override and records a bootstrap value in the default data directory's settings so the new location applies on the next launch; the current session keeps its current data directory.

### Data Directory Layout

```text
data/
├── registry.json          # Registered wordlists and metadata
├── settings.json          # Saved TUI defaults (created on first save)
├── archives/              # Downloaded archives
├── wordlists/             # Managed/extracted wordlist files
├── indexes/               # HCIDX002 .idx files per wordlist/algorithm
├── tmp/                   # Build work directories and batch spool files
└── exports/               # Default TUI batch export destination
```

Legacy root-level `wordlists/` and `passwords.txt` remain supported through legacy sync and interactive workflows. Generated data, archives, indexes, and caches are ignored by Git.

---

## Troubleshooting and Known Limitations

- **Same-length algorithms cannot be distinguished by length alone:** 32 hex characters may be MD5 or NTLM; 64 may be SHA-256 or SHA3-256; 128 may be SHA-512 or SHA3-512. Select the algorithm explicitly with `-a` or the TUI prompt.
- **Lookup only finds passwords present in indexed wordlists:** A “not found” result does not prove the password is absent everywhere, only from the searched wordlists. Identifying an algorithm does not recover a hash.
- **NTLM wordlists must be valid UTF-8:** Non-UTF-8 lines are reported as malformed and skipped for NTLM. Standard algorithms hash raw line bytes and do not treat invalid UTF-8 as malformed.
- **No normalization or trimming:** Case, spaces, tabs, and punctuation are significant for every algorithm. Ensure wordlist lines match the hashing convention expected by the target system.
- **First-time index builds can be large:** Each unique entry adds a fixed-size record, and external merge sort needs temporary space bounded by `--memory-limit`. Plan disk space and time for large datasets such as RockYou and Weakpass Breach.
- **Weakpass `.7z` requires an extractor:** Install 7-Zip or use a platform `tar` with libarchive support, or optionally install `py7zr`. H-CRACKER does not install system software automatically. Run System Diagnostics to see which backend is detected.
- **Corrupt or stale indexes:** Use `wordlist-info --verify-index`, `check-wordlists --verify-index`, or **Index Manager → Verify index integrity**. Rebuild with `build-index` or `rebuild-index` after source changes.
- **Benchmark and diagnostic values are local measurements:** Hardware, OS, cache state, and dataset shape affect results; unavailable OS values are shown as `unknown`.
- **Python command not found:** Use `python3` on Linux/macOS, or invoke your Python 3.10+ interpreter directly. On Windows, the `py -3` launcher may be available if `python` is not on PATH.
- **Platform verification:** The v2.0.0 automated suite was executed on Windows with Python 3.15.2; Linux and macOS could not be re-executed in that environment.
- **Batch processing is TUI-only:** There is no dedicated batch subcommand in the CLI for v2.0.0.

---

## Security and Responsible Use

- All hashing, indexing, lookup, identification, batch processing, benchmarking, and diagnostics run locally.
- No telemetry, analytics, or remote lookup services are used.
- Network access occurs only when you explicitly invoke a URL download, preset install, or `install-weakpass`. Nothing is uploaded.
- Large datasets such as RockYou and Weakpass Breach are never downloaded automatically.
- Archive extraction validates paths and rejects unsafe links/special files where supported.
- Wordlists, indexes, and batch exports may contain sensitive recovered plaintext passwords. Protect the data directory and review exports before sharing.
- Hash identification only narrows candidates by length; it never replaces verification against indexed wordlists.

**Authorized use only:** H-CRACKER is intended for authorized security auditing, defensive validation, and recovery of hashes and systems you own or have explicit permission to test. Do not use it against systems or data without authorization. You are responsible for complying with applicable laws, regulations, and organizational policies.

---

## Testing

The test suite uses only `unittest` and does not require network access or large downloads. Tests create and remove their own temporary directories.

```bash
python -m unittest discover -s tests
```

Use `python3` or your Python 3.10+ interpreter directly if `python` is not available.

Coverage includes:

- Algorithm registry, MD4/NTLM vectors, strict UTF-8 rejection, and identification ambiguity.
- HCIDX002 build and lookup for all nine algorithms, index header/footer layout, and legacy compatibility.
- Streaming batch validation, grouping, first/all lookup, error/skip handling, exports, and cleanup.
- TUI console behavior, menu routing, workflow modules, settings, diagnostics, benchmark tools, and CLI entry points.
- Settings precedence, atomic saves, corrupt-file backup, field validation, diagnostics issue reporting, and benchmark output.
- Wordlist registry lifecycle, resume download behavior, archive extraction safety, and CLI commands.

Release verification for v2.0.0 ran **79 tests successfully** on Windows with Python 3.15.2. Linux and macOS were not available in that environment for re-execution; the test suite and runtime rely on cross-platform Python APIs.

---

## Project Structure

```text
main.py                 # CLI/TUI entry point and command handlers
tui.py                  # TUI dashboard loop and main menu
tui_common.py           # TUI selection, index preparation, persistence helpers
tui_types.py            # TUI session state
tui_workflows.py        # Hash lookup, batch processing, algorithm manager
tui_manage.py           # Wordlist manager and index manager
tui_tools.py            # Benchmark, diagnostics, settings, help tools
ui.py                   # Standard-library ANSI/Unicode console primitives
hash_algorithms.py      # Algorithm registry, MD4/NTLM, digest helpers
hash_identify.py        # Length/hex-based identification (separate from verification)
hash_index.py           # HCIDX002 external-merge build and mmap lookup
batch.py                # Streaming batch scan, lookup orchestration, exports
benchmark.py            # Synthetic/file benchmark and legacy baseline
diagnostics.py          # Offline diagnostics collection
settings.py             # Settings validation, precedence, atomic persistence
system_info.py          # Cross-platform CPU/memory/process info helpers
wordlist_manager.py     # Wordlist registry, presets, URL/Weakpass installs
downloader.py           # HTTP download, resume, archive extraction safety
password_list.py        # Legacy wordlist path selection helpers
install.py              # Environment check (stdlib-only by default)
hcracker_paths.py       # Path resolution and formatting helpers
branding.py             # Product name, author, banner
version.py              # Single source of truth for the application version
README.md               # User documentation
CHANGELOG.md            # Release history
requirements.txt        # No third-party dependencies required
tests/                  # unittest suite
```

---

## Contributing

Issues and pull requests can be submitted through the repository at:

```text
https://github.com/hamota268/H-CRACKER
```

Before submitting a change:

1. Run the full test suite with `python -m unittest discover -s tests`.
2. Keep the runtime free of mandatory third-party dependencies.
3. Do not include personal data, real passwords, credentials, local machine paths, or generated wordlists/indexes in commits.
4. Update documentation and `CHANGELOG.md` when behavior changes.

---

## License

H-CRACKER is distributed under the **GNU General Public License v3.0**. See [LICENSE](LICENSE) for the full license text.
