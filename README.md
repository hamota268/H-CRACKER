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

### Fast, offline, multi-wordlist hash lookup and batch workbench

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-4E9BCD?style=for-the-badge&logo=linux&logoColor=white)](#requirements)
[![License](https://img.shields.io/badge/License-GPL--3.0-yellow?style=for-the-badge)](LICENSE)
[![Dependencies](https://img.shields.io/badge/Dependencies-Stdlib%20Only-brightgreen?style=for-the-badge)](#requirements)

**H-CRACKER 2.0.0** is an offline security auditing and password-lookup tool with an interactive terminal dashboard, single-hash and streaming batch lookup, **nine hash algorithms**, and multi-wordlist management backed by bounded-memory external-merge indexing and memory-mapped binary search.

</div>

---

## What's New in 2.0.0

- **Interactive TUI dashboard (default)**: Run `python main.py` with no arguments to open a standard-library terminal interface with nine working modules: hash lookup, batch processing, algorithm manager, wordlist manager, index manager, benchmark, diagnostics, settings, and help.
- **Expanded algorithm registry**: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, NTLM, SHA3-256, and SHA3-512. The registry is centralized in `hash_algorithms.py` and remains a single source of truth for IDs, digest sizes, record sizes, aliases, and password policies.
- **Separate hash identification**: Length/hex-only identification reports all plausible candidates for a digest (for example MD5 or NTLM for 32 hex characters) and never claims certainty. Verification stays in the lookup engine.
- **Pure-Python NTLM support**: `NTLM = MD4(UTF-16LE(password))` with strict UTF-8 wordlist decoding; invalid UTF-8 lines are reported as malformed and skipped instead of being silently replaced.
- **Streaming batch processing**: Validate a hash file line by line, group by algorithm into temporary spool files, report invalid lines with previews and reasons, look up each hash, and export JSON, CSV, or TXT including all invalid lines.
- **Algorithm, wordlist, and index managers**: Inspect, test, enable, verify, build, rebuild, and remove through both the TUI and expanded CLI commands.
- **Settings, diagnostics, and benchmarks**: Persistent TUI defaults with clear precedence and atomic saving, an offline diagnostics report, and a benchmark harness that separates synthetic/file datasets and reports bounded-memory build vs. legacy baseline timings.
- **HCIDX002 compatibility preserved**: Existing MD5/SHA-1/SHA-256 indexes remain readable; the new algorithms use previously unused one-byte algorithm IDs and record sizes that fit the existing format.

---

## Requirements

- **Python**: **3.10 or newer**.
- **Dependencies**: No mandatory third-party packages. `requirements.txt` remains empty of requirements; the CLI, TUI, indexing engine, batch engine, diagnostics, and benchmark use only the Python standard library.
- **Optional `.7z` extraction backend** for Weakpass `breach.txt.7z` and `.7z` URLs (detected automatically in order):
  1. `7z` / `7za` / `7zz` (7-Zip on Windows, `p7zip-full` or `7zip` on Linux)
  2. `bsdtar` / `tar` with libarchive support (built into Windows 10/11 as `tar.exe`)
  3. Optional Python package `py7zr` if available
- `.zip` files are extracted with the Python standard library.

---

## Installation

No installer or package download is required.

### Windows (PowerShell)

```powershell
cd H-CRACKER
python main.py --version
```

### Linux / macOS (bash)

```bash
cd H-CRACKER
python3 main.py --version
```

If the `python` or `py` launcher on your machine is not configured, invoke your Python 3.10+ interpreter by its full path instead. Optional system extractors such as 7-Zip are only needed for `.7z` archives.

---

## Quick Start

### Launch the interactive dashboard

```bash
python main.py
```

Equivalent command:

```bash
python main.py tui
```

Choose a data directory for a session when needed:

```bash
python main.py --data-dir /path/to/data tui
python main.py tui --data-dir /path/to/data
```

### Legacy one-hash interactive mode

The original one-hash prompt is still available:

```bash
python main.py interactive
```

### CLI examples

```bash
# Show version
python main.py --version

# Register a local wordlist and build the legacy default indexes
python main.py add-wordlist --name mylist --path /path/to/wordlist.txt --index

# Build every supported algorithm for a registered wordlist
python main.py build-index mylist -a all

# Look up a SHA-512 digest (128 hex characters)
python main.py lookup <128-char-hex> -a sha512 -w mylist

# Look up an NTLM digest explicitly (32 hex characters can be MD5 or NTLM)
python main.py lookup <32-char-hex> -a ntlm -w mylist --json

# Search all enabled wordlists and report every matching wordlist
python main.py lookup <hash> --all

# Inspect and verify local data
python main.py check-wordlists --verify-index

# Run a controlled synthetic benchmark
python main.py benchmark -a sha256 --count 2000 --lookups 20
```

---

## Supported Algorithms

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

Record size is `digest_size + uint64 offset + uint32 length`, stored in the index header and repeated in each sorted record. Common aliases such as `sha-256`, `sha3_256`, `sha-512`, `sha-3-512`, `md-5`, and `nt-hash` are accepted where an algorithm is selected. The legacy algorithm IDs and record layouts for MD5, SHA-1, and SHA-256 are unchanged.

### Password Input Policy

- **Standard algorithms** (MD5, SHA-1, SHA-2 family, SHA-3 family) hash the exact wordlist line bytes. Leading/trailing spaces, tabs, case, and punctuation are preserved; no trimming or Unicode normalization is applied.
- **NTLM** computes `MD4(UTF-16LE(password))`. Because a wordlist is stored as bytes, lines are decoded with **strict UTF-8** before UTF-16LE encoding. Lines that are not valid UTF-8 are counted as malformed, reported with offset/size/sample information, and skipped. Replacement characters are never substituted silently.
- **Line handling**: `\n`, `\r\n`, and `\r` endings are supported; blank lines are counted and skipped; NUL bytes and overlong lines are reported as malformed without crashing.

### Hash Identification vs. Verification

`hash_identify.py` identifies candidates using only hexadecimal syntax and digest length:

| Hex Characters | Candidates | Preferred default |
|---:|---|---|
| 32 | MD5, NTLM | MD5 |
| 40 | SHA-1 | SHA-1 |
| 56 | SHA-224 | SHA-224 |
| 64 | SHA-256, SHA3-256 | SHA-256 |
| 96 | SHA-384 | SHA-384 |
| 128 | SHA-512, SHA3-512 | SHA-512 |

- Identification **never claims certainty** when lengths collide; it reports the ambiguity and lists all candidates.
- The preferred defaults preserve legacy CLI behavior for 32-, 64-, and 128-character hashes. Use `-a` or the TUI algorithm prompt when the hash may be NTLM, SHA3-256, or SHA3-512.
- Identification is separate from verification: a digest only verifies when the lookup engine finds a matching password in a selected indexed wordlist.

---

## Interactive TUI

The dashboard renders with ANSI color only when supported; output gracefully falls back to plain text for non-TTY streams, `NO_COLOR`, `TERM=dumb`, or `color = never`. It uses no third-party UI framework.

### Main Menu

| Option | Module | What it does |
|---|---|---|
| 1 | **Hash Lookup** | Identify a digest, choose an algorithm (prompting on ambiguity), choose wordlists and first/all mode, optionally build missing indexes, and display results with index information. |
| 2 | **Batch Hash Processing** | Stream a file of hashes, show validation/grouping summaries, prompt for ambiguous lengths, choose wordlists and lookup mode, display progress, and export JSON/CSV/TXT. |
| 3 | **Hash Algorithm Manager** | Browse all nine algorithms, view details, compute local digests for test text, inspect per-wordlist index status, build indexes, and set the saved default algorithm. |
| 4 | **Wordlist Manager** | List wordlists, add local files, download from URL, install built-in presets, install Weakpass Breach, show details, enable/disable, verify, and remove entries. |
| 5 | **Index Manager** | Inventory all wordlist/algorithm indexes, build missing/stale indexes, force-rebuild after confirmation, deep-verify integrity, and inspect metadata. |
| 6 | **Performance Benchmark** | Choose algorithms and a synthetic or local-file dataset, run bounded-memory builds and lookups, optionally include the legacy in-memory baseline, and display measurements. |
| 7 | **System Diagnostics** | Offline report covering application/Python, CPU/memory, data directory/index health, dependencies, hash backends, settings, and limitations. |
| 8 | **Settings** | View current defaults and the settings file path, or edit values, review changes, and save only after explicit confirmation. |
| 9 | **Help & Documentation** | In-app quick reference for overview, algorithms/identification/index format, dashboard guide, CLI commands, batch exports, and limitations/legal notice. |
| 0 | **Exit** | Leave the dashboard cleanly and restore terminal state. |

### Safety and Confirmations

- Downloads from URLs, presets, and Weakpass are **never automatic**; the TUI shows source, size context, and requires explicit confirmation. Large datasets (RockYou, Weakpass Breach) display an additional warning.
- Removing a wordlist asks before removing the registry entry; deleting managed files and indexes requires separate confirmations.
- Rebuilding existing indexes requires confirmation.
- Settings are written only after showing a change review and receiving explicit confirmation.
- Destructive file deletion is limited to managed files inside the effective data directory.

---

## Batch Hash Processing

Batch mode is available from **Main Menu → 2 Batch Hash Processing**. The engine lives in `batch.py` and reuses the existing lookup engine.

1. **Streaming scan**: The input file is read line by line; the whole file is never loaded into memory. Each line is validated as hexadecimal, grouped by digest length, and classified as valid, blank, or invalid. Invalid lines are recorded with line number, safe input preview, and reason.
2. **Ambiguity prompt**: If multiple algorithms share a length (32, 64, 128), you choose the mapping for that length unless an algorithm was forced. Unsupported lengths remain invalid.
3. **Grouping and indexing**: Valid hashes are streamed into per-algorithm temporary spool files under the data directory's `tmp/` folder. Missing or stale indexes are prepared using the chosen wordlists, with real progress reported for grouping, indexing, and lookup phases.
4. **Lookup**: Each hash is checked with the memory-mapped HCIDX002 engine. You can stop at the first matching wordlist or check all selected wordlists. Each result records line number, algorithm, status (`found`, `not_found`, `error`, or `skipped`), matched wordlist(s), password when found, and timing.
5. **Export**: Every result and every invalid input line is preserved in the export:
   - **JSON** (`hcracker-batch-1`): summary, `results[]`, and `invalid[]` arrays.
   - **CSV**: one row per result or invalid/skipped entry, including line, status, algorithm, input hash, password, wordlist, elapsed time, and error reason.
   - **TXT**: human-readable report with `[FOUND]`, `[NOT FOUND]`, `[ERROR]`, `[SKIPPED]`, and `[INVALID]` entries.
6. **Cleanup**: Temporary batch spool directories are removed after export. Export files may contain recovered plaintext passwords; store and share them securely.

Default export format follows the saved `output_format` setting (`text`, `json`, or `csv`; `text` maps to `txt` for batch files). Default destination is under `<data_dir>/exports/`.

---

## Wordlists and Presets

Wordlists are tracked in `<data_dir>/registry.json` with metadata, SHA-256 checksums, enabled state, and per-algorithm `.idx` index status.

### Built-in Presets

| Preset | Display Name | Source |
|---|---|---|
| `common-10k` | Common-10k | SecLists `10k-most-common.txt` |
| `rockyou` | RockYou | `rockyou.txt.zip` |
| `weakpass-breach` | Weakpass Breach | `https://weakpass.com/download/2132/breach.txt.7z` (download only on explicit request) |

### Wordlist Sources

- Any local line-delimited wordlist file.
- HTTP/HTTPS URL returning plain text, `.zip`, or `.7z` (with optional archive member name and expected SHA-256).
- Built-in presets via `--preset` or the TUI, optionally using an already-downloaded `--archive-path`.
- Weakpass Breach via `install-weakpass` or **Wordlist Manager → Install Weakpass Breach**.

### Download & Extraction Safety

- Downloads are user-initiated and explicit; large datasets are never fetched automatically.
- HTTP downloads stream to disk with progress and support resumable `Range` requests unless `--no-resume` is set.
- Pre-flight checks warn about disk space and verify optional expected SHA-256 values.
- Archive extraction checks for path traversal, unsafe symlinks, and option injection; extracted files stay inside the managed data directory.
- `.7z` archives require an available system extractor (`7z`/`7za`/`7zz`, `bsdtar`/`tar` with libarchive) or optional `py7zr`.

---

## Indexing Engine and HCIDX002 Format

H-CRACKER builds one sorted index per `(wordlist, algorithm)` pair using bounded-memory external merge sort:

- **Streaming input**: Wordlist lines are read incrementally; hashes and source offsets are packed into sorted run files sized by `--memory-limit` (default 512 MB).
- **Parallel hashing**: Optional worker processes hash byte ranges (`--workers`, automatic by default) and combine per-range sorted runs.
- **Deduplication**: Duplicate passwords are collapsed by digest in the final index while original entry counts and malformed/empty counts remain in metadata.
- **Atomic replacement**: Completed indexes are written to a temporary file and atomically swapped into place. Interrupted builds leave resumable checkpoint/temporary state; `--fresh` discards checkpoints.
- **Integrity**: The 64-byte header includes magic/version, algorithm ID, flags, record size, record count, source metadata, and a header CRC-32. A 32-byte SHA-256 footer covers the index body. Each record is `digest + big-endian uint64 source offset + big-endian uint32 length`.
- **Lookup**: `find_password` validates index metadata, memory-maps the index, and performs binary search on fixed-size digest records, reading only the matching password bytes from the source wordlist.

### HCIDX002 Compatibility

The on-disk format version is unchanged. Existing indexes with algorithm IDs 1 (MD5), 2 (SHA-1), and 3 (SHA-256) remain fully readable, and their record layouts are unchanged. New algorithms use IDs 4–9 and record sizes 40–76 bytes, all of which fit the existing one-byte header fields. No existing index needs conversion; build a new `.idx` for an additional algorithm when needed.

---

## CLI Command Reference

Global options apply before the subcommand (and `--data-dir` is also accepted by `tui` and `interactive`):

```text
python main.py [--data-dir PATH] [--version] <command> [options]
```

`--data-dir` precedence: command-line flag → `$HCRACKER_DATA_DIR` → saved `data_dir` setting → `./data`.

### Entry points

```bash
python main.py                 # Launch TUI dashboard (default)
python main.py tui             # Launch TUI dashboard
python main.py interactive     # Legacy one-hash interactive prompt
python main.py --version       # Print version and exit
```

### `lookup`

Look up one hash in one or more wordlists.

```bash
python main.py lookup HASH [-w NAME ...] [-a ALGORITHM] [--all] [--no-build]
                           [--memory-limit MB] [--workers N] [--json]
```

- `-w/--wordlist`: repeatable or comma-separated wordlist names; omit to search enabled wordlists.
- `-a/--algorithm`: force MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, NTLM, SHA3-256, or SHA3-512 (aliases accepted). If omitted, legacy preferred defaults apply for unambiguous/length-colliding digests.
- `--all`: search every selected wordlist and report all matches (default stops at first match).
- `--no-build`: skip wordlists lacking a ready index instead of building missing/stale indexes.
- `--json`: structured result with `algorithm`, `found`, `matches[]`, searched/skipped wordlists, and timing.
- Exit code: `0` found, `1` not found, `2` usage/validation error.

### `list-wordlists`

```bash
python main.py list-wordlists [--sync-legacy] [--json]
```

Lists name, enabled state, processing status, size, unique entries, index summary, and total index size. `--sync-legacy` registers legacy repository wordlists if present.

### `add-wordlist`

Register a local file, URL, or built-in preset.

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

- `--index` builds indexes immediately. Default algorithms for `--index` and for `build-index` without `-a` remain the legacy trio: `md5, sha1, sha256`.
- Use `-a` repeatable or comma-separated, or `-a all` for all nine algorithms.
- `--disabled` registers the wordlist without enabling it for default searches.
- `--force` overwrites/rebuilds existing files or indexes as applicable.

### `install-weakpass`

Download (or import an archive), extract, optionally index, and register Weakpass Breach.

```bash
python main.py install-weakpass [--url URL] [--archive-path FILE]
                                [--sha256 HEX] [-a ALGORITHM ...]
                                [--skip-index] [--memory-limit MB] [--workers N]
                                [--no-resume] [--force] [--json]
```

Default indexing algorithms remain `sha256, sha1, md5`. `-a all` builds every algorithm. `--skip-index` registers the extracted wordlist without building indexes. `--no-resume` disables HTTP Range resume. Downloads are only performed when this command is explicitly run.

### `build-index` / `rebuild-index`

```bash
python main.py build-index [NAMES ...] [--all] [-a ALGORITHM ...]
                           [--memory-limit MB] [--workers N] [--fresh] [--json]

python main.py rebuild-index [NAMES ...] [--all] [-a ALGORITHM ...]
                             [--memory-limit MB] [--workers N] [--json]
```

- With no names or with `--all`, targets all registered wordlists.
- `build-index` validates existing indexes and reuses valid ones; missing/stale indexes are built.
- `rebuild-index` force-rebuilds selected algorithms (valid indexes are recreated).
- Default algorithms without `-a` are `md5, sha1, sha256`; `-a all` targets all nine.
- `--fresh` discards resumable checkpoints for `build-index`.

### `wordlist-info` and `check-wordlists`

```bash
python main.py wordlist-info NAME [--verify-checksum] [--verify-index] [--json]
python main.py check-wordlists [NAMES ...] [--verify-checksum] [--verify-index] [--json]
```

Reports metadata, per-algorithm index status, and notes. `--verify-checksum` recomputes the source wordlist SHA-256; `--verify-index` deep-verifies index headers, sizes, SHA-256 footers, and sort order. These commands are offline and read-only.

### `enable-wordlist` / `disable-wordlist` / `remove-wordlist`

```bash
python main.py enable-wordlist NAME
python main.py disable-wordlist NAME
python main.py remove-wordlist NAME [--delete-files] [--keep-indexes] [--json]
```

`remove-wordlist` removes the registry entry and, by default, deletes generated indexes for that wordlist; `--keep-indexes` retains them and `--delete-files` also deletes managed files under the data directory.

### `benchmark`

```bash
python main.py benchmark [-a ALGORITHM ...] [--count N | --wordlist FILE]
                         [--lookups N] [--memory-limit MB] [--workers N]
                         [--skip-legacy] [--json]
```

See [Benchmark Methodology](#benchmark-methodology) below.

---

## Benchmark Methodology

`benchmark.py` runs controlled local measurements without network access:

- **Dataset**: By default, a synthetic wordlist of `--count` generated passwords (default 200,000) is written to a temporary directory. With `--wordlist FILE`, an existing local file is used and `--count` is ignored.
- **Build measurement**: Times the bounded-memory external-merge index build using `--memory-limit` and `--workers`, and records index record size and resulting index size.
- **Lookup measurement**: Samples `--lookups` digests (default 100) from the dataset and times memory-mapped binary searches, reporting matches and average lookup time / throughput.
- **Legacy baseline**: Unless `--skip-legacy` is set, also times the v1-style in-memory packing/sort for comparison. This baseline is for comparison only and is not used by normal indexing.
- **Memory reporting**: The memory figure is described as **OS-reported peak resident memory for the process** since startup; it includes the interpreter and memory-mapped pages. It is a process-level measurement, not an isolated index allocation. Unavailable values are reported as unknown.
- **Caveat**: Timings vary by CPU, disk, filesystem cache, Python build, and dataset shape.

Run from CLI or **Main Menu → 6 Performance Benchmark**.

---

## Diagnostics

`diagnostics.py` produces an offline report (available from **Main Menu → 7 System Diagnostics**) covering:

- Application name/version, Python version and minimum requirement check.
- System CPU count/model and total/available memory where the OS exposes it.
- Effective data directory and its source, registered/enabled wordlists, ready/invalid/missing indexes, missing wordlist files, and aggregate sizes.
- Runtime dependencies: stdlib-only TUI status, optional package availability (for example `py7zr`), and found extractor executables.
- Hash backend availability for all nine algorithms (built-in NTLM always available).
- Saved settings summary and any load warnings.
- Known limitations.

Diagnostics performs no network requests and sends nothing anywhere.

---

## Settings and Precedence

Settings are stored as JSON at `<effective_data_dir>/settings.json` and are edited from **Main Menu → 8 Settings**.

| Field | Default | Notes |
|---|---|---|
| `default_algorithm` | `sha256` | Any registered algorithm name/alias. |
| `default_wordlists` | `[]` | List of registered wordlist names preselected in TUI workflows. |
| `default_lookup_mode` | `first` | `first` or `all`. |
| `workers` | `0` | `0` = automatic; range 0–1024. |
| `memory_limit_mb` | `512` | Range 32–65536. |
| `output_format` | `text` | `text`, `json`, or `csv` (TUI batch default; `text` maps to TXT export). |
| `color` | `auto` | `auto`, `always`, or `never`. |
| `data_dir` | `null` | Optional saved default data directory override. |

### Data Directory Precedence

Highest to lowest:

1. `--data-dir PATH` on the command line
2. `$HCRACKER_DATA_DIR` environment variable
3. `data_dir` saved in `<default data dir>/settings.json`
4. `./data` next to the application

Other saved settings are only TUI defaults and never override explicit CLI flags.

### Safe Persistence

- Saving is atomic (write temporary file, then replace).
- Invalid edits are rejected and never written.
- Existing settings are not silently overwritten: a malformed or non-object settings file is backed up as `settings.json.invalid-<timestamp>.bak` before a replacement is saved.
- Loading a partially invalid file validates field by field, falls back per field, and reports warnings without modifying the file.
- Changing `data_dir` in Settings saves the new override and writes a bootstrap value into the default data directory's settings so the new location applies on the next launch; the current session keeps its current data directory.

---

## Data Directory Layout

By default data lives under `./data` (or the effective override):

```text
data/
├── registry.json          # Registered wordlists and metadata
├── settings.json          # Saved TUI defaults (created on first save)
├── archives/              # Downloaded archives
├── wordlists/             # Managed/extracted wordlist files
├── indexes/               # HCIDX002 .idx files per wordlist/algorithm
├── tmp/                   # Build work dirs and temporary batch spools
└── exports/               # Default TUI batch export destination
```

Legacy root-level `wordlists/` and `passwords.txt` remain supported through legacy sync/interactive workflows; generated data, archives, indexes, and caches are ignored by git.

---

## Project Layout

```text
main.py                 # CLI/TUI entry point and command handlers
tui.py                  # TUI dashboard loop and main menu
tui_common.py           # TUI selection, index preparation, persistence helpers
tui_types.py            # TUI session state
tui_workflows.py        # Hash lookup, batch processing, algorithm manager
tui_manage.py           # Wordlist manager and index manager
tui_tools.py            # Benchmark, diagnostics, settings, help tools
ui.py                   # Stdlib ANSI/ASCII console primitives
hash_algorithms.py      # Algorithm registry, MD4/NTLM, digest helpers
hash_identify.py        # Length/hex-based identification (separate from verify)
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
version.py              # Application version
tests/                  # unittest suite
requirements.txt        # Empty of mandatory dependencies
```

---

## Security and Offline Privacy

- All hashing, indexing, lookup, identification, batch processing, benchmarks, and diagnostics run locally.
- No telemetry, analytics, or remote lookup services are used.
- Network access occurs only when you explicitly invoke a URL download/preset/Weakpass install, and in the TUI only after explicit confirmation. Nothing is uploaded.
- Large datasets are never downloaded automatically.
- Hash identification only narrows candidates by length and never replaces actual verification against indexed wordlists.
- Wordlist/source files and indexes remain in your chosen data directory; review exports before sharing because they may contain recovered plaintext passwords.

---

## Running Tests

The test suite uses only `unittest`:

```bash
python -m unittest discover -s tests
```

If `python` is not available, use `python3`, `py -3`, or your Python 3.10+ interpreter directly. Tests create and clean up temporary directories; they do not require network access or large downloads. Coverage includes:

- Algorithm registry, MD4/NTLM vectors, strict UTF-8 rejection, and identification ambiguity.
- HCIDX002 build/lookup for all nine algorithms, index header/footer compatibility, and old-format behavior.
- Streaming batch validation, grouping, first/all lookup, error/skip handling, exports, and cleanup.
- TUI console behavior, menu routing, all workflow modules, settings/diagnostics/benchmark tools, and CLI entry points.
- Settings precedence, atomic saves, corrupt-file backup, field validation, diagnostics shape, and benchmark outputs.

---

## Troubleshooting and Known Limitations

- **Hash identification cannot distinguish same-length algorithms**: 32 hex characters may be MD5 or NTLM; 64 may be SHA-256 or SHA3-256; 128 may be SHA-512 or SHA3-512. Select the algorithm explicitly with `-a` or the TUI prompt.
- **NTLM wordlists must be valid UTF-8**: Non-UTF-8 lines are reported as malformed and skipped for NTLM. Standard algorithms hash raw bytes and do not treat invalid UTF-8 as malformed.
- **Lookup only finds passwords present in indexed wordlists**: A “not found” result does not prove the password is absent from the world, only from the searched indexes.
- **No normalization or trimming**: Case, spaces, tabs, and punctuation are significant for all algorithms. Ensure wordlist lines match the hashing convention expected by the target system.
- **First-time index builds can be large**: Index records are digest + offset + length per unique entry, plus merge-sort temporary space bounded by `--memory-limit`. Plan disk and time for large datasets such as RockYou and Weakpass Breach.
- **Weakpass `.7z` requires an extractor**: If no supported extractor is found, install 7-Zip or use a platform `tar` with libarchive support, or optionally install `py7zr`. H-CRACKER does not install system software automatically.
- **Benchmark/diagnostic numbers are local measurements**: Hardware, OS, cache state, and dataset shape affect results; unavailable OS values are shown as unknown.
- **Corrupt or stale indexes**: Use `wordlist-info --verify-index`, `check-wordlists --verify-index`, or **Index Manager → Verify index integrity**; rebuild after source wordlist changes.
- **Windows PowerShell quirks**: `python`/`py` aliases may be unavailable in minimal installs; call the interpreter executable directly. Test runners may surface exit-code wrappers even when `unittest` prints `OK`; rely on the `Ran ... tests ... OK` result.

---

## Legal & Ethical Notice

H-CRACKER is intended for authorized security auditing, defensive validation, and recovery of hashes and systems you own or have explicit permission to test. Do not use it against systems or data without authorization. You are responsible for complying with applicable laws, regulations, and organizational policies.

Licensed under GPL-3.0; see [LICENSE](LICENSE).
