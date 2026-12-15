# Changelog

All notable changes to H-CRACKER are documented in this file.

## [2.0.0] - 2026-12-15

### Added

- **Interactive terminal interface:** A standard-library ANSI/Unicode dashboard launched by default (`python main.py` or `python main.py tui`), with working modules for hash lookup, batch processing, algorithm management, wordlist management, index management, benchmarking, offline diagnostics, settings, and help.
- **Expanded hash engine:** Support for MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, NTLM, SHA3-256, and SHA3-512 through a centralized algorithm registry, with aliases and validation.
- **NTLM support:** Built-in pure-Python MD4 (`MD4(UTF-16LE(password))`) with strict UTF-8 wordlist decoding; invalid UTF-8 lines are reported as malformed and skipped.
- **Hash identification:** Length/hex-based candidate identification that reports ambiguous algorithms (32, 64, and 128 hex characters) instead of claiming certainty, kept separate from lookup verification.
- **Streaming batch processing:** Line-by-line hash file validation, grouping into per-algorithm temporary spool files, ambiguity prompts, first/all-wordlist lookup, progress reporting, and JSON/CSV/TXT exports that preserve invalid input lines. Available from the interactive dashboard.
- **Wordlist, algorithm, and index managers:** TUI workflows for browsing algorithms, computing local test digests, inspecting and managing wordlists, and building, rebuilding, verifying, and inspecting indexes.
- **Controlled benchmarking:** Synthetic-dataset and local-wordlist benchmark harness with bounded-memory build measurements, mmap lookup timing/throughput, an optional legacy in-memory baseline, and OS-reported peak process memory.
- **Offline diagnostics:** Local report covering Python/runtime compatibility, system resources, data directory source/existence/writability, disk space, wordlist availability, index health, optional extractors/packages, hash backends, settings warnings, and consolidated detected issues.
- **Persistent settings:** Validated TUI defaults (`default_algorithm`, `default_wordlists`, `default_lookup_mode`, `workers`, `memory_limit_mb`, `output_format`, `color`, `data_dir`) with atomic saves, corrupt-file backup, and explicit data-directory precedence.
- **Version command:** `--version` reports `H-CRACKER 2.0.0` from the centralized `version.py` source.
- **Tests:** Automated coverage for algorithms/NTLM/identification, all-algorithm indexing, batch processing and exports, TUI behavior and workflows, settings, diagnostics, benchmarking, and CLI compatibility.

### Improved

- **Index engine:** Generalized by algorithm while retaining bounded-memory external merge sort, worker byte-range hashing, deduplication, resumable checkpoints, atomic replacement, CRC-32 headers, SHA-256 footers, and memory-mapped binary search.
- **CLI:** Existing commands remain available, algorithm selection accepts all registered names/aliases and `all`, and the legacy one-hash prompt is available through `python main.py interactive`.
- **Wordlist manager:** Registry operations now propagate progress callbacks for index builds and support reloading registry state.
- **Error handling:** Invalid hashes, unknown wordlists, missing files, malformed lines, and download/extraction failures return clear errors or are reported in workflow output without crashing.

### Fixed

- Invalid UTF-8 wordlist lines are no longer decoded with silent replacement characters during NTLM indexing; they are counted and reported as malformed and skipped.
- Settings files that are unreadable or contain non-object JSON are backed up before replacement instead of being silently overwritten.
- Download user-agent version now derives from the centralized application version instead of a separate hardcoded version string.

### Compatibility

- **HCIDX002 format unchanged:** Existing MD5 (ID 1), SHA-1 (ID 2), and SHA-256 (ID 3) indexes remain readable with unchanged record layouts. New algorithms use algorithm IDs 4–9 and record sizes that fit the existing one-byte header fields.
- **CLI defaults preserved:** Existing command names and options remain valid. Default index algorithms without `-a` remain `md5, sha1, sha256` (and `sha256, sha1, md5` for `install-weakpass`).
- **Launch behavior:** Running with no arguments now launches the interactive dashboard; the legacy one-hash interactive workflow is available through the `interactive` subcommand.
- **Requirements:** Python 3.10 or newer; no mandatory third-party packages. Optional `.7z` extraction uses a detected `7z`/`7za`/`7zz`, `bsdtar`/`tar` with libarchive, or optional `py7zr`.

### Documentation

- Overhauled `README.md` for users, covering the interactive interface, expanded algorithms and encoding rules, hash identification limitations, batch processing, Weakpass integration and safety, HCIDX002 indexing, benchmarking, diagnostics, settings, CLI command reference, troubleshooting, testing, and security/legal notices.
- Added this `CHANGELOG.md` for release history.

[2.0.0]: https://github.com/hamota268/H-CRACKER/releases/tag/v2.0.0
