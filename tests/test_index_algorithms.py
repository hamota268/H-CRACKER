"""Tests for indexing and looking up every algorithm through HCIDX002."""

from __future__ import annotations

import hashlib
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hash_algorithms import (  # noqa: E402
    ALGORITHMS,
    ALGO_IDS,
    DIGEST_SIZES,
    RECORD_SIZES,
    hash_hex,
)
from hash_index import (  # noqa: E402
    FLAG_COMPLETE,
    HEADER_STRUCT,
    INDEX_MAGIC,
    INDEX_VERSION,
    build_index_with_stats,
    find_password,
    inspect_index,
)
from wordlist_manager import WordlistManager  # noqa: E402


class AllAlgorithmIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hcracker_algidx_"))
        self.wordlist = self.tmp / "passwords.txt"
        self.passwords = [
            "password",
            "  spaced password  ",
            "MiXeD-Case!",
            "pässwörd",
            "p@ss wörd with space",
            "shared_pw",
            "shared_pw",  # duplicate should deduplicate
        ]
        self.wordlist.write_text("\n".join(self.passwords) + "\n", encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _read_header(self, index_path: Path) -> dict:
        raw = index_path.read_bytes()[: HEADER_STRUCT.size]
        unpacked = HEADER_STRUCT.unpack(raw)
        return {
            "magic": unpacked[0],
            "version": unpacked[1],
            "algo_id": unpacked[2],
            "flags": unpacked[3],
            "record_size": unpacked[4],
            "record_count": unpacked[5],
            "source_size": unpacked[6],
            "source_mtime_ns": unpacked[7],
            "total_entries": unpacked[8],
        }

    def test_build_and_lookup_all_algorithms_with_hcidx002_layout(self) -> None:
        unique_password_count = len(set(self.passwords))
        for algorithm in ALGORITHMS:
            name = algorithm.name
            with self.subTest(algorithm=name):
                index_path = self.tmp / f"all.{name}.idx"
                seen_progress: list[tuple[str, int, int | None]] = []
                stats = build_index_with_stats(
                    self.wordlist,
                    index_path,
                    name,
                    workers=1,
                    progress_callback=lambda phase, done, total: seen_progress.append(
                        (phase, done, total)
                    ),
                )
                self.assertEqual(stats.total_entries, len(self.passwords))
                self.assertEqual(stats.unique_entries, unique_password_count)
                self.assertEqual(stats.malformed_lines, 0)
                self.assertEqual(stats.empty_lines, 0)
                self.assertTrue(any(phase == "hashing" for phase, _, _ in seen_progress))

                header = self._read_header(index_path)
                self.assertEqual(header["magic"], INDEX_MAGIC)
                self.assertEqual(header["version"], INDEX_VERSION)
                self.assertEqual(header["algo_id"], ALGO_IDS[name])
                self.assertEqual(header["record_size"], RECORD_SIZES[name])
                self.assertEqual(header["record_count"], unique_password_count)
                self.assertEqual(header["total_entries"], len(self.passwords))
                self.assertEqual(header["flags"] & FLAG_COMPLETE, FLAG_COMPLETE)
                self.assertEqual(
                    stats.index_size,
                    64 + header["record_count"] * header["record_size"] + 32,
                )

                status = inspect_index(
                    index_path,
                    name,
                    self.wordlist,
                    verify_checksum=True,
                    verify_order=True,
                )
                self.assertEqual(status.status, "ready", status.reason)
                self.assertEqual(status.record_count, unique_password_count)

                for password in set(self.passwords):
                    digest = bytes.fromhex(hash_hex(name, password.encode("utf-8")))
                    self.assertEqual(
                        find_password(index_path, self.wordlist, digest, name),
                        password,
                    )
                # Wrong digest length is rejected for the algorithm.
                with self.assertRaises(ValueError):
                    find_password(index_path, self.wordlist, b"\x00" * 16, "sha512")
                # A digest from another algorithm is not falsely matched.
                other = "md5" if name != "md5" else "sha1"
                other_digest = bytes.fromhex(hash_hex(other, b"password"))
                if len(other_digest) == DIGEST_SIZES[name]:
                    self.assertIsNone(
                        find_password(index_path, self.wordlist, other_digest, name)
                    )

    def test_ntlm_skips_invalid_utf8_and_reports_malformed(self) -> None:
        mixed = self.tmp / "mixed_utf8.txt"
        mixed.write_bytes(
            b"valid_password\n"
            b"\xff\xfe invalid utf8\n"
            b"p\xc3\xa4ssw\xc3\xb6rd\n"
            b"\x80another_bad\n"
            b"last_valid\n"
        )
        index_path = self.tmp / "mixed.ntlm.idx"
        stats = build_index_with_stats(mixed, index_path, "ntlm", workers=1)
        self.assertEqual(stats.total_entries, 3)
        self.assertEqual(stats.unique_entries, 3)
        self.assertEqual(stats.malformed_lines, 2)
        self.assertEqual(len(stats.malformed_samples), 2)
        self.assertTrue(
            all("UTF-8" in sample.reason or "utf-8" in sample.reason.lower() for sample in stats.malformed_samples)
        )
        self.assertEqual(
            inspect_index(index_path, "ntlm", mixed, verify_checksum=True).status,
            "ready",
        )
        for password in ("valid_password", "pässwörd", "last_valid"):
            digest = bytes.fromhex(hash_hex("ntlm", password.encode("utf-8")))
            self.assertEqual(
                find_password(index_path, mixed, digest, "ntlm"), password
            )

        # Standard algorithms hash raw bytes exactly, so invalid UTF-8 is not
        # considered malformed for them and the raw line remains searchable.
        md5_index = self.tmp / "mixed.md5.idx"
        md5_stats = build_index_with_stats(mixed, md5_index, "md5", workers=1)
        self.assertEqual(md5_stats.malformed_lines, 0)
        self.assertEqual(md5_stats.total_entries, 5)
        bad_line = b"\xff\xfe invalid utf8"
        self.assertEqual(
            find_password(
                md5_index,
                mixed,
                hashlib.md5(bad_line).digest(),
                "md5",
            ),
            bad_line.decode("utf-8", errors="replace"),
        )

    def test_manager_builds_new_algorithm_indexes_and_searches(self) -> None:
        data_dir = self.tmp / "data"
        manager = WordlistManager(data_dir=data_dir)
        wl = self.tmp / "small.txt"
        wl.write_text("alpha\npässwörd\nbeta\n", encoding="utf-8")
        algorithm_names = [algorithm.name for algorithm in ALGORITHMS]
        progress: list[tuple[str, str, int, int | None]] = []

        def callback(phase: str, done: int, total: int | None) -> None:
            progress.append(("build", phase, done, total))

        record = manager.add_local_wordlist(
            wl,
            name="small",
            algorithms=("sha512", "ntlm", "sha3-256", "sha3-512", "sha224", "sha384"),
            quiet=True,
            progress_callback=callback,
        )
        self.assertEqual(
            set(record.indexes),
            {"sha512", "ntlm", "sha3-256", "sha3-512", "sha224", "sha384"},
        )
        self.assertTrue(any(phase == "hashing" for _, phase, _, _ in progress))
        # Build remaining legacy algorithms too.
        for algorithm in ("md5", "sha1", "sha256"):
            manager.build_wordlist_index("small", algorithm, quiet=True)
        self.assertEqual(set(record.indexes), set(algorithm_names))
        for name in algorithm_names:
            status = inspect_index(
                Path(record.indexes[name].path), name, wl, verify_checksum=True
            )
            self.assertEqual(status.status, "ready", f"{name}: {status.reason}")

        for name in ("sha224", "sha384", "sha512", "ntlm", "sha3-256", "sha3-512"):
            with self.subTest(algorithm=name):
                digest = bytes.fromhex(hash_hex(name, "pässwörd".encode("utf-8")))
                summary = manager.search_hash(digest, name, quiet=True)
                self.assertEqual(len(summary.matches), 1)
                self.assertEqual(summary.matches[0].password, "pässwörd")
                self.assertEqual(summary.matches[0].algorithm, name)


if __name__ == "__main__":
    unittest.main()
