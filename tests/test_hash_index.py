"""Tests for streaming indexing, external merge sort, corruption detection, and mmap lookup."""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import hash_index
from hash_index import (
    HEADER_SIZE,
    IndexCorruptionError,
    build_index,
    build_index_with_stats,
    ensure_index,
    find_password,
    index_path_for,
    inspect_index,
)


class HashIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hcracker_idx_test_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_exact_password_preservation_and_line_endings(self) -> None:
        wl = self.tmp / "mixed.txt"
        # Mix LF, CRLF, CR, leading/trailing spaces, tabs, mixed case, empty lines, and malformed NUL line
        raw = (
            b"  lead_and_trail  \n"
            b"\ttabbed\t\r\n"
            b"CaseSensitive123\r"
            b"after_cr\r\n"
            b"\n"
            b"\r\n"
            b"bad\x00nul\n"
            b"no_trailing_newline"
        )
        wl.write_bytes(raw)

        expected = [
            b"  lead_and_trail  ",
            b"\ttabbed\t",
            b"CaseSensitive123",
            b"after_cr",
            b"no_trailing_newline",
        ]

        for algo in ("md5", "sha1", "sha256"):
            idx = self.tmp / f"mixed.{algo}.idx"
            stats = build_index_with_stats(wl, idx, algo)
            self.assertEqual(stats.total_entries, len(expected))
            self.assertEqual(stats.unique_entries, len(expected))
            self.assertEqual(stats.empty_lines, 2)
            self.assertEqual(stats.malformed_lines, 1)
            self.assertEqual(stats.malformed_samples[0].reason, "contains NUL byte")

            for pw_bytes in expected:
                digest = hashlib.new(algo, pw_bytes).digest()
                found = find_password(idx, wl, digest, algo)
                self.assertEqual(found, pw_bytes.decode("utf-8"))

            # Ensure stripped version is NOT falsely matched as "lead_and_trail"
            stripped_digest = hashlib.new(algo, b"lead_and_trail").digest()
            self.assertIsNone(find_password(idx, wl, stripped_digest, algo))

    def test_multi_chunk_external_merge_and_deduplication(self) -> None:
        wl = self.tmp / "dupes.txt"
        passwords = [f"pw_{i % 750:04d}".encode("ascii") for i in range(3000)]
        wl.write_bytes(b"\n".join(passwords) + b"\n")

        idx = self.tmp / "dupes.sha256.idx"
        # Force multiple sorted runs + real multi-worker ProcessPoolExecutor execution
        with mock.patch.object(hash_index, "PARALLEL_THRESHOLD_BYTES", 1024):
            stats = build_index_with_stats(
                wl, idx, "sha256", workers=2, max_chunk_records=250
            )

        self.assertGreater(stats.chunks_created, 4)
        self.assertEqual(stats.total_entries, 3000)
        self.assertEqual(stats.unique_entries, 750)

        status = inspect_index(idx, "sha256", wl, verify_checksum=True, verify_order=True)
        self.assertEqual(status.status, "ready")
        self.assertEqual(status.record_count, 750)

        for sample_i in (0, 123, 749):
            pw = f"pw_{sample_i:04d}".encode("ascii")
            self.assertEqual(
                find_password(idx, wl, hashlib.sha256(pw).digest(), "sha256"),
                pw.decode("ascii"),
            )
        self.assertIsNone(find_password(idx, wl, hashlib.sha256(b"not_present").digest(), "sha256"))

    def test_corruption_detection_and_rebuild(self) -> None:
        wl = self.tmp / "words.txt"
        wl.write_text("alpha\nbeta\ngamma\ndelta\n", encoding="utf-8")
        idx = index_path_for(wl, "md5")
        build_index(wl, idx, "md5")

        self.assertEqual(
            inspect_index(idx, "md5", wl, verify_checksum=True, verify_order=True).status,
            "ready",
        )

        # 1) Flip a byte in the body -> fast check sees size ok, deep check catches SHA-256 mismatch
        original = bytearray(idx.read_bytes())
        corrupted = bytearray(original)
        corrupted[HEADER_SIZE + 2] ^= 0xFF
        idx.write_bytes(bytes(corrupted))
        self.assertEqual(inspect_index(idx, "md5", wl, verify_checksum=True).status, "corrupted")

        # 2) Corrupt header CRC -> fast check catches immediately
        hdr_corrupt = bytearray(original)
        hdr_corrupt[10] ^= 0xFF
        idx.write_bytes(bytes(hdr_corrupt))
        self.assertEqual(inspect_index(idx, "md5", wl).status, "corrupted")
        with self.assertRaises(IndexCorruptionError):
            find_password(idx, wl, hashlib.md5(b"alpha").digest(), "md5")

        # 3) Truncate index -> fast check catches size mismatch, ensure_index rebuilds cleanly
        idx.write_bytes(bytes(original[:-10]))
        self.assertEqual(inspect_index(idx, "md5", wl).status, "corrupted")
        rebuilt = ensure_index(wl, "md5", quiet=True)
        self.assertEqual(find_password(rebuilt, wl, hashlib.md5(b"gamma").digest(), "md5"), "gamma")

    def test_cache_invalidation_on_wordlist_change(self) -> None:
        wl = self.tmp / "list.txt"
        wl.write_text("first\nsecond\n", encoding="utf-8")
        idx = ensure_index(wl, "sha1", quiet=True)
        self.assertEqual(inspect_index(idx, "sha1", wl).status, "ready")

        # Modify wordlist content (changes size and mtime)
        wl.write_text("first\nsecond\nthird_new\n", encoding="utf-8")
        self.assertEqual(inspect_index(idx, "sha1", wl).status, "stale")

        ensure_index(wl, "sha1", quiet=True)
        self.assertEqual(
            find_password(idx, wl, hashlib.sha1(b"third_new").digest(), "sha1"),
            "third_new",
        )

    def test_atomic_replacement_preserves_valid_index_on_interruption(self) -> None:
        wl = self.tmp / "atomic.txt"
        wl.write_text("keepme\n", encoding="utf-8")
        idx = ensure_index(wl, "sha256", quiet=True)
        valid_bytes = idx.read_bytes()

        wl.write_text("keepme\nupdated\n", encoding="utf-8")
        with mock.patch.object(hash_index, "_finalize_merged_index", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                build_index_with_stats(wl, idx, "sha256")

        # Existing valid index must remain intact on disk
        self.assertEqual(idx.read_bytes(), valid_bytes)

    def test_interrupted_indexing_recovery_resumes_from_checkpoint(self) -> None:
        wl = self.tmp / "resume.txt"
        lines = [f"secret_{i:05d}".encode("ascii") for i in range(1000)]
        wl.write_bytes(b"\n".join(lines) + b"\n")
        idx = self.tmp / "resume.md5.idx"
        tmp_dir = self.tmp / "tmp"
        build_dir = tmp_dir / ".resume-md5.md5.build"

        # Simulate a prior run that finished range 0 and left an orphan .part file for range 1
        w_stat = wl.stat()
        midpoint = len(b"\n".join(lines[:500]) + b"\n")
        build_dir.mkdir(parents=True, exist_ok=True)
        res0 = hash_index._process_range_worker(
            str(wl), 0, midpoint, 0, str(build_dir), "md5", 10_000, 65536, True
        )
        (build_dir / "r0001_c00000.run.part").write_bytes(b"junk")
        manifest = {
            "version": 2,
            "algorithm": "md5",
            "source_size": w_stat.st_size,
            "source_mtime_ns": w_stat.st_mtime_ns,
            "deduplicate": True,
            "max_password_bytes": 65536,
            "ranges": [[0, midpoint], [midpoint, w_stat.st_size]],
            "completed": {"0": res0},
        }
        (build_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

        dispatched_ranges: list[int] = []
        orig_worker = hash_index._process_range_worker

        def _tracking_worker(*args, **kwargs):
            dispatched_ranges.append(args[3])
            return orig_worker(*args, **kwargs)

        with mock.patch.object(hash_index, "_process_range_worker", side_effect=_tracking_worker):
            stats = build_index_with_stats(wl, idx, "md5", tmp_dir=tmp_dir, workers=1, fresh=False)

        self.assertTrue(stats.resumed)
        # Range 0 was reused from checkpoint; only range 1 was hashed!
        self.assertEqual(dispatched_ranges, [1])
        self.assertEqual(stats.unique_entries, 1000)
        self.assertFalse(build_dir.exists())
        self.assertEqual(
            find_password(idx, wl, hashlib.md5(b"secret_00777").digest(), "md5"),
            "secret_00777",
        )

    def test_empty_wordlist_handled_cleanly(self) -> None:
        wl = self.tmp / "empty.txt"
        wl.write_bytes(b"\n\r\n")
        idx = ensure_index(wl, "sha256", quiet=True)
        self.assertIsNone(find_password(idx, wl, hashlib.sha256(b"anything").digest(), "sha256"))

    def test_multipass_kway_merge_when_runs_exceed_fanin(self) -> None:
        wl = self.tmp / "many_runs.txt"
        passwords = [f"item_{i:04d}".encode("ascii") for i in range(500)]
        wl.write_bytes(b"\n".join(passwords) + b"\n")
        idx = self.tmp / "many_runs.sha1.idx"

        with mock.patch.object(hash_index, "MERGE_FANIN", 3):
            stats = build_index_with_stats(wl, idx, "sha1", workers=1, max_chunk_records=50)

        self.assertEqual(stats.chunks_created, 10)
        self.assertEqual(stats.unique_entries, 500)
        self.assertEqual(inspect_index(idx, "sha1", wl, verify_checksum=True, verify_order=True).status, "ready")
        for i in (0, 249, 499):
            pw = f"item_{i:04d}".encode("ascii")
            self.assertEqual(find_password(idx, wl, hashlib.sha1(pw).digest(), "sha1"), pw.decode("ascii"))


if __name__ == "__main__":
    unittest.main()
