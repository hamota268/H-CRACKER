"""Tests for streaming batch validation, lookup, all-match mode, and exports."""

from __future__ import annotations

import csv
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from batch import (  # noqa: E402
    cleanup_batch_run,
    export_batch_run,
    iter_invalid,
    iter_results,
    run_batch,
    scan_batch_file,
)
from hash_algorithms import hash_hex  # noqa: E402
from hash_index import inspect_index  # noqa: E402
from wordlist_manager import WordlistManager  # noqa: E402


class BatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hcracker_batch_test_"))
        self.data_dir = self.tmp / "data"
        self.manager = WordlistManager(data_dir=self.data_dir)
        self.wl1 = self.tmp / "wl1.txt"
        self.wl2 = self.tmp / "wl2.txt"
        self.wl1.write_text("shared_pw\nother\npässwörd\n", encoding="utf-8")
        self.wl2.write_text("shared_pw\nsecond\n", encoding="utf-8")
        self.manager.add_local_wordlist(
            self.wl1,
            name="wl1",
            algorithms=("sha256", "md5", "ntlm"),
            quiet=True,
        )
        self.manager.add_local_wordlist(
            self.wl2,
            name="wl2",
            algorithms=("sha256", "md5", "ntlm"),
            quiet=True,
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _digest(self, algorithm: str, text: str) -> str:
        return hash_hex(algorithm, text.encode("utf-8"))

    def test_scan_validates_and_groups_by_length(self) -> None:
        batch_file = self.tmp / "hashes.txt"
        batch_file.write_text(
            "\n".join(
                [
                    "",
                    self._digest("sha256", "shared_pw"),
                    "not-a-valid-hash",
                    self._digest("sha256", "missing"),
                    self._digest("md5", "shared_pw"),
                    "   ",
                    "00" * 16,
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        scan = scan_batch_file(batch_file)
        self.assertEqual(scan.total_lines, 7)
        self.assertEqual(scan.blank_lines, 2)
        self.assertEqual(scan.invalid_lines, 1)
        self.assertEqual(scan.valid_lines, 4)
        self.assertEqual(scan.by_length, {32: 2, 64: 2})
        self.assertEqual(scan.ambiguous_lengths, (32, 64))
        self.assertEqual(len(scan.invalid_samples), 1)
        self.assertEqual(scan.invalid_samples[0]["line"], 3)
        self.assertIn("not-a-valid-hash", str(scan.invalid_samples[0]["input"]))
        self.assertIn("hexadecimal", str(scan.invalid_samples[0]["reason"]))
        details = {detail["hex_length"]: detail for detail in scan.ambiguous_length_details}
        self.assertEqual(details[32]["candidates"], ("md5", "ntlm"))
        self.assertEqual(details[64]["candidates"], ("sha256", "sha3-256"))
        self.assertEqual(details[64]["preferred"], "sha256")
        payload = scan.to_dict()
        self.assertEqual(payload["by_length"], {"32": 2, "64": 2})
        self.assertEqual(payload["ambiguous_lengths"], [32, 64])

        # Forced algorithms validate length and unsupported lengths stay invalid.
        forced = scan_batch_file(batch_file, forced_algorithm="sha512")
        self.assertEqual(forced.valid_lines, 0)
        self.assertEqual(forced.invalid_lines, 5)
        self.assertTrue(
            all("requires 128 hex characters" in str(s["reason"]) for s in forced.invalid_samples[:1])
        )

        with self.assertRaises(FileNotFoundError):
            scan_batch_file(self.tmp / "missing.txt")
        empty = self.tmp / "empty.txt"
        empty.write_bytes(b"")
        with self.assertRaises(ValueError):
            scan_batch_file(empty)

    def test_auto_grouped_processing_and_all_exports_preserve_invalid(self) -> None:
        batch_file = self.tmp / "mixed_hashes.txt"
        lines = [
            "",
            self._digest("sha256", "shared_pw"),
            "not-a-valid-hash",
            self._digest("sha256", "missing"),
            self._digest("md5", "shared_pw"),
            "   ",
            "00" * 16,
        ]
        batch_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        scan = scan_batch_file(batch_file)
        progress: list[tuple[str, str | None, int, int | None]] = []
        run = run_batch(
            self.manager,
            scan,
            algorithm_map={32: "md5", 64: "sha256"},
            wordlist_names=["wl1", "wl2"],
            first_match=True,
            progress_callback=lambda phase, algo, done, total: progress.append(
                (phase, algo, done, total)
            ),
        )
        try:
            self.assertEqual(run.found, 2)
            self.assertEqual(run.not_found, 2)
            self.assertEqual(run.errors, 0)
            self.assertEqual(run.skipped, 0)
            self.assertEqual(run.invalid_lines, 1)
            self.assertEqual(run.valid_lines, 4)
            self.assertEqual(run.total_lines, 7)
            self.assertEqual(run.blank_lines, 2)
            self.assertEqual(run.processed, 4)
            self.assertGreaterEqual(run.elapsed_seconds, 0.0)
            self.assertGreaterEqual(run.hashes_per_second, 0.0)
            self.assertEqual(run.by_algorithm["sha256"]["hashes"], 2)
            self.assertEqual(run.by_algorithm["sha256"]["found"], 1)
            self.assertEqual(run.by_algorithm["md5"]["hashes"], 2)
            self.assertEqual(run.by_algorithm["md5"]["found"], 1)
            self.assertEqual({phase for phase, _, _, _ in progress}, {"grouping", "lookup"})
            self.assertTrue(any(phase == "lookup" and algo == "sha256" for phase, algo, _, _ in progress))

            rows = list(iter_results(run))
            self.assertEqual(len(rows), 4)
            # Results are spooled in algorithm-group order, with original line numbers preserved.
            self.assertEqual([row["algorithm"] for row in rows], ["md5", "md5", "sha256", "sha256"])
            self.assertEqual(sorted(row["line"] for row in rows), [2, 4, 5, 7])
            by_line = {row["line"]: row for row in rows}
            self.assertEqual(by_line[2]["status"], "found")
            self.assertEqual(by_line[2]["password"], "shared_pw")
            self.assertEqual(by_line[2]["wordlist"], "wl1")
            self.assertEqual(by_line[2]["algorithm"], "sha256")
            self.assertEqual(by_line[4]["status"], "not_found")
            self.assertEqual(by_line[5]["status"], "found")
            self.assertEqual(by_line[5]["algorithm"], "md5")
            self.assertEqual(by_line[7]["status"], "not_found")

            invalid_rows = list(iter_invalid(run))
            self.assertEqual(len(invalid_rows), 1)
            self.assertEqual(invalid_rows[0]["line"], 3)
            self.assertIn("not-a-valid-hash", invalid_rows[0]["input"])

            json_path = self.tmp / "out" / "export.json"
            export_batch_run(run, json_path, "json")
            self.assertTrue(json_path.is_file())
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["format"], "hcracker-batch-1")
            self.assertEqual(payload["tool"]["name"], "H-CRACKER")
            self.assertEqual(payload["summary"]["found"], 2)
            self.assertEqual(payload["summary"]["invalid_lines"], 1)
            self.assertEqual(len(payload["results"]), 4)
            self.assertEqual(len(payload["invalid"]), 1)
            self.assertEqual(payload["invalid"][0]["line"], 3)

            csv_path = self.tmp / "out" / "export.csv"
            export_batch_run(run, csv_path, "csv")
            with csv_path.open("r", encoding="utf-8", newline="") as handle:
                csv_rows = list(csv.DictReader(handle))
            self.assertEqual(len(csv_rows), 5)
            statuses = {row["status"] for row in csv_rows}
            self.assertEqual(statuses, {"found", "not_found", "invalid"})
            invalid_csv = [row for row in csv_rows if row["status"] == "invalid"][0]
            self.assertEqual(invalid_csv["line"], "3")
            self.assertIn("not-a-valid-hash", invalid_csv["input_hash"])
            self.assertTrue(invalid_csv["error"])

            txt_path = self.tmp / "out" / "export.txt"
            export_batch_run(run, txt_path, "txt")
            text = txt_path.read_text(encoding="utf-8")
            self.assertIn("H-CRACKER batch processing report", text)
            self.assertIn("[FOUND]", text)
            self.assertIn("[NOT FOUND]", text)
            self.assertIn("[INVALID] line=3", text)
            self.assertIn("found=2 not_found=2", text)

            with self.assertRaises(ValueError):
                export_batch_run(run, self.tmp / "out" / "bad.xml", "xml")
            existing_dir = self.tmp / "out" / "existing_dir"
            existing_dir.mkdir(parents=True)
            with self.assertRaises(ValueError):
                export_batch_run(run, existing_dir, "json")
        finally:
            work_dir = run.work_dir
            cleanup_batch_run(run)
        self.assertFalse(work_dir.exists())

    def test_forced_ntlm_uses_strict_utf8_password_text(self) -> None:
        batch_file = self.tmp / "ntlm.txt"
        batch_file.write_text(
            hash_hex("ntlm", "pässwörd".encode("utf-8")) + "\n", encoding="utf-8"
        )
        scan = scan_batch_file(batch_file, forced_algorithm="ntlm")
        self.assertEqual(scan.valid_lines, 1)
        self.assertEqual(scan.forced_algorithm, "ntlm")
        run = run_batch(
            self.manager,
            scan,
            wordlist_names=["wl1"],
            first_match=True,
        )
        try:
            self.assertEqual(run.found, 1)
            rows = list(iter_results(run))
            self.assertEqual(rows[0]["algorithm"], "ntlm")
            self.assertEqual(rows[0]["password"], "pässwörd")
            self.assertEqual(run.warnings, ())
        finally:
            cleanup_batch_run(run)

    def test_all_wordlist_matches_are_reported(self) -> None:
        batch_file = self.tmp / "shared.txt"
        batch_file.write_text(
            self._digest("sha256", "shared_pw") + "\n", encoding="utf-8"
        )
        scan = scan_batch_file(batch_file)
        all_run = run_batch(
            self.manager,
            scan,
            algorithm_map={64: "sha256"},
            wordlist_names=["wl1", "wl2"],
            first_match=False,
        )
        try:
            rows = list(iter_results(all_run))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["status"], "found")
            self.assertEqual(len(rows[0]["matches"]), 2)
            self.assertEqual(
                {match["wordlist"] for match in rows[0]["matches"]},
                {"wl1", "wl2"},
            )
            self.assertEqual(rows[0]["wordlist"], "wl1")
            txt_path = self.tmp / "all_matches.txt"
            export_batch_run(all_run, txt_path, "txt")
            self.assertIn("also found in wordlist=wl2", txt_path.read_text(encoding="utf-8"))
        finally:
            cleanup_batch_run(all_run)

        first_run = run_batch(
            self.manager,
            scan,
            algorithm_map={64: "sha256"},
            wordlist_names=["wl1", "wl2"],
            first_match=True,
        )
        try:
            rows = list(iter_results(first_run))
            self.assertEqual(len(rows[0]["matches"]), 1)
            self.assertEqual(rows[0]["matches"][0]["wordlist"], "wl1")
        finally:
            cleanup_batch_run(first_run)

    def test_missing_indexes_can_be_skipped_or_built_during_batch(self) -> None:
        data_dir = self.tmp / "fresh_data"
        manager = WordlistManager(data_dir=data_dir)
        wl = self.tmp / "fresh.txt"
        wl.write_text("hello\nworld\n", encoding="utf-8")
        manager.add_local_wordlist(wl, name="fresh", quiet=True)
        batch_file = self.tmp / "hello.txt"
        batch_file.write_text(
            self._digest("sha256", "hello") + "\n", encoding="utf-8"
        )
        scan = scan_batch_file(batch_file)

        skipped_run = run_batch(
            manager,
            scan,
            algorithm_map={64: "sha256"},
            wordlist_names=["fresh"],
            build_missing=False,
        )
        try:
            self.assertEqual(skipped_run.skipped, 1)
            self.assertEqual(skipped_run.found, 0)
            rows = list(iter_results(skipped_run))
            self.assertEqual(rows[0]["status"], "skipped")
            self.assertIn("no usable index", rows[0]["error"])
            self.assertTrue(any("no-build" in warning or "skipped" in warning for warning in skipped_run.warnings))
        finally:
            cleanup_batch_run(skipped_run)

        progress: list[tuple[str, str | None, int, int | None]] = []
        built_run = run_batch(
            manager,
            scan,
            algorithm_map={64: "sha256"},
            wordlist_names=["fresh"],
            build_missing=True,
            progress_callback=lambda phase, algo, done, total: progress.append(
                (phase, algo, done, total)
            ),
        )
        try:
            self.assertEqual(built_run.found, 1)
            self.assertEqual(list(iter_results(built_run))[0]["password"], "hello")
            self.assertTrue(
                any(phase.startswith("indexing-sha256") for phase, _, _, _ in progress)
            )
            status = inspect_index(
                manager.index_path_for_wordlist("fresh", "sha256"), "sha256", wl
            )
            self.assertEqual(status.status, "ready")
            self.assertEqual(built_run.index_info["sha256"][0]["status"], "ready")
        finally:
            cleanup_batch_run(built_run)

    def test_missing_wordlist_file_produces_warning_and_skip(self) -> None:
        data_dir = self.tmp / "missing_wl_data"
        manager = WordlistManager(data_dir=data_dir)
        wl = self.tmp / "vanish.txt"
        wl.write_text("hello\n", encoding="utf-8")
        manager.add_local_wordlist(wl, name="vanish", algorithms=("sha256",), quiet=True)
        wl.unlink()
        batch_file = self.tmp / "hello2.txt"
        batch_file.write_text(
            self._digest("sha256", "hello") + "\n", encoding="utf-8"
        )
        scan = scan_batch_file(batch_file)
        run = run_batch(
            manager,
            scan,
            algorithm_map={64: "sha256"},
            wordlist_names=["vanish"],
            build_missing=True,
        )
        try:
            self.assertEqual(run.skipped, 1)
            self.assertTrue(any("missing" in warning for warning in run.warnings))
            self.assertEqual(run.index_info["sha256"][0]["status"], "missing_wordlist")
        finally:
            cleanup_batch_run(run)

    def test_no_selected_wordlists_raises(self) -> None:
        empty_manager = WordlistManager(data_dir=self.tmp / "empty_data")
        batch_file = self.tmp / "one.txt"
        batch_file.write_text("00" * 32 + "\n", encoding="utf-8")
        scan = scan_batch_file(batch_file)
        with self.assertRaisesRegex(ValueError, "No wordlists selected"):
            run_batch(empty_manager, scan)


if __name__ == "__main__":
    unittest.main()
