"""Tests for WordlistManager, multi-wordlist search, Weakpass workflow, and CLI commands."""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main as cli_main
from install import ensure_environment
from password_list import _combine_wordlists, normalize_wordlist_path
from wordlist_manager import WordlistManager


class WordlistManagerAndCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hcracker_mgr_test_"))
        self.data_dir = self.tmp / "data"
        self.manager = WordlistManager(data_dir=self.data_dir)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_existing_helpers_preserved(self) -> None:
        self.assertTrue(ensure_environment(verbose=False))
        self.assertEqual(
            normalize_wordlist_path('& "C:\\tmp\\my list.txt"'),
            Path("C:\\tmp\\my list.txt"),
        )
        a = self.tmp / "a.txt"
        b = self.tmp / "b.txt"
        dest = self.tmp / "combined.txt"
        a.write_text("one\n", encoding="utf-8")
        b.write_text("two\n", encoding="utf-8")
        out = _combine_wordlists([a, b], dest)
        self.assertEqual(out.read_text(encoding="utf-8"), "one\n\ntwo\n\n")

    def test_multi_wordlist_lifecycle_and_selective_rebuilds(self) -> None:
        wl1 = self.tmp / "common.txt"
        wl2 = self.tmp / "custom.txt"
        wl1.write_text("123456\npassword\nshared_pw\n", encoding="utf-8")
        wl2.write_text("hunter2\nshared_pw\n  spacedPW \n", encoding="utf-8")

        self.manager.add_local_wordlist(wl1, name="common", algorithms=("md5", "sha1", "sha256"), quiet=True)
        self.manager.add_local_wordlist(wl2, name="custom", algorithms=("md5", "sha1", "sha256"), quiet=True)

        # Rebuilding only 'common' should NOT rebuild 'custom'
        common_idx_before = self.manager.index_path_for_wordlist("common", "sha256").stat().st_mtime_ns
        custom_idx_before = self.manager.index_path_for_wordlist("custom", "sha256").stat().st_mtime_ns

        # Modify wl1 only
        wl1.write_text("123456\npassword\nshared_pw\nextra\n", encoding="utf-8")
        checks = {c.name: c for c in self.manager.check_wordlists()}
        self.assertEqual(checks["common"].processing_status, "modified")
        self.assertEqual(checks["common"].index_statuses["sha256"].status, "stale")
        self.assertEqual(checks["custom"].processing_status, "ready")
        self.assertEqual(checks["custom"].index_statuses["sha256"].status, "ready")

        # Build missing/stale for 'common' and verify 'custom' index is untouched
        self.manager.build_wordlist_index("common", "sha256", quiet=True)
        self.assertEqual(
            self.manager.index_path_for_wordlist("custom", "sha256").stat().st_mtime_ns,
            custom_idx_before,
        )
        self.assertGreaterEqual(
            self.manager.index_path_for_wordlist("common", "sha256").stat().st_mtime_ns,
            common_idx_before,
        )

        # Multi-wordlist search: first-match stops at first match; all-match finds both
        shared_sha256 = hashlib.sha256(b"shared_pw").digest()
        first = self.manager.search_hash(shared_sha256, "sha256", first_match=True)
        self.assertEqual(len(first.matches), 1)
        self.assertEqual(first.matches[0].password, "shared_pw")
        self.assertEqual(first.matches[0].wordlist_name, "common")

        both = self.manager.search_hash(shared_sha256, "sha256", first_match=False)
        self.assertEqual([m.wordlist_name for m in both.matches], ["common", "custom"])

        # Target single wordlist specifically
        spaced_md5 = hashlib.md5(b"  spacedPW ").digest()
        single = self.manager.search_hash(spaced_md5, "md5", wordlist_names=["custom"])
        self.assertEqual(len(single.matches), 1)
        self.assertEqual(single.matches[0].password, "  spacedPW ")
        self.assertEqual(single.matches[0].wordlist_name, "custom")

        # Disable 'custom' -> default search ignores it
        self.manager.set_enabled("custom", False)
        after_disable = self.manager.search_hash(spaced_md5, "md5")
        self.assertEqual(len(after_disable.matches), 0)

    def test_missing_wordlist_detected_without_crashing(self) -> None:
        wl = self.tmp / "temp_list.txt"
        wl.write_text("alpha\nbeta\n", encoding="utf-8")
        self.manager.add_local_wordlist(wl, name="temp", algorithms=("md5",), quiet=True)

        wl.unlink()
        checks = self.manager.check_wordlists(["temp"])
        self.assertFalse(checks[0].file_exists)
        self.assertEqual(checks[0].processing_status, "missing")

        summary = self.manager.search_hash(hashlib.md5(b"alpha").digest(), "md5")
        self.assertEqual(len(summary.matches), 0)
        self.assertEqual(summary.skipped_wordlists[0][0], "temp")

    def test_weakpass_install_workflow_and_cli_roundtrip(self) -> None:
        # Prepare a local archive representing breach.txt.7z (using zip or 7z if available)
        tar_exe = shutil.which("bsdtar") or shutil.which("tar")
        sample_passwords = b"weakpass1\nWeakPass2!\nbreach_secret\n"
        raw_txt = self.tmp / "breach.txt"
        raw_txt.write_bytes(sample_passwords)

        archive_path = self.tmp / "breach.txt.7z"
        use_7z = False
        if tar_exe:
            ver = subprocess.run(
                [tar_exe, "--version"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )
            if "bsdtar" in (ver.stdout + ver.stderr).lower():
                proc = subprocess.run(
                    [tar_exe, "-a", "-cf", str(archive_path), "-C", str(self.tmp), "breach.txt"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    check=False,
                )
                use_7z = proc.returncode == 0
        if not use_7z:
            archive_path = self.tmp / "breach.txt.zip"
            with zipfile.ZipFile(archive_path, "w") as zf:
                zf.write(raw_txt, arcname="breach.txt")

        # Install via CLI install-weakpass --archive-path
        rc = self._run_cli(
            [
                "--data-dir",
                str(self.data_dir),
                "install-weakpass",
                "--archive-path",
                str(archive_path),
                "-a",
                "md5,sha1,sha256",
                "--json",
            ]
        )
        self.assertEqual(rc, 0)

        # Verify list-wordlists, wordlist-info, check-wordlists, lookup, rebuild-index, remove-wordlist
        out_list = self._capture_cli(["--data-dir", str(self.data_dir), "list-wordlists", "--json"])
        listed = json.loads(out_list)
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["name"], "weakpass-breach")
        self.assertEqual(listed[0]["num_unique_entries"], 3)

        for algo in ("md5", "sha1", "sha256"):
            digest_hex = hashlib.new(algo, b"WeakPass2!").hexdigest()
            out_lookup = self._capture_cli(
                ["--data-dir", str(self.data_dir), "lookup", digest_hex, "--json"]
            )
            payload = json.loads(out_lookup)
            self.assertTrue(payload["found"])
            self.assertEqual(payload["matches"][0]["password"], "WeakPass2!")
            self.assertEqual(payload["matches"][0]["wordlist"], "weakpass-breach")

        out_check = self._capture_cli(
            [
                "--data-dir",
                str(self.data_dir),
                "check-wordlists",
                "--verify-checksum",
                "--verify-index",
                "--json",
            ]
        )
        checked = json.loads(out_check)
        self.assertTrue(checked[0]["checksum_valid"])
        self.assertEqual(checked[0]["indexes"]["sha256"]["status"], "ready")

        self.assertEqual(
            self._run_cli(
                ["--data-dir", str(self.data_dir), "rebuild-index", "weakpass-breach", "-a", "md5", "--json"]
            ),
            0,
        )
        info_out = self._capture_cli(
            ["--data-dir", str(self.data_dir), "wordlist-info", "weakpass-breach", "--json"]
        )
        info_payload = json.loads(info_out)
        self.assertEqual(info_payload["name"], "weakpass-breach")

        self.assertEqual(
            self._run_cli(["--data-dir", str(self.data_dir), "disable-wordlist", "weakpass-breach"]),
            0,
        )
        self.assertFalse(WordlistManager(self.data_dir).get_wordlist("weakpass-breach").enabled)
        self.assertEqual(
            self._run_cli(["--data-dir", str(self.data_dir), "enable-wordlist", "weakpass-breach"]),
            0,
        )
        self.assertTrue(WordlistManager(self.data_dir).get_wordlist("weakpass-breach").enabled)

        self.assertEqual(
            self._run_cli(
                ["--data-dir", str(self.data_dir), "remove-wordlist", "weakpass-breach", "--delete-files", "--json"]
            ),
            0,
        )

    def test_cli_add_local_build_and_benchmark(self) -> None:
        wl = self.tmp / "synth.txt"
        wl.write_text("alpha\nbravo\ncharlie\n", encoding="utf-8")
        self.assertEqual(
            self._run_cli(
                [
                    "--data-dir",
                    str(self.data_dir),
                    "add-wordlist",
                    "--name",
                    "synth",
                    "--path",
                    str(wl),
                    "--json",
                ]
            ),
            0,
        )
        self.assertEqual(
            self._run_cli(
                ["--data-dir", str(self.data_dir), "build-index", "synth", "-a", "sha256", "--json"]
            ),
            0,
        )
        bench_out = self._capture_cli(
            ["benchmark", "--count", "2000", "-a", "md5", "--lookups", "20", "--json"]
        )
        bench = json.loads(bench_out)
        self.assertEqual(bench[0]["entries"], 2000)
        self.assertEqual(bench[0]["lookups_matched"], 20)

    def _run_cli(self, argv: list[str]) -> int:
        buf = io.StringIO()
        with redirect_stdout(buf):
            try:
                cli_main.main(argv)
            except SystemExit as exc:
                return int(exc.code) if exc.code is not None else 0
        return 0

    def _capture_cli(self, argv: list[str]) -> str:
        buf = io.StringIO()
        with redirect_stdout(buf):
            try:
                cli_main.main(argv)
            except SystemExit as exc:
                if exc.code not in (0, None):
                    raise AssertionError(f"CLI exited with {exc.code}: {buf.getvalue()}")
        return buf.getvalue()


if __name__ == "__main__":
    unittest.main()
