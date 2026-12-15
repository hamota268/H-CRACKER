"""Tests for settings persistence/precedence, diagnostics, system info, and benchmark."""

from __future__ import annotations

import json
import os
import shutil
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import diagnostics as diagnostics_mod  # noqa: E402
import settings as settings_mod  # noqa: E402
from benchmark import format_result_line, run_benchmark  # noqa: E402
from diagnostics import (  # noqa: E402
    algorithm_record_size,
    collect_diagnostics,
    format_optional_bytes,
)
from downloader import ArchiveError, USER_AGENT  # noqa: E402
from hash_index import inspect_index  # noqa: E402
from system_info import (  # noqa: E402
    available_memory_bytes,
    cpu_count,
    cpu_model,
    executable_available,
    process_memory_bytes,
    process_peak_memory_bytes,
    python_summary,
    total_memory_bytes,
)
from settings import (  # noqa: E402
    ENV_DATA_DIR,
    Settings,
    data_dir_source,
    load_settings,
    resolve_data_dir,
    save_settings,
    settings_path,
    write_bootstrap_data_dir,
)
from version import VERSION, __version__  # noqa: E402
from wordlist_manager import WordlistManager  # noqa: E402


class SettingsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hcracker_settings_"))
        self.data_dir = self.tmp / "data"
        self.data_dir.mkdir(parents=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_defaults_and_validation(self) -> None:
        defaults = Settings().validated()
        self.assertEqual(defaults.default_algorithm, "sha256")
        self.assertEqual(defaults.default_wordlists, [])
        self.assertEqual(defaults.default_lookup_mode, "first")
        self.assertEqual(defaults.workers, 0)
        self.assertEqual(defaults.memory_limit_mb, 512)
        self.assertEqual(defaults.output_format, "text")
        self.assertEqual(defaults.color, "auto")
        self.assertIsNone(defaults.data_dir)

        valid = Settings(
            default_algorithm="SHA-512",
            default_wordlists=[" a ", "b", "a"],
            default_lookup_mode="all",
            workers=4,
            memory_limit_mb=256,
            output_format="JSON",
            color="NEVER",
            data_dir="  /tmp/x  ",
        ).validated()
        self.assertEqual(valid.default_algorithm, "sha512")
        self.assertEqual(valid.default_wordlists, ["a", "b"])
        self.assertEqual(valid.default_lookup_mode, "all")
        self.assertEqual(valid.workers, 4)
        self.assertEqual(valid.output_format, "json")
        self.assertEqual(valid.color, "never")
        self.assertEqual(valid.data_dir, "/tmp/x")

        invalid_cases = [
            {"default_algorithm": "bcrypt"},
            {"default_lookup_mode": "random"},
            {"workers": -1},
            {"workers": 100_000},
            {"workers": True},
            {"memory_limit_mb": 1},
            {"memory_limit_mb": "512"},
            {"output_format": "xml"},
            {"color": "rainbow"},
            {"default_wordlists": "a,b"},
            {"default_wordlists": [1]},
            {"data_dir": 123},
        ]
        for kwargs in invalid_cases:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    Settings(**kwargs).validated()

    def test_load_save_roundtrip_and_corrupt_backup(self) -> None:
        path = settings_path(self.data_dir)
        self.assertEqual(path, self.data_dir.resolve() / "settings.json")
        missing = load_settings(self.data_dir)
        self.assertEqual(missing.default_algorithm, "sha256")
        self.assertEqual(missing.source, path)
        self.assertEqual(missing.warnings, ())

        original = Settings(
            default_algorithm="ntlm",
            default_wordlists=["wl1", "wl2"],
            default_lookup_mode="all",
            workers=3,
            memory_limit_mb=128,
            output_format="csv",
            color="never",
            data_dir=str(self.tmp / "custom"),
        )
        saved_path = save_settings(original, path)
        self.assertEqual(saved_path, path)
        self.assertFalse(path.with_name(path.name + ".tmp").exists())
        on_disk = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(on_disk["version"], settings_mod.SETTINGS_VERSION)
        self.assertEqual(on_disk["default_algorithm"], "ntlm")
        self.assertEqual(on_disk["default_wordlists"], ["wl1", "wl2"])
        loaded = load_settings(self.data_dir)
        self.assertEqual(loaded.to_dict(), original.to_dict())
        self.assertEqual(loaded.warnings, ())

        # Invalid settings never overwrite an existing valid file.
        before = path.read_text(encoding="utf-8")
        with self.assertRaises(ValueError):
            save_settings(Settings(default_algorithm="nope"), path)
        self.assertEqual(path.read_text(encoding="utf-8"), before)

        # Corrupted JSON is backed up, not silently discarded, when replaced.
        path.write_text("{ this is not json", encoding="utf-8")
        loaded_corrupt = load_settings(self.data_dir)
        self.assertEqual(loaded_corrupt.default_algorithm, "sha256")
        self.assertTrue(loaded_corrupt.warnings)
        self.assertIn("Could not read settings file", loaded_corrupt.warnings[0])
        # Loading does not modify the corrupt file.
        self.assertEqual(path.read_text(encoding="utf-8"), "{ this is not json")
        replacement = Settings(default_algorithm="sha384")
        save_settings(replacement, path)
        backups = list(self.data_dir.glob("settings.json.invalid-*.bak"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(encoding="utf-8"), "{ this is not json")
        self.assertEqual(load_settings(self.data_dir).default_algorithm, "sha384")

        # Valid JSON that is not an object is backed up as well.
        path.write_text("[\"not\", \"an\", \"object\"]", encoding="utf-8")
        non_object = load_settings(self.data_dir)
        self.assertTrue(non_object.warnings)
        save_settings(Settings(default_algorithm="sha224"), path)
        backups = list(self.data_dir.glob("settings.json.invalid-*.bak"))
        self.assertEqual(len(backups), 2)
        self.assertEqual(load_settings(self.data_dir).default_algorithm, "sha224")

    def test_partial_and_invalid_fields_fall_back_individually(self) -> None:
        path = settings_path(self.data_dir)
        path.write_text(
            json.dumps(
                {
                    "default_algorithm": "bogus",
                    "default_wordlists": ["good", 5, "", "good"],
                    "default_lookup_mode": "weird",
                    "workers": "many",
                    "memory_limit_mb": 999999999,
                    "output_format": "yaml",
                    "color": "plaid",
                    "data_dir": 42,
                    "future_key": "ignored",
                }
            ),
            encoding="utf-8",
        )
        loaded = load_settings(self.data_dir)
        self.assertEqual(loaded.default_algorithm, "sha256")
        self.assertEqual(loaded.default_wordlists, ["good"])
        self.assertEqual(loaded.default_lookup_mode, "first")
        self.assertEqual(loaded.workers, 0)
        self.assertEqual(loaded.memory_limit_mb, 512)
        self.assertEqual(loaded.output_format, "text")
        self.assertEqual(loaded.color, "auto")
        self.assertIsNone(loaded.data_dir)
        self.assertGreaterEqual(len(loaded.warnings), 5)

    def test_data_dir_precedence_and_bootstrap(self) -> None:
        fake_default = self.tmp / "default_data"
        fake_default.mkdir()
        env_dir = self.tmp / "env_data"
        cli_dir = self.tmp / "cli_data"
        saved_dir = self.tmp / "saved_data"
        with (
            mock.patch.object(settings_mod, "DEFAULT_DATA_DIR", fake_default),
            mock.patch.object(settings_mod, "ROOT", self.tmp),
            mock.patch.dict(os.environ, {ENV_DATA_DIR: ""}, clear=False),
        ):
            self.assertEqual(resolve_data_dir(None), fake_default)
            self.assertEqual(data_dir_source(None), "default data directory")

            bootstrap = write_bootstrap_data_dir(str(saved_dir))
            self.assertEqual(bootstrap, fake_default / "settings.json")
            self.assertEqual(resolve_data_dir(None), saved_dir.resolve())
            self.assertEqual(data_dir_source(None), "saved setting")

            with mock.patch.dict(
                os.environ, {ENV_DATA_DIR: str(env_dir)}, clear=False
            ):
                self.assertEqual(resolve_data_dir(None), env_dir.resolve())
                self.assertEqual(
                    data_dir_source(None), f"environment variable ${ENV_DATA_DIR}"
                )
                self.assertEqual(resolve_data_dir(cli_dir), cli_dir.resolve())
                self.assertEqual(data_dir_source(cli_dir), "command-line --data-dir")

            # Relative saved path resolves against ROOT.
            write_bootstrap_data_dir("relative_data")
            self.assertEqual(
                resolve_data_dir(None), (self.tmp / "relative_data").resolve()
            )
            write_bootstrap_data_dir(None)
            self.assertEqual(resolve_data_dir(None), fake_default)

    def test_bootstrap_preserves_keys_and_backs_up_invalid_file(self) -> None:
        fake_default = self.tmp / "default_data2"
        fake_default.mkdir()
        config = fake_default / "settings.json"
        config.write_text(
            json.dumps({"version": 1, "color": "never", "data_dir": "old"}),
            encoding="utf-8",
        )
        with mock.patch.object(settings_mod, "DEFAULT_DATA_DIR", fake_default):
            write_bootstrap_data_dir("new_path")
        payload = json.loads(config.read_text(encoding="utf-8"))
        self.assertEqual(payload["data_dir"], "new_path")
        self.assertEqual(payload["color"], "never")
        self.assertEqual(payload["version"], 1)
        self.assertFalse(config.with_name(config.name + ".tmp").exists())

        config.write_text("not json at all", encoding="utf-8")
        with mock.patch.object(settings_mod, "DEFAULT_DATA_DIR", fake_default):
            write_bootstrap_data_dir("another")
        backups = list(fake_default.glob("settings.json.invalid-*.bak"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(encoding="utf-8"), "not json at all")
        self.assertEqual(
            json.loads(config.read_text(encoding="utf-8"))["data_dir"], "another"
        )

    def test_settings_path_uses_explicit_or_env_dir(self) -> None:
        with mock.patch.dict(
            os.environ, {ENV_DATA_DIR: str(self.tmp / "envdir")}, clear=False
        ):
            self.assertEqual(
                settings_path(None), (self.tmp / "envdir").resolve() / "settings.json"
            )
        self.assertEqual(
            settings_path(self.data_dir), self.data_dir.resolve() / "settings.json"
        )


class DiagnosticsAndSystemTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hcracker_diag_"))
        self.data_dir = self.tmp / "data"
        self.manager = WordlistManager(data_dir=self.data_dir)
        wl = self.tmp / "diag.txt"
        wl.write_text("alpha\nbeta\n", encoding="utf-8")
        self.manager.add_local_wordlist(
            wl, name="diag", algorithms=("md5",), quiet=True
        )
        # Corrupt a sha256 index slot to exercise diagnostics classification.
        corrupt_path = self.manager.index_path_for_wordlist("diag", "sha256")
        corrupt_path.write_bytes(b"not an index")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_collect_diagnostics_is_local_and_reports_indexes(self) -> None:
        settings = Settings(color="never").with_runtime(
            settings_path(self.data_dir), ("sample warning",)
        )
        with (
            mock.patch("socket.create_connection", side_effect=AssertionError("network used")),
            mock.patch("socket.socket.connect", side_effect=AssertionError("network used")),
        ):
            report = collect_diagnostics(
                self.manager, settings, cli_data_dir=self.data_dir
            )
        self.assertEqual(report["application"]["name"], "H-CRACKER")
        self.assertTrue(report["application"]["python_minimum_ok"])
        self.assertIn("Python", report["application"]["python"])
        self.assertEqual(report["system"]["cpu_count"], cpu_count())
        self.assertIn("os", report["system"])
        data = report["data"]
        self.assertEqual(data["data_dir"], str(self.manager.data_dir))
        self.assertEqual(data["data_dir_source"], "command-line --data-dir")
        self.assertTrue(data["data_dir_writable"])
        self.assertEqual(
            data["disk_min_recommended_free_bytes"],
            diagnostics_mod.MIN_RECOMMENDED_FREE_BYTES,
        )
        self.assertEqual(data["registered_wordlists"], 1)
        self.assertEqual(data["enabled_wordlists"], 1)
        self.assertEqual(data["ready_indexes"], 1)
        self.assertEqual(data["invalid_indexes"][0]["algorithm"], "sha256")
        self.assertEqual(data["invalid_indexes"][0]["status"], "corrupted")
        self.assertGreaterEqual(len(data["missing_indexes"]), 7)
        self.assertGreater(data["total_index_size"], 0)
        self.assertGreater(data["total_wordlist_size"], 0)
        self.assertEqual(report["settings"]["warnings"], ["sample warning"])
        self.assertEqual(report["settings"]["default_algorithm"], "sha256")
        self.assertTrue(any("sample warning" in item for item in report["issues"]))
        self.assertTrue(
            any("corrupted or invalid index" in item for item in report["issues"])
        )
        self.assertTrue(any("diag[sha256]" in item for item in report["issues"]))
        backends = {row["algorithm"]: row for row in report["hash_backends"]}
        self.assertEqual(len(backends), 9)
        self.assertTrue(backends["ntlm"]["available"])
        self.assertEqual(backends["ntlm"]["note"], "built in")
        for name in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3-256", "sha3-512"):
            self.assertTrue(backends[name]["available"], name)
        deps = report["dependencies"]
        self.assertTrue(deps["stdlib_only_tui"])
        self.assertIsInstance(deps["optional_packages"]["py7zr"], bool)
        for executable in ("7z", "7za", "7zz", "bsdtar", "tar"):
            self.assertIn(executable, deps["extractors"])
        self.assertTrue(report["limitations"])

        # Missing wordlist file is detected by diagnostics.
        Path(self.manager.get_wordlist("diag").path).unlink()
        with mock.patch("socket.create_connection", side_effect=AssertionError("network used")):
            report2 = collect_diagnostics(self.manager, None)
        self.assertEqual(report2["data"]["missing_wordlist_files"], ["diag"])
        self.assertEqual(report2["data"]["data_dir_source"], "default data directory")
        self.assertTrue(
            any("Missing wordlist files: diag" in item for item in report2["issues"])
        )

    def test_diagnostics_reports_storage_environment_and_configuration_issues(
        self,
    ) -> None:
        with mock.patch.object(diagnostics_mod.os, "access", return_value=False):
            report = collect_diagnostics(self.manager, None)
        self.assertFalse(report["data"]["data_dir_writable"])
        self.assertTrue(
            any("Data directory is not writable" in item for item in report["issues"])
        )

        low_disk = SimpleNamespace(total=1000, used=999, free=1024)
        with mock.patch.object(
            diagnostics_mod.shutil, "disk_usage", return_value=low_disk
        ):
            report = collect_diagnostics(self.manager, None)
        self.assertTrue(
            any("Low free disk space" in item for item in report["issues"])
        )

        with mock.patch.object(
            diagnostics_mod,
            "detect_7z_backend",
            side_effect=ArchiveError("no backend"),
        ):
            report = collect_diagnostics(self.manager, None)
        self.assertFalse(report["dependencies"]["sevenzip_backend"]["available"])
        self.assertTrue(
            any("No .7z extraction backend" in item for item in report["issues"])
        )

        with mock.patch.object(diagnostics_mod.sys, "version_info", (3, 9)):
            report = collect_diagnostics(self.manager, None)
        self.assertFalse(report["application"]["python_minimum_ok"])
        self.assertTrue(
            any("Python 3.10 or newer is required" in item for item in report["issues"])
        )

        empty_manager = WordlistManager(self.tmp / "empty_data")
        report = collect_diagnostics(empty_manager, None)
        self.assertTrue(
            any("No wordlists are registered yet" in item for item in report["issues"])
        )

    def test_release_version_metadata_is_consistent(self) -> None:
        self.assertEqual(VERSION, __version__)
        self.assertRegex(__version__, r"^\d+\.\d+\.\d+$")
        self.assertTrue(USER_AGENT.startswith(f"H-CRACKER/{__version__} "))

    def test_diagnostics_helpers(self) -> None:
        self.assertEqual(format_optional_bytes(2048), "2.00 KB")
        self.assertEqual(format_optional_bytes(None), "unknown")
        self.assertEqual(algorithm_record_size("sha512"), 76)
        self.assertEqual(algorithm_record_size("md5"), 28)

    def test_system_info_helpers(self) -> None:
        self.assertIsNotNone(cpu_count())
        self.assertIsInstance(cpu_model(), str)
        self.assertIsInstance(python_summary(), str)
        self.assertIn("Python", python_summary())
        self.assertIsNone(executable_available("definitely-not-a-real-binary-xyz"))
        for fn in (total_memory_bytes, available_memory_bytes, process_memory_bytes, process_peak_memory_bytes):
            value = fn()
            self.assertTrue(value is None or (isinstance(value, int) and value >= 0), fn.__name__)


class BenchmarkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hcracker_bench_test_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_synthetic_benchmark_reports_honest_measurements(self) -> None:
        phases: list[tuple[str, str, int, int | None]] = []
        with mock.patch("socket.create_connection", side_effect=AssertionError("network used")):
            results = run_benchmark(
                algorithms=["md5", "sha3-256"],
                count=300,
                lookups=5,
                workers=1,
                skip_legacy=True,
                progress_callback=lambda algo, phase, done, total: phases.append(
                    (algo, phase, done, total)
                ),
            )
        self.assertEqual([r.algorithm for r in results], ["md5", "sha3-256"])
        for result in results:
            self.assertEqual(result.entries, 300)
            self.assertEqual(result.dataset_kind, "synthetic")
            self.assertEqual(result.lookups_tested, 5)
            self.assertEqual(result.lookups_matched, 5)
            self.assertEqual(result.record_size_bytes, {"md5": 28, "sha3-256": 44}[result.algorithm])
            self.assertEqual(
                result.index_size_bytes,
                64 + 300 * result.record_size_bytes + 32,
            )
            self.assertGreaterEqual(result.source_size_bytes, 300 * 10)
            self.assertGreaterEqual(result.upgraded_build_sec, 0.0)
            self.assertIsNone(result.legacy_build_sec)
            self.assertGreaterEqual(result.avg_lookup_ms, 0.0)
            self.assertGreaterEqual(result.throughput_lookups_per_sec, 0.0)
            self.assertTrue(
                result.peak_memory_bytes is None or result.peak_memory_bytes >= 0
            )
            self.assertIn("OS-reported peak resident memory", result.memory_measurement)
            self.assertEqual(result.workers_effective, 1)
            line = format_result_line(result)
            self.assertIn("Peak process memory (OS-reported)", line)
            self.assertIn(result.algorithm.upper(), line)
            payload = result.to_dict()
            for legacy_key in (
                "algorithm",
                "entries",
                "source_size_bytes",
                "index_size_bytes",
                "upgraded_build_sec",
                "legacy_build_sec",
                "lookups_tested",
                "lookups_matched",
                "avg_lookup_ms",
            ):
                self.assertIn(legacy_key, payload)
        self.assertTrue(any(phase == "hashing" for _, phase, _, _ in phases))
        self.assertTrue(any(phase == "lookup" for _, phase, _, _ in phases))
        self.assertTrue(any(phase == "done" for _, phase, _, _ in phases))
        with self.assertRaises(ValueError):
            run_benchmark(algorithms=[], count=10)

    def test_wordlist_benchmark_and_legacy_baseline(self) -> None:
        wordlist = self.tmp / "bench_words.txt"
        wordlist.write_text(
            "\n".join(f"bench_pw_{i:04d}" for i in range(3000)) + "\n",
            encoding="utf-8",
        )
        results = run_benchmark(
            algorithms=["sha512"],
            wordlist=wordlist,
            lookups=4,
            workers=1,
            skip_legacy=False,
        )
        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertEqual(result.algorithm, "sha512")
        self.assertEqual(result.dataset_kind, "file")
        self.assertEqual(result.entries, 3000)
        self.assertEqual(result.lookups_tested, 4)
        self.assertEqual(result.lookups_matched, 4)
        self.assertIsNotNone(result.legacy_build_sec)
        self.assertGreaterEqual(result.legacy_build_sec, 0.0)
        self.assertEqual(result.record_size_bytes, 76)
        with self.assertRaises(FileNotFoundError):
            run_benchmark(
                algorithms=["md5"], wordlist=self.tmp / "missing.txt", count=10
            )


if __name__ == "__main__":
    unittest.main()
