"""Tests for the stdlib TUI console, workflows, menus, and new CLI entry points."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from collections import deque
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main as cli_main  # noqa: E402
import settings as settings_mod  # noqa: E402
import tui as tui_mod  # noqa: E402
from hash_algorithms import hash_hex  # noqa: E402
from hash_index import inspect_index  # noqa: E402
from settings import Settings, load_settings, settings_path  # noqa: E402
from tui_tools import (  # noqa: E402
    HELP_TOPICS,
    run_benchmark_tool,
    run_diagnostics_tool,
    run_help_tool,
    run_settings_tool,
)
from tui_types import TUIState  # noqa: E402
from tui_workflows import run_algorithm_manager, run_batch_processing, run_hash_lookup  # noqa: E402
from tui_manage import run_index_manager, run_wordlist_manager  # noqa: E402
from ui import Console, InputCancelled, color_enabled  # noqa: E402
from version import __version__  # noqa: E402
from wordlist_manager import WordlistManager  # noqa: E402


class ScriptedInput:
    def __init__(self, answers):
        self.answers = deque(answers)
        self.prompts: list[str] = []

    def __call__(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if not self.answers:
            raise EOFError
        return self.answers.popleft()


def make_state(
    tmp: Path,
    answers,
    *,
    manager: WordlistManager | None = None,
    settings: Settings | None = None,
    data_dir: Path | None = None,
):
    data_dir = (data_dir or (tmp / "data")).resolve()
    script = ScriptedInput(answers)
    stream = io.StringIO()
    console = Console(
        stream=stream,
        input_fn=script,
        color_mode="never",
        columns=120,
        rows=40,
        clear_screen=False,
    )
    manager = manager or WordlistManager(data_dir=data_dir)
    data_dir = manager.data_dir
    if settings is None:
        settings = Settings(color="never")
    path = settings_path(data_dir)
    if settings.source is None:
        settings = settings.with_runtime(path, settings.warnings)
    state = TUIState(
        console=console,
        manager=manager,
        settings=settings,
        settings_path=path,
        data_dir=data_dir,
        cli_data_dir=None,
        version=__version__,
    )
    return state, script, stream


class ConsoleTests(unittest.TestCase):
    def test_color_modes_and_non_tty_default(self) -> None:
        class FakeStream(io.StringIO):
            def __init__(self, tty: bool):
                super().__init__()
                self._tty = tty

            def isatty(self) -> bool:
                return self._tty

        self.assertFalse(color_enabled("never", FakeStream(True)))
        self.assertTrue(color_enabled("always", FakeStream(False)))
        self.assertFalse(color_enabled("auto", FakeStream(False)))
        stream = FakeStream(False)
        console = Console(stream=stream, color_mode="always")
        self.assertTrue(console.color)
        console.success("done")
        self.assertIn("\033[", stream.getvalue())
        plain = Console(stream=io.StringIO(), color_mode="never")
        self.assertFalse(plain.color)
        plain.success("done")
        self.assertNotIn("\033[", plain.stream.getvalue())

    def test_prompt_helpers_validate_and_loop(self) -> None:
        script = ScriptedInput(
            [
                "9",  # invalid menu
                "2",  # valid menu
                "maybe",  # invalid confirm
                "y",  # valid confirm
                "",  # ask default
                "abc",  # invalid int
                "0",  # out of range
                "7",  # valid int
                "  kept  spaces  ",  # ask_line preserves spaces
                "",  # choose default
            ]
        )
        stream = io.StringIO()
        console = Console(stream=stream, input_fn=script, color_mode="never", columns=100)
        menu_items = [("1", "First", "First action"), ("2", "Second", "Second action")]
        self.assertEqual(console.menu("Test Menu", menu_items, back_label="Back"), "2")
        self.assertTrue(console.confirm("Proceed?"))
        self.assertEqual(console.ask("Name", default="default-name"), "default-name")
        self.assertEqual(console.ask_int("Count", default=5, minimum=1, maximum=10), 7)
        self.assertEqual(console.ask_line("Text"), "  kept  spaces  ")
        self.assertEqual(console.choose("Mode", [("a", "A"), ("b", "B")], default="a"), "a")
        output = stream.getvalue()
        self.assertIn("Invalid selection", output)
        self.assertIn("[1] First", output)
        self.assertIn("[0] Back", output)
        self.assertIn("Enter y or n", output)
        self.assertIn("Enter an integer", output)
        self.assertIn("0) Cancel", output)
        self.assertNotIn("Invalid selection.\nInvalid selection.", output)

        cancel = Console(stream=io.StringIO(), input_fn=ScriptedInput(["0"]), color_mode="never")
        self.assertIsNone(cancel.choose("Mode", [("a", "A"), ("b", "B")]))

        closed = Console(stream=io.StringIO(), input_fn=ScriptedInput([]), color_mode="never")
        with self.assertRaises(InputCancelled):
            closed.ask("Anything")

    def test_table_truncation_kv_and_progress(self) -> None:
        script = ScriptedInput(["bad"])
        stream = io.StringIO()
        console = Console(
            stream=stream,
            input_fn=script,
            color_mode="never",
            columns=40,
            rows=20,
        )
        console.table(["NAME", "VALUE"], [["abc", "123"], ["longer-name", "longer-value"]])
        with self.assertRaises(ValueError):
            console.table(["A", "B"], [["only-one"]])
        console.kv([("Key", "Value")])
        console.progress_update("work", 0, 100)
        console.progress_update("work", 5, 100)
        console.progress_update("work", 10, 100)
        console.progress_update("work", 100, 100)
        console.progress_finish()
        output = stream.getvalue()
        self.assertIn("NAME", output)
        self.assertIn("work: 0%", output)
        self.assertIn("work: 10%", output)
        self.assertIn("work: 100%", output)
        self.assertEqual(output.count("work: 5%"), 0)

    def test_dashboard_lists_every_working_menu_option_and_exits(self) -> None:
        self.assertEqual(len(tui_mod.MAIN_MENU_ITEMS), 10)
        keys = {key for key, _, _ in tui_mod.MAIN_MENU_ITEMS}
        self.assertEqual(keys, {"0", "1", "2", "3", "4", "5", "6", "7", "8", "9"})
        self.assertEqual(set(tui_mod._HANDLERS), keys - {"0"})
        labels = {key: label for key, label, _ in tui_mod.MAIN_MENU_ITEMS}
        self.assertEqual(labels["0"], "Exit")
        self.assertEqual(labels["1"], "Hash Lookup")
        self.assertEqual(labels["2"], "Batch Hash Processing")
        self.assertEqual(labels["3"], "Hash Algorithm Manager")
        self.assertEqual(labels["4"], "Wordlist Manager")
        self.assertEqual(labels["5"], "Index Manager")
        self.assertEqual(labels["6"], "Performance Benchmark")
        self.assertEqual(labels["7"], "System Diagnostics")
        self.assertEqual(labels["8"], "Settings")
        self.assertEqual(labels["9"], "Help & Documentation")

        with tempfile.TemporaryDirectory(prefix="hcracker_tui_exit_") as tmp:
            tmp_path = Path(tmp)
            data_dir = tmp_path / "data"
            script = ScriptedInput(["0"])
            stream = io.StringIO()
            console = Console(
                stream=stream,
                input_fn=script,
                color_mode="never",
                columns=120,
                rows=40,
                clear_screen=False,
            )
            tui_mod.run_tui(
                data_dir=data_dir,
                console=console,
                settings=Settings(color="never"),
            )
            output = stream.getvalue()
            for _, label, _ in tui_mod.MAIN_MENU_ITEMS:
                self.assertIn(label, output)
            self.assertIn(f"v{__version__}", output)
            self.assertIn("H-CRACKER closed", output)
            self.assertEqual(list(script.answers), [])

    def test_run_tui_handles_eof_and_ctrl_c_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hcracker_tui_eof_") as tmp:
            stream = io.StringIO()
            console = Console(
                stream=stream,
                input_fn=ScriptedInput([]),
                color_mode="never",
                clear_screen=False,
            )
            tui_mod.run_tui(
                data_dir=Path(tmp) / "data",
                console=console,
                settings=Settings(color="never"),
            )
            self.assertIn("H-CRACKER closed", stream.getvalue())


class LookupAndAlgorithmWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hcracker_tui_lookup_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _manager_with_secret(self, algorithms=("md5", "sha256", "ntlm")) -> WordlistManager:
        manager = WordlistManager(data_dir=self.tmp / "data")
        wl = self.tmp / "wl.txt"
        wl.write_text("secret\n", encoding="utf-8")
        manager.add_local_wordlist(
            wl, name="wl", algorithms=algorithms, quiet=True
        )
        return manager

    def test_lookup_ambiguous_md5_ntlm_defaults_and_reports(self) -> None:
        manager = self._manager_with_secret()
        md5_hex = hash_hex("md5", b"secret")
        state, script, stream = make_state(
            self.tmp,
            [md5_hex, "", "", "", "", ""],
            manager=manager,
            settings=Settings(
                color="never", default_wordlists=["wl"], default_lookup_mode="first"
            ),
        )
        run_hash_lookup(state)
        output = stream.getvalue()
        self.assertIn("Ambiguous digest length", output)
        self.assertIn("MD5, NTLM", output)
        self.assertIn("Selected algorithm", output)
        self.assertIn("FOUND", output)
        self.assertIn("Recovered password: secret", output)
        self.assertIn("Search mode", output)
        self.assertIn("first match", output)
        self.assertIn("Index Information", output)
        self.assertEqual(list(script.answers), [])

    def test_lookup_explicit_ntlm_selection_and_not_found(self) -> None:
        manager = self._manager_with_secret()
        md5_hex = hash_hex("md5", b"secret")
        state, script, stream = make_state(
            self.tmp,
            [md5_hex, "2", "", "", "", ""],
            manager=manager,
            settings=Settings(color="never", default_wordlists=["wl"]),
        )
        run_hash_lookup(state)
        output = stream.getvalue()
        self.assertIn("NTLM", output)
        self.assertIn("NOT FOUND", output)
        self.assertIn("No matching password was found", output)
        self.assertIn("index", output.lower())

    def test_lookup_unambiguous_sha256_and_all_mode(self) -> None:
        manager = self._manager_with_secret(
            algorithms=("md5", "sha256", "ntlm", "sha384")
        )
        sha_hex = hash_hex("sha384", b"secret")
        state, script, stream = make_state(
            self.tmp,
            [sha_hex, "", "2", "", ""],
            manager=manager,
            settings=Settings(color="never", default_wordlists=["wl"]),
        )
        run_hash_lookup(state)
        output = stream.getvalue()
        self.assertIn("One supported algorithm uses 96 hex characters", output)
        self.assertIn("Recovered password: secret", output)
        self.assertIn("all wordlists", output)
        self.assertNotIn("Ambiguous digest length", output)
        self.assertEqual(list(script.answers), [])

    def test_lookup_invalid_hash_and_cancel_selection(self) -> None:
        manager = self._manager_with_secret()
        state, script, stream = make_state(
            self.tmp, ["zz-not-hex", ""], manager=manager
        )
        run_hash_lookup(state)
        self.assertIn("hexadecimal", stream.getvalue())

        md5_hex = hash_hex("md5", b"secret")
        state2, script2, stream2 = make_state(
            self.tmp,
            [md5_hex, "", "0"],
            manager=manager,
            settings=Settings(color="never", default_wordlists=["wl"]),
        )
        run_hash_lookup(state2)
        self.assertNotIn("Recovered password", stream2.getvalue())
        self.assertEqual(list(script2.answers), [])

    def test_algorithm_manager_compute_set_default_and_indexes(self) -> None:
        data_dir = self.tmp / "data_alg"
        manager = WordlistManager(data_dir=data_dir)
        wl = self.tmp / "alg_wl.txt"
        wl.write_text("secret\n", encoding="utf-8")
        manager.add_local_wordlist(wl, name="algwl", quiet=True)
        state, script, stream = make_state(
            self.tmp,
            [
                "ntlm",  # algorithm selection
                "1",  # compute digest
                "password",  # text
                "",  # pause
                "2",  # set default
                "y",  # confirm
                "",  # pause
                "0",  # back to algorithm list
                "0",  # leave manager
            ],
            manager=manager,
            data_dir=data_dir,
        )
        run_algorithm_manager(state)
        output = stream.getvalue()
        self.assertIn("8846f7eaee8fb117ad06bdd830b7586c", output)
        self.assertIn("Default algorithm set to NTLM", output)
        self.assertEqual(state.settings.default_algorithm, "ntlm")
        saved = json.loads(state.settings_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["default_algorithm"], "ntlm")
        self.assertEqual(list(script.answers), [])

        state2, script2, stream2 = make_state(
            self.tmp,
            [
                "md5",
                "3",  # show indexes
                "",  # pause
                "4",  # build indexes
                "",  # choose default wordlist
                "md5",  # algorithms
                "",  # pause after build
                "0",  # back to list
                "0",  # leave
            ],
            manager=manager,
            data_dir=data_dir,
        )
        run_algorithm_manager(state2)
        output2 = stream2.getvalue()
        self.assertIn("Indexes", output2)
        self.assertIn("MD5 indexes ready", output2)
        status = inspect_index(
            manager.index_path_for_wordlist("algwl", "md5"), "md5", wl
        )
        self.assertEqual(status.status, "ready")
        self.assertEqual(list(script2.answers), [])


class BatchWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hcracker_tui_batch_"))
        self.data_dir = self.tmp / "data"
        self.manager = WordlistManager(data_dir=self.data_dir)
        wl = self.tmp / "wl.txt"
        wl.write_text("shared_pw\nother\n", encoding="utf-8")
        self.manager.add_local_wordlist(
            wl, name="wl", algorithms=("md5", "sha256"), quiet=True
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_batch_workflow_scan_group_export_and_cleanup(self) -> None:
        batch_file = self.tmp / "batch.txt"
        batch_file.write_text(
            "\n".join(
                [
                    hash_hex("sha256", b"shared_pw"),
                    "invalid-line",
                    hash_hex("sha256", b"missing"),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        export_path = self.tmp / "batch-export.json"
        state, script, stream = make_state(
            self.tmp,
            [
                str(batch_file),
                "",  # forced algorithm auto
                "",  # ambiguous 64-char choose default sha256
                "",  # choose default wordlist
                "",  # lookup behavior first
                "",  # build missing default yes
                "",  # export results yes
                "json",  # export format
                str(export_path),  # destination
                "",  # no second export
                "",  # pause
            ],
            manager=self.manager,
            data_dir=self.data_dir,
            settings=Settings(color="never", default_wordlists=["wl"]),
        )
        run_batch_processing(state)
        output = stream.getvalue()
        self.assertIn("Batch Scan", output)
        self.assertIn("Invalid / unsupported", output)
        self.assertIn("invalid-line", output)
        self.assertIn("Batch Results", output)
        self.assertIn("Exported batch results (JSON)", output)
        self.assertIn("Temporary batch files cleaned up", output)
        self.assertEqual(list(script.answers), [])
        payload = json.loads(export_path.read_text(encoding="utf-8"))
        self.assertEqual(payload["summary"]["found"], 1)
        self.assertEqual(payload["summary"]["not_found"], 1)
        self.assertEqual(payload["summary"]["invalid_lines"], 1)
        self.assertEqual(len(payload["results"]), 2)
        self.assertEqual(len(payload["invalid"]), 1)
        # Temporary batch spool directory was cleaned up.
        tmp_dir = self.manager.tmp_dir
        self.assertEqual(list(tmp_dir.glob("batch-*")), [])

    def test_batch_workflow_forced_ntlm_and_text_export(self) -> None:
        data_dir = self.tmp / "ntlm_data"
        manager = WordlistManager(data_dir=data_dir)
        wl = self.tmp / "ntlm_wl.txt"
        wl.write_text("pässwörd\n", encoding="utf-8")
        manager.add_local_wordlist(
            wl, name="ntlmwl", algorithms=("ntlm",), quiet=True
        )
        batch_file = self.tmp / "ntlm_batch.txt"
        batch_file.write_text(
            hash_hex("ntlm", "pässwörd".encode("utf-8")) + "\n",
            encoding="utf-8",
        )
        export_path = self.tmp / "batch-export.txt"
        state, script, stream = make_state(
            self.tmp,
            [
                str(batch_file),
                "ntlm",
                "",  # choose default wordlist ntlmwl enabled
                "",  # lookup behavior first
                "",  # build missing yes
                "",  # export yes
                "txt",  # format
                str(export_path),
                "n",  # no second export
                "",  # pause
            ],
            manager=manager,
            data_dir=data_dir,
            settings=Settings(color="never"),
        )
        run_batch_processing(state)
        output = stream.getvalue()
        self.assertIn("pässwörd", output)
        self.assertIn("Exported batch results (TXT)", output)
        self.assertEqual(list(script.answers), [])
        text = export_path.read_text(encoding="utf-8")
        self.assertIn("[FOUND]", text)
        self.assertIn("pässwörd", text)

    def test_batch_workflow_missing_file_and_cancel(self) -> None:
        state, script, stream = make_state(
            self.tmp, [str(self.tmp / "missing.txt"), ""], manager=self.manager
        )
        run_batch_processing(state)
        self.assertIn("Batch file not found", stream.getvalue())
        self.assertEqual(list(script.answers), [])


class WordlistManagerWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hcracker_tui_wl_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_add_local_wordlist_with_indexes(self) -> None:
        source = self.tmp / "my_list.txt"
        source.write_text("alpha\nbravo\n", encoding="utf-8")
        state, script, stream = make_state(
            self.tmp,
            [
                "1",  # add local
                str(source),
                "added",
                "",  # display default
                "",  # enabled default yes
                "y",  # build indexes now
                "",  # accept default algorithms md5,sha1,sha256
                "",  # pause
                "0",  # back
            ],
        )
        run_wordlist_manager(state)
        output = stream.getvalue()
        self.assertIn("Registered 'added'", output)
        record = state.manager.get_wordlist("added")
        self.assertTrue(record.enabled)
        self.assertEqual(set(record.indexes), {"md5", "sha1", "sha256"})
        for algorithm in ("md5", "sha1", "sha256"):
            status = inspect_index(
                Path(record.indexes[algorithm].path), algorithm, source
            )
            self.assertEqual(status.status, "ready")
        self.assertEqual(list(script.answers), [])

    def test_add_local_without_indexes_and_error_path(self) -> None:
        source = self.tmp / "plain_list.txt"
        source.write_text("one\ntwo\n", encoding="utf-8")
        state, script, stream = make_state(
            self.tmp,
            [
                "1",
                str(self.tmp / "missing_list.txt"),
                "",  # pause after error
                "1",
                str(source),
                "",  # default registry name plain_list
                "",  # display default
                "",  # enabled default
                "",  # no indexes (default no)
                "",  # pause
                "0",
            ],
        )
        run_wordlist_manager(state)
        output = stream.getvalue()
        self.assertIn("Wordlist file not found", output)
        self.assertIn("Registered 'plain_list'", output)
        record = state.manager.get_wordlist("plain_list")
        self.assertEqual(record.indexes, {})
        self.assertEqual(list(script.answers), [])

    def test_remote_and_preset_require_explicit_confirmation(self) -> None:
        state, script, stream = make_state(
            self.tmp,
            [
                "2",  # URL
                "https://example.invalid/list.txt",
                "",  # name
                "",  # display
                "",  # sha256
                "",  # confirm download default no
                "4",  # preset
                "2",  # rockyou preset (sorted order)
                "",  # no local archive -> download
                "",  # confirm install default no
                "5",  # weakpass dedicated
                "",  # no local archive
                "",  # confirm install default no
                "0",
            ],
        )
        with (
            mock.patch.object(
                WordlistManager,
                "install_from_url",
                side_effect=AssertionError("download must not start without consent"),
            ),
            mock.patch.object(
                WordlistManager,
                "install_preset",
                side_effect=AssertionError("download must not start without consent"),
            ),
        ):
            run_wordlist_manager(state)
        output = stream.getvalue()
        self.assertIn("Network access", output)
        self.assertIn("This is a large dataset", output)
        self.assertIn("Cancelled", output)
        self.assertIn("nothing was downloaded", output)
        self.assertEqual(state.manager.list_wordlists(), [])
        self.assertEqual(list(script.answers), [])

    def test_weakpass_local_archive_after_explicit_consent(self) -> None:
        archive = self.tmp / "breach_upload.zip"
        raw = self.tmp / "breach.txt"
        raw.write_text("weakpass1\nsecret\n", encoding="utf-8")
        with zipfile.ZipFile(archive, "w") as zf:
            zf.write(raw, arcname="breach.txt")
        state, script, stream = make_state(
            self.tmp,
            [
                "5",  # weakpass
                str(archive),
                "y",  # explicit consent
                "",  # no indexes now
                "",  # pause
                "0",
            ],
        )
        run_wordlist_manager(state)
        output = stream.getvalue()
        self.assertIn("Installed 'weakpass-breach'", output)
        record = state.manager.get_wordlist("weakpass-breach")
        self.assertTrue(Path(record.path).is_file())
        self.assertEqual(Path(record.path).read_text(encoding="utf-8"), "weakpass1\nsecret\n")
        self.assertEqual(list(script.answers), [])

    def test_details_toggle_verify_and_registry_removal(self) -> None:
        manager = WordlistManager(data_dir=self.tmp / "data")
        one = self.tmp / "one.txt"
        two = self.tmp / "two.txt"
        one.write_text("one\n", encoding="utf-8")
        two.write_text("two\n", encoding="utf-8")
        manager.add_local_wordlist(one, name="one", algorithms=("md5",), quiet=True)
        manager.add_local_wordlist(two, name="two", algorithms=("md5",), quiet=True)
        state, script, stream = make_state(
            self.tmp,
            [
                "3",  # details
                "1",  # one
                "",  # pause
                "6",  # toggle disable
                "1",  # one
                "",  # confirm disable default yes
                "",  # pause
                "6",  # toggle enable
                "one",
                "y",  # confirm enable
                "",  # pause
                "7",  # verify
                "",  # default all enabled
                "",  # no checksum
                "",  # no deep index verify
                "",  # pause
                "8",  # remove
                "two",
                "y",  # remove from registry
                "n",  # keep indexes
                "n",  # keep files
                "",  # pause
                "0",
            ],
            manager=manager,
            data_dir=self.tmp / "data",
        )
        run_wordlist_manager(state)
        output = stream.getvalue()
        self.assertIn("Wordlist Details", output)
        self.assertIn("Source URL", output)
        self.assertIn("is now disabled", output)
        self.assertIn("is now enabled", output)
        self.assertIn("Verify Wordlists", output)
        self.assertIn("No problems were reported", output)
        self.assertIn("Removed 'two'", output)
        records = {record.name: record for record in manager.list_wordlists()}
        self.assertEqual(set(records), {"one"})
        self.assertTrue(records["one"].enabled)
        self.assertTrue(Path(records["one"].path).is_file())
        self.assertEqual(list(script.answers), [])

    def test_remove_wordlist_deletes_managed_files_with_confirmation(self) -> None:
        manager = WordlistManager(data_dir=self.tmp / "data")
        managed = manager.wordlists_dir / "managed.txt"
        managed.write_text("secret\n", encoding="utf-8")
        manager.add_local_wordlist(
            managed, name="managed", algorithms=("md5",), quiet=True
        )
        index_path = manager.index_path_for_wordlist("managed", "md5")
        self.assertTrue(index_path.is_file())
        state, script, stream = make_state(
            self.tmp,
            [
                "8",  # remove
                "1",  # managed
                "y",  # remove entry
                "y",  # delete indexes
                "y",  # delete managed files
                "y",  # second confirmation
                "",  # pause
                "0",
            ],
            manager=manager,
            data_dir=self.tmp / "data",
        )
        run_wordlist_manager(state)
        output = stream.getvalue()
        self.assertTrue(
            any("Confirm permanent file deletion" in prompt for prompt in script.prompts)
        )
        self.assertIn("Removed 'managed'", output)
        self.assertFalse(managed.exists())
        self.assertFalse(index_path.exists())
        self.assertEqual(manager.list_wordlists(), [])
        self.assertEqual(list(script.answers), [])


class IndexManagerWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hcracker_tui_idx_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_inventory_build_verify_metadata_and_rebuild_cancel(self) -> None:
        manager = WordlistManager(data_dir=self.tmp / "data")
        wl = self.tmp / "idx_wl.txt"
        wl.write_text("secret\n", encoding="utf-8")
        manager.add_local_wordlist(wl, name="idxwl", quiet=True)
        state, script, stream = make_state(
            self.tmp,
            [
                "1",  # inventory
                "",  # pause
                "2",  # build missing/stale
                "",  # default wordlist
                "sha256",  # algorithms
                "",  # pause summary
                "4",  # verify
                "",  # default wordlist
                "sha256",  # algorithms
                "",  # pause
                "5",  # metadata
                "1",  # idxwl
                "",  # pause
                "3",  # rebuild
                "",  # default wordlist
                "sha256",
                "",  # cancel rebuild (default no)
                "0",
            ],
            manager=manager,
            data_dir=self.tmp / "data",
        )
        run_index_manager(state)
        output = stream.getvalue()
        self.assertIn("Index Inventory", output)
        self.assertIn("missing", output)
        self.assertIn("Index Build Summary", output)
        self.assertIn("Built: 1", output)
        self.assertIn("All selected indexes passed integrity verification", output)
        self.assertIn("Index Metadata", output)
        self.assertIn("Cancelled", output)
        self.assertEqual(list(script.answers), [])
        index_path = manager.index_path_for_wordlist("idxwl", "sha256")
        status = inspect_index(index_path, "sha256", wl, verify_checksum=True, verify_order=True)
        self.assertEqual(status.status, "ready", status.reason)

    def test_force_rebuild_requires_confirmation_and_succeeds(self) -> None:
        manager = WordlistManager(data_dir=self.tmp / "data")
        wl = self.tmp / "force_wl.txt"
        wl.write_text("secret\n", encoding="utf-8")
        manager.add_local_wordlist(
            wl, name="forcewl", algorithms=("md5",), quiet=True
        )
        state, script, stream = make_state(
            self.tmp,
            [
                "3",  # rebuild
                "",  # default wordlist
                "md5",
                "n",  # decline -> no rebuild
                "3",
                "",
                "md5",
                "y",  # accept -> rebuild
                "",  # pause summary
                "0",
            ],
            manager=manager,
            data_dir=self.tmp / "data",
        )
        run_index_manager(state)
        output = stream.getvalue()
        self.assertIn("Rebuild the selected indexes now", " ".join(script.prompts))
        self.assertIn("Built: 1", output)
        status = inspect_index(
            manager.index_path_for_wordlist("forcewl", "md5"), "md5", wl
        )
        self.assertEqual(status.status, "ready")
        self.assertEqual(list(script.answers), [])


class ToolsWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hcracker_tui_tools_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_settings_view_no_changes_save_discard_and_invalid(self) -> None:
        state, script, stream = make_state(self.tmp, ["1", "", "0"])
        run_settings_tool(state)
        output = stream.getvalue()
        self.assertIn("Current Settings", output)
        self.assertIn("Data directory precedence", output)
        self.assertIn(str(state.settings_path), output)
        self.assertEqual(list(script.answers), [])
        self.assertFalse(state.settings_path.exists())

        # Edit but make no changes: nothing saved.
        state2, script2, stream2 = make_state(
            self.tmp, ["2", "", "", "", "", "", "", "", "", "0"]
        )
        run_settings_tool(state2)
        self.assertIn("No changes were made", stream2.getvalue())
        self.assertFalse(state2.settings_path.exists())
        self.assertEqual(list(script2.answers), [])

        # Edit, explicitly save, color applied live.
        state3, script3, stream3 = make_state(
            self.tmp,
            [
                "2",
                "md5",  # default algorithm
                "",  # wordlists none
                "",  # lookup first
                "",  # workers auto
                "",  # memory default
                "",  # output format text
                "2",  # color always
                "",  # data dir none
                "y",  # confirm save
                "",  # pause
                "0",
            ],
        )
        run_settings_tool(state3)
        output3 = stream3.getvalue()
        self.assertIn("Review Changes", output3)
        self.assertIn("Settings saved atomically", output3)
        self.assertEqual(state3.settings.default_algorithm, "md5")
        self.assertEqual(state3.settings.color, "always")
        self.assertTrue(state3.console.color)
        saved = json.loads(state3.settings_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["default_algorithm"], "md5")
        self.assertEqual(saved["color"], "always")
        self.assertEqual(list(script3.answers), [])

        # Edit then decline: existing file untouched.
        before = state3.settings_path.read_text(encoding="utf-8")
        state4, script4, stream4 = make_state(
            self.tmp,
            [
                "2",
                "sha1",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "n",  # decline save
                "0",
            ],
            settings=load_settings(state3.data_dir),
        )
        # Console color mode is forced to never in make_state; reset saved color
        # expectations: only assert the file and in-memory setting did not change.
        run_settings_tool(state4)
        output4 = stream4.getvalue()
        self.assertIn("Changes discarded", output4)
        self.assertEqual(state3.settings_path.read_text(encoding="utf-8"), before)
        self.assertEqual(state4.settings.default_algorithm, "md5")
        self.assertEqual(list(script4.answers), [])

        # Invalid value rejected without saving.
        state5, script5, stream5 = make_state(
            self.tmp,
            [
                "2",
                "not-an-algorithm",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",  # error pause
                "0",
            ],
            settings=load_settings(state3.data_dir),
        )
        run_settings_tool(state5)
        self.assertIn("Settings were not saved", stream5.getvalue())
        self.assertEqual(state3.settings_path.read_text(encoding="utf-8"), before)
        self.assertEqual(list(script5.answers), [])

    def test_settings_data_dir_change_writes_bootstrap_after_confirmation(self) -> None:
        default_dir = self.tmp / "default_data"
        default_dir.mkdir()
        new_data_dir = self.tmp / "moved_data"
        state, script, stream = make_state(
            self.tmp,
            [
                "2",
                "",  # algorithm keep
                "",  # wordlists keep
                "",  # mode keep
                "",  # workers keep
                "",  # memory keep
                "",  # format keep
                "",  # color keep
                str(new_data_dir),  # data_dir override
                "y",  # explicit save
                "",  # pause
                "0",
            ],
        )
        with mock.patch.object(settings_mod, "DEFAULT_DATA_DIR", default_dir):
            run_settings_tool(state)
        output = stream.getvalue()
        self.assertIn("data directory override changes on the next launch", output)
        self.assertEqual(state.settings.data_dir, str(new_data_dir))
        saved = json.loads(state.settings_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["data_dir"], str(new_data_dir))
        bootstrap = default_dir / "settings.json"
        self.assertTrue(bootstrap.is_file())
        self.assertEqual(
            json.loads(bootstrap.read_text(encoding="utf-8"))["data_dir"],
            str(new_data_dir),
        )
        self.assertEqual(list(script.answers), [])

    def test_benchmark_tool_runs_and_reports_measurements(self) -> None:
        state, script, stream = make_state(
            self.tmp,
            [
                "md5",  # benchmark algorithm
                "",  # synthetic dataset
                "200",  # count
                "5",  # lookups
                "",  # include legacy baseline yes
                "",  # run benchmark yes
                "",  # pause
            ],
        )
        with mock.patch(
            "socket.create_connection", side_effect=AssertionError("network used")
        ):
            run_benchmark_tool(state)
        output = stream.getvalue()
        self.assertIn("Benchmark Results", output)
        self.assertIn("Peak process memory (OS-reported)", output)
        self.assertIn("OS-reported peak resident memory", output)
        self.assertIn("Lookup accuracy: 5/5", output)
        self.assertIn("MD5", output)
        self.assertIn("Measurements come from this machine", output)
        self.assertEqual(list(script.answers), [])

    def test_diagnostics_tool_is_offline_and_complete(self) -> None:
        state, script, stream = make_state(self.tmp, [""])
        with (
            mock.patch("socket.create_connection", side_effect=AssertionError("network used")),
            mock.patch("socket.socket.connect", side_effect=AssertionError("network used")),
        ):
            run_diagnostics_tool(state)
        output = stream.getvalue()
        self.assertIn("System Diagnostics", output)
        self.assertIn("Application", output)
        self.assertIn(f"H-CRACKER {__version__}", output)
        self.assertIn("Data directory and indexes", output)
        self.assertIn("Hash backends", output)
        self.assertIn("ntlm", output)
        self.assertIn("built in", output)
        self.assertIn("Runtime dependencies", output)
        self.assertIn("nothing is transmitted", output)
        self.assertIn("Notes", output)
        self.assertEqual(list(script.answers), [])

    def test_help_tool_covers_every_topic(self) -> None:
        self.assertEqual(len(HELP_TOPICS), 6)
        answers: list[str] = []
        for index in range(1, len(HELP_TOPICS) + 1):
            answers.extend([str(index), ""])
        answers.append("0")
        state, script, stream = make_state(self.tmp, answers)
        run_help_tool(state)
        output = stream.getvalue()
        for title, _ in HELP_TOPICS.values():
            self.assertIn(title, output)
        self.assertIn("Supported algorithms", output)
        self.assertIn("NTLM is MD4", output)
        self.assertIn("Legal Notice", output)
        self.assertEqual(list(script.answers), [])


class CliEntryPointTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hcracker_cli_entry_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                cli_main.main(argv)
            except SystemExit as exc:
                code = 0 if exc.code is None else int(exc.code)
                return code, out.getvalue(), err.getvalue()
        return 0, out.getvalue(), err.getvalue()

    def test_version_and_entrypoint_routing(self) -> None:
        code, out, _ = self._run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertIn(f"H-CRACKER {__version__}", out)

        with mock.patch("tui.run_tui") as run_tui_mock:
            cli_main.main([])
            run_tui_mock.assert_called_once_with(data_dir=None)
        with mock.patch("tui.run_tui") as run_tui_mock:
            cli_main.main(["tui", "--data-dir", str(self.tmp / "custom")])
            run_tui_mock.assert_called_once_with(data_dir=self.tmp / "custom")
        with mock.patch("tui.run_tui") as run_tui_mock:
            cli_main.main(["--data-dir", str(self.tmp / "custom2"), "tui"])
            run_tui_mock.assert_called_once_with(data_dir=self.tmp / "custom2")
        with mock.patch.object(cli_main, "_interactive_lookup") as legacy_mock:
            cli_main.main(["interactive", "--data-dir", str(self.tmp / "legacy")])
            legacy_mock.assert_called_once_with(self.tmp / "legacy")

    def test_cli_new_algorithms_default_index_and_aliases(self) -> None:
        data_dir = self.tmp / "cli_data"
        wl = self.tmp / "cli_wl.txt"
        wl.write_text("pässwörd\nsecret\n", encoding="utf-8")

        code, out, err = self._run_cli(
            [
                "--data-dir",
                str(data_dir),
                "add-wordlist",
                "--name",
                "cliwl",
                "--path",
                str(wl),
                "--index",
                "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(set(payload["indexes"]), {"md5", "sha1", "sha256"})

        code, out, err = self._run_cli(
            [
                "--data-dir",
                str(data_dir),
                "build-index",
                "cliwl",
                "-a",
                "all",
                "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        built = json.loads(out)
        self.assertEqual(len(built), 9)
        self.assertEqual(
            {entry["algorithm"] for entry in built},
            {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "ntlm", "sha3-256", "sha3-512"},
        )
        manager = WordlistManager(data_dir=data_dir)
        record = manager.get_wordlist("cliwl")
        self.assertEqual(len(record.indexes), 9)

        for algorithm, password in (
            ("sha512", "pässwörd"),
            ("ntlm", "pässwörd"),
            ("sha3-256", "pässwörd"),
            ("sha3-512", "secret"),
            ("sha224", "secret"),
            ("sha384", "secret"),
        ):
            digest_hex = hash_hex(algorithm, password.encode("utf-8"))
            code, out, err = self._run_cli(
                [
                    "--data-dir",
                    str(data_dir),
                    "lookup",
                    digest_hex,
                    "-a",
                    algorithm,
                    "--json",
                ]
            )
            self.assertEqual(code, 0, f"{algorithm}: {err}")
            result = json.loads(out)
            self.assertTrue(result["found"], algorithm)
            self.assertEqual(result["matches"][0]["password"], password)
            self.assertEqual(result["algorithm"], algorithm)

        # Alias accepted by argparse choices.
        sha256_hex = hash_hex("sha256", b"secret")
        code, out, err = self._run_cli(
            ["--data-dir", str(data_dir), "lookup", sha256_hex, "-a", "sha-256", "--json"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["matches"][0]["password"], "secret")

        # Legacy defaults remain: 32 hex -> MD5; 64 hex -> SHA-256; 128 -> SHA-512.
        code, out, _ = self._run_cli(
            [
                "--data-dir",
                str(data_dir),
                "lookup",
                hash_hex("md5", b"secret"),
                "--json",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["algorithm"], "md5")

        # A SHA-256 length digest is not auto-detected as SHA3-256.
        sha3_hex = hash_hex("sha3-256", b"secret")
        code, out, _ = self._run_cli(
            ["--data-dir", str(data_dir), "lookup", sha3_hex, "--json"]
        )
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)["found"])
        self.assertEqual(json.loads(out)["algorithm"], "sha256")

        # Wrong forced algorithm length returns an error instead of guessing.
        code, _, err = self._run_cli(
            [
                "--data-dir",
                str(data_dir),
                "lookup",
                sha256_hex,
                "-a",
                "sha1",
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("requires 40 hex characters", err)


if __name__ == "__main__":
    unittest.main()
