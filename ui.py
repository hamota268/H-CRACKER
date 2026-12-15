"""Lightweight standard-library terminal interface helpers.

The TUI intentionally avoids Rich/Textual so H-CRACKER stays dependency-free
and usable in minimal Python environments.  ANSI color is optional and
automatically disabled for non-TTY output, ``NO_COLOR``, or ``color=never``.
Tables, menus, prompts, and progress indicators degrade to plain ASCII where
Unicode output is not encodable or the terminal is narrow.
"""

from __future__ import annotations

import os
import shutil
import sys
import time
from pathlib import Path
from typing import Callable, Iterable, Sequence

from branding import BANNER, BANNER_TAGLINE, PRODUCT_NAME
from version import __version__

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
BRIGHT_CYAN = "\033[1;36m"

ANSI_COLORS = {
    "red": RED,
    "green": GREEN,
    "yellow": YELLOW,
    "cyan": CYAN,
    "bright_cyan": BRIGHT_CYAN,
    "dim": DIM,
    "bold": BOLD,
}


class InputCancelled(Exception):
    """Raised when the user cancels input (Ctrl+C or closed stdin)."""


class TUIExit(Exception):
    """Raised to leave the interactive application cleanly."""


def _enable_windows_ansi(stream) -> bool:
    if sys.platform != "win32":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_ulong()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        enable_vt = 0x0004
        if mode.value & enable_vt:
            return True
        return bool(kernel32.SetConsoleMode(handle, mode.value | enable_vt))
    except (AttributeError, OSError, ValueError):
        return False


def color_enabled(mode: str, stream: object) -> bool:
    """Decide whether ANSI styling should be emitted for a stream."""
    normalized = mode.strip().lower()
    if normalized == "never":
        return False
    is_tty = bool(getattr(stream, "isatty", lambda: False)())
    if normalized == "always":
        if sys.platform == "win32" and is_tty:
            _enable_windows_ansi(stream)
        return True
    if not is_tty:
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    if "NO_COLOR" in os.environ:
        return False
    if sys.platform == "win32":
        return _enable_windows_ansi(stream)
    return True


def _stream_can_encode(stream: object, text: str) -> bool:
    encoding = getattr(stream, "encoding", None) or "utf-8"
    try:
        text.encode(encoding)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


class Console:
    """Small reusable terminal console with graceful non-TTY fallback."""

    def __init__(
        self,
        *,
        stream=None,
        input_fn: Callable[[str], str] | None = None,
        color_mode: str = "auto",
        columns: int | None = None,
        rows: int | None = None,
        clear_screen: bool = True,
    ) -> None:
        self.stream = stream if stream is not None else sys.stdout
        self.input_fn = input_fn if input_fn is not None else input
        self._fixed_columns = columns
        self._fixed_rows = rows
        self.clear_screen = clear_screen
        self.is_tty = bool(getattr(self.stream, "isatty", lambda: False)())
        self.unicode = _stream_can_encode(self.stream, "█│─✓✗…")
        self.color_mode = color_mode
        self.color = color_enabled(color_mode, self.stream)
        self._progress_active = False
        self._progress_bucket = -1
        self._progress_last_time = 0.0

    # -- capabilities -------------------------------------------------
    def set_color_mode(self, mode: str) -> None:
        self.color_mode = mode
        self.color = color_enabled(mode, self.stream)

    @property
    def columns(self) -> int:
        if self._fixed_columns is not None:
            return max(40, self._fixed_columns)
        try:
            return max(40, shutil.get_terminal_size((100, 30)).columns)
        except OSError:
            return 100

    @property
    def rows(self) -> int:
        if self._fixed_rows is not None:
            return max(10, self._fixed_rows)
        try:
            return max(10, shutil.get_terminal_size((100, 30)).lines)
        except OSError:
            return 30

    def style(self, text: str, color: str) -> str:
        if not self.color:
            return text
        code = ANSI_COLORS.get(color, "")
        return f"{code}{text}{RESET}" if code else text

    def write(self, text: str = "", *, end: str = "\n") -> None:
        try:
            print(text, end=end, file=self.stream, flush=True)
        except UnicodeEncodeError:
            encoding = getattr(self.stream, "encoding", None) or "ascii"
            safe = text.encode(encoding, errors="replace").decode(encoding)
            print(safe, end=end, file=self.stream, flush=True)

    def clear(self) -> None:
        if self.is_tty and self.clear_screen:
            self.write("\033[2J\033[H", end="")

    def restore(self) -> None:
        """Restore terminal attributes after exit or interruption."""
        if self.is_tty:
            try:
                self.write(f"{RESET}\033[?25h", end="")
            except OSError:
                pass

    # -- layout -------------------------------------------------------
    def _truncate(self, text: str, width: int) -> str:
        if width <= 0:
            return ""
        if len(text) <= width:
            return text
        if width == 1:
            return text[:1]
        marker = "…" if self.unicode else "~"
        return text[: width - 1] + marker

    def banner(self) -> None:
        self.write()
        art_lines = BANNER.splitlines()
        art_width = max((len(line) for line in art_lines), default=0)
        if self.unicode and self.columns >= art_width + 2:
            padding = max((self.columns - art_width) // 2, 0)
            for line in art_lines:
                self.write(" " * padding + self.style(line, "green"))
        else:
            self.write(self.style(f"  {PRODUCT_NAME}", "green"))
        tagline = f"{BANNER_TAGLINE}  |  v{__version__}  |  Offline Hash Workbench"
        self.write("  " + self.style(tagline, "bright_cyan"))
        self.write()

    def section(self, title: str, subtitle: str | None = None) -> None:
        self.write()
        line_width = max(20, min(self.columns - 2, 78))
        rule_char = "─" if self.unicode else "-"
        self.write(self.style(title, "bright_cyan"))
        if subtitle:
            self.write(self.style(subtitle, "dim"))
        self.write(self.style(rule_char * min(line_width, max(20, len(title) + 4)), "dim"))

    def _prefix(self, symbol: str, color: str, text: str) -> str:
        marker = symbol if self.unicode else symbol.encode("ascii", errors="replace").decode("ascii")
        return f"{self.style(marker, color)} {text}"

    def info(self, text: str) -> None:
        self.write(self._prefix("i", "cyan", text))

    def success(self, text: str) -> None:
        self.write(self._prefix("✓" if self.unicode else "+", "green", text))

    def warn(self, text: str) -> None:
        self.write(self._prefix("!", "yellow", text))

    def error(self, text: str) -> None:
        self.write(self._prefix("✗" if self.unicode else "x", "red", text))

    def kv(self, pairs: Sequence[tuple[str, object]]) -> None:
        if not pairs:
            return
        labels = [str(key) for key, _ in pairs]
        key_width = min(max(len(label) for label in labels), 24)
        value_width = max(10, self.columns - key_width - 4)
        for key, value in pairs:
            label = self._truncate(str(key), key_width)
            val = self._truncate(str(value), value_width)
            self.write(f"  {self.style(label.ljust(key_width), 'dim')}  {val}")

    def table(
        self,
        headers: Sequence[str],
        rows: Iterable[Sequence[object]],
        *,
        aligns: Sequence[str] | None = None,
        max_width: int | None = None,
    ) -> None:
        columns = list(headers)
        data = [[("" if cell is None else str(cell)) for cell in row] for row in rows]
        if not columns:
            return
        ncols = len(columns)
        for row in data:
            if len(row) != ncols:
                raise ValueError("Table rows must match the header column count.")
        widths = [len(str(header)) for header in columns]
        for row in data:
            for index, cell in enumerate(row):
                widths[index] = max(widths[index], len(cell))

        available = max_width if max_width is not None else self.columns - 2
        sep_width = 3 * (ncols - 1)
        min_width = 4
        while sum(widths) + sep_width > available:
            widest = max(range(ncols), key=lambda i: widths[i])
            if widths[widest] <= min_width:
                break
            widths[widest] -= 1

        alignments = list(aligns) if aligns else ["l"] * ncols

        def format_row(cells: Sequence[str]) -> str:
            parts: list[str] = []
            for index, cell in enumerate(cells):
                text = self._truncate(cell, widths[index])
                if alignments[index] == "r":
                    parts.append(text.rjust(widths[index]))
                elif alignments[index] == "c":
                    parts.append(text.center(widths[index]))
                else:
                    parts.append(text.ljust(widths[index]))
            return " " + " | ".join(parts).rstrip()

        header_line = format_row([str(header) for header in columns])
        self.write(self.style(header_line, "bold"))
        if self.unicode:
            self.write(" " + "-+-".join("-" * width for width in widths))
        else:
            self.write(" " + "-+-".join("-" * width for width in widths))
        for row in data:
            self.write(format_row(row))

    # -- prompts ------------------------------------------------------
    def _read(self, prompt_text: str) -> str:
        try:
            return self.input_fn(prompt_text)
        except KeyboardInterrupt as exc:
            raise InputCancelled("Cancelled.") from exc
        except EOFError as exc:
            raise InputCancelled("Input closed.") from exc

    def ask(self, prompt: str, *, default: str | None = None) -> str:
        hint = f" [{default}]" if default not in (None, "") else ""
        raw = self._read(f"{prompt}{hint}: ").strip()
        if raw == "" and default is not None:
            return default
        return raw

    def ask_line(self, prompt: str) -> str:
        """Read a line without trimming leading or trailing spaces."""
        return self._read(f"{prompt}: ").rstrip("\r\n")

    def choose(
        self,
        prompt: str,
        options: Sequence[tuple[object, str]],
        *,
        default: object | None = None,
    ) -> object | None:
        """Choose one option by number (0 cancels). Returns the option value."""
        if not options:
            return None
        self.write(prompt)
        for index, (_, label) in enumerate(options, start=1):
            self.write(f"  {index}) {label}")
        self.write("  0) Cancel")
        default_index: int | None = None
        if default is not None:
            for index, (value, _) in enumerate(options, start=1):
                if value == default:
                    default_index = index
                    break
        default_str = str(default_index) if default_index is not None else None
        while True:
            raw = self.ask("Choice", default=default_str)
            if raw == "0":
                return None
            if raw.isdigit():
                index = int(raw)
                if 1 <= index <= len(options):
                    return options[index - 1][0]
            self.warn(f"Enter a number from 0 to {len(options)}.")

    def confirm(self, prompt: str, *, default: bool = False) -> bool:
        hint = "[Y/n]" if default else "[y/N]"
        while True:
            raw = self._read(f"{prompt} {hint}: ").strip().lower()
            if raw == "":
                return default
            if raw in {"y", "yes"}:
                return True
            if raw in {"n", "no"}:
                return False
            self.warn("Enter y or n.")

    def ask_int(
        self, prompt: str, *, default: int, minimum: int, maximum: int
    ) -> int:
        while True:
            raw = self.ask(prompt, default=str(default))
            try:
                value = int(raw)
            except ValueError:
                self.warn(f"Enter an integer between {minimum} and {maximum}.")
                continue
            if minimum <= value <= maximum:
                return value
            self.warn(f"Enter an integer between {minimum} and {maximum}.")

    def pause(self, message: str = "Press Enter to continue") -> None:
        try:
            self._read(f"{message}... ")
        except InputCancelled:
            return

    # -- menus --------------------------------------------------------
    def menu(
        self,
        title: str,
        items: Sequence[tuple[str, str, str]],
        *,
        back_label: str = "Back",
        subtitle: str | None = None,
    ) -> str:
        """Render a keyed menu and return the chosen key.

        Keys are supplied by the caller (``1``..``9``, ``0``).  Selection
        loops until a valid key is entered or the user cancels.
        """
        self.section(title, subtitle)
        key_width = max((len(key) for key, _, _ in items), default=1)
        for key, label, description in items:
            row = f"  [{key:>{key_width}}] {label:<30} {description}"
            self.write(self._truncate(row, max(40, self.columns - 1)))
        if back_label:
            self.write(f"  [{0:>{key_width}}] {back_label}")
        self.write()
        valid = {key for key, _, _ in items}
        while True:
            raw = self.ask("Select")
            if raw in valid:
                return raw
            if raw == "0" and back_label:
                return "0"
            self.warn("Invalid selection.")

    # -- progress -----------------------------------------------------
    def progress_update(
        self, label: str, done: int, total: int | None, *, extra: str = ""
    ) -> None:
        """Show real progress from a callback; never simulates completion."""
        if total is not None and total > 0:
            fraction = max(0.0, min(1.0, done / total))
            pct = int(fraction * 100)
        else:
            fraction = 0.0
            pct = None
        suffix = f" {extra}" if extra else ""
        if self.is_tty:
            bar_width = max(10, min(28, self.columns - 50))
            if pct is not None:
                filled = int(bar_width * fraction)
                bar_char = "█" if self.unicode else "#"
                empty_char = "░" if self.unicode else "-"
                bar = bar_char * filled + empty_char * (bar_width - filled)
                pct_text = f"{pct:3d}%"
            else:
                bar = ""
                pct_text = "..."
            now = time.monotonic()
            if now - self._progress_last_time < 0.08 and pct not in (0, 100):
                return
            self._progress_last_time = now
            text = f"{label} [{bar}] {pct_text}{suffix}"
            self.write("\r\033[2K" + self._truncate(text, self.columns - 1), end="")
            self._progress_active = True
            return
        # Non-interactive fallback: report at 10% steps to avoid log spam.
        bucket = pct // 10 if pct is not None else 0
        if bucket == self._progress_bucket:
            return
        self._progress_bucket = bucket
        if pct is None:
            self.write(f"  {label}: started{suffix}")
        else:
            self.write(f"  {label}: {pct}%{suffix}")

    def progress_finish(self) -> None:
        if self._progress_active:
            self.write("\r\033[2K", end="")
            self._progress_active = False
        self._progress_bucket = -1

    # -- misc ---------------------------------------------------------
    def help_path(self) -> Path:
        return Path(__file__).resolve().parent / "README.md"
