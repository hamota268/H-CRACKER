"""Local system information helpers used by diagnostics and benchmarks.

All values are read from the local machine.  H-CRACKER never transmits any of
this information.  Functions return ``None`` when a value cannot be measured,
so reports can distinguish "unknown" from a real measurement.
"""

from __future__ import annotations

import ctypes
import os
import platform
import shutil
import sys
from pathlib import Path


def cpu_count() -> int | None:
    """Return the logical CPU count where available."""
    try:
        return os.cpu_count()
    except (NotImplementedError, OSError):
        return None


def cpu_model() -> str:
    """Return a best-effort CPU model description."""
    if sys.platform == "win32":
        identifier = os.environ.get("PROCESSOR_IDENTIFIER", "").strip()
        if identifier:
            return identifier
    if sys.platform.startswith("linux"):
        try:
            for line in Path("/proc/cpuinfo").read_text(
                encoding="utf-8", errors="replace"
            ).splitlines():
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
        except OSError:
            pass
    processor = platform.processor().strip()
    if processor:
        return processor
    machine = platform.machine().strip()
    return machine or "unknown"


class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("PageFaultCount", ctypes.c_ulong),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _windows_memory() -> tuple[int | None, int | None]:
    try:
        status = _MemoryStatusEx()
        status.dwLength = ctypes.sizeof(_MemoryStatusEx)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return int(status.ullTotalPhys), int(status.ullAvailPhys)
    except (AttributeError, OSError, ValueError):
        pass
    return None, None


def _unix_memory() -> tuple[int | None, int | None]:
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
        total = os.sysconf("SC_PHYS_PAGES") * page_size
        available = os.sysconf("SC_AVPHYS_PAGES") * page_size
        return int(total), int(available)
    except (AttributeError, OSError, ValueError):
        pass

    if sys.platform.startswith("linux"):
        values: dict[str, int] = {}
        try:
            for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                key, _, rest = line.partition(":")
                amount = rest.strip().split(" ")[0]
                if amount.isdigit():
                    values[key] = int(amount) * 1024
        except OSError:
            return None, None
        return values.get("MemTotal"), values.get("MemAvailable")
    return None, None


def total_memory_bytes() -> int | None:
    """Return installed physical memory in bytes, if measurable."""
    if sys.platform == "win32":
        return _windows_memory()[0]
    return _unix_memory()[0]


def available_memory_bytes() -> int | None:
    """Return currently available physical memory in bytes, if measurable."""
    if sys.platform == "win32":
        return _windows_memory()[1]
    return _unix_memory()[1]


def _windows_process_memory() -> tuple[int | None, int | None]:
    try:
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_ProcessMemoryCounters),
            wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        counters = _ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        process = kernel32.GetCurrentProcess()
        if psapi.GetProcessMemoryInfo(process, ctypes.byref(counters), counters.cb):
            return int(counters.WorkingSetSize), int(counters.PeakWorkingSetSize)
    except (AttributeError, OSError, TypeError, ValueError):
        pass
    return None, None


def process_memory_bytes() -> int | None:
    """Return the process working set (current resident memory), if measurable."""
    if sys.platform == "win32":
        return _windows_process_memory()[0]
    if sys.platform.startswith("linux"):
        try:
            for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
        except (OSError, IndexError, ValueError):
            pass
    return None


def process_peak_memory_bytes() -> int | None:
    """Return peak resident memory for this process, if measurable.

    On Windows this is the peak working set reported by the OS.  On Unix it is
    ``ru_maxrss`` from :mod:`resource`.  It includes the interpreter, native
    allocations, and memory-mapped pages touched so far.
    """
    if sys.platform == "win32":
        return _windows_process_memory()[1]
    try:
        import resource

        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        if sys.platform == "darwin":
            return int(peak)
        return int(peak) * 1024
    except (ImportError, OSError, ValueError):
        return None


def executable_available(*names: str) -> str | None:
    """Return the first executable found on PATH, or None."""
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def python_summary() -> str:
    return f"Python {platform.python_version()} ({platform.python_implementation()})"
