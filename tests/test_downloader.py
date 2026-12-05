"""Tests for resumable HTTP downloads, disk-space checks, and safe archive extraction."""

from __future__ import annotations

import hashlib
import http.server
import io
import shutil
import subprocess
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from downloader import (
    ArchiveError,
    ArchiveSecurityError,
    DownloadError,
    InsufficientDiskSpaceError,
    compute_file_sha256,
    download_file,
    extract_archive_safely,
    validate_member_path,
)


class _RangeRequestHandler(http.server.BaseHTTPRequestHandler):
    """Test HTTP server supporting Range requests and optional forced truncation."""

    payload: bytes = b""
    cut_after: int | None = None
    requests_seen: list[dict] = []

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        range_header = self.headers.get("Range")
        self.__class__.requests_seen.append({"path": self.path, "range": range_header})
        data = self.__class__.payload
        total = len(data)

        if range_header and range_header.startswith("bytes="):
            start_str = range_header.split("=", 1)[1].split("-", 1)[0]
            start = int(start_str)
            if start >= total:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{total}")
                self.end_headers()
                return
            chunk = data[start:]
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{total - 1}/{total}")
            self.send_header("Content-Length", str(len(chunk)))
            self.send_header("ETag", '"test-etag-1"')
            self.end_headers()
            self.wfile.write(chunk)
            return

        self.send_response(200)
        self.send_header("Content-Length", str(total))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("ETag", '"test-etag-1"')
        self.end_headers()
        if self.__class__.cut_after is not None:
            cut = self.__class__.cut_after
            self.__class__.cut_after = None
            self.wfile.write(data[:cut])
            self.wfile.flush()
            self.close_connection = True
            return
        self.wfile.write(data)


class DownloaderAndArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hcracker_dl_test_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_resumable_download_and_sha256_verification(self) -> None:
        payload = b"alpha\nbeta\ngamma\n" * 4096
        expected_sha = hashlib.sha256(payload).hexdigest()

        class Handler(_RangeRequestHandler):
            pass

        Handler.payload = payload
        Handler.cut_after = len(payload) // 3
        Handler.requests_seen = []

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            dest = self.tmp / "breach.txt.7z"
            url = f"http://127.0.0.1:{port}/breach.txt.7z"

            # First attempt gets truncated mid-stream and leaves .part file behind
            with self.assertRaises(DownloadError):
                download_file(url, dest, retries=1, show_progress=False)

            part_file = dest.with_name(dest.name + ".part")
            self.assertTrue(part_file.is_file())
            self.assertEqual(part_file.stat().st_size, len(payload) // 3)
            self.assertFalse(dest.exists())

            # Second attempt resumes from existing .part via Range header
            result = download_file(
                url,
                dest,
                expected_sha256=expected_sha,
                resume=True,
                retries=1,
                show_progress=False,
            )
            self.assertTrue(result.resumed)
            self.assertEqual(result.sha256, expected_sha)
            self.assertEqual(dest.read_bytes(), payload)
            self.assertFalse(part_file.exists())
            self.assertTrue(any(req["range"] for req in Handler.requests_seen))
        finally:
            server.shutdown()
            server.server_close()

    def test_download_checksum_mismatch_rejected(self) -> None:
        class Handler(_RangeRequestHandler):
            pass

        Handler.payload = b"hello world\n"
        Handler.cut_after = None
        Handler.requests_seen = []

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            dest = self.tmp / "sample.txt"
            with self.assertRaises(DownloadError):
                download_file(
                    f"http://127.0.0.1:{port}/sample.txt",
                    dest,
                    expected_sha256="0" * 64,
                    retries=1,
                    show_progress=False,
                )
            self.assertFalse(dest.exists())
        finally:
            server.shutdown()
            server.server_close()

    def test_insufficient_disk_space_detected_before_download_and_extraction(self) -> None:
        zip_path = self.tmp / "small.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("breach.txt", "password123\n" * 100)

        fake_usage = shutil._ntuple_diskusage(1000, 999, 1)  # 1 byte free
        with mock.patch("downloader.shutil.disk_usage", return_value=fake_usage):
            with self.assertRaises(InsufficientDiskSpaceError):
                extract_archive_safely(
                    zip_path, self.tmp / "out.txt", expected_filename="breach.txt"
                )

    def test_path_traversal_and_unsafe_archive_entries_rejected(self) -> None:
        with self.assertRaises(ArchiveSecurityError):
            validate_member_path("../evil.txt", self.tmp)
        with self.assertRaises(ArchiveSecurityError):
            validate_member_path("/etc/passwd", self.tmp)
        with self.assertRaises(ArchiveSecurityError):
            validate_member_path("C:\\Windows\\system32\\cmd.exe", self.tmp)
        with self.assertRaises(ArchiveSecurityError):
            validate_member_path("sub/../../escape.txt", self.tmp)

        malicious_zip = self.tmp / "evil.zip"
        with zipfile.ZipFile(malicious_zip, "w") as zf:
            zf.writestr("../escape.txt", "bad")
            zf.writestr("breach.txt", "good\n")

        with self.assertRaises(ArchiveSecurityError):
            extract_archive_safely(
                malicious_zip,
                self.tmp / "breach.txt",
                expected_filename="breach.txt",
            )
        self.assertFalse((self.tmp / "breach.txt").exists())

        symlink_zip = self.tmp / "symlink.zip"
        with zipfile.ZipFile(symlink_zip, "w") as zf:
            info = zipfile.ZipInfo("breach.txt")
            info.create_system = 3
            info.external_attr = (0o120777 << 16)
            zf.writestr(info, "/etc/passwd")

        with self.assertRaises(ArchiveSecurityError):
            extract_archive_safely(
                symlink_zip,
                self.tmp / "breach.txt",
                expected_filename="breach.txt",
            )

    def test_corrupted_archive_and_missing_expected_member(self) -> None:
        corrupt = self.tmp / "corrupt.7z"
        corrupt.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\xff" * 64)
        with self.assertRaises(ArchiveError):
            extract_archive_safely(corrupt, self.tmp / "out.txt", expected_filename="breach.txt")

        wrong_zip = self.tmp / "other.zip"
        with zipfile.ZipFile(wrong_zip, "w") as zf:
            zf.writestr("something_else.txt", "abc\n")
        with self.assertRaises(ArchiveSecurityError):
            extract_archive_safely(wrong_zip, self.tmp / "breach.txt", expected_filename="breach.txt")

    def test_7z_extraction_when_backend_available(self) -> None:
        tar_exe = shutil.which("bsdtar") or shutil.which("tar")
        sevenz_exe = shutil.which("7z") or shutil.which("7za")
        src_txt = self.tmp / "breach.txt"
        src_txt.write_bytes(b"letmein\n123456\n  spaced  \n")
        archive_7z = self.tmp / "breach.txt.7z"

        created = False
        if sevenz_exe:
            proc = subprocess.run(
                [sevenz_exe, "a", str(archive_7z), str(src_txt)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
            )
            created = proc.returncode == 0
        elif tar_exe:
            ver = subprocess.run(
                [tar_exe, "--version"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )
            if "bsdtar" in (ver.stdout + ver.stderr).lower():
                proc = subprocess.run(
                    [tar_exe, "-a", "-cf", str(archive_7z), "-C", str(self.tmp), "breach.txt"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    check=False,
                )
                created = proc.returncode == 0

        if not created:
            self.skipTest("No local 7z/bsdtar archive creator available in this environment")

        extracted = self.tmp / "extracted_breach.txt"
        extract_archive_safely(archive_7z, extracted, expected_filename="breach.txt")
        self.assertEqual(extracted.read_bytes(), src_txt.read_bytes())
        self.assertEqual(compute_file_sha256(extracted), compute_file_sha256(src_txt))


if __name__ == "__main__":
    unittest.main()
