"""Tests for the centralized algorithm registry, NTLM/MD4, and identification."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hash_algorithms import (  # noqa: E402
    ALGORITHM_CHOICES,
    ALGORITHM_NAMES,
    ALGORITHMS,
    ALGO_IDS,
    ALL_ALGORITHMS,
    CANDIDATES_BY_HEX_LENGTH,
    DIGEST_SIZES,
    HEX_LENGTHS,
    PREFERRED_BY_HEX_LENGTH,
    RECORD_SIZES,
    PasswordEncodingError,
    digest_password_bytes,
    digest_password_text,
    get_algorithm,
    hash_hex,
    is_supported_algorithm,
    md4_digest,
    ntlm_digest,
    resolve_algorithm,
)
from hash_identify import (  # noqa: E402
    hash_matches_algorithm,
    identify_hash,
    preferred_algorithm,
    resolve_algorithm_for_hash,
)


class AlgorithmRegistryTests(unittest.TestCase):
    def test_registry_is_single_source_of_truth(self) -> None:
        expected = [
            "md5",
            "sha1",
            "sha224",
            "sha256",
            "sha384",
            "sha512",
            "ntlm",
            "sha3-256",
            "sha3-512",
        ]
        self.assertEqual(list(ALGORITHM_NAMES), expected)
        self.assertEqual(list(ALL_ALGORITHMS), expected)
        self.assertEqual(len(ALGORITHMS), 9)
        for algorithm in ALGORITHMS:
            self.assertEqual(algorithm.hex_length, algorithm.digest_size * 2)
            self.assertEqual(algorithm.record_size, algorithm.digest_size + 12)
            # HCIDX002 header stores algorithm ID and record size in 1-byte fields.
            self.assertGreaterEqual(algorithm.algorithm_id, 1)
            self.assertLessEqual(algorithm.algorithm_id, 255)
            self.assertGreaterEqual(algorithm.record_size, 1)
            self.assertLessEqual(algorithm.record_size, 255)
            self.assertEqual(DIGEST_SIZES[algorithm.name], algorithm.digest_size)
            self.assertEqual(RECORD_SIZES[algorithm.name], algorithm.record_size)
            self.assertEqual(HEX_LENGTHS[algorithm.name], algorithm.hex_length)
            self.assertEqual(ALGO_IDS[algorithm.name], algorithm.algorithm_id)

        # Legacy IDs and sizes are unchanged.
        self.assertEqual(ALGO_IDS["md5"], 1)
        self.assertEqual(ALGO_IDS["sha1"], 2)
        self.assertEqual(ALGO_IDS["sha256"], 3)
        self.assertEqual(RECORD_SIZES["md5"], 28)
        self.assertEqual(RECORD_SIZES["sha1"], 32)
        self.assertEqual(RECORD_SIZES["sha256"], 44)

        # New IDs are unique and distinct from legacy IDs.
        ids = [algorithm.algorithm_id for algorithm in ALGORITHMS]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(ALGO_IDS["sha224"], 4)
        self.assertEqual(ALGO_IDS["sha384"], 5)
        self.assertEqual(ALGO_IDS["sha512"], 6)
        self.assertEqual(ALGO_IDS["ntlm"], 7)
        self.assertEqual(ALGO_IDS["sha3-256"], 8)
        self.assertEqual(ALGO_IDS["sha3-512"], 9)
        self.assertEqual(RECORD_SIZES["ntlm"], 28)
        self.assertEqual(RECORD_SIZES["sha512"], 76)
        self.assertEqual(RECORD_SIZES["sha3-512"], 76)

    def test_aliases_and_errors(self) -> None:
        self.assertEqual(resolve_algorithm("SHA-256").name, "sha256")
        self.assertEqual(resolve_algorithm(" sha-224 ").name, "sha224")
        self.assertEqual(resolve_algorithm("sha3_256").name, "sha3-256")
        self.assertEqual(resolve_algorithm("sha-3-512").name, "sha3-512")
        self.assertEqual(resolve_algorithm("nt-hash").name, "ntlm")
        self.assertEqual(get_algorithm("md-5").name, "md5")
        self.assertIn("sha-256", ALGORITHM_CHOICES)
        self.assertIn("ntlm", ALGORITHM_CHOICES)
        for alias in ALGORITHM_CHOICES:
            self.assertTrue(is_supported_algorithm(alias))
        self.assertFalse(is_supported_algorithm("bcrypt"))
        with self.assertRaisesRegex(ValueError, "Unsupported algorithm"):
            resolve_algorithm("bcrypt")

    def test_md4_rfc1320_vectors(self) -> None:
        vectors = {
            b"": "31d6cfe0d16ae931b73c59d7e0c089c0",
            b"a": "bde52cb31de33e46245e05fbdbd6fb24",
            b"abc": "a448017aaf21d8525fc10ae87aa6729d",
            b"message digest": "d9130a8164549fe818874806e1c7014b",
            b"abcdefghijklmnopqrstuvwxyz": "d79e1c308aa5bbcdeea8ed63df412da9",
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789": (
                "043f8582f241db351ce627e153e7f0e4"
            ),
            b"1234567890" * 8: "e33b4ddc9c38f2199c3e7b164fcc0536",
        }
        for message, expected in vectors.items():
            with self.subTest(message=message[:20]):
                self.assertEqual(md4_digest(message).hex(), expected)

    def test_ntlm_known_vectors(self) -> None:
        vectors = {
            "": "31d6cfe0d16ae931b73c59d7e0c089c0",
            "password": "8846f7eaee8fb117ad06bdd830b7586c",
            "123456": "32ed87bdb5fdc5e9cba88547376818d4",
            "Password123": "58a478135a93ac3bf058a5ea0e8fdb71",
            "abc": "e0fba38268d0ec66ef1cb452d5885e53",
        }
        for password, expected in vectors.items():
            with self.subTest(password=password):
                self.assertEqual(
                    digest_password_text("ntlm", password).hex(), expected
                )
                self.assertEqual(
                    hash_hex("ntlm", password.encode("utf-8")), expected
                )
        # NTLM is MD4 over UTF-16LE, and is case/space sensitive.
        self.assertEqual(
            digest_password_text("ntlm", "pässwörd").hex(),
            md4_digest("pässwörd".encode("utf-16-le")).hex(),
        )
        self.assertNotEqual(
            digest_password_text("ntlm", "Pass").hex(),
            digest_password_text("ntlm", "pass").hex(),
        )
        self.assertNotEqual(
            digest_password_text("ntlm", "pass").hex(),
            digest_password_text("ntlm", "pass ").hex(),
        )

    def test_ntlm_rejects_invalid_utf8_without_replacement(self) -> None:
        for bad in (b"bad\xffline", b"\xc3\x28", b"\x80abc"):
            with self.subTest(bad=bad):
                with self.assertRaises(PasswordEncodingError):
                    digest_password_bytes("ntlm", bad)
                with self.assertRaises(PasswordEncodingError):
                    ntlm_digest(bad)
        # A valid UTF-8 encoding of the same visible text is accepted and hashes
        # the decoded text as UTF-16LE (no replacement characters involved).
        self.assertEqual(
            digest_password_bytes("ntlm", "päss".encode("utf-8")),
            md4_digest("päss".encode("utf-16-le")),
        )

    def test_standard_algorithms_match_hashlib_and_preserve_bytes(self) -> None:
        sample = b"  MiXeD Case\tpassword with spaces  "
        for name in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3-256", "sha3-512"):
            with self.subTest(algorithm=name):
                expected = hashlib.new(name.replace("-", "_"), sample).hexdigest()
                self.assertEqual(hash_hex(name, sample), expected)
                self.assertEqual(digest_password_text(name, sample.decode("utf-8")).hex(), expected)
        # No trimming/normalization for standard algorithms.
        self.assertNotEqual(
            digest_password_bytes("sha256", b" pass"),
            digest_password_bytes("sha256", b"pass"),
        )
        self.assertNotEqual(
            digest_password_bytes("md5", b"Pass"),
            digest_password_bytes("md5", b"pass"),
        )


class HashIdentifyTests(unittest.TestCase):
    def test_candidate_maps_and_ambiguous_lengths(self) -> None:
        expected = {
            32: ("md5", "ntlm"),
            40: ("sha1",),
            56: ("sha224",),
            64: ("sha256", "sha3-256"),
            96: ("sha384",),
            128: ("sha512", "sha3-512"),
        }
        self.assertEqual(dict(CANDIDATES_BY_HEX_LENGTH), expected)
        self.assertEqual(PREFERRED_BY_HEX_LENGTH[32], "md5")
        self.assertEqual(PREFERRED_BY_HEX_LENGTH[64], "sha256")
        self.assertEqual(PREFERRED_BY_HEX_LENGTH[128], "sha512")
        for length, candidates in expected.items():
            raw = "ab" * (length // 2)
            result = identify_hash(raw)
            self.assertTrue(result.valid_hex)
            self.assertTrue(result.supported)
            self.assertEqual(result.hex_length, length)
            self.assertEqual(result.candidates, candidates)
            self.assertEqual(result.ambiguous, len(candidates) > 1)
            self.assertEqual(result.preferred, preferred_algorithm(result))
            if len(candidates) > 1:
                self.assertTrue(any("ambiguous" in note for note in result.notes))
            self.assertTrue(any("only on hexadecimal syntax and digest length" in note for note in result.notes))
        # A 32-char digest is never reported as uniquely MD5 or NTLM.
        ambiguous = identify_hash("0123456789abcdef0123456789abcdef")
        self.assertTrue(ambiguous.ambiguous)
        self.assertIn("MD5, NTLM", ambiguous.summary())
        self.assertTrue(any("MD5 and NTLM" in note for note in ambiguous.notes))

    def test_normalization_and_invalid_inputs(self) -> None:
        result = identify_hash("  ABCDEF0123456789ABCDEF0123456789  ")
        self.assertTrue(result.valid_hex)
        self.assertEqual(result.normalized, "abcdef0123456789abcdef0123456789")
        self.assertEqual(result.candidates, ("md5", "ntlm"))

        empty = identify_hash("   ")
        self.assertFalse(empty.valid_hex)
        self.assertFalse(empty.supported)
        self.assertIn("empty", (empty.error or "").lower())

        non_hex = identify_hash("g" * 32)
        self.assertFalse(non_hex.valid_hex)
        self.assertFalse(non_hex.supported)
        self.assertIn("hexadecimal", non_hex.error or "")

        internal_space = identify_hash("ab" * 15 + " cd")
        self.assertFalse(internal_space.valid_hex)

        unsupported = identify_hash("abcd")
        self.assertTrue(unsupported.valid_hex)
        self.assertFalse(unsupported.supported)
        self.assertIn("No supported algorithm", unsupported.error or "")
        self.assertIn("32", unsupported.error or "")

    def test_resolution_is_separate_from_identification(self) -> None:
        md5_like = identify_hash("ab" * 16)
        self.assertEqual(resolve_algorithm_for_hash(md5_like), "md5")
        self.assertEqual(resolve_algorithm_for_hash(md5_like, "ntlm"), "ntlm")
        self.assertEqual(resolve_algorithm_for_hash(md5_like, "NTLM"), "ntlm")
        with self.assertRaisesRegex(ValueError, "requires 40 hex characters"):
            resolve_algorithm_for_hash(md5_like, "sha1")
        with self.assertRaises(ValueError):
            resolve_algorithm_for_hash(identify_hash("not-hex"), "md5")
        with self.assertRaises(ValueError):
            resolve_algorithm_for_hash(identify_hash("abcd"))
        self.assertTrue(hash_matches_algorithm("ab" * 64, "sha512"))
        self.assertTrue(hash_matches_algorithm("AB" * 64, "sha3-512"))
        self.assertFalse(hash_matches_algorithm("ab" * 64, "sha256"))
        self.assertFalse(hash_matches_algorithm("xyz", "md5"))


if __name__ == "__main__":
    unittest.main()
