"""Centralized hash algorithm registry and digest generation.

The rest of H-CRACKER derives digest sizes, index record layouts, CLI choices,
identification candidates, and benchmark defaults from this module.  Keeping a
single registry avoids scattered hard-coded algorithm lists and makes the index
format and the user interface agree by construction.

Password input policy
---------------------
Standard algorithms hash the exact bytes of each wordlist line: no trimming,
case folding, decoding, or Unicode normalization happens.

NTLM is different.  A Windows NTLM password hash is ``MD4(UTF-16LE(password))``.
Wordlist lines are therefore decoded with **strict UTF-8** and must be valid
text before they can be converted to UTF-16LE.  Invalid UTF-8 lines are not
replaced, guessed, or silently hashed: the index builder counts them as
malformed and skips them, with a sample reported to the user.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Callable

__all__ = [
    "ALGORITHM_CHOICES",
    "ALGORITHM_NAMES",
    "ALGORITHMS",
    "ALGO_IDS",
    "ALL_ALGORITHMS",
    "CANDIDATES_BY_HEX_LENGTH",
    "DEFAULT_ALGORITHM",
    "DIGEST_SIZES",
    "HASH_ALGORITHMS",
    "HASH_CONSTRUCTORS",
    "HEX_LENGTHS",
    "LEGACY_ALGORITHMS",
    "PREFERRED_BY_HEX_LENGTH",
    "RECORD_SIZES",
    "HashAlgorithm",
    "PasswordEncodingError",
    "digest_password_bytes",
    "digest_password_text",
    "get_algorithm",
    "hash_hex",
    "is_supported_algorithm",
    "md4_digest",
    "ntlm_digest",
    "resolve_algorithm",
]

DEFAULT_ALGORITHM = "sha256"
LEGACY_ALGORITHMS = ("md5", "sha1", "sha256")


class PasswordEncodingError(ValueError):
    """Raised when a wordlist password cannot be hashed under the algorithm policy."""


def _rol(value: int, shift: int) -> int:
    value &= 0xFFFFFFFF
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


def md4_digest(data: bytes) -> bytes:
    """Return the RFC 1320 MD4 digest of ``data``.

    Python's :mod:`hashlib` does not expose MD4 on modern OpenSSL builds, so
    H-CRACKER ships this small, dependency-free implementation for NTLM.
    """
    message = bytearray(data)
    bit_length = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    message.append(0x80)
    while len(message) % 64 != 56:
        message.append(0x00)
    message += struct.pack("<Q", bit_length)

    h0 = 0x67452301
    h1 = 0xEFCDAB89
    h2 = 0x98BADCFE
    h3 = 0x10325476

    for offset in range(0, len(message), 64):
        x = struct.unpack("<16I", message[offset : offset + 64])
        a, b, c, d = h0, h1, h2, h3

        # Round 1: F(b, c, d) with shifts 3, 7, 11, 19.
        for index in range(16):
            shift = (3, 7, 11, 19)[index % 4]
            f = (b & c) | (~b & d)
            a = _rol(a + f + x[index], shift)
            a, b, c, d = d, a, b, c

        # Round 2: G(b, c, d) with shifts 3, 5, 9, 13.
        for position, index in enumerate(
            (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
        ):
            shift = (3, 5, 9, 13)[position % 4]
            g = (b & c) | (b & d) | (c & d)
            a = _rol(a + g + x[index] + 0x5A827999, shift)
            a, b, c, d = d, a, b, c

        # Round 3: H(b, c, d) with shifts 3, 9, 11, 15.
        for position, index in enumerate(
            (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        ):
            shift = (3, 9, 11, 15)[position % 4]
            h = b ^ c ^ d
            a = _rol(a + h + x[index] + 0x6ED9EBA1, shift)
            a, b, c, d = d, a, b, c

        h0 = (h0 + a) & 0xFFFFFFFF
        h1 = (h1 + b) & 0xFFFFFFFF
        h2 = (h2 + c) & 0xFFFFFFFF
        h3 = (h3 + d) & 0xFFFFFFFF

    return struct.pack("<4I", h0, h1, h2, h3)


def ntlm_digest(password_bytes: bytes) -> bytes:
    """Return the NTLM hash for a UTF-8 wordlist line.

    Raises:
        PasswordEncodingError: if the line is not valid UTF-8.  No Unicode
            replacement or normalization is performed.
    """
    try:
        text = password_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise PasswordEncodingError(
            "password line is not valid UTF-8 (required for NTLM/UTF-16LE hashing)"
        ) from exc
    return md4_digest(text.encode("utf-16-le"))


@dataclass(frozen=True)
class HashAlgorithm:
    """Immutable metadata and digest function for one supported algorithm."""

    name: str
    display_name: str
    aliases: tuple[str, ...]
    digest_size: int
    algorithm_id: int
    backend: str
    digest_function: Callable[[bytes], bytes]
    input_policy: str
    description: str

    @property
    def hex_length(self) -> int:
        """Expected number of hexadecimal characters in a digest string."""
        return self.digest_size * 2

    @property
    def record_size(self) -> int:
        """HCIDX002 record size: digest + uint64 offset + uint32 length."""
        return self.digest_size + 12

    @property
    def ntlm(self) -> bool:
        return self.name == "ntlm"

    def digest(self, password_bytes: bytes) -> bytes:
        """Hash raw wordlist bytes under this algorithm's input policy."""
        return self.digest_function(password_bytes)

    def digest_text(self, password_text: str) -> bytes:
        """Hash a Python string supplied by the user or a test vector."""
        if self.ntlm:
            return md4_digest(password_text.encode("utf-16-le"))
        return self.digest_function(password_text.encode("utf-8"))

    def describe_index_record(self) -> str:
        return (
            f"{self.digest_size} B digest + 8 B offset + 4 B length "
            f"= {self.record_size} B per unique entry"
        )


_STANDARD_POLICY = (
    "Password line bytes are hashed exactly as stored. No trimming, decoding, "
    "case folding, or Unicode normalization is applied."
)
_NTLM_POLICY = (
    "Password lines are decoded as strict UTF-8, then encoded as UTF-16LE before "
    "MD4 (Microsoft NTLM). Invalid UTF-8 lines are skipped and reported as "
    "malformed; no replacement characters or Unicode normalization are applied."
)


def _hasher(name: str) -> Callable[[bytes], bytes]:
    constructor = getattr(hashlib, name)

    def _digest(data: bytes) -> bytes:
        return constructor(data).digest()

    return _digest


ALGORITHMS: tuple[HashAlgorithm, ...] = (
    HashAlgorithm(
        name="md5",
        display_name="MD5",
        aliases=("md-5",),
        digest_size=16,
        algorithm_id=1,
        backend="hashlib",
        digest_function=_hasher("md5"),
        input_policy=_STANDARD_POLICY,
        description="Legacy 128-bit digest; still common in breach data and older applications.",
    ),
    HashAlgorithm(
        name="sha1",
        display_name="SHA-1",
        aliases=("sha-1", "sha"),
        digest_size=20,
        algorithm_id=2,
        backend="hashlib",
        digest_function=_hasher("sha1"),
        input_policy=_STANDARD_POLICY,
        description="160-bit digest from the SHA-1 family; deprecated for signatures but widely present in legacy data.",
    ),
    HashAlgorithm(
        name="sha224",
        display_name="SHA-224",
        aliases=("sha-224",),
        digest_size=28,
        algorithm_id=4,
        backend="hashlib",
        digest_function=_hasher("sha224"),
        input_policy=_STANDARD_POLICY,
        description="224-bit truncated SHA-2 variant.",
    ),
    HashAlgorithm(
        name="sha256",
        display_name="SHA-256",
        aliases=("sha-256",),
        digest_size=32,
        algorithm_id=3,
        backend="hashlib",
        digest_function=_hasher("sha256"),
        input_policy=_STANDARD_POLICY,
        description="256-bit SHA-2 digest and the default H-CRACKER algorithm.",
    ),
    HashAlgorithm(
        name="sha384",
        display_name="SHA-384",
        aliases=("sha-384",),
        digest_size=48,
        algorithm_id=5,
        backend="hashlib",
        digest_function=_hasher("sha384"),
        input_policy=_STANDARD_POLICY,
        description="384-bit truncated SHA-512 variant.",
    ),
    HashAlgorithm(
        name="sha512",
        display_name="SHA-512",
        aliases=("sha-512",),
        digest_size=64,
        algorithm_id=6,
        backend="hashlib",
        digest_function=_hasher("sha512"),
        input_policy=_STANDARD_POLICY,
        description="512-bit SHA-2 digest.",
    ),
    HashAlgorithm(
        name="ntlm",
        display_name="NTLM",
        aliases=("ntlm-hash", "nt-hash", "ntlmv1"),
        digest_size=16,
        algorithm_id=7,
        backend="built-in MD4 (RFC 1320)",
        digest_function=ntlm_digest,
        input_policy=_NTLM_POLICY,
        description="Windows NTLM password hash: MD4 over UTF-16LE password text.",
    ),
    HashAlgorithm(
        name="sha3-256",
        display_name="SHA3-256",
        aliases=("sha3_256", "sha-3-256"),
        digest_size=32,
        algorithm_id=8,
        backend="hashlib",
        digest_function=_hasher("sha3_256"),
        input_policy=_STANDARD_POLICY,
        description="256-bit SHA-3 (Keccak) digest; same length as SHA-256 but a different function.",
    ),
    HashAlgorithm(
        name="sha3-512",
        display_name="SHA3-512",
        aliases=("sha3_512", "sha-3-512"),
        digest_size=64,
        algorithm_id=9,
        backend="hashlib",
        digest_function=_hasher("sha3_512"),
        input_policy=_STANDARD_POLICY,
        description="512-bit SHA-3 (Keccak) digest; same length as SHA-512 but a different function.",
    ),
)

ALGORITHM_NAMES: tuple[str, ...] = tuple(algorithm.name for algorithm in ALGORITHMS)
ALL_ALGORITHMS = ALGORITHM_NAMES
ALGORITHM_CHOICES: tuple[str, ...] = ALGORITHM_NAMES + tuple(
    alias for algorithm in ALGORITHMS for alias in algorithm.aliases
)

_BY_NAME: dict[str, HashAlgorithm] = {algorithm.name: algorithm for algorithm in ALGORITHMS}
_BY_ALIAS: dict[str, HashAlgorithm] = {}
for _algorithm in ALGORITHMS:
    _BY_ALIAS[_algorithm.name] = _algorithm
    for _alias in _algorithm.aliases:
        _BY_ALIAS[_alias] = _algorithm

DIGEST_SIZES: dict[str, int] = {
    algorithm.name: algorithm.digest_size for algorithm in ALGORITHMS
}
RECORD_SIZES: dict[str, int] = {
    algorithm.name: algorithm.record_size for algorithm in ALGORITHMS
}
ALGO_IDS: dict[str, int] = {
    algorithm.name: algorithm.algorithm_id for algorithm in ALGORITHMS
}
HEX_LENGTHS: dict[str, int] = {
    algorithm.name: algorithm.hex_length for algorithm in ALGORITHMS
}
HASH_CONSTRUCTORS: dict[str, Callable[[bytes], bytes]] = {
    algorithm.name: algorithm.digest_function for algorithm in ALGORITHMS
}

# Maps expected hex length to all candidate algorithms, in registry order.
CANDIDATES_BY_HEX_LENGTH: dict[int, tuple[str, ...]] = {}
for _algorithm in ALGORITHMS:
    CANDIDATES_BY_HEX_LENGTH[_algorithm.hex_length] = (
        CANDIDATES_BY_HEX_LENGTH.get(_algorithm.hex_length, ()) + (_algorithm.name,)
    )

# Conventional winner for unambiguous CLI/interactive defaults.  This is only a
# preference, not a claim of cryptographic identification.
_PREFERRED_ORDER = (
    "md5",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "ntlm",
    "sha3-256",
    "sha3-512",
)
PREFERRED_BY_HEX_LENGTH: dict[int, str] = {
    length: next(name for name in _PREFERRED_ORDER if name in candidates)
    for length, candidates in CANDIDATES_BY_HEX_LENGTH.items()
}

# Backwards-compatible length -> preferred algorithm mapping used by older code.
HASH_ALGORITHMS: dict[int, str] = dict(PREFERRED_BY_HEX_LENGTH)


def normalize_algorithm_name(name: str) -> str:
    """Return a lower-case, trimmed algorithm name."""
    return name.strip().lower()


def resolve_algorithm(name: str) -> HashAlgorithm:
    """Resolve a canonical name or alias to a :class:`HashAlgorithm`."""
    key = normalize_algorithm_name(name)
    algorithm = _BY_ALIAS.get(key)
    if algorithm is None:
        supported = ", ".join(ALGORITHM_NAMES)
        raise ValueError(
            f"Unsupported algorithm {name!r}. Supported algorithms: {supported} "
            "(aliases such as sha-256 and sha3_256 are accepted)."
        )
    return algorithm


def get_algorithm(name: str) -> HashAlgorithm:
    """Alias for :func:`resolve_algorithm` kept for readability at call sites."""
    return resolve_algorithm(name)


def is_supported_algorithm(name: str) -> bool:
    return normalize_algorithm_name(name) in _BY_ALIAS


def digest_password_bytes(algorithm: str, password_bytes: bytes) -> bytes:
    """Hash raw wordlist bytes with the resolved algorithm and input policy."""
    return resolve_algorithm(algorithm).digest(password_bytes)


def digest_password_text(algorithm: str, password_text: str) -> bytes:
    """Hash a Python string with the resolved algorithm and input policy."""
    return resolve_algorithm(algorithm).digest_text(password_text)


def hash_hex(algorithm: str, password_bytes: bytes) -> str:
    """Return the hexadecimal digest of raw password bytes."""
    return digest_password_bytes(algorithm, password_bytes).hex()
