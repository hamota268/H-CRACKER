"""Length-based hash identification, deliberately separate from verification.

Identification answers "which supported algorithms *could* produce this
hexadecimal string?" using only syntax and digest length.  It never claims
certainty and never hashes a candidate password; actual matching is performed
later by the index engine.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from hash_algorithms import (
    CANDIDATES_BY_HEX_LENGTH,
    PREFERRED_BY_HEX_LENGTH,
    get_algorithm,
)

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


@dataclass(frozen=True)
class HashIdentification:
    """Result of validating and identifying one hexadecimal hash string."""

    raw: str
    normalized: str
    valid_hex: bool
    hex_length: int
    candidates: tuple[str, ...]
    preferred: str | None
    error: str | None = None
    notes: tuple[str, ...] = ()

    @property
    def ambiguous(self) -> bool:
        return len(self.candidates) > 1

    @property
    def supported(self) -> bool:
        return bool(self.candidates)

    def summary(self) -> str:
        if not self.supported:
            return self.error or "Unsupported hash format."
        names = ", ".join(name.upper() for name in self.candidates)
        if self.ambiguous:
            return f"{self.hex_length} hex characters: possible algorithms: {names}"
        return f"{self.hex_length} hex characters: {names}"


def normalize_hash_text(raw: str) -> str:
    """Trim surrounding whitespace and lower-case a hexadecimal hash string."""
    return raw.strip().lower()


def identify_hash(raw: str) -> HashIdentification:
    """Validate a hex string and return all supported algorithms of that length.

    Whitespace around the value is ignored.  Internal whitespace, non-hex
    characters, and unsupported lengths are reported as errors.  A 32-character
    result is reported as ambiguous between MD5 and NTLM rather than being
    labelled MD5 with certainty.
    """
    normalized = normalize_hash_text(raw)
    if not normalized:
        return HashIdentification(
            raw=raw,
            normalized=normalized,
            valid_hex=False,
            hex_length=0,
            candidates=(),
            preferred=None,
            error="Hash is empty.",
        )
    if not _HEX_RE.match(normalized):
        return HashIdentification(
            raw=raw,
            normalized=normalized,
            valid_hex=False,
            hex_length=len(normalized),
            candidates=(),
            preferred=None,
            error="Hash must contain only hexadecimal characters (0-9, a-f).",
        )

    length = len(normalized)
    candidates = CANDIDATES_BY_HEX_LENGTH.get(length, ())
    if not candidates:
        supported_lengths = ", ".join(str(size) for size in sorted(CANDIDATES_BY_HEX_LENGTH))
        return HashIdentification(
            raw=raw,
            normalized=normalized,
            valid_hex=True,
            hex_length=length,
            candidates=(),
            preferred=None,
            error=(
                f"No supported algorithm uses a {length}-character digest. "
                f"Supported hex lengths: {supported_lengths}."
            ),
        )

    notes: list[str] = []
    if len(candidates) > 1:
        names = " and ".join(name.upper() for name in candidates)
        notes.append(
            f"A {length}-character digest is ambiguous between {names}. "
            "Length alone cannot identify the algorithm; select one explicitly."
        )
    notes.append(
        "Identification is based only on hexadecimal syntax and digest length. "
        "It does not verify that a password produces this digest."
    )
    return HashIdentification(
        raw=raw,
        normalized=normalized,
        valid_hex=True,
        hex_length=length,
        candidates=tuple(candidates),
        preferred=PREFERRED_BY_HEX_LENGTH.get(length),
        notes=tuple(notes),
    )


def preferred_algorithm(identification: HashIdentification) -> str | None:
    """Return the conventional default candidate, if any.

    This is used only to preserve the previous CLI behavior (32 chars -> MD5,
    64 -> SHA-256, 128 -> SHA-512).  Callers that need certainty must require an
    explicit algorithm.
    """
    return identification.preferred


def resolve_algorithm_for_hash(
    identification: HashIdentification,
    forced_algorithm: str | None = None,
) -> str:
    """Return the algorithm to use for a hash, validating an explicit choice."""
    if forced_algorithm:
        algorithm = get_algorithm(forced_algorithm)
        if not identification.valid_hex:
            raise ValueError(identification.error or "Hash is not valid hexadecimal.")
        if identification.hex_length != algorithm.hex_length:
            raise ValueError(
                f"{algorithm.display_name} requires {algorithm.hex_length} hex characters, "
                f"got {identification.hex_length}."
            )
        return algorithm.name

    if not identification.supported:
        raise ValueError(identification.error or "Unsupported hash format.")
    assert identification.preferred is not None
    return identification.preferred


def hash_matches_algorithm(raw: str, algorithm: str) -> bool:
    """Return True when ``raw`` has exactly the expected hex length for ``algorithm``."""
    normalized = normalize_hash_text(raw)
    if not _HEX_RE.match(normalized):
        return False
    return len(normalized) == get_algorithm(algorithm).hex_length
