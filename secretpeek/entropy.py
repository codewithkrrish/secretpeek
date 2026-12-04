"""Shannon entropy, for the generic high-entropy-string rule.

A long random-looking string assigned to a variable is often a secret
that no fixed pattern knows about. Entropy is a blunt instrument — it
also fires on hashes and UUIDs — so the scanner filters those out
before calling this.
"""

from __future__ import annotations

import math
from collections import Counter

# Strings at or above this entropy (bits per character) count as
# "random-looking". English text sits around 4.0-4.5; base64/hex
# secrets sit at 5.0+. 4.5 is the compromise that keeps the noise down.
ENTROPY_THRESHOLD = 4.5

# Only strings this long are worth an entropy check — shorter ones are
# usually words, ids, or version pins.
MIN_ENTROPY_LENGTH = 20

# Plain hex strings of these lengths are almost always hashes, not
# secrets. A real secret can be hex too, but flagging every sha256 in
# a codebase is how a scanner gets uninstalled.
HASH_HEX_LENGTHS = frozenset({32, 40, 64, 96, 128})


def shannon_entropy(text: str) -> float:
    """Shannon entropy of a string, in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def looks_like_hash(text: str) -> bool:
    """True for plain hex strings of standard hash lengths."""
    if len(text) not in HASH_HEX_LENGTHS:
        return False
    return all(c in "0123456789abcdefABCDEF" for c in text)


def looks_like_uuid(text: str) -> bool:
    """True for a canonical 8-4-4-4-12 UUID string."""
    parts = text.split("-")
    if len(parts) != 5:
        return False
    if [len(p) for p in parts] != [8, 4, 4, 4, 12]:
        return False
    return all(c in "0123456789abcdefABCDEF" for c in "".join(parts))


def is_suspicious_string(text: str) -> bool:
    """True if a quoted string looks like a random secret."""
    if len(text) < MIN_ENTROPY_LENGTH:
        return False
    if looks_like_hash(text) or looks_like_uuid(text):
        return False
    return shannon_entropy(text) >= ENTROPY_THRESHOLD
