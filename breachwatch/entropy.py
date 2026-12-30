"""Offline password strength estimation.

The naive estimate, ``length * log2(character pool)``, is only right for
passwords chosen at random. This module starts there, then finds the cheapest
way to describe the password as a mix of random characters and predictable
patterns (runs, sequences, keyboard walks, common words, ...). That cheaper
figure is the *effective* entropy, and it alone decides the tier.

Nothing returned from this module contains any part of the password.
"""

from __future__ import annotations

import math
import re
import string
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from enum import IntEnum


class Tier(IntEnum):
    """Strength tiers, ordered from worst to best."""

    VERY_WEAK = 0
    WEAK = 1
    MODERATE = 2
    STRONG = 3
    VERY_STRONG = 4

    @property
    def label(self) -> str:
        """Human-readable name, e.g. ``Very Weak``."""
        return self.name.replace("_", " ").title()

    @property
    def slug(self) -> str:
        """Machine-readable name, e.g. ``very-weak``."""
        return self.name.replace("_", "-").lower()

    @classmethod
    def from_slug(cls, slug: str) -> Tier:
        """Return the tier for a slug, raising ``KeyError`` if unknown."""
        return cls[slug.replace("-", "_").upper()]


# Each tier applies to effective entropy strictly below its limit, in bits.
TIER_LIMITS: tuple[tuple[float, Tier], ...] = (
    (28.0, Tier.VERY_WEAK),
    (40.0, Tier.WEAK),
    (60.0, Tier.MODERATE),
    (80.0, Tier.STRONG),
)


@dataclass(frozen=True)
class Pattern:
    """A predictable span, described by position only and never by content."""

    kind: str
    start: int
    length: int
    bits: float


@dataclass(frozen=True)
class StrengthReport:
    """Result of a strength analysis. Safe to log: holds no password text."""

    length: int
    pool_size: int
    pool_entropy_bits: float
    shannon_entropy_bits: float
    effective_entropy_bits: float
    tier: Tier
    patterns: tuple[str, ...]


_ASCII_SYMBOLS = frozenset(string.punctuation + " ")
_OTHER_POOL = 100  # Rough allowance for anything outside printable ASCII.

_MIN_REPEAT = 3
_MIN_SEQUENCE = 3
_MIN_WALK = 4  # Three adjacent keys ("ert", "poi") are common inside words.

_KEY_LINES = (
    "`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./",
    "1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm", "8ik,", "9ol.", "0p;/",
)
_KEY_STEPS: dict[tuple[str, str], int] = {}
for _line in _KEY_LINES:
    for _a, _b in zip(_line, _line[1:]):
        _KEY_STEPS[_a, _b] = 1
        _KEY_STEPS[_b, _a] = -1

_UNSHIFT = str.maketrans('~!@#$%^&*()_+{}|:"<>?', "`1234567890-=[]\\;',./")
_LEET = str.maketrans("@430$57!", "aaeossti")

_COMMON_WORDS = frozenset(
    """
    password passwort passw0rd pass passcode secret login admin administrator
    root user guest test default changeme letmein welcome hello iloveyou love
    lovely trustno1 master monkey dragon shadow sunshine princess superman
    batman spiderman pokemon starwars football baseball basketball soccer
    hockey liverpool chelsea arsenal barcelona michael jordan jessica ashley
    daniel charlie thomas robert andrew matthew joshua george jennifer nicole
    hunter ranger buster tigger ginger pepper cookie cheese chocolate flower
    summer winter spring autumn monday friday january february august september
    october november december computer internet google facebook samsung
    windows microsoft apple android freedom whatever qwerty azerty access
    killer mustang ferrari corvette harley yankees cowboys eagles angel
    orange banana purple silver golden diamond family forever money lucky
    company office network server database security private temp
    """.split()
)
_WORD_BITS = 12.0  # Common word or name, including case and leetspeak variants.

_YEAR = re.compile(r"(?<![0-9])(?:19|20)[0-9]{2}(?![0-9])")
_YEAR_BITS = math.log2(200)

# "ababab" (a pair, three times or more) or "abcabc" (a longer block, twice or more).
_BLOCK = re.compile(r"(..)\1{2,}|(.{3,}?)\2+", re.DOTALL)


def _fold(text: str) -> str:
    """Lowercase ASCII only, so the result always keeps its length."""
    return "".join(c.lower() if c.isascii() else c for c in text)


def character_pool_size(password: str) -> int:
    """Return the size of the smallest standard alphabet covering the password."""
    chars = set(password)
    size = 0
    if chars & set(string.ascii_lowercase):
        size += 26
    if chars & set(string.ascii_uppercase):
        size += 26
    if chars & set(string.digits):
        size += 10
    if chars & _ASCII_SYMBOLS:
        size += len(_ASCII_SYMBOLS)
    if chars - set(string.ascii_letters + string.digits) - _ASCII_SYMBOLS:
        size += _OTHER_POOL
    return size


def shannon_entropy(password: str) -> float:
    """Return total Shannon entropy in bits (per-character entropy * length)."""
    length = len(password)
    if length == 0:
        return 0.0
    return -sum(n * math.log2(n / length) for n in Counter(password).values()) + 0.0


def _repeat_step(a: str, b: str) -> int | None:
    return 1 if a == b else None


def _sequence_step(a: str, b: str) -> int | None:
    same_class = (a in string.digits and b in string.digits) or (
        a in string.ascii_lowercase and b in string.ascii_lowercase
    )
    step = ord(b) - ord(a)
    return step if same_class and abs(step) == 1 else None


def _walk_step(a: str, b: str) -> int | None:
    return _KEY_STEPS.get((a, b))


def _runs(
    text: str, step: Callable[[str, str], int | None], minimum: int
) -> Iterator[tuple[int, int]]:
    """Yield ``(start, length)`` for maximal runs with one constant step."""
    start = 0
    current: int | None = None
    for i in range(1, len(text) + 1):
        following = step(text[i - 1], text[i]) if i < len(text) else None
        if following is not None and following == current:
            continue
        if current is not None and i - start >= minimum:
            yield start, i - start
        start, current = i - 1, following


def find_patterns(password: str) -> list[Pattern]:
    """Return every predictable span found; spans may overlap."""
    char_bits = math.log2(max(character_pool_size(password), 2))
    folded = _fold(password)
    found: list[Pattern] = []

    # A run costs its starting character, its length, and (if any) its direction.
    for start, length in _runs(password, _repeat_step, _MIN_REPEAT):
        found.append(
            Pattern("repeated_characters", start, length, char_bits + math.log2(length))
        )
    for start, length in _runs(folded, _sequence_step, _MIN_SEQUENCE):
        found.append(Pattern("sequence", start, length, char_bits + 1 + math.log2(length)))
    for start, length in _runs(folded.translate(_UNSHIFT), _walk_step, _MIN_WALK):
        found.append(
            Pattern("keyboard_walk", start, length, char_bits + 1 + math.log2(length))
        )

    for match in _BLOCK.finditer(folded):
        block = len(match.group(1) or match.group(2))
        length = match.end() - match.start()
        bits = block * char_bits + math.log2(length // block)
        found.append(Pattern("repeated_block", match.start(), length, bits))

    for match in _YEAR.finditer(password):
        found.append(Pattern("year", match.start(), 4, _YEAR_BITS))

    leet = folded.translate(_LEET)
    spellings = {folded, leet.replace("1", "i"), leet.replace("1", "l")}
    spans = {
        (at.start(), len(word))
        for text in spellings
        for word in _COMMON_WORDS
        for at in re.finditer(re.escape(word), text)
    }
    found.extend(Pattern("common_word", s, n, _WORD_BITS) for s, n in sorted(spans))
    return found


def _cheapest_description(
    length: int, char_bits: float, patterns: list[Pattern]
) -> tuple[float, list[Pattern]]:
    """Cover the password with patterns and single characters at minimum cost."""
    ending_at: dict[int, list[Pattern]] = {}
    for pattern in patterns:
        ending_at.setdefault(pattern.start + pattern.length, []).append(pattern)

    cost = [0.0] * (length + 1)
    used: list[Pattern | None] = [None] * (length + 1)
    for end in range(1, length + 1):
        cost[end] = cost[end - 1] + char_bits
        for pattern in ending_at.get(end, ()):
            candidate = cost[pattern.start] + pattern.bits
            if candidate < cost[end]:
                cost[end], used[end] = candidate, pattern

    chosen: list[Pattern] = []
    position = length
    while position > 0:
        pattern = used[position]
        if pattern is None:
            position -= 1
        else:
            chosen.append(pattern)
            position = pattern.start
    return cost[length], chosen[::-1]


def tier_for(bits: float) -> Tier:
    """Map effective entropy in bits to a tier."""
    for limit, tier in TIER_LIMITS:
        if bits < limit:
            return tier
    return Tier.VERY_STRONG


def analyze(password: str) -> StrengthReport:
    """Estimate the strength of a password without any network access."""
    length = len(password)
    pool = character_pool_size(password)
    char_bits = math.log2(pool) if pool else 0.0
    shannon = shannon_entropy(password)
    bits, chosen = _cheapest_description(length, char_bits, find_patterns(password))
    kinds = list(dict.fromkeys(pattern.kind for pattern in chosen))

    # Upper bound for passwords reusing few characters: pick the characters,
    # then encode their arrangement. Rarely applies to random passwords.
    unique = len(set(password))
    bits = min(bits, unique * char_bits + shannon)
    if length >= 8 and unique <= 5:
        kinds.append("few_distinct_characters")

    return StrengthReport(
        length=length,
        pool_size=pool,
        pool_entropy_bits=round(length * char_bits, 1),
        shannon_entropy_bits=round(shannon, 1),
        effective_entropy_bits=round(bits, 1),
        tier=tier_for(bits),
        patterns=tuple(kinds),
    )
