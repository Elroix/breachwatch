"""Tests for entropy and pattern analysis."""

import math

import pytest

from breachwatch.entropy import (
    Tier,
    analyze,
    character_pool_size,
    find_patterns,
    shannon_entropy,
    tier_for,
)

RANDOM_16 = "vK8#qZ2!mX7$wB4&"


@pytest.mark.parametrize(
    ("password", "size"),
    [("", 0), ("abc", 26), ("aB", 52), ("aB1", 62), ("aB1!", 95), ("a b", 59), ("é", 100)],
)
def test_character_pool_size(password, size):
    assert character_pool_size(password) == size


@pytest.mark.parametrize(("text", "bits"), [("", 0), ("aaaa", 0), ("aabb", 4), ("abcd", 8)])
def test_shannon_entropy(text, bits):
    assert shannon_entropy(text) == pytest.approx(bits)


@pytest.mark.parametrize(
    ("bits", "tier"),
    [
        (0, Tier.VERY_WEAK),
        (27.9, Tier.VERY_WEAK),
        (28, Tier.WEAK),
        (39.9, Tier.WEAK),
        (40, Tier.MODERATE),
        (59.9, Tier.MODERATE),
        (60, Tier.STRONG),
        (79.9, Tier.STRONG),
        (80, Tier.VERY_STRONG),
    ],
)
def test_tier_boundaries(bits, tier):
    assert tier_for(bits) is tier


def test_tier_names_round_trip():
    assert Tier.VERY_WEAK.label == "Very Weak"
    assert [Tier.from_slug(tier.slug) for tier in Tier] == list(Tier)


@pytest.mark.parametrize(
    ("password", "kind"),
    [
        ("xaaaax", "repeated_characters"),
        ("k1234k", "sequence"),
        ("k4321k", "sequence"),
        ("9AbCd9", "sequence"),
        ("0qwerty0", "keyboard_walk"),
        ("0ytrewq0", "keyboard_walk"),
        ("k!@#$%k", "keyboard_walk"),
        ("1qaz", "keyboard_walk"),
        ("k7Rk7R", "repeated_block"),
        ("x9x9x9", "repeated_block"),
        ("kz1987", "year"),
        ("P@ssw0rd", "common_word"),
        ("L3tm31n", "common_word"),
    ],
)
def test_pattern_detected(password, kind):
    assert kind in {pattern.kind for pattern in find_patterns(password)}


def test_pattern_span_is_exact():
    (pattern,) = [p for p in find_patterns("k1234k") if p.kind == "sequence"]
    assert (pattern.start, pattern.length) == (1, 4)


@pytest.mark.parametrize("password", ["k12021k", "kz3987"])
def test_year_needs_plausible_standalone_digits(password):
    assert "year" not in {pattern.kind for pattern in find_patterns(password)}


@pytest.mark.parametrize(
    "password",
    [
        "aaaaaaaaaaaaaaaaaaaaaaaa",
        "abcdefghijklmnopqrstuvwxyz",
        "qwertyuiopasdfghjkl",
        "1qaz2wsx",
        "abcabcabcabcabcabc",
        "passwordpassword",
        "P@ssw0rd123",
        "Summer2024!",
    ],
)
def test_long_but_predictable_passwords_stay_weak(password):
    report = analyze(password)
    assert report.tier <= Tier.WEAK
    assert report.effective_entropy_bits < report.pool_entropy_bits
    assert report.patterns


def test_random_password_is_not_penalized():
    report = analyze(RANDOM_16)
    assert report.tier is Tier.VERY_STRONG
    assert report.patterns == ()
    assert report.effective_entropy_bits == report.pool_entropy_bits
    assert report.pool_entropy_bits == round(16 * math.log2(95), 1)


def test_few_distinct_characters_are_penalized():
    report = analyze("abbabaabbaababba" * 2)
    assert "few_distinct_characters" in report.patterns
    assert report.tier <= Tier.MODERATE


def test_adding_a_pattern_never_lowers_entropy():
    base = analyze(RANDOM_16).effective_entropy_bits
    assert analyze(RANDOM_16 + "1234").effective_entropy_bits >= base


@pytest.mark.parametrize("password", ["", "a", "İİİİ", "пароль", "🔒🔑🔒🔑", "\ud800", "a" * 1024])
def test_unusual_input_does_not_crash(password):
    assert analyze(password).length == len(password)


def test_report_never_contains_the_password():
    for secret in (RANDOM_16, "P@ssw0rd123"):
        assert secret not in repr(analyze(secret)) + repr(find_patterns(secret))
