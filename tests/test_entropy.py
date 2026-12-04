"""Entropy: random strings score high, English and hashes don't."""

from __future__ import annotations

from secretpeek.entropy import (
    is_suspicious_string,
    looks_like_hash,
    looks_like_uuid,
    shannon_entropy,
)


def test_entropy_of_random_string_is_high() -> None:
    assert shannon_entropy("xK9mQ2vR7tY4wZ8sD3fG6hJ1kL5pN0aB") >= 4.5


def test_entropy_of_english_is_low() -> None:
    assert shannon_entropy("hello world this is a sentence") < 4.5


def test_entropy_of_empty_string_is_zero() -> None:
    assert shannon_entropy("") == 0.0


def test_hashes_are_not_suspicious() -> None:
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert looks_like_hash(sha256)
    assert not is_suspicious_string(sha256)


def test_uuids_are_not_suspicious() -> None:
    assert looks_like_uuid("123e4567-e89b-12d3-a456-426614174000")
    assert not is_suspicious_string("123e4567-e89b-12d3-a456-426614174000")


def test_short_strings_are_not_suspicious() -> None:
    assert not is_suspicious_string("xK9mQ2vR7tY4wZ8")


def test_random_token_is_suspicious() -> None:
    assert is_suspicious_string("xK9mQ2vR7tY4wZ8sD3fG6hJ1kL5pN0aB")
