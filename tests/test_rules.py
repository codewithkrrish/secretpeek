"""Rule patterns: each one must fire on a real example and stay quiet
on innocent text. If a rule fires on normal code, the rule is wrong —
not the code."""

from __future__ import annotations

import pytest

from secretpeek.rules import RULES, get_rule, is_placeholder

# (rule id, example that must match, innocent text that must not)
# Examples shaped like real tokens are built from parts — GitHub's
# secret scanning blocks pushes containing contiguous token-shaped
# strings, even fake ones (see conftest.py header).
CASES = [
    ("aws-access-key", "AKIAIOSFODNN7EXAMPLE", "AKIA too short"),
    ("aws-secret-key",
     'aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"',
     "aws_secret_access_key = short"),
    ("github-token", "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
     "ghp_too-short"),
    ("github-token",
     "github_pat_" + "11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ1234567890abcd",
     "github_pat_short"),
    ("gitlab-token", "glpat-" + "abcdefghij1234567890", "glpat-short"),
    ("slack-token",
     "xoxb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv",
     "xoxb-not-a-token"),
    ("slack-webhook",
     "https://hooks.slack.com/services/"
     + "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
     "https://hooks.slack.com/services/not-a-webhook"),
    ("stripe-live-key", "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc", "sk_live_short"),
    ("stripe-test-key", "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc", "sk_test_short"),
    ("openai-key",
     "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd",
     "sk-proj-short"),
    ("private-key", "-----BEGIN " + "RSA PRIVATE KEY-----",
     "-----BEGIN CERTIFICATE-----"),
    ("private-key", "-----BEGIN " + "OPENSSH PRIVATE KEY-----", "no key here"),
    ("jwt",
     "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
     "eyJ.short"),
    ("google-api-key", "AIza" + "SyA-1234567890abcdefghijklmnopqrstuv",
     "AIzaTooShort"),
    ("sendgrid-key",
     "SG." + "abcdefghijklmnopqrstuv" + "."
     + "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
     "SG.short"),
    ("twilio-key", "SK" + "0123456789abcdef0123456789abcdef", "SK0123"),
    ("npm-token", "npm_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
     "npm_short"),
    ("pypi-token",
     "pypi-" + "AgEIcHlwaS5vcmcCJDY5YjU4YjU0LTk5OWUtNDJkZC1h",
     "pypi-short"),
    ("discord-token",
     "MTIzNDU2Nzg5MDEyMzQ1Njc4" + ".Gabcde.abcdefghijklmnopqrstuvwxyz12345",
     "not.a.discord.token"),
    ("telegram-token",
     "123456789:" + "AAEhBOweik6ad9r_QXMENQjcrGbqCr4ZsN0",
     "123:short"),
    ("db-connection-string",
     "postgres://app:s3cretpass@db.internal:5432/app",
     "postgres://localhost:5432/app"),
    ("password-assign", 'password = "s3cret-hunter2"', 'password = "changeme"'),
    ("password-assign", "api_key: 'k9m2x7qwerty'", "api_key: ''"),
]


@pytest.mark.parametrize("rule_id,example,innocent", CASES)
def test_rule_matches_example(rule_id: str, example: str, innocent: str) -> None:
    rule = get_rule(rule_id)
    assert rule is not None
    match = rule.compiled.search(example)
    assert match is not None, f"{rule_id} did not match its example"
    if rule.group:
        assert match.group(rule.group), f"{rule_id} group {rule.group} is empty"


@pytest.mark.parametrize("rule_id,example,innocent", CASES)
def test_rule_ignores_innocent_text(rule_id: str, example: str, innocent: str) -> None:
    rule = get_rule(rule_id)
    assert rule is not None
    # password-assign needs the placeholder filter to stay quiet on
    # "changeme"; that is tested separately, so skip it here.
    if rule_id == "password-assign":
        pytest.skip("placeholder filtering is covered in test_placeholders")
    assert rule.compiled.search(innocent) is None, (
        f"{rule_id} fired on innocent text: {innocent!r}"
    )


def test_placeholders_are_not_secrets() -> None:
    for value in ("changeme", "your-key-here", "example", "test", "xxxxxx",
                  "password123", "TODO"):
        assert is_placeholder(value), f"{value!r} should be a placeholder"
    assert not is_placeholder("s3cret-hunter2")
    assert not is_placeholder("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")


def test_get_rule_unknown_returns_none() -> None:
    assert get_rule("no-such-rule") is None


def test_every_rule_has_description_and_severity() -> None:
    assert RULES, "no rules defined"
    for rule in RULES:
        assert rule.description, f"{rule.id} has no description"
        assert rule.severity in ("high", "medium"), f"{rule.id} bad severity"
