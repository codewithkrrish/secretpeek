"""Detection rules for secretpeek.

Each rule is one kind of secret I know how to spot: a regex, a short
human-readable name, and a severity. The list is deliberately small and
specific — a rule that fires on normal code is worse than no rule at all,
because people stop reading the output.

Rules that need a capture group (the secret sits inside a larger match,
like ``aws_secret_access_key = "..."``) set ``group`` to that group
number; everything else matches the whole pattern.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Rule:
    """One detectable secret pattern."""

    id: str
    name: str
    pattern: str
    description: str
    severity: str = "high"  # "high" or "medium"
    group: int = 0
    compiled: re.Pattern[str] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "compiled", re.compile(self.pattern))


# Placeholders people actually write in examples and templates. A
# "password" of "changeme" is not a leak, and flagging it trains people
# to ignore real findings.
PLACEHOLDERS = frozenset(
    {
        "changeme",
        "change-me",
        "your-key-here",
        "your_api_key_here",
        "your-api-key-here",
        "your-password-here",
        "your_secret_here",
        "your-secret-here",
        "example",
        "sample",
        "test",
        "testing",
        "dummy",
        "placeholder",
        "todo",
        "xxx",
        "xxxx",
        "xxxxx",
        "1234",
        "12345",
        "password",
        "password123",
        "letmein",
        "admin",
        "none",
        "null",
        "undefined",
        "redacted",
        "xxx-xxx-xxx",
    }
)


def is_placeholder(value: str) -> bool:
    """True if a matched value is obviously a placeholder, not a secret."""
    cleaned = value.strip().strip("\"'").lower()
    if cleaned in PLACEHOLDERS:
        return True
    # "xxxx..." runs and "****" masks are placeholders too.
    if cleaned and len(set(cleaned)) <= 2 and len(cleaned) >= 4:
        return True
    return False


RULES: list[Rule] = [
    Rule(
        "aws-access-key",
        "AWS access key ID",
        r"AKIA[0-9A-Z]{16}",
        "AWS access key ID. Rotate it and check CloudTrail for use.",
    ),
    Rule(
        "aws-secret-key",
        "AWS secret access key",
        r"(?i)aws_secret_access_key[\"'\s:=]+([A-Za-z0-9/+=]{40})",
        "AWS secret access key, usually sitting next to the access key ID.",
        group=1,
    ),
    Rule(
        "github-token",
        "GitHub token",
        r"(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,255}",
        "GitHub personal access token or fine-grained PAT.",
    ),
    Rule(
        "gitlab-token",
        "GitLab token",
        r"glpat-[A-Za-z0-9_\-]{20}",
        "GitLab personal access token.",
    ),
    Rule(
        "slack-token",
        "Slack token",
        r"xox[baprs]-\d{10,13}-[A-Za-z0-9-]{10,48}",
        "Slack API token (bot, user, or app-level).",
    ),
    Rule(
        "slack-webhook",
        "Slack webhook URL",
        r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+",
        "Slack incoming webhook URL — anyone with it can post as your app.",
    ),
    Rule(
        "stripe-live-key",
        "Stripe live key",
        r"(?:sk|rk)_live_[A-Za-z0-9]{16,}",
        "Stripe live secret or restricted key. This one charges real cards.",
    ),
    Rule(
        "stripe-test-key",
        "Stripe test key",
        r"(?:sk|rk)_test_[A-Za-z0-9]{16,}",
        "Stripe test secret key. Less dangerous, still worth keeping out of git.",
        severity="medium",
    ),
    Rule(
        "openai-key",
        "OpenAI API key",
        r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}",
        "OpenAI API key. These get drained fast once public.",
    ),
    Rule(
        "private-key",
        "Private key",
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
        "A private key header. The key itself should never be in a repo.",
    ),
    Rule(
        "jwt",
        "JSON Web Token",
        r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        "A JWT. Short-lived ones are low risk, long-lived ones are a session.",
        severity="medium",
    ),
    Rule(
        "google-api-key",
        "Google API key",
        r"AIza[0-9A-Za-z\-_]{35}",
        "Google Cloud API key.",
    ),
    Rule(
        "sendgrid-key",
        "SendGrid API key",
        r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}",
        "SendGrid API key — lets anyone send mail as you.",
    ),
    Rule(
        "twilio-key",
        "Twilio API key",
        r"SK[0-9a-f]{32}",
        "Twilio API key SID.",
    ),
    Rule(
        "npm-token",
        "npm token",
        r"npm_[A-Za-z0-9]{36}",
        "npm automation token — can publish to your packages.",
    ),
    Rule(
        "pypi-token",
        "PyPI token",
        r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,}",
        "PyPI API token — can publish to your packages.",
    ),
    Rule(
        "discord-token",
        "Discord token",
        r"[MN][A-Za-z\d]{23,28}\.[\w-]{6}\.[\w-]{27,}",
        "Discord bot or user token.",
    ),
    Rule(
        "telegram-token",
        "Telegram bot token",
        r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b",
        "Telegram bot token — full control of the bot.",
    ),
    Rule(
        "db-connection-string",
        "Database connection string",
        r"(?i)(?:postgres|mysql|mongodb(?:\+srv)?|redis)://[^\s\"'/]+:[^\s\"'@]+@[^\s\"']+",
        "Database URL with a password embedded in it.",
    ),
    Rule(
        "password-assign",
        "Hardcoded password",
        r"(?i)(password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*[\"']([^\"'\s]{4,})[\"']",
        "A password or secret assigned inline in code or config.",
        severity="medium",
        group=2,
    ),
]

# Rules that match a fixed literal rather than a shape. Kept separate so
# the scanner can run them before the expensive entropy pass.
ENTROPY_RULE_ID = "high-entropy-string"


def get_rule(rule_id: str) -> Rule | None:
    """Look a rule up by id, or None if there is no such rule."""
    for rule in RULES:
        if rule.id == rule_id:
            return rule
    return None
