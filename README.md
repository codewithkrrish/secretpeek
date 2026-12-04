# secretpeek

I almost pushed an AWS key to a public repo once. Caught it in the diff
by luck, ten minutes before pushing. That luck is not a process, so I
built the process: a small scanner that sweeps a folder or a git repo
for leaked secrets before they become a problem.

`secretpeek` looks for API keys, tokens, private keys, database URLs
with passwords in them, and hardcoded passwords — 21 built-in rules for
AWS, GitHub, GitLab, Slack, Stripe, OpenAI, Google, SendGrid, Twilio,
npm, PyPI, Discord, Telegram, JWTs, and more, plus a high-entropy check
that catches long random strings no fixed pattern knows about. It prints
plain-English findings with file and line numbers, and it can also emit
JSON or SARIF for CI. It exits non-zero when it finds something, so it
drops straight into a pre-commit hook or a GitHub Action.

Zero dependencies. Pure Python, standard library only.

## What it looks like

```
$ secretpeek my-project

Found 2 secret(s) (2 high, 0 medium) in 1 file(s):

settings.py
  3:12 [aws-access-key] high — AKIA…LE
    AWS access key ID. Rotate it and check CloudTrail for use.
  4:17 [db-connection-string] high — post…pp
    Database URL with a password embedded in it.

Scanned 2 file(s), skipped 0.
```

Secrets are redacted in the output — you see the first four characters
and the last two, never the whole key. The report itself should never
become a second leak.

Exit codes: `0` clean, `1` secrets found, `2` usage error.

## Install

```bash
pip install git+https://github.com/codewithkrrish/secretpeek.git
```

Then run `secretpeek` anywhere. Python 3.9+.

## Usage

```bash
secretpeek                  # scan the current folder
secretpeek ~/code/my-app    # scan a specific folder
secretpeek --staged         # scan only what you staged in git
git log -p | secretpeek --stdin   # scan history you already committed

secretpeek --json --output report.json .
secretpeek --sarif --output results.sarif .
```

### Keeping false positives quiet

A scanner that cries wolf gets uninstalled. Three ways to shut it up
properly:

**Allowlist file.** Put a `.secretpeekignore` in the folder you scan:

```
# ignore one finding
config.py:42

# skip a whole file (test fixtures with planted fake secrets)
tests/fixtures/leaky.py

# turn a rule off for this project
jwt
```

**Inline suppression.** A comment on the same line, or the line above:

```python
API_KEY = "test-key-for-local-dev"  # secretpeek: ignore
```

**Flags.** `--allow jwt` turns a rule off for one run, `--exclude
"vendor/**"` skips paths, `--ext .py` limits the scan, `--min-severity
high` hides medium findings, `--no-ignore` scans gitignored files too.

Run `secretpeek --list-rules` to see all 21 rules.

### In CI

```yaml
- name: Scan for leaked secrets
  run: |
    pip install git+https://github.com/codewithkrrish/secretpeek.git
    secretpeek --sarif --output secretpeek.sarif .
```

The step fails (exit 1) if anything is found. If you use GitHub code
scanning, upload `secretpeek.sarif` with `upload-sarif` and the
findings show up in the Security tab.

## What it checks

| Rule | What it spots |
| --- | --- |
| `aws-access-key`, `aws-secret-key` | AWS key IDs and secret keys |
| `github-token`, `gitlab-token` | GitHub PATs, GitLab tokens |
| `slack-token`, `slack-webhook` | Slack tokens and webhook URLs |
| `stripe-live-key`, `stripe-test-key` | Stripe secret keys |
| `openai-key` | OpenAI API keys |
| `private-key` | `-----BEGIN ... PRIVATE KEY-----` headers |
| `jwt` | JSON Web Tokens |
| `google-api-key`, `sendgrid-key`, `twilio-key` | Provider API keys |
| `npm-token`, `pypi-token` | Package registry tokens |
| `discord-token`, `telegram-token` | Bot tokens |
| `db-connection-string` | Database URLs with embedded passwords |
| `password-assign` | Hardcoded passwords in code/config |
| `high-entropy-string` | Long random-looking strings (generic catch-all) |

It also respects `.gitignore` by default, skips binary files and files
over 1 MB, and skips minified lines (over 2,000 characters) that would
only produce noise.

## Project structure

```
secretpeek/
  secretpeek/
    cli.py        # flags, exit codes, wiring (thin on purpose)
    scanner.py    # walking the tree, matching, dedupe
    rules.py      # the 21 detection patterns
    entropy.py    # Shannon entropy for the generic rule
    ignore.py     # .gitignore matching (a small honest subset)
    allowlist.py  # .secretpeekignore parsing
    report.py     # text / JSON / SARIF output, atomic writes
  tests/          # pytest, 90 tests — happy path and edge cases
```

## Limitations — the honest part

- **It finds known shapes, not all secrets.** A key split across two
  strings, base64-encoded twice, or hidden in an image will sail past
  it. Treat a clean scan as "nothing obvious", not "definitely safe".
- **The entropy rule has false positives.** A long random-looking
  string that is actually a test fixture or a hash will get flagged.
  That is what the allowlist is for — but allowlist deliberately, and
  review the file sometimes.
- **It scans the working tree, not history.** A key you committed last
  year is still in git history even after you delete it from the file.
  Use `git log -p | secretpeek --stdin` to check history, and rotate
  anything it finds — deleting the commit is not enough.
- **`.gitignore` support is a subset.** Negations and the common
  patterns work; exotic gitignore corners may not.
- **A finding is a starting point, not a verdict.** If the tool flags
  something, look at the file. If it is a real secret, rotate it first
  and clean the history second — removing it from the file alone does
  not un-leak it.

## Running the tests

```bash
python -m pytest -q
```

90 tests, covering every rule against a real example and innocent
text, plus the scanner (allowlist, gitignore, binary/oversized skips,
severity filtering), the CLI (exit codes, JSON/SARIF output, `--staged`,
`--stdin`), and the report writers. The test fixtures plant fake
secrets on purpose — the AWS keys are Amazon's own documented examples
— and the repo's own `.secretpeekignore` allowlists the test files so
`secretpeek .` comes back clean on its own code.

## License

MIT — see [LICENSE](LICENSE).

## Author

Krrish — [github.com/codewithkrrish](https://github.com/codewithkrrish)
