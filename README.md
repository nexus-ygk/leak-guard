# Leak Guard

**Stop API keys and passwords from leaving your machine.**

**Latest release: [v1.1.0](https://github.com/nexus-ygk/leak-guard/releases/latest)** - see [CHANGELOG.md](CHANGELOG.md).

Leak Guard is a fast, single-file secrets scanner for developers. It finds AWS keys, GitHub tokens, Stripe keys, OpenAI/Anthropic keys, Discord bot tokens, database passwords, private keys and more, in your working tree, in what you are about to commit, or anywhere in your git history.

- **One file, zero dependencies.** Pure Python 3.8+ standard library. Copy `leak_guard.py` anywhere and run it.
- **Three scan modes.** A folder, your staged changes (`--staged`), or your full git history (`--history`).
- **42 detection rules + entropy analysis.** Vendor-specific patterns, plus a Shannon-entropy check that catches random-looking secrets no pattern knows about.
- **Safe output.** Secrets are always redacted (`ghp_***`). The full value is never printed, logged or written to JSON/SARIF.
- **CI-ready.** Coloured terminal output, `--json`, or `--sarif` for GitHub code scanning. Exits `1` when it finds something.
- **Pre-commit hook in one command.** `python leak_guard.py install-hook`.
- **Baselines for existing projects.** Accept today's findings once and only get alerted about *new* secrets.
- **Tunable.** Pick or skip rules, de-duplicate repeated secrets, and choose which severity fails the build.

## Why

Leaked credentials are one of the most common ways projects get compromised. Bots scrape public GitHub pushes within seconds, and deleting the file afterwards doesn't help, because the key is still in your git history. The cheapest fix is to never commit it in the first place. Leak Guard sits in front of `git commit` and in your CI pipeline so that happens automatically.

> If Leak Guard finds a **real** secret, removing it from the code is not enough. **Rotate it** (revoke and reissue) with the provider, because anyone who saw the commit may already have it.

## Install

No package manager needed. Download it from the [latest release](https://github.com/nexus-ygk/leak-guard/releases/latest) (**Source code (zip)**, then unzip), or grab the single file:

```bash
curl -sSLO https://raw.githubusercontent.com/nexus-ygk/leak-guard/main/leak_guard.py
python3 leak_guard.py --version
```

Or clone the repository:

```bash
git clone https://github.com/nexus-ygk/leak-guard.git
cd leak-guard
python3 leak_guard.py --help
```

Requires Python 3.8 or newer. `git` is only needed for `--staged`, `--history` and `install-hook`.

## Usage

```bash
python3 leak_guard.py                    # scan the current directory
python3 leak_guard.py path/to/project    # scan a directory
python3 leak_guard.py config.py          # scan a single file
python3 leak_guard.py --staged           # scan only what `git commit` would add
python3 leak_guard.py --history          # scan every commit reachable from HEAD
python3 leak_guard.py --history --all-refs --max-count 500
python3 leak_guard.py --json > report.json
python3 leak_guard.py --sarif > leak-guard.sarif
python3 leak_guard.py --list-rules
python3 leak_guard.py --history --dedupe        # each leaked secret once, with the commit that added it
python3 leak_guard.py --fail-on high            # show everything, fail only on high/critical
python3 leak_guard.py --skip-rule jwt --skip-rule high-entropy-string
python3 leak_guard.py --write-baseline .leakguard-baseline.json
```

| Option | What it does |
|---|---|
| `--staged` | Scan only lines added in the git index (`git diff --cached`). |
| `--history` | Scan every line ever added in git history (`git log -p`). |
| `--all-refs` | With `--history`: include all branches and tags. |
| `--max-count N` | With `--history`: only the newest N commits. |
| `--json` / `--sarif` | Machine-readable output instead of coloured text. |
| `--min-severity LEVEL` | Hide findings below `low`, `medium`, `high` or `critical`. |
| `--fail-on LEVEL` | Show every finding, but only exit `1` when one is at least `LEVEL`. |
| `--rule ID` / `--skip-rule ID` | Run only / never run a rule (repeatable; IDs from `--list-rules`). |
| `--dedupe` | Report each distinct secret once. With `--history`, keeps the commit that first introduced it and shows how many times it was seen. |
| `--baseline FILE` | Hide findings recorded in a baseline (default: `.leakguard-baseline.json` in the scan root, if it exists). |
| `--write-baseline FILE` | Save the current findings as accepted and exit `0`. |
| `--no-entropy` | Turn off the high-entropy string check. |
| `--entropy-threshold BITS` | Entropy cut-off in bits per character (default `4.0`). |
| `--ignore-file FILE` | Use a specific ignore file instead of `.leakguardignore`. |
| `--no-color` | Plain output (also honours the `NO_COLOR` env var). |
| `--exit-zero` | Report findings but always exit `0`. |

**Exit codes:** `0` = clean, `1` = secrets found, `2` = error (bad path, not a git repo, unreadable baseline, or a file you named explicitly that could not be scanned).

### What gets skipped

When scanning a directory Leak Guard skips `.git`, `node_modules`, `venv`/`.venv` (and any folder containing `pyvenv.cfg`), `__pycache__` and similar tool caches, symlinks, binary files (by extension or a NUL byte in the first 8 KB) and files larger than **2 MB**. A file you name directly is always followed even if it is a symlink, and if it can't be scanned (too big, binary) Leak Guard says so and exits `2` instead of reporting it clean.

### Example output

```text
$ python3 leak_guard.py example_config.py
Leak Guard v1.1.0  mode=file  files=1  skipped=0

 CRITICAL  AWS secret access key [aws-secret-access-key]
    example_config.py:21:26  wJal***
 CRITICAL  GitHub personal access token (classic) [github-pat]
    example_config.py:25:17  ghp_***
 HIGH      Database URL with password [db-connection-string]
    example_config.py:40:37  Fake***
 MEDIUM    High-entropy string [high-entropy-string]
    example_config.py:44:19  Zx8Q***  (entropy 5.00)
...
[!] 17 potential secret(s) found (7 critical, 7 high, 3 medium)
```

`example_config.py` in this repository is a demo file full of **fake** credentials so you can try this yourself.

## Pre-commit hook

```bash
cd your-project
python3 /path/to/leak_guard.py install-hook
```

This writes `.git/hooks/pre-commit`, which runs `leak_guard.py --staged` before every commit and blocks the commit if anything is found. It will not overwrite a hook it didn't write unless you pass `--force`. To bypass it once for a known false positive: `git commit --no-verify`.

## False positives

**Inline:** add `leak-guard:ignore` anywhere on the line:

```python
TEST_TOKEN = "not-a-real-token-used-in-tests"  # leak-guard:ignore
```

**By path:** create a `.leakguardignore` file in the scan root (or repo root for `--staged`/`--history`) with glob patterns:

```gitignore
# Lines starting with # are comments.
# No slash: matches that name anywhere in the tree.
*.min.js
# Trailing slash: directories only.
fixtures/
# Contains a slash: relative to the scan root.
docs/*.md
```

## Baselines: adopting Leak Guard in an existing project

Old projects often have test fixtures or already-rotated keys you can't remove right away. Record them once:

```bash
python3 leak_guard.py --write-baseline .leakguard-baseline.json
git add .leakguard-baseline.json
```

From then on, `leak_guard.py`, the pre-commit hook and CI pick up `.leakguard-baseline.json` from the scan root automatically and only report secrets that are **not** in it. The baseline stores the rule, the file path and a salted PBKDF2 fingerprint of each value, never the secret itself. Delete an entry (or regenerate the file) once the secret is gone.

## CI: GitHub Actions + code scanning

Save as `.github/workflows/leak-guard.yml`. Findings appear in your repository's **Security -> Code scanning** tab and as annotations on pull requests.

```yaml
name: Leak Guard

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write   # needed to upload SARIF

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0       # full history so --history works

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Download Leak Guard
        run: curl -sSLO https://raw.githubusercontent.com/nexus-ygk/leak-guard/main/leak_guard.py

      - name: Scan for secrets
        run: python leak_guard.py . --sarif > leak-guard.sarif

      - name: Upload results to GitHub code scanning
        if: always()           # upload even when the scan step failed
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: leak-guard.sarif
          category: leak-guard
```

Swap `.` for `--history` to audit every commit, and add `--min-severity high` if you only want to fail on the serious stuff. In any other CI system, just run `python leak_guard.py .` and let the exit code fail the job.

## Rules

| Rule ID | Detects | Severity |
|---|---|---|
| `private-key` | Private key (PEM block) | critical |
| `aws-access-key-id` | AWS access key ID | high |
| `aws-secret-access-key` | AWS secret access key | critical |
| `github-pat` | GitHub personal access token (classic) | critical |
| `github-oauth-token` | GitHub OAuth access token | critical |
| `github-app-token` | GitHub app / refresh token | critical |
| `github-fine-grained-pat` | GitHub fine-grained token | critical |
| `gitlab-token` | GitLab token | critical |
| `slack-token` | Slack token | high |
| `slack-webhook` | Slack webhook URL | high |
| `stripe-live-key` | Stripe live secret/restricted key | critical |
| `stripe-test-key` | Stripe test secret key | low |
| `google-api-key` | Google / Firebase API key | high |
| `google-oauth-client-secret` | Google OAuth client secret | high |
| `firebase-fcm-server-key` | Firebase Cloud Messaging server key | high |
| `firebase-database-secret` | Firebase database secret | high |
| `anthropic-api-key` | Anthropic API key | critical |
| `openai-api-key` | OpenAI API key | critical |
| `huggingface-token` | Hugging Face token | high |
| `discord-bot-token` | Discord bot token | critical |
| `discord-webhook` | Discord webhook URL | high |
| `twilio-api-key` | Twilio API key SID | high |
| `twilio-auth-token` | Twilio auth token | high |
| `sendgrid-api-key` | SendGrid API key | high |
| `mailgun-api-key` | Mailgun API key | high |
| `npm-token` | npm access token | critical |
| `npmrc-auth-token` | npm registry _authToken | high |
| `pypi-token` | PyPI upload token | critical |
| `heroku-api-key` | Heroku API key | high |
| `heroku-api-key-v2` | Heroku API key (HRKU) | high |
| `telegram-bot-token` | Telegram bot token | high |
| `steam-web-api-key` | Steam Web API key | high |
| `shopify-token` | Shopify access token | critical |
| `azure-storage-key` | Azure storage account key | critical |
| `digitalocean-token` | DigitalOcean token | critical |
| `databricks-token` | Databricks access token | high |
| `age-secret-key` | age encryption secret key | critical |
| `jwt` | JSON Web Token | medium |
| `db-connection-string` | Database URL with password | high |
| `generic-password` | Hardcoded password | medium |
| `generic-api-key` | Hardcoded API key / token | medium |
| `high-entropy-string` | High-entropy string | medium |

Severity maps to SARIF levels: `critical`/`high` -> error, `medium` -> warning, `low` -> note.

The **entropy check** looks at quoted values of 20+ characters assigned to names containing `key`, `token`, `secret`, `password`, `auth`, `credential`, `signature` or `salt`, and flags them when their Shannon entropy is at least 4.0 bits/char (3.0 for long hex strings). JSON/SARIF/baseline fingerprints are salted PBKDF2-SHA256 hashes, so a short password can't be recovered from a shared report by a quick dictionary lookup. Obvious placeholders such as `changeme`, `<your-api-key>`, `${API_KEY}` or `os.environ[...]` are ignored by the generic rules.

## Running the tests

```bash
python3 -m unittest -v test_leak_guard
```

The test suite builds every fake secret at runtime, so the test file itself contains no real-looking credentials.

## Limitations

Leak Guard is a safety net, not a guarantee. Regex and entropy scanning will miss secrets that look like ordinary text and will occasionally flag harmless strings. Use it together with your provider's own secret scanning (e.g. GitHub push protection) and keep real secrets in environment variables or a secret manager.

## License

[MIT](LICENSE) (c) 2026 **w8eyzzz** - [github.com/nexus-ygk](https://github.com/nexus-ygk)
