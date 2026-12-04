#!/usr/bin/env python3
"""
Leak Guard - stop API keys and passwords from leaving your machine.

A single-file, dependency-free secrets scanner for directories, staged git
changes and git history. Outputs coloured terminal text, JSON or SARIF and
exits with status 1 when it finds something, so it drops straight into CI
and git hooks.

    python leak_guard.py [PATH]            scan a directory or a single file
    python leak_guard.py --staged          scan what is about to be committed
    python leak_guard.py --history         scan every commit reachable from HEAD
    python leak_guard.py install-hook      add a git pre-commit hook

Author:  w8eyzzz (https://github.com/nexus-ygk)
License: MIT
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

__version__ = "1.0.0"
__author__ = "w8eyzzz"

TOOL_NAME = "Leak Guard"
INFO_URI = "https://github.com/nexus-ygk/leak-guard"
IGNORE_MARKER = "leak-guard:ignore"
IGNORE_FILE_NAME = ".leakguardignore"
MAX_FILE_SIZE = 2 * 1024 * 1024  # 2 MB
DEFAULT_ENTROPY_THRESHOLD = 4.0
HISTORY_COMMIT_MARKER = "leak-guard-commit:"
HOOK_SIGNATURE = "# installed by leak_guard.py install-hook"

SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "__pycache__",
    ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".eggs",
    "site-packages", "bower_components",
})

BINARY_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff",
    ".psd", ".svgz", ".pdf", ".zip", ".gz", ".tgz", ".tar", ".bz2", ".xz",
    ".7z", ".rar", ".jar", ".war", ".class", ".exe", ".dll", ".so", ".dylib",
    ".bin", ".o", ".a", ".lib", ".obj", ".pyc", ".pyo", ".pyd", ".whl", ".egg",
    ".mp3", ".mp4", ".m4a", ".mov", ".avi", ".mkv", ".webm", ".wav", ".flac",
    ".ogg", ".ttf", ".otf", ".woff", ".woff2", ".eot", ".sqlite", ".sqlite3",
    ".db", ".iso", ".dmg", ".img", ".apk", ".ipa", ".deb", ".rpm", ".msi",
    ".parquet", ".pkl", ".npy", ".npz", ".h5", ".onnx", ".pt", ".ckpt",
})

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}


# --------------------------------------------------------------------------- #
# Rules
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Rule:
    """One detection rule. ``group`` is the regex group holding the secret."""

    id: str
    name: str
    pattern: "re.Pattern[str]"
    severity: str
    description: str
    group: int = 1
    generic: bool = False  # generic rules filter out obvious placeholders
    redact: bool = True    # False for matches that are not secret themselves


def _rule(rule_id: str, name: str, regex: str, severity: str, description: str,
          group: int = 1, generic: bool = False, redact: bool = True) -> Rule:
    return Rule(rule_id, name, re.compile(regex), severity, description,
                group, generic, redact)


# Shared fragment: "name = value", "name: value", "name := value", "name => value"
_ASSIGN = r"""["']?\s*(?::=|=>|[:=])\s*"""

# Order matters: specific vendor rules come first, generic ones last. A later
# rule never reports a span an earlier rule already claimed.
RULES: Tuple[Rule, ...] = (
    _rule("private-key", "Private key (PEM block)",
          r"-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----",
          "critical", "PEM-encoded RSA/EC/DSA/OpenSSH/PGP private key.",
          group=0, redact=False),
    _rule("aws-access-key-id", "AWS access key ID",
          r"\b((?:AKIA|ASIA)[A-Z0-9]{16})\b",
          "high", "AWS IAM access key ID (AKIA... / ASIA...)."),
    _rule("aws-secret-access-key", "AWS secret access key",
          r"(?i)aws[_\-.]?(?:secret|sk)[_\-.]?(?:access[_\-.]?)?(?:key)?" + _ASSIGN
          + r"""["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])""",
          "critical", "40-character AWS secret key assigned to an aws_secret* name."),
    _rule("github-pat", "GitHub personal access token (classic)",
          r"\b(ghp_[A-Za-z0-9]{36})\b",
          "critical", "Classic GitHub PAT (ghp_)."),
    _rule("github-oauth-token", "GitHub OAuth access token",
          r"\b(gho_[A-Za-z0-9]{36})\b",
          "critical", "GitHub OAuth app token (gho_)."),
    _rule("github-app-token", "GitHub app / refresh token",
          r"\b((?:ghu|ghs|ghr)_[A-Za-z0-9]{36,})\b",
          "critical", "GitHub App user-to-server, server-to-server or refresh token."),
    _rule("github-fine-grained-pat", "GitHub fine-grained token",
          r"\b(github_pat_[A-Za-z0-9_]{60,255})\b",
          "critical", "Fine-grained GitHub PAT (github_pat_)."),
    _rule("gitlab-token", "GitLab token",
          r"\b((?:glpat|gldt|glrt|glptt|glcbt|glft|glsoat)-[A-Za-z0-9_\-]{20,})",
          "critical", "GitLab personal, deploy, runner or trigger token."),
    _rule("slack-token", "Slack token",
          r"\b(xox[abposre]-[A-Za-z0-9-]{10,})",
          "high", "Slack bot/user/app token (xoxb-, xoxp-, ...)."),
    _rule("slack-webhook", "Slack webhook URL",
          r"(https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/_\-]{20,})",
          "high", "Slack incoming webhook - anyone holding it can post to the channel."),
    _rule("stripe-live-key", "Stripe live secret/restricted key",
          r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b",
          "critical", "Stripe live-mode secret or restricted key - can move real money."),
    _rule("stripe-test-key", "Stripe test secret key",
          r"\b(sk_test_[A-Za-z0-9]{20,})\b",
          "low", "Stripe test-mode key. Not dangerous alone, but should not be committed."),
    _rule("google-api-key", "Google / Firebase API key",
          r"\b(AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])",
          "high", "Google Cloud / Maps / Firebase web API key (AIza...)."),
    _rule("google-oauth-client-secret", "Google OAuth client secret",
          r"\b(GOCSPX-[A-Za-z0-9_\-]{28})(?![A-Za-z0-9_\-])",
          "high", "Google OAuth 2.0 client secret (GOCSPX-)."),
    _rule("firebase-fcm-server-key", "Firebase Cloud Messaging server key",
          r"\b(AAAA[A-Za-z0-9_\-]{7}:APA91b[A-Za-z0-9_\-]{120,})",
          "high", "Legacy FCM server key - allows sending push notifications."),
    _rule("firebase-database-secret", "Firebase database secret",
          r"(?i)firebase[\w.\-]{0,25}(?:secret|token)" + _ASSIGN
          + r"""["']([A-Za-z0-9]{40})["']""",
          "high", "Legacy Firebase Realtime Database secret."),
    _rule("anthropic-api-key", "Anthropic API key",
          r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,})",
          "critical", "Anthropic (Claude) API key (sk-ant-)."),
    _rule("openai-api-key", "OpenAI API key",
          r"\b(sk-(?!ant-)(?:proj-|svcacct-|admin-|None-)?[A-Za-z0-9_\-]{32,})",
          "critical", "OpenAI API key (sk-, sk-proj-, sk-svcacct-)."),
    _rule("huggingface-token", "Hugging Face token",
          r"\b(hf_[A-Za-z]{34})\b",
          "high", "Hugging Face access token (hf_)."),
    _rule("discord-bot-token", "Discord bot token",
          r"\b([MNO][A-Za-z\d_\-]{23,27}\.[A-Za-z\d_\-]{6}\.[A-Za-z\d_\-]{27,40})(?![A-Za-z\d_\-])",
          "critical", "Discord bot token - full control of the bot account."),
    _rule("discord-webhook", "Discord webhook URL",
          r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{30,})",
          "high", "Discord webhook - anyone holding it can post to the channel."),
    _rule("twilio-api-key", "Twilio API key SID",
          r"\b(SK[0-9a-fA-F]{32})\b",
          "high", "Twilio API key SID (SK...)."),
    _rule("twilio-auth-token", "Twilio auth token",
          r"(?i)twilio[\w.\-]{0,25}(?:auth|token|secret)[\w.\-]{0,10}" + _ASSIGN
          + r"""["']?([0-9a-f]{32})\b""",
          "high", "32-hex Twilio auth token assigned to a twilio* name."),
    _rule("sendgrid-api-key", "SendGrid API key",
          r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})(?![A-Za-z0-9_\-])",
          "high", "SendGrid API key (SG.xxx.yyy)."),
    _rule("mailgun-api-key", "Mailgun API key",
          r"\b(key-[0-9a-zA-Z]{32})\b",
          "high", "Mailgun private API key (key-...)."),
    _rule("npm-token", "npm access token",
          r"\b(npm_[A-Za-z0-9]{36})\b",
          "critical", "npm automation/publish token (npm_)."),
    _rule("npmrc-auth-token", "npm registry _authToken",
          r"""_authToken\s*=\s*([^\s"'$][^\s"']{15,})""",
          "high", "Literal registry token in an .npmrc file."),
    _rule("pypi-token", "PyPI upload token",
          r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})",
          "critical", "PyPI API token - can publish packages."),
    _rule("heroku-api-key", "Heroku API key",
          r"(?i)heroku[\w.\-]{0,25}" + _ASSIGN
          + r"""["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b""",
          "high", "Heroku API key (UUID) assigned to a heroku* name."),
    _rule("heroku-api-key-v2", "Heroku API key (HRKU)",
          r"\b(HRKU-[A-Za-z0-9_\-]{60})",
          "high", "New-format Heroku API key (HRKU-)."),
    _rule("telegram-bot-token", "Telegram bot token",
          r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})(?![A-Za-z0-9_\-])",
          "high", "Telegram Bot API token."),
    _rule("steam-web-api-key", "Steam Web API key",
          r"(?i)(?:steam[\w.\-]{0,25}" + _ASSIGN + r"""["']?|steampowered\.com/\S*?[?&]key=)([0-9A-F]{32})\b""",
          "high", "32-hex Steam Web API key in a steam* assignment or api.steampowered.com URL."),
    _rule("shopify-token", "Shopify access token",
          r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b",
          "critical", "Shopify admin/custom/private app token or shared secret."),
    _rule("azure-storage-key", "Azure storage account key",
          r"AccountKey=([A-Za-z0-9+/]{86}==)",
          "critical", "Azure Storage account key inside a connection string."),
    _rule("jwt", "JSON Web Token",
          r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})",
          "medium", "Signed JWT - often a live session or service token."),
    _rule("db-connection-string", "Database URL with password",
          r"""(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|jdbc:[a-z]+)://[^\s:/@"'`]+:([^\s@/"'`]{3,})@[^\s"'`]+""",
          "high", "Connection string with an inline password (postgres://user:pass@host).",
          generic=True),
    _rule("generic-password", "Hardcoded password",
          r"""(?i)[\w.\-]{0,40}(?:password|passwd|passphrase|pwd)[\w.\-]{0,40}""" + _ASSIGN
          + r"""["'`]([^"'`\s]{6,})["'`]""",
          "medium", "A quoted literal assigned to a password-like name.",
          generic=True),
    _rule("generic-api-key", "Hardcoded API key / token",
          r"""(?i)[\w.\-]{0,40}(?:api[_\-.]?key|apikey|secret[_\-.]?key|access[_\-.]?token|auth[_\-.]?token|client[_\-.]?secret|private[_\-.]?token)[\w.\-]{0,40}"""
          + _ASSIGN + r"""["'`]([A-Za-z0-9_\-.+/=]{16,})["'`]""",
          "medium", "A quoted literal of 16+ chars assigned to an api_key/token/secret-like name.",
          generic=True),
)

ENTROPY_ASSIGN_RE = re.compile(
    r"""(?i)[\w.\-]{0,40}(?:key|token|secret|passw(?:or)?d|pwd|credential|auth|signature|salt)[\w.\-]{0,40}"""
    + _ASSIGN + r"""["'`]([A-Za-z0-9+/=_\-.~]{20,})["'`]"""
)

ENTROPY_RULE = Rule(
    "high-entropy-string", "High-entropy string", ENTROPY_ASSIGN_RE, "medium",
    "Random-looking literal (Shannon entropy above threshold) assigned to a "
    "key/token/secret-like name.",
)

ALL_RULES: Tuple[Rule, ...] = RULES + (ENTROPY_RULE,)
RULES_BY_ID: Dict[str, Rule] = {rule.id: rule for rule in ALL_RULES}

_PLACEHOLDER_WORDS = re.compile(
    r"(?i)example|placeholder|changeme|change[_\-]me|your[_\-]|redacted|dummy"
    r"|xxxx|\*\*\*|<[^>]*>|\$\{|\{\{|%\(|%s|^\$[A-Za-z_]|\{[A-Za-z_]+\}|process\.env|os\.environ"
)
_PLACEHOLDER_EXACT = frozenset({
    "password", "passwd", "pass", "secret", "changeme", "test", "testing",
    "token", "apikey", "api_key", "none", "null", "undefined", "true", "false",
})


def is_placeholder(value: str) -> bool:
    """Return True for values that are obviously not real secrets."""
    stripped = value.strip()
    if stripped.lower() in _PLACEHOLDER_EXACT:
        return True
    if len(set(stripped)) <= 3:
        return True
    return bool(_PLACEHOLDER_WORDS.search(stripped))


def shannon_entropy(value: str) -> float:
    """Shannon entropy of ``value`` in bits per character."""
    if not value:
        return 0.0
    length = len(value)
    counts: Dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def entropy_threshold_for(value: str, base_threshold: float) -> float:
    """Hex strings top out at 4 bits/char, so they get a lower bar."""
    if _HEX_RE.match(value) and len(value) >= 32:
        return min(base_threshold, 3.0)
    return base_threshold


def redact(secret: str) -> str:
    """Show only the first 4 characters: ``AKIA***``."""
    if len(secret) <= 4:
        return "***"
    return secret[:4] + "***"


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #

@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    path: str
    line: int
    column: int
    secret: str = field(repr=False)
    commit: Optional[str] = None
    entropy: Optional[float] = None

    @property
    def rule(self) -> Rule:
        return RULES_BY_ID[self.rule_id]

    @property
    def redacted(self) -> str:
        return redact(self.secret) if self.rule.redact else self.secret

    @property
    def fingerprint(self) -> str:
        """Stable, non-reversible id of the secret value (for de-duplication)."""
        return hashlib.sha256(self.secret.encode("utf-8", "replace")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, object]:
        data: Dict[str, object] = {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "secret": self.redacted,
            "fingerprint": self.fingerprint,
        }
        if self.commit:
            data["commit"] = self.commit
        if self.entropy is not None:
            data["entropy"] = round(self.entropy, 2)
        return data


@dataclass
class ScanResult:
    mode: str
    target: str
    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0

    def counts(self) -> Dict[str, int]:
        counts = {name: 0 for name in reversed(SEVERITIES)}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts


def _overlaps(spans: Sequence[Tuple[int, int]], start: int, end: int) -> bool:
    return any(start < s_end and s_start < end for s_start, s_end in spans)


def scan_line(line: str, *, rules: Sequence[Rule] = RULES, entropy: bool = True,
              entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD
              ) -> List[Tuple[Rule, str, int, Optional[float]]]:
    """Scan one line. Returns ``(rule, secret, column_1_based, entropy)`` tuples."""
    if IGNORE_MARKER in line:
        return []
    hits: List[Tuple[Rule, str, int, Optional[float]]] = []
    spans: List[Tuple[int, int]] = []
    for rule in rules:
        for match in rule.pattern.finditer(line):
            secret = match.group(rule.group)
            if not secret:
                continue
            if rule.generic and is_placeholder(secret):
                continue
            start, end = match.span(rule.group)
            if _overlaps(spans, start, end):
                continue
            spans.append((start, end))
            hits.append((rule, secret, start + 1, None))
    if entropy:
        for match in ENTROPY_ASSIGN_RE.finditer(line):
            value = match.group(1)
            start, end = match.span(1)
            if _overlaps(spans, start, end) or "://" in value or is_placeholder(value):
                continue
            score = shannon_entropy(value)
            if score >= entropy_threshold_for(value, entropy_threshold):
                spans.append((start, end))
                hits.append((ENTROPY_RULE, value, start + 1, score))
    hits.sort(key=lambda hit: hit[2])
    return hits


def _make_findings(path: str, lineno: int, line: str, commit: Optional[str],
                   **options) -> List[Finding]:
    return [
        Finding(rule.id, rule.name, rule.severity, path, lineno, column,
                secret, commit, score)
        for rule, secret, column, score in scan_line(line, **options)
    ]


def scan_text(text: str, path: str, *, commit: Optional[str] = None,
              **options) -> List[Finding]:
    """Scan a whole file's text."""
    findings: List[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        findings.extend(_make_findings(path, lineno, line, commit, **options))
    return findings


# --------------------------------------------------------------------------- #
# Ignore file
# --------------------------------------------------------------------------- #

class IgnoreList:
    """Glob patterns from a .leakguardignore file.

    * ``*.env`` (no slash) matches any file or directory with that name anywhere.
    * ``docs/*.md`` (contains a slash) matches relative to the scan root.
    * A trailing ``/`` (``fixtures/``) matches directories only.
    * Lines starting with ``#`` are comments.
    """

    def __init__(self, patterns: Iterable[str] = ()) -> None:
        self.patterns: List[str] = []
        for raw in patterns:
            line = raw.strip()
            if line and not line.startswith("#"):
                self.patterns.append(line)

    @classmethod
    def from_file(cls, path: str) -> "IgnoreList":
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                return cls(handle.read().splitlines())
        except OSError:
            return cls()

    def __bool__(self) -> bool:
        return bool(self.patterns)

    def matches(self, relpath: str, is_dir: bool = False) -> bool:
        rel = relpath.replace("\\", "/")
        while rel.startswith("./"):
            rel = rel[2:]
        rel = rel.strip("/")
        if not rel:
            return False
        parts = rel.split("/")
        # Every ancestor directory, plus the path itself when it is a directory.
        dir_paths = ["/".join(parts[:i]) for i in range(1, len(parts))]
        dir_names = parts[:-1]
        if is_dir:
            dir_paths.append(rel)
            dir_names.append(parts[-1])
        for raw in self.patterns:
            dir_only = raw.endswith("/")
            pattern = raw.strip("/")
            if not pattern:
                continue
            if "/" in pattern:
                candidates = dir_paths if dir_only else dir_paths + [rel]
            else:
                candidates = dir_names if dir_only else dir_names + [parts[-1]]
            if any(fnmatch.fnmatch(candidate, pattern) for candidate in candidates):
                return True
        return False


# --------------------------------------------------------------------------- #
# Directory scanning
# --------------------------------------------------------------------------- #

def is_binary_path(path: str) -> bool:
    return os.path.splitext(path)[1].lower() in BINARY_EXTENSIONS


def looks_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def _is_virtualenv(path: str) -> bool:
    return os.path.isfile(os.path.join(path, "pyvenv.cfg"))


def iter_files(root: str, ignore: Optional[IgnoreList] = None) -> Iterator[Tuple[str, str]]:
    """Yield ``(absolute_path, relative_posix_path)`` for candidate files."""
    ignore = ignore or IgnoreList()
    if os.path.isfile(root):
        yield root, os.path.basename(root)
        return
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else rel_dir.replace(os.sep, "/")
        kept = []
        for name in sorted(dirnames):
            rel = f"{rel_dir}/{name}" if rel_dir else name
            full = os.path.join(dirpath, name)
            if name in SKIP_DIRS or os.path.islink(full) or _is_virtualenv(full):
                continue
            if ignore.matches(rel, is_dir=True):
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            rel = f"{rel_dir}/{name}" if rel_dir else name
            if ignore.matches(rel):
                continue
            yield os.path.join(dirpath, name), rel


def read_text_file(path: str) -> Optional[str]:
    """Return file text, or None for binaries, huge files, links and unreadables."""
    try:
        info = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_SIZE:
        return None
    if is_binary_path(path):
        return None
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError:
        return None
    if looks_binary(data):
        return None
    return data.decode("utf-8", errors="replace")


def scan_path(target: str, ignore: Optional[IgnoreList] = None, **options) -> ScanResult:
    """Scan a directory tree or a single file."""
    result = ScanResult(mode="file" if os.path.isfile(target) else "directory",
                        target=target)
    for full, rel in iter_files(target, ignore):
        text = read_text_file(full)
        if text is None:
            result.files_skipped += 1
            continue
        result.files_scanned += 1
        result.findings.extend(scan_text(text, rel, **options))
    return result


# --------------------------------------------------------------------------- #
# Git scanning
# --------------------------------------------------------------------------- #

class GitError(RuntimeError):
    pass


def run_git(args: Sequence[str], cwd: str) -> str:
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotepath=false", *args], cwd=cwd,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
    except FileNotFoundError:
        raise GitError("git is not installed or not on PATH") from None
    if proc.returncode != 0:
        message = proc.stderr.decode("utf-8", "replace").strip()
        raise GitError(message or f"git {' '.join(args)} failed")
    return proc.stdout.decode("utf-8", "replace")


def git_toplevel(cwd: str) -> str:
    return run_git(["rev-parse", "--show-toplevel"], cwd).strip()


_HUNK_RE = re.compile(r"^@@+ (?:-\d+(?:,\d+)? )+\+(\d+)(?:,\d+)? @@")


def _diff_path(header: str) -> Optional[str]:
    target = header[4:].rstrip("\t").rstrip()
    if target == "/dev/null":
        return None
    if len(target) >= 2 and target[0] == target[-1] == '"':
        target = target[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape")
    return target[2:] if target.startswith("b/") else target


def parse_diff(text: str) -> Iterator[Tuple[Optional[str], str, int, str]]:
    """Yield ``(commit, path, new_line_number, added_line)`` from unified diff text."""
    commit: Optional[str] = None
    path: Optional[str] = None
    lineno = 0
    in_header = False
    for raw in text.splitlines():
        if raw.startswith(HISTORY_COMMIT_MARKER):
            commit = raw[len(HISTORY_COMMIT_MARKER):].strip()
            path, in_header = None, False
            continue
        if raw.startswith("diff "):
            path, in_header = None, True
            continue
        if in_header and not raw.startswith("@@"):
            if raw.startswith("+++ "):
                path = _diff_path(raw)
            continue
        if raw.startswith("@@"):
            match = _HUNK_RE.match(raw)
            if match:
                lineno = int(match.group(1))
            in_header = False
            continue
        if path is None:
            continue
        if raw.startswith("+"):
            yield commit, path, lineno, raw[1:]
            lineno += 1
        elif raw.startswith(" "):
            lineno += 1


def scan_diff(text: str, mode: str, target: str,
              ignore: Optional[IgnoreList] = None, **options) -> ScanResult:
    ignore = ignore or IgnoreList()
    result = ScanResult(mode=mode, target=target)
    seen_files = set()
    skipped_files = set()
    for commit, path, lineno, line in parse_diff(text):
        key = (commit, path)
        if key in skipped_files:
            continue
        if ignore.matches(path) or is_binary_path(path):
            skipped_files.add(key)
            continue
        seen_files.add(key)
        result.findings.extend(_make_findings(path, lineno, line, commit, **options))
    result.files_scanned = len(seen_files)
    result.files_skipped = len(skipped_files)
    return result


def scan_staged(repo: str, ignore: Optional[IgnoreList] = None, **options) -> ScanResult:
    """Scan only lines added in the index (``git diff --cached``)."""
    diff = run_git(["diff", "--cached", "--no-color", "--no-ext-diff", "-U0",
                    "--diff-filter=ACMR"], repo)
    return scan_diff(diff, "staged", repo, ignore, **options)


def scan_history(repo: str, ignore: Optional[IgnoreList] = None,
                 max_count: Optional[int] = None, all_refs: bool = False,
                 **options) -> ScanResult:
    """Scan every line ever added in commits reachable from HEAD (``git log -p``)."""
    args = ["log", "-p", "--no-color", "--no-ext-diff", "-U0",
            f"--format={HISTORY_COMMIT_MARKER}%H"]
    if all_refs:
        args.append("--all")
    if max_count:
        args.append(f"--max-count={max_count}")
    diff = run_git(args, repo)
    return scan_diff(diff, "history", repo, ignore, **options)


# --------------------------------------------------------------------------- #
# Pre-commit hook
# --------------------------------------------------------------------------- #

def hook_script(script_path: str) -> str:
    script_path = os.path.abspath(script_path).replace("\\", "/")
    return f"""#!/bin/sh
{HOOK_SIGNATURE}
# Blocks commits that add secrets. Bypass once with: git commit --no-verify
LEAK_GUARD="{script_path}"
if [ ! -f "$LEAK_GUARD" ]; then
  LEAK_GUARD="$(git rev-parse --show-toplevel)/leak_guard.py"
fi
if [ ! -f "$LEAK_GUARD" ]; then
  echo "leak-guard: leak_guard.py not found, skipping secret scan" >&2
  exit 0
fi
if command -v python3 >/dev/null 2>&1; then PY=python3; else PY=python; fi
exec "$PY" "$LEAK_GUARD" --staged
"""


def install_hook(repo: str = ".", force: bool = False,
                 script_path: Optional[str] = None) -> str:
    """Write ``pre-commit`` into the repo's hooks dir. Returns the hook path."""
    hooks_dir = run_git(["rev-parse", "--git-path", "hooks"], repo).strip()
    if not os.path.isabs(hooks_dir):
        hooks_dir = os.path.join(repo, hooks_dir)
    os.makedirs(hooks_dir, exist_ok=True)
    hook_path = os.path.join(hooks_dir, "pre-commit")
    if os.path.exists(hook_path) and not force:
        with open(hook_path, "r", encoding="utf-8", errors="replace") as handle:
            if HOOK_SIGNATURE not in handle.read():
                raise FileExistsError(
                    f"{hook_path} already exists and was not written by Leak Guard; "
                    "re-run with --force to overwrite it")
    with open(hook_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(hook_script(script_path or __file__))
    mode = os.stat(hook_path).st_mode
    os.chmod(hook_path, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #

class Style:
    CODES = {
        "critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[1;33m",
        "low": "\033[1;36m", "bold": "\033[1m", "dim": "\033[2m",
        "green": "\033[1;32m", "red": "\033[1;31m", "reset": "\033[0m",
    }

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def __call__(self, kind: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"{self.CODES[kind]}{text}{self.CODES['reset']}"


def should_color(stream, disabled: bool) -> bool:
    if disabled or os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if not (hasattr(stream, "isatty") and stream.isatty()):
        return False
    if os.name == "nt":
        os.system("")  # enables ANSI escape processing on Windows 10+
    return True


def render_text(result: ScanResult, color: bool = False) -> str:
    style = Style(color)
    out = [style("bold", f"{TOOL_NAME} v{__version__}") +
           style("dim", f"  mode={result.mode}  files={result.files_scanned}"
                        f"  skipped={result.files_skipped}"), ""]
    ordered = sorted(result.findings, key=lambda f: (
        -SEVERITY_RANK[f.severity], f.path, f.line, f.column))
    for finding in ordered:
        badge = style(finding.severity, f" {finding.severity.upper():<8} ")
        out.append(f"{badge} {style('bold', finding.rule_name)} "
                   f"{style('dim', '[' + finding.rule_id + ']')}")
        location = f"{finding.path}:{finding.line}:{finding.column}"
        detail = f"    {location}  {finding.redacted}"
        if finding.entropy is not None:
            detail += style("dim", f"  (entropy {finding.entropy:.2f})")
        out.append(detail)
        if finding.commit:
            out.append(style("dim", f"    commit {finding.commit[:12]}"))
    if result.findings:
        counts = ", ".join(f"{n} {name}" for name, n in result.counts().items() if n)
        out.append("")
        out.append(style("red", f"[!] {len(result.findings)} potential secret(s) found") +
                   f" ({counts})")
        out.append(style("dim", "    Remove them, rotate any real keys, or mark a false "
                                f"positive with '# {IGNORE_MARKER}'."))
    else:
        out.append(style("green", "[ok] No secrets found."))
    return "\n".join(out)


def render_json(result: ScanResult) -> str:
    payload = {
        "tool": "leak-guard",
        "version": __version__,
        "mode": result.mode,
        "target": result.target,
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "summary": {"total": len(result.findings), **result.counts()},
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(payload, indent=2)


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
_SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}


def build_sarif(result: ScanResult) -> Dict[str, object]:
    rules = [{
        "id": rule.id,
        "name": "".join(part.capitalize() for part in rule.id.split("-")),
        "shortDescription": {"text": rule.name},
        "fullDescription": {"text": rule.description},
        "helpUri": INFO_URI,
        "help": {"text": f"{rule.description} Remove the secret from the code, rotate it "
                         f"with the provider, and load it from an environment variable "
                         f"or secret manager instead."},
        "defaultConfiguration": {"level": _SARIF_LEVEL[rule.severity]},
        "properties": {"security-severity": _SARIF_SCORE[rule.severity],
                       "tags": ["security", "secrets", rule.severity]},
    } for rule in ALL_RULES]
    index = {rule.id: i for i, rule in enumerate(ALL_RULES)}
    results = []
    for finding in result.findings:
        message = f"{finding.rule_name} found: {finding.redacted}"
        if finding.commit:
            message += f" (commit {finding.commit[:12]})"
        results.append({
            "ruleId": finding.rule_id,
            "ruleIndex": index[finding.rule_id],
            "level": _SARIF_LEVEL[finding.severity],
            "message": {"text": message},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": finding.path.replace("\\", "/"),
                                     "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": finding.line, "startColumn": finding.column},
            }}],
            "partialFingerprints": {"secretHash/v1": finding.fingerprint},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": TOOL_NAME, "version": __version__,
                                "semanticVersion": __version__,
                                "informationUri": INFO_URI, "rules": rules}},
            "results": results,
        }],
    }


def render_sarif(result: ScanResult) -> str:
    return json.dumps(build_sarif(result), indent=2)


def render_rules_table() -> str:
    lines = ["| Rule ID | Detects | Severity |", "|---|---|---|"]
    for rule in ALL_RULES:
        lines.append(f"| `{rule.id}` | {rule.name} | {rule.severity} |")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="leak_guard.py",
        description="Leak Guard - find API keys, tokens and passwords before they leak.",
        epilog="Install a git pre-commit hook with: python leak_guard.py install-hook\n"
               "Exit codes: 0 = clean, 1 = secrets found, 2 = error.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("path", nargs="?", default=".",
                        help="directory or file to scan (or the repo for --staged/--history)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true",
                      help="scan only staged changes (git diff --cached)")
    mode.add_argument("--history", action="store_true",
                      help="scan every commit in git history (git log -p)")
    fmt = parser.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="output JSON")
    fmt.add_argument("--sarif", action="store_true",
                     help="output SARIF 2.1.0 (GitHub code scanning)")
    parser.add_argument("--all-refs", action="store_true",
                        help="with --history: scan all branches and tags, not just HEAD")
    parser.add_argument("--max-count", type=int, metavar="N",
                        help="with --history: only the newest N commits")
    parser.add_argument("--min-severity", choices=SEVERITIES, default="low",
                        help="hide findings below this severity (default: low)")
    parser.add_argument("--no-entropy", action="store_true",
                        help="disable the high-entropy string check")
    parser.add_argument("--entropy-threshold", type=float,
                        default=DEFAULT_ENTROPY_THRESHOLD, metavar="BITS",
                        help=f"entropy cut-off in bits/char (default: {DEFAULT_ENTROPY_THRESHOLD})")
    parser.add_argument("--ignore-file", metavar="FILE",
                        help=f"glob ignore file (default: {IGNORE_FILE_NAME} in the scan root)")
    parser.add_argument("--no-color", action="store_true", help="disable coloured output")
    parser.add_argument("--exit-zero", action="store_true",
                        help="always exit 0, even when secrets are found")
    parser.add_argument("--list-rules", action="store_true",
                        help="print the built-in rules and exit")
    parser.add_argument("--version", action="version",
                        version=f"{TOOL_NAME} {__version__} by {__author__}")
    return parser


def build_hook_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="leak_guard.py install-hook",
        description="Install a git pre-commit hook that runs 'leak_guard.py --staged'.")
    parser.add_argument("repo", nargs="?", default=".", help="git repository (default: .)")
    parser.add_argument("--force", action="store_true",
                        help="overwrite an existing pre-commit hook")
    return parser


def hook_main(argv: Sequence[str]) -> int:
    args = build_hook_parser().parse_args(list(argv))
    try:
        path = install_hook(args.repo, force=args.force)
    except (GitError, FileExistsError, OSError) as exc:
        print(f"leak-guard: {exc}", file=sys.stderr)
        return 2
    print(f"Leak Guard pre-commit hook installed at {path}")
    print("Every 'git commit' now scans staged changes. Bypass once with --no-verify.")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "install-hook":
        return hook_main(argv[1:])
    args = build_parser().parse_args(argv)

    if args.list_rules:
        print(render_rules_table())
        return 0

    options = {"entropy": not args.no_entropy,
               "entropy_threshold": args.entropy_threshold}
    target = args.path
    if not os.path.exists(target):
        print(f"leak-guard: path not found: {target}", file=sys.stderr)
        return 2

    try:
        if args.staged or args.history:
            root = git_toplevel(target if os.path.isdir(target) else os.path.dirname(target) or ".")
        else:
            root = target if os.path.isdir(target) else (os.path.dirname(target) or ".")
        ignore_path = args.ignore_file or os.path.join(root, IGNORE_FILE_NAME)
        if args.ignore_file and not os.path.isfile(args.ignore_file):
            print(f"leak-guard: ignore file not found: {args.ignore_file}", file=sys.stderr)
            return 2
        ignore = IgnoreList.from_file(ignore_path)

        if args.staged:
            result = scan_staged(root, ignore, **options)
        elif args.history:
            result = scan_history(root, ignore, max_count=args.max_count,
                                  all_refs=args.all_refs, **options)
        else:
            result = scan_path(target, ignore, **options)
    except GitError as exc:
        print(f"leak-guard: git error: {exc}", file=sys.stderr)
        return 2

    floor = SEVERITY_RANK[args.min_severity]
    result.findings = [f for f in result.findings if SEVERITY_RANK[f.severity] >= floor]

    if args.json:
        print(render_json(result))
    elif args.sarif:
        print(render_sarif(result))
    else:
        print(render_text(result, should_color(sys.stdout, args.no_color)))

    if result.findings and not args.exit_zero:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
