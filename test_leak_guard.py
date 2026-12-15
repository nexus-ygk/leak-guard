"""
Unit tests for Leak Guard.

Run with:  python -m unittest -v test_leak_guard

Every "secret" here is FAKE and assembled at runtime by concatenation or from
a seeded random generator, so this file contains no real-looking credentials
and does not trip Leak Guard (or anyone else's scanner) itself.
"""

import io
import json
import os
import random
import shutil
import string
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import leak_guard as lg

ALNUM = string.ascii_letters + string.digits
UPPER_NUM = string.ascii_uppercase + string.digits
HEX_LOWER = "0123456789abcdef"
HEX_UPPER = "0123456789ABCDEF"
DIGITS = string.digits
URLSAFE = ALNUM + "_-"


def fake(n, alphabet=ALNUM, seed=7):
    """Deterministic random filler - never a real credential."""
    rnd = random.Random(f"{seed}-{n}-{alphabet}")
    return "".join(rnd.choice(alphabet) for _ in range(n))


def q(value):
    return '"' + value + '"'


def uuid_like():
    return "-".join(fake(n, HEX_LOWER, seed=n) for n in (8, 4, 4, 4, 12))


# One positive sample per built-in rule: rule_id -> line of "code".
SAMPLES = {
    "private-key": "-----BEGIN " + "RSA PRIVATE" + " KEY-----",
    "aws-access-key-id": "key_id = " + q("AK" + "IA" + fake(16, UPPER_NUM)),
    "aws-secret-access-key": "aws_secret_" + "access_key = " + fake(40, ALNUM + "/+"),
    "github-pat": "token = " + q("gh" + "p_" + fake(36)),
    "github-oauth-token": "t = " + q("gh" + "o_" + fake(36)),
    "github-app-token": "t = " + q("gh" + "s_" + fake(36)),
    "github-fine-grained-pat": "t = " + q("github" + "_pat_" + fake(22) + "_" + fake(59)),
    "gitlab-token": "t = " + q("gl" + "pat-" + fake(20)),
    "slack-token": "t = " + q("xo" + "xb-" + fake(12, DIGITS) + "-" + fake(24)),
    "slack-webhook": "url = " + q("https://hooks." + "slack.com/services/T" + fake(8, UPPER_NUM)
                                  + "/B" + fake(8, UPPER_NUM) + "/" + fake(24)),
    "stripe-live-key": "k = " + q("sk" + "_live_" + fake(24)),
    "stripe-test-key": "k = " + q("sk" + "_test_" + fake(24)),
    "google-api-key": "k = " + q("AI" + "za" + fake(35, ALNUM)),
    "google-oauth-client-secret": "s = " + q("GOC" + "SPX-" + fake(28)),
    "firebase-fcm-server-key": "k = " + q("AA" + "AA" + fake(7) + ":APA" + "91b" + fake(134, URLSAFE)),
    "firebase-database-secret": "FIREBASE_" + "SECRET = " + q(fake(40)),
    "anthropic-api-key": "k = " + q("sk-" + "ant-" + "api03-" + fake(95, URLSAFE)),
    "openai-api-key": "k = " + q("sk-" + "proj-" + fake(48)),
    "huggingface-token": "k = " + q("h" + "f_" + fake(34, string.ascii_letters)),
    "discord-bot-token": "t = " + q("M" + fake(23) + "." + fake(6) + "." + fake(27)),
    "discord-webhook": "u = " + q("https://discord" + ".com/api/webhooks/" + fake(18, DIGITS)
                                  + "/" + fake(68)),
    "twilio-api-key": "k = " + q("S" + "K" + fake(32, HEX_LOWER)),
    "twilio-auth-token": "TWILIO_" + "AUTH_TOKEN = " + q(fake(32, HEX_LOWER)),
    "sendgrid-api-key": "k = " + q("S" + "G." + fake(22) + "." + fake(43)),
    "mailgun-api-key": "k = " + q("ke" + "y-" + fake(32)),
    "npm-token": "k = " + q("np" + "m_" + fake(36)),
    "npmrc-auth-token": "//registry.npmjs.org/:_auth" + "Token=" + fake(36),
    "pypi-token": "k = " + q("py" + "pi-" + "AgEIcHlwaS5vcmc" + fake(60)),
    "heroku-api-key": "HEROKU_" + "API_KEY = " + q(uuid_like()),
    "heroku-api-key-v2": "k = " + q("HR" + "KU-" + fake(60)),
    "telegram-bot-token": "t = " + q("1" + fake(9, DIGITS) + ":A" + "A" + fake(33)),
    "steam-web-api-key": "STEAM_" + "API_KEY = " + q(fake(32, HEX_UPPER)),
    "shopify-token": "t = " + q("shp" + "at_" + fake(32, HEX_LOWER)),
    "azure-storage-key": "conn = " + q("DefaultEndpointsProtocol=https;AccountName=demo;Account"
                                       + "Key=" + fake(86, ALNUM + "+/") + "==;"),
    "digitalocean-token": "t = " + q("do" + "p_v1_" + fake(64, HEX_LOWER)),
    "databricks-token": "t = " + q("da" + "pi" + fake(32, HEX_LOWER)),
    "age-secret-key": "k = " + q("AGE-" + "SECRET-KEY-1" + fake(58, "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L")),
    "jwt": "t = " + q("ey" + "J" + fake(20) + ".ey" + "J" + fake(30) + "." + fake(30)),
    "db-connection-string": "url = " + q("postgres://admin:" + "Tr0ub4dor" + "Fake@db.internal:5432/app"),
    "generic-password": "db_pass" + "word = " + q("Tr0ub4dor" + "-fake-9"),  # leak-guard:ignore (dict key looks like a password assignment)
    "generic-api-key": "payment_api" + "_key = " + q(fake(24)),
}


def rule_ids(line, **options):
    return [rule.id for rule, _secret, _col, _ent in lg.scan_line(line, **options)]


class RuleTests(unittest.TestCase):
    def test_every_rule_has_a_sample(self):
        self.assertEqual(set(SAMPLES), {rule.id for rule in lg.RULES})

    def test_at_least_thirty_rules(self):
        self.assertGreaterEqual(len(lg.RULES), 30)

    def test_rule_ids_unique_and_severities_valid(self):
        ids = [rule.id for rule in lg.ALL_RULES]
        self.assertEqual(len(ids), len(set(ids)))
        for rule in lg.ALL_RULES:
            self.assertIn(rule.severity, lg.SEVERITIES)

    def test_each_rule_detects_its_sample(self):
        for rule_id, line in SAMPLES.items():
            with self.subTest(rule=rule_id):
                self.assertEqual(rule_ids(line), [rule_id], line)

    def test_anthropic_key_not_reported_as_openai(self):
        line = SAMPLES["anthropic-api-key"]
        self.assertNotIn("openai-api-key", rule_ids(line))

    def test_column_is_one_based(self):
        token = "gh" + "p_" + fake(36)
        hits = lg.scan_line("x = '" + token + "'")
        self.assertEqual(hits[0][2], 6)
        self.assertEqual(hits[0][1], token)

    def test_multiple_secrets_on_one_line(self):
        line = SAMPLES["github-pat"] + " ; " + SAMPLES["npm-token"]
        self.assertEqual(rule_ids(line), ["github-pat", "npm-token"])

    def test_db_rule_reports_only_password(self):
        hits = lg.scan_line(SAMPLES["db-connection-string"])
        self.assertEqual(hits[0][1], "Tr0ub4dor" + "Fake")

    def test_negatives(self):
        clean = [
            "password = os.environ['DB_PASSWORD']",
            "password = getpass.getpass()",
            "if password == user_input:",
            "password = " + q("change" + "me"),
            "api_key = " + q("${" + "API_KEY}"),
            "api_key = " + q("<your-" + "api-key>"),
            "url = " + q("postgres://user:" + "password@localhost/db"),
            "the classic github token prefix is gh" + "p_ followed by 36 chars",
            "short = " + q("gh" + "p_" + "abc123"),
            "sha = " + q(fake(40, HEX_LOWER)),  # bare git sha, no secret-ish name
            "import os, sys, json",
            "",
        ]
        for line in clean:
            with self.subTest(line=line):
                self.assertEqual(rule_ids(line), [])


class EntropyTests(unittest.TestCase):
    def test_shannon_entropy_values(self):
        self.assertEqual(lg.shannon_entropy(""), 0.0)
        self.assertEqual(lg.shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(lg.shannon_entropy("ab"), 1.0)
        self.assertAlmostEqual(lg.shannon_entropy("abcd"), 2.0)
        self.assertAlmostEqual(lg.shannon_entropy("aabb"), 1.0)

    def test_high_entropy_assignment_flagged(self):
        line = "session_" + "token = " + q(fake(40, ALNUM + "+/"))
        hits = lg.scan_line(line)
        self.assertEqual([h[0].id for h in hits], ["high-entropy-string"])
        self.assertGreater(hits[0][3], 4.0)

    def test_low_entropy_not_flagged(self):
        self.assertEqual(rule_ids("session_" + "token = " + q("ab" * 12)), [])
        self.assertEqual(rule_ids("session_" + "token = " + q("hello_world_this_is_text")), [])

    def test_hex_secret_uses_lower_threshold(self):
        line = "signing_" + "salt = " + q(fake(40, HEX_LOWER))
        self.assertEqual(rule_ids(line), ["high-entropy-string"])

    def test_entropy_can_be_disabled(self):
        line = "session_" + "token = " + q(fake(40, ALNUM + "+/"))
        self.assertEqual(rule_ids(line, entropy=False), [])

    def test_threshold_is_configurable(self):
        line = "session_" + "token = " + q(fake(40, ALNUM + "+/"))
        self.assertEqual(rule_ids(line, entropy_threshold=7.0), [])


class RedactionTests(unittest.TestCase):
    def test_redact(self):
        self.assertEqual(lg.redact("abcdefgh"), "abcd***")
        self.assertEqual(lg.redact("abcd"), "***")
        self.assertEqual(lg.redact(""), "***")

    def test_findings_never_expose_raw_secret(self):
        secret = "gh" + "p_" + fake(36)
        findings = lg.scan_text("t = " + q(secret), "a.py")
        result = lg.ScanResult("file", "a.py", findings, 1)
        for rendered in (lg.render_json(result), lg.render_sarif(result),
                         lg.render_text(result), repr(findings[0])):
            self.assertNotIn(secret, rendered)
            self.assertNotIn(secret[4:], rendered)
        self.assertEqual(findings[0].redacted, "ghp_***")

    def test_private_key_header_shown_unredacted(self):
        finding = lg.scan_text(SAMPLES["private-key"], "k.pem")[0]
        self.assertTrue(finding.redacted.startswith("-----BEGIN"))

    def test_fingerprint_stable(self):
        a = lg.scan_text(SAMPLES["npm-token"], "a")[0]
        b = lg.scan_text(SAMPLES["npm-token"], "b")[0]
        self.assertEqual(a.fingerprint, b.fingerprint)
        self.assertEqual(len(a.fingerprint), 24)


class IgnoreTests(unittest.TestCase):
    def test_inline_marker(self):
        line = SAMPLES["github-pat"] + "  # leak-guard:" + "ignore"
        self.assertEqual(rule_ids(line), [])

    def test_ignore_list_semantics(self):
        ignore = lg.IgnoreList(["# comment", "", "*.env", "fixtures/", "docs/*.md", "/build"])
        self.assertTrue(ignore.matches("prod.env"))
        self.assertTrue(ignore.matches("config/prod.env"))
        self.assertTrue(ignore.matches("tests/fixtures/a.py"))
        self.assertTrue(ignore.matches("fixtures", is_dir=True))
        self.assertFalse(ignore.matches("fixtures"))  # a *file* named fixtures
        self.assertTrue(ignore.matches("docs/readme.md"))
        self.assertFalse(ignore.matches("src/docs/readme.md"))
        self.assertTrue(ignore.matches("build/out.js"))
        self.assertFalse(ignore.matches("src/main.py"))
        self.assertTrue(ignore.matches("./config/prod.env"))
        self.assertFalse(lg.IgnoreList(["# only comments"]))

    def test_missing_ignore_file_is_empty(self):
        self.assertFalse(lg.IgnoreList.from_file("/nonexistent/.leakguardignore"))


class DirectoryScanTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="leakguard-test-")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def write(self, rel, content, mode="w"):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, mode) as handle:
            handle.write(content)
        return path

    def test_walk_skips_noise(self):
        secret_line = SAMPLES["github-pat"] + "\n"
        self.write("app/settings.py", secret_line)
        self.write("node_modules/pkg/index.js", secret_line)
        self.write(".git/config", secret_line)
        self.write("venv/lib/x.py", secret_line)
        self.write("myenv/pyvenv.cfg", "home = /usr\n")
        self.write("myenv/lib/y.py", secret_line)
        self.write("logo.png", secret_line)
        self.write("blob.dat", b"\x00\x01" + secret_line.encode(), mode="wb")
        self.write("huge.txt", secret_line + "x" * (lg.MAX_FILE_SIZE + 10))
        result = lg.scan_path(self.root)
        self.assertEqual([f.path for f in result.findings], ["app/settings.py"])
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual(result.files_skipped, 3)  # png, binary, huge

    def test_leakguardignore_file(self):
        self.write("src/a.py", SAMPLES["npm-token"] + "\n")
        self.write("tests/fixtures/b.py", SAMPLES["npm-token"] + "\n")
        self.write("local.env", SAMPLES["npm-token"] + "\n")
        self.write(".leakguardignore", "fixtures/\n*.env\n")
        code, out = run_cli([self.root, "--json"])
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual([f["path"] for f in data["findings"]], ["src/a.py"])

    def test_scan_single_file(self):
        path = self.write("one.py", "x = 1\n" + SAMPLES["stripe-live-key"] + "\n")
        result = lg.scan_path(path)
        self.assertEqual(result.mode, "file")
        self.assertEqual((result.findings[0].path, result.findings[0].line), ("one.py", 2))

    def test_clean_directory_exits_zero(self):
        self.write("main.py", "print('hello')\n")
        code, out = run_cli([self.root, "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("No secrets found", out)

    def test_min_severity_and_exit_zero(self):
        self.write("a.py", SAMPLES["stripe-test-key"] + "\n")
        self.assertEqual(run_cli([self.root, "--min-severity", "medium"])[0], 0)
        self.assertEqual(run_cli([self.root, "--exit-zero"])[0], 0)
        self.assertEqual(run_cli([self.root])[0], 1)

    def test_json_and_sarif_output(self):
        self.write("a.py", SAMPLES["github-pat"] + "\n" + SAMPLES["jwt"] + "\n")
        code, out = run_cli([self.root, "--json"])
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data["summary"]["total"], 2)
        self.assertEqual(data["summary"]["critical"], 1)
        self.assertEqual(data["findings"][0]["secret"], "ghp_***")

        code, out = run_cli([self.root, "--sarif"])
        sarif = json.loads(out)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Leak Guard")
        self.assertEqual(len(run["tool"]["driver"]["rules"]), len(lg.ALL_RULES))
        first = run["results"][0]
        self.assertEqual(first["ruleId"], "github-pat")
        self.assertEqual(first["level"], "error")
        region = first["locations"][0]["physicalLocation"]["region"]
        self.assertEqual(region["startLine"], 1)

    def test_missing_path_is_error(self):
        self.assertEqual(run_cli([os.path.join(self.root, "nope")])[0], 2)


class DiffParserTests(unittest.TestCase):
    def test_parse_diff_tracks_lines_and_commits(self):
        diff = "\n".join([
            lg.HISTORY_COMMIT_MARKER + "abc123",
            "diff --git a/x.py b/x.py",
            "--- a/x.py",
            "+++ b/x.py",
            "@@ -1,0 +10,2 @@",
            "+first",
            "++++ a line that starts with plus signs",
            "-removed",
            "diff --git a/gone.py b/gone.py",
            "--- a/gone.py",
            "+++ /dev/null",
            "@@ -1 +0,0 @@",
            "-bye",
        ])
        rows = list(lg.parse_diff(diff))
        self.assertEqual(rows, [
            ("abc123", "x.py", 10, "first"),
            ("abc123", "x.py", 11, "+++ a line that starts with plus signs"),
        ])


def git_available():
    return shutil.which("git") is not None


@unittest.skipUnless(git_available(), "git not installed")
class GitTests(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp(prefix="leakguard-git-")
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Leak Guard Test")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.hooksPath", ".git/hooks")

    def tearDown(self):
        shutil.rmtree(self.repo, ignore_errors=True)

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def write(self, name, content):
        with open(os.path.join(self.repo, name), "w") as handle:
            handle.write(content)

    def test_staged_scan_sees_only_added_lines(self):
        self.write("clean.py", "x = 1\n")
        self.git("add", "clean.py")
        self.git("commit", "-q", "-m", "init")
        self.write("clean.py", "x = 1\ny = 2\n" + SAMPLES["openai-api-key"] + "\n")
        self.write("unstaged.py", SAMPLES["github-pat"] + "\n")
        self.git("add", "clean.py")
        result = lg.scan_staged(self.repo)
        self.assertEqual([(f.path, f.line, f.rule_id) for f in result.findings],
                         [("clean.py", 3, "openai-api-key")])

    def test_staged_respects_inline_ignore(self):
        self.write("a.py", SAMPLES["npm-token"] + "  # leak-guard:" + "ignore\n")
        self.git("add", "a.py")
        self.assertEqual(lg.scan_staged(self.repo).findings, [])

    def test_history_finds_deleted_secret(self):
        self.write("a.py", SAMPLES["sendgrid-api-key"] + "\n")
        self.git("add", "a.py")
        self.git("commit", "-q", "-m", "oops")
        self.write("a.py", "key = os.environ['SENDGRID']\n")
        self.git("commit", "-q", "-am", "remove key")
        result = lg.scan_history(self.repo)
        self.assertEqual(len(result.findings), 1)
        finding = result.findings[0]
        self.assertEqual((finding.rule_id, finding.path, finding.line),
                         ("sendgrid-api-key", "a.py", 1))
        self.assertEqual(len(finding.commit), 40)
        self.assertEqual(len(lg.scan_history(self.repo, max_count=1).findings), 0)

    def test_install_hook_and_block_commit(self):
        script = os.path.abspath(lg.__file__)
        code, _ = run_cli(["install-hook", self.repo])
        self.assertEqual(code, 0)
        hook = os.path.join(self.repo, ".git", "hooks", "pre-commit")
        with open(hook) as handle:
            body = handle.read()
        self.assertIn("--staged", body)
        self.assertIn(script.replace("\\", "/"), body)
        if os.name != "nt":
            self.assertTrue(os.access(hook, os.X_OK))
            self.write("a.py", SAMPLES["github-pat"] + "\n")
            self.git("add", "a.py")
            proc = subprocess.run(["git", "commit", "-q", "-m", "leak"], cwd=self.repo,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertNotEqual(proc.returncode, 0, "hook should block the commit")

    def test_install_hook_refuses_foreign_hook(self):
        hooks = os.path.join(self.repo, ".git", "hooks")
        os.makedirs(hooks, exist_ok=True)
        with open(os.path.join(hooks, "pre-commit"), "w") as handle:
            handle.write("#!/bin/sh\necho mine\n")
        with self.assertRaises(FileExistsError):
            lg.install_hook(self.repo)
        lg.install_hook(self.repo, force=True)  # --force overwrites

    def test_not_a_repo_is_error(self):
        outside = tempfile.mkdtemp(prefix="leakguard-norepo-")
        try:
            env_ceiling = os.environ.get("GIT_CEILING_DIRECTORIES")
            os.environ["GIT_CEILING_DIRECTORIES"] = os.path.dirname(outside)
            self.assertEqual(run_cli([outside, "--staged"])[0], 2)
        finally:
            if env_ceiling is None:
                os.environ.pop("GIT_CEILING_DIRECTORIES", None)
            else:
                os.environ["GIT_CEILING_DIRECTORIES"] = env_ceiling
            shutil.rmtree(outside, ignore_errors=True)


def run_cli(argv):
    buffer = io.StringIO()
    with redirect_stdout(buffer), redirect_stderr(io.StringIO()):
        code = lg.main(argv)
    return code, buffer.getvalue()




class V11FeatureTests(unittest.TestCase):
    """Baselines, --fail-on, rule selection, --dedupe and explicit-file fixes."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="leakguard-v11-")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def write(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_fingerprint_is_salted_not_plain_sha256(self):
        import hashlib
        secret = "Tr0ub4dor" + "-fake-9"
        finding = lg.Finding("generic-password", "x", "medium", "a.py", 1, 1, secret)
        plain = hashlib.sha256(secret.encode()).hexdigest()[:16]
        self.assertNotEqual(finding.fingerprint[:16], plain)
        other = lg.Finding("generic-api-key", "x", "medium", "a.py", 1, 1, secret)
        self.assertNotEqual(finding.fingerprint, other.fingerprint)
        self.assertEqual(finding.fingerprint, lg.secret_fingerprint("generic-password", secret))

    def test_baseline_round_trip_hides_only_known_findings(self):
        self.write("a.py", SAMPLES["github-pat"] + "\n")
        baseline = os.path.join(self.root, "base.json")
        code, out = run_cli([self.root, "--write-baseline", baseline])
        self.assertEqual(code, 0)
        with open(baseline, encoding="utf-8") as handle:
            text = handle.read()
        self.assertNotIn(SAMPLES["github-pat"].split('"')[1], text)  # no raw secret
        self.assertEqual(run_cli([self.root, "--baseline", baseline])[0], 0)
        self.write("b.py", SAMPLES["npm-token"] + "\n")
        code, out = run_cli([self.root, "--baseline", baseline, "--json"])
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual([f["rule_id"] for f in data["findings"]], ["npm-token"])
        self.assertEqual(data["summary"]["suppressed_by_baseline"], 1)

    def test_default_baseline_file_is_picked_up(self):
        self.write("a.py", SAMPLES["github-pat"] + "\n")
        run_cli([self.root, "--write-baseline",
                 os.path.join(self.root, lg.BASELINE_FILE_NAME)])
        self.assertEqual(run_cli([self.root])[0], 0)

    def test_bad_baseline_is_error(self):
        bad = self.write("bad.json", "[]")
        self.assertEqual(run_cli([self.root, "--baseline", bad])[0], 2)

    def test_fail_on_shows_all_but_gates_exit(self):
        self.write("a.py", SAMPLES["jwt"] + "\n")
        code, out = run_cli([self.root, "--fail-on", "high", "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("jwt", out)
        self.assertEqual(run_cli([self.root, "--fail-on", "medium"])[0], 1)

    def test_rule_selection(self):
        self.write("a.py", SAMPLES["github-pat"] + "\n" + SAMPLES["jwt"] + "\n")
        data = json.loads(run_cli([self.root, "--json", "--rule", "jwt"])[1])
        self.assertEqual([f["rule_id"] for f in data["findings"]], ["jwt"])
        data = json.loads(run_cli([self.root, "--json", "--skip-rule", "jwt"])[1])
        self.assertEqual([f["rule_id"] for f in data["findings"]], ["github-pat"])
        self.assertEqual(run_cli([self.root, "--rule", "no-such-rule"])[0], 2)

    def test_dedupe_directory(self):
        self.write("a.py", SAMPLES["github-pat"] + "\n")
        self.write("b.py", SAMPLES["github-pat"] + "\n")
        data = json.loads(run_cli([self.root, "--json", "--dedupe"])[1])
        self.assertEqual(data["summary"]["total"], 1)
        self.assertEqual(data["findings"][0]["occurrences"], 2)

    def test_explicit_symlink_is_followed(self):
        if not hasattr(os, "symlink"):
            self.skipTest("no symlinks")
        real = self.write("real.py", SAMPLES["github-pat"] + "\n")
        link = os.path.join(self.root, "link.py")
        try:
            os.symlink(real, link)
        except OSError:
            self.skipTest("cannot create symlinks here")
        self.assertEqual(run_cli([link])[0], 1)

    def test_unscannable_explicit_file_is_not_reported_clean(self):
        path = self.write("big.txt", "a" * (lg.MAX_FILE_SIZE + 10))
        code, out = run_cli([path, "--no-color"])
        self.assertEqual(code, 2)
        self.assertIn("was not scanned", out)
        self.assertNotIn("No secrets found", out)

    def test_invalid_numbers_rejected(self):
        with redirect_stderr(io.StringIO()):
            for argv in (["--history", "--max-count", "0"], ["--entropy-threshold", "-1"]):
                with self.assertRaises(SystemExit):
                    lg.build_parser().parse_args(argv)


@unittest.skipUnless(git_available(), "git not installed")
class HistoryDedupeTests(unittest.TestCase):
    def test_history_dedupe_keeps_first_introduction(self):
        repo = tempfile.mkdtemp(prefix="leakguard-dedupe-")
        try:
            def git(*args):
                return subprocess.run(["git", *args], cwd=repo, check=True,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE
                                      ).stdout.decode().strip()
            git("init", "-q")
            git("config", "user.email", "test@example.invalid")
            git("config", "user.name", "Leak Guard Test")
            git("config", "commit.gpgsign", "false")
            for name in ("a.py", "b.py"):
                with open(os.path.join(repo, name), "w") as handle:
                    handle.write(SAMPLES["github-pat"] + "\n")
                git("add", name)
                git("commit", "-qm", name)
                if name == "a.py":
                    first = git("rev-parse", "HEAD")
            data = json.loads(run_cli([repo, "--history", "--dedupe", "--json"])[1])
            self.assertEqual(data["summary"]["total"], 1)
            self.assertEqual(data["findings"][0]["commit"], first)
            self.assertEqual(data["findings"][0]["occurrences"], 2)
        finally:
            shutil.rmtree(repo, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
