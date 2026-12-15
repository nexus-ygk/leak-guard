# Changelog

All notable changes to Leak Guard are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-15

### Added
- **Baselines.** `--write-baseline FILE` records current findings as accepted; `--baseline FILE` (or a `.leakguard-baseline.json` in the scan root, picked up automatically) hides them so only *new* secrets are reported. Baselines store salted fingerprints, never secret values.
- **`--fail-on LEVEL`.** Show every finding but only fail (exit 1) at or above a severity, e.g. `--fail-on high`.
- **Rule selection.** `--rule ID` and `--skip-rule ID` (repeatable) to run only some rules or turn noisy ones off. Unknown IDs are an error.
- **`--dedupe`.** Report each distinct secret once. With `--history` it keeps the commit that first introduced the secret and shows how many times it appeared. JSON output gains an `occurrences` field.
- **3 new rules (42 total):** DigitalOcean tokens (`dop_v1_`/`doo_v1_`/`dor_v1_`), Databricks access tokens (`dapi...`), and age encryption secret keys (`AGE-SECRET-KEY-1...`).
- JSON output now includes `warnings` and `summary.suppressed_by_baseline`.

### Fixed
- **Fingerprints could reveal weak secrets.** v1.0.0 used a plain, unsalted SHA-256 of the secret, so a short password in a shared JSON/SARIF report could be recovered with a dictionary lookup. Fingerprints are now PBKDF2-SHA256 with a per-rule salt (24 hex chars). They are different from v1.0.0 fingerprints.
- **Explicitly named symlinks were silently skipped** and reported as "No secrets found". A file you pass on the command line is now followed.
- **Explicitly named files that can't be scanned** (over 2 MB, binary, unreadable) were reported as clean. Leak Guard now prints why the file was skipped and exits `2`.
- `--max-count 0` (or a negative number) silently scanned the whole history, and a negative `--entropy-threshold` flagged every string. Both are now rejected with a clear error.

## [1.0.0] - 2026

- First release: 38 rules + entropy check, directory / `--staged` / `--history` scans, text/JSON/SARIF output, `.leakguardignore`, inline `leak-guard:ignore`, and `install-hook`.
