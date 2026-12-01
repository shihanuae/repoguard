# RepoGuard

[![CI](https://github.com/shihanuae/repoguard/actions/workflows/ci.yml/badge.svg)](https://github.com/shihanuae/repoguard/actions/workflows/ci.yml)

**A fast, local-first repository hygiene and risk scanner.** RepoGuard checks for missing project essentials, absent test/CI signals, tracked environment files, credential-like strings, and unusually large files. It runs locally, needs no API key, and has no runtime dependencies.

> RepoGuard is an early-stage developer tool using explainable heuristics. It is not a secret-management system, malware scanner, compliance product, or substitute for a professional security review. A clean scan does not prove a repository is secure.

## Install

Requires Python 3.10 or newer. Git is optional, but needed to detect tracked `.env` files; all other checks also work on non-Git directories.

Clone the repository, create an isolated environment, and install RepoGuard:

```bash
git clone https://github.com/shihanuae/repoguard.git
cd repoguard
python -m venv .venv
```

Activate the environment:

```bash
# macOS / Linux
source .venv/bin/activate

# Windows PowerShell
.venv\\Scripts\\Activate.ps1
```

Install and run your first scan:

```bash
python -m pip install .
repoguard .
```

To scan another local project, pass its directory:

```bash
repoguard ../my-project
```

For development:

```bash
python -m pip install -e . pytest
python -m pytest
```

## Usage

Scan the current directory:

```bash
repoguard
```

Scan a specific project and emit JSON:

```bash
repoguard ./my-project --json
```

Use in CI and fail on warnings as well as high-severity findings:

```bash
repoguard . --fail-on warning
```

Exit codes:

- `0`: no finding at the configured failure threshold
- `1`: a finding met the configured failure threshold
- `2`: invalid target path or usage error

## Checks

| Check | What it looks for |
|---|---|
| Project basics | README, licence, and `.gitignore` |
| Testing | Obvious test directories/files |
| Automation | GitHub Actions workflow presence |
| Secret hygiene | Common GitHub, Slack, and Stripe token formats, private-key headers in `.pem` and `.key` files, credential-like assignments, and tracked `.env` files |
| Repository hygiene | Files larger than 10 MB and unresolved Git merge-conflict markers |

Credential-like values are never printed in findings. Detection is heuristic and can produce false positives or miss secrets; review locally and rotate any credential that may have been exposed. Removing a secret from the latest commit does not remove it from Git history.

## Scope and privacy

- All scanning happens on your machine.
- RepoGuard does not upload repository contents or make network requests.
- `.git`, other version-control metadata, virtual environments, dependency folders, build outputs, and common caches are skipped.
- Symbolic links are not followed, so files and directories outside the selected repository are not scanned through symlinks.
- Binary files are not inspected for text-based secret patterns.
- Private-key header checks currently inspect text files ending in `.pem` or `.key`; other extensions and binary key containers are outside this check.
- Only files up to 1 MB are inspected for text patterns by default; unusually large files are still checked against the 10 MB size warning threshold.
- If the operating system prevents RepoGuard from reading part of the repository, it reports a scan-coverage warning. In that situation, absence checks for tests and CI are withheld because the scan cannot establish that those files are missing.

## Feedback and bug reports

RepoGuard is early-stage, and practical feedback is welcome. If you try it, please report false positives, missed findings, installation problems, or confusing output through the [beta feedback form](https://github.com/shihanuae/repoguard/issues/new?template=beta_feedback.yml). For reproducible crashes or incorrect behaviour, use the [bug report form](https://github.com/shihanuae/repoguard/issues/new?template=bug_report.yml).

Please do not post real credentials, tokens, private keys, private repository contents, or personal data in public issues. Use synthetic examples and redact local usernames and paths.

## Beta testing

A short [five-minute beta testing checklist](BETA_TESTING.md) explains how to try the CLI, what to validate, and how to send safe, useful feedback.

## Licence

MIT. See [LICENSE](LICENSE).
