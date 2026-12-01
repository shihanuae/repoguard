# Beta testing RepoGuard

Thanks for trying RepoGuard. This short checklist is designed to validate the real first-run experience without sharing private project data.

## Before you start

- Use Python 3.10 or newer.
- Test on a repository or sample project you are allowed to inspect.
- RepoGuard runs locally and does not upload scanned files.
- Do not share real credentials, tokens, private keys, private source code, or personal data in feedback.

## Five-minute test

1. Install RepoGuard using the instructions in the [README](README.md).
2. Run `repoguard .` in a project directory.
3. Check whether the findings are understandable and point to a useful next step.
4. Run `repoguard . --json` and confirm that valid JSON is printed.
5. If Git is available, check whether a tracked `.env` file is reported. Do not create or commit a real secret for this test.
6. If practical, create a throwaway text file named `sample.pem` containing only the synthetic line `-----BEGIN PRIVATE KEY-----`, then confirm RepoGuard flags the header without displaying key contents. Delete the sample file after testing; never use a real private key.
7. If practical, run it against a small sample or throwaway repository with a known missing README or test file, and see whether the result matches what you expect.

## What to report

Useful feedback includes:

- Your RepoGuard version, Python version, and operating system.
- The command you ran.
- Whether installation and scanning worked.
- Findings that seem incorrect or important issues it missed.
- Confusing wording, slow behaviour, or compatibility problems.

For a reproducible crash or incorrect behaviour, use the [bug report form](https://github.com/shihanuae/repoguard/issues/new?template=bug_report.yml). For general experience, false positives, missed findings, or suggestions, use the [beta feedback form](https://github.com/shihanuae/repoguard/issues/new?template=beta_feedback.yml).

## Important limitations

RepoGuard is an early-stage heuristic hygiene scanner, not a comprehensive security scanner. A clean result does not prove a repository is secure. Secret-pattern checks can produce false positives and false negatives; binary files and files over the text-inspection limit are not inspected for text-based secret patterns. Private-key header checks currently cover text files ending in `.pem` and `.key`, not every key format or container. See the README for the full scope.

Please keep reports minimal and safe: use synthetic examples, redact usernames and local paths, and never attach private repository contents or actual credentials.
