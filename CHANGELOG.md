# Changelog

## 0.1.0 — Initial development release

- Add local repository hygiene checks.
- Add conservative credential-pattern detection with redacted findings.
- Add text and JSON output with configurable CI exit thresholds.
- Add unit tests and GitHub Actions CI.
- Stream repository traversal, skip symlinks and common generated directories, and report incomplete scans when filesystem access fails.
- Add actionable remediation guidance and broaden common test-file discovery.
- Scope tracked environment-file checks to the selected scan directory, including scans of nested folders.
- Document a complete isolated-environment installation and first-scan workflow.
- Clarify that Git is optional and only required for tracked environment-file detection.
- Add structured public beta-feedback and bug-report forms with explicit guidance not to disclose secrets or private code.
