from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .scanner import Finding, scan_repository, summarize


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="repoguard",
        description="Scan a local repository for common hygiene and risk issues.",
        epilog="RepoGuard uses local, explainable heuristics. It is not a substitute for a dedicated security audit.",
    )
    parser.add_argument("path", nargs="?", default=".", help="repository directory (default: current directory)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="emit machine-readable JSON")
    parser.add_argument("--version", action="version", version=f"RepoGuard {__version__}")
    parser.add_argument("--fail-on", choices=("high", "warning", "never"), default="high",
                        help="exit non-zero at this severity (default: high)")
    return parser


def _remediation(item: Finding) -> str:
    if item.check == "scan_coverage":
        return "Check filesystem permissions and storage health, then rerun RepoGuard to get a complete scan."
    if item.title == "Environment file is tracked by Git":
        return "Remove the file from Git tracking, keep local values out of commits, and rotate any real credentials. Check Git history too."
    if item.title.startswith("Possible "):
        return "Verify the value locally. If it is real, revoke or rotate it and move the replacement into a secure secret store."
    if item.title == "Unresolved merge-conflict marker":
        return "Resolve the conflict in this file, then review the surrounding code before committing."
    if item.title == "Large file in repository":
        return "Confirm the file belongs in source control; consider Git LFS or external artifact storage."
    if item.title.startswith("Missing "):
        label = item.title.removeprefix("Missing ")
        return f"Add a useful {label} at the repository root."
    if item.title == "No obvious test files found":
        return "Add automated tests for the project's core behavior and run them in CI."
    if item.title == "No GitHub Actions workflow found":
        return "Consider adding a CI workflow that installs the project and runs its tests."
    return "Review this finding and decide whether the repository needs a change."


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        findings = scan_repository(Path(args.path))
    except ValueError as exc:
        print(f"repoguard: {exc}", file=sys.stderr)
        return 2

    counts = summarize(findings)
    if args.as_json:
        print(json.dumps({"tool": "repoguard", "version": __version__, "path": str(Path(args.path).resolve()),
                          "summary": counts, "findings": [f.to_dict() for f in findings]}, indent=2))
    else:
        print(f"RepoGuard {__version__} — {Path(args.path).resolve()}")
        print(f"Findings: {counts['high']} high · {counts['warning']} warnings · {counts['info']} info")
        if not findings:
            print("No findings. This is a lightweight hygiene check, not a security certification.")
        for item in findings:
            location = f" ({item.path}" + (f":{item.line}" if item.line else "") + ")" if item.path else ""
            print(f"[{item.severity.upper()}] {item.title}{location}\n  {item.detail}")
            print(f"  Next step: {_remediation(item)}")
        print("\nNote: RepoGuard uses heuristics. Review findings manually; a clean scan does not prove a repository is secure.")

    if args.fail_on == "never":
        return 0
    if counts["high"]:
        return 1
    if args.fail_on == "warning" and counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
