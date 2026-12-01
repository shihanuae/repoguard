from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .scanner import scan_repository, summarize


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
