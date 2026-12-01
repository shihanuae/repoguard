"""Repository checks with conservative, explainable heuristics."""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Iterable

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "dist", "build", "coverage", ".next", ".turbo",
}
TEXT_SUFFIXES = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".json", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".env", ".pem", ".key", ".sh", ".bash", ".md", ".txt",
    ".html", ".css", ".scss", ".sql", ".xml", ".properties", ".conf",
}
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub personal access token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("Private key material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")),
)
GENERIC_CREDENTIAL_PATTERN = re.compile(
    r"(?i)\b(?:api[_-]?key|secret(?:[_-]?key)?|password|access[_-]?token)\b"
    r"\s*[:=]\s*['\"]?(?P<value>[A-Za-z0-9_./+=-]{16,})"
)
PLACEHOLDER_WORDS = {
    "changeme", "example", "placeholder", "dummy", "fake", "sample",
    "test", "testing", "notreal", "notsecret", "your", "replace", "xxx",
}
ENV_NAME = re.compile(r"(^|/)\.env(?:\.[^/]+)?$")
CONFLICT_MARKER = re.compile(r"^(?:<{7}|>{7})(?:\s|$)")
TEST_SUFFIXES = (".py", ".js", ".jsx", ".ts", ".tsx")


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    title: str
    detail: str
    path: str | None = None
    line: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _tracked_files(root: Path) -> set[str] | None:
    """Return tracked paths relative to the scan root, not the Git worktree root."""
    try:
        prefix_result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--show-prefix"],
            check=False, capture_output=True, text=True, timeout=5,
        )
        if prefix_result.returncode != 0:
            return None
        prefix = prefix_result.stdout.strip().replace("\\", "/")
        if prefix and not prefix.endswith("/"):
            prefix += "/"

        result = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--full-name"],
            check=False, capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    tracked = {item for item in result.stdout.split("\0") if item}
    if not prefix:
        return tracked
    return {item[len(prefix):] for item in tracked if item.startswith(prefix)}


def _iter_files(
    root: Path, *, on_error: Callable[[OSError], None] | None = None
) -> Iterable[Path]:
    """Walk without following symlinks; optionally report directories that cannot be read."""
    for current, directories, filenames in os.walk(
        root, topdown=True, followlinks=False, onerror=on_error
    ):
        current_path = Path(current)
        directories[:] = [
            name for name in directories
            if name not in SKIP_DIRS and not (current_path / name).is_symlink()
        ]
        for filename in filenames:
            path = current_path / filename
            if not path.is_symlink() and path.is_file():
                yield path


def _is_test_file(path: str) -> bool:
    name = Path(path).name.lower()
    if name.startswith("test_"):
        return True
    if any(name.endswith(f"_test{suffix}") for suffix in TEST_SUFFIXES):
        return True
    return any(f".{kind}." in name for kind in ("test", "spec"))


def _is_placeholder(value: str) -> bool:
    """Conservatively ignore common fixture values, not arbitrary long credentials."""
    words = set(re.findall(r"[a-z]+", value.casefold()))
    compact = re.sub(r"[^a-z]", "", value.casefold())
    return bool(words & PLACEHOLDER_WORDS) or any(
        marker in compact for marker in ("yourapikey", "replacewith", "notareal")
    )


def _is_text_candidate(path: Path) -> bool:
    return path.suffix.lower() in TEXT_SUFFIXES or path.name in {"Dockerfile", "Makefile"} or path.name.startswith(".env")


def scan_repository(target: str | Path, *, max_file_bytes: int = 1_000_000) -> list[Finding]:
    root = Path(target).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Not a directory: {root}")
    if max_file_bytes < 0:
        raise ValueError("max_file_bytes must be non-negative")

    findings: list[Finding] = []
    coverage_complete = True

    def report_inspection_error(error: OSError) -> None:
        nonlocal coverage_complete
        coverage_complete = False
        raw_path = getattr(error, "filename", None)
        display_path = None
        if raw_path:
            try:
                display_path = Path(raw_path).relative_to(root).as_posix()
            except (ValueError, OSError):
                display_path = Path(raw_path).name
        findings.append(Finding(
            "scan_coverage", "warning", "Could not inspect part of repository",
            "The operating system denied access or returned an I/O error. Findings may be incomplete for this path.",
            display_path,
        ))

    top_level_inspected = True
    try:
        top_files = {
            p.name.lower() for p in root.iterdir()
            if p.is_file() and not p.is_symlink()
        }
    except OSError as error:
        report_inspection_error(error)
        top_files = set()
        top_level_inspected = False

    required = {
        "README": ("readme.md", "readme", "readme.rst", "readme.txt"),
        "LICENSE": ("license", "license.md", "license.txt", "copying"),
        ".gitignore": (".gitignore",),
    }
    if top_level_inspected:
        for label, candidates in required.items():
            if not any(name in top_files for name in candidates):
                findings.append(Finding("project_basics", "warning", f"Missing {label}",
                                        f"Add a {label} file so contributors and tools know how to use or handle this project."))

    has_test_files = False
    has_workflow = False

    tracked = _tracked_files(root)
    if tracked is not None:
        for item in sorted(tracked):
            if ENV_NAME.search(item) and Path(item).name not in {".env.example", ".env.sample", ".env.template"}:
                findings.append(Finding("secret_hygiene", "high", "Environment file is tracked by Git",
                                        "A tracked .env file may contain credentials. Review it and rotate any exposed secrets; removing it from the latest commit does not erase Git history.", item))

    for path in _iter_files(root, on_error=report_inspection_error):
        rel = path.relative_to(root).as_posix()
        lower_rel = rel.lower()
        if (
            lower_rel.startswith(("tests/", "test/"))
            or "/tests/" in lower_rel or "/test/" in lower_rel
            or _is_test_file(lower_rel)
        ):
            has_test_files = True
        if lower_rel.startswith(".github/workflows/"):
            has_workflow = True
        try:
            size = path.stat().st_size
        except OSError as error:
            report_inspection_error(error)
            continue
        if size > 10_000_000:
            findings.append(Finding("repository_hygiene", "warning", "Large file in repository",
                                    f"File is {size / 1_000_000:.1f} MB. Consider Git LFS or external artifact storage if this is not intentional.", rel))
        if size > max_file_bytes or not _is_text_candidate(path):
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except OSError as error:
            report_inspection_error(error)
            continue
        except UnicodeError:
            continue
        for line_no, line in enumerate(content.splitlines(), 1):
            if CONFLICT_MARKER.match(line):
                findings.append(Finding("repository_hygiene", "warning", "Unresolved merge-conflict marker",
                                        "A Git conflict marker remains in this file. Resolve the conflict before merging or releasing.", rel, line_no))
            detected = None
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(line):
                    detected = label
                    break
            if detected is None:
                generic = GENERIC_CREDENTIAL_PATTERN.search(line)
                if generic and not _is_placeholder(generic.group("value")):
                    detected = "Generic credential assignment"
            if detected:
                findings.append(Finding("secret_hygiene", "high", f"Possible {detected}",
                                        "A credential-like value was detected. The value is deliberately not displayed; verify locally and rotate it if real.", rel, line_no))

    if coverage_complete and not has_test_files:
        findings.append(Finding("testing", "warning", "No obvious test files found",
                                "Add automated tests so changes can be checked consistently."))
    if coverage_complete and not has_workflow:
        findings.append(Finding("automation", "info", "No GitHub Actions workflow found",
                                "Consider adding CI to run tests and quality checks on each pull request."))

    return sorted(findings, key=lambda f: ({"high": 0, "warning": 1, "info": 2}.get(f.severity, 3), f.check, f.path or "", f.line or 0))


def summarize(findings: list[Finding]) -> dict[str, int]:
    return {severity: sum(f.severity == severity for f in findings) for severity in ("high", "warning", "info")}
