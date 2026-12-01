from pathlib import Path

from repoguard.scanner import scan_repository, summarize


def make_repo(tmp_path: Path) -> Path:
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")
    (tmp_path / "LICENSE").write_text("MIT\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_demo.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    return tmp_path


def test_clean_repository_has_no_basics_warnings(tmp_path):
    findings = scan_repository(make_repo(tmp_path))
    assert not any(f.check in {"project_basics", "testing", "automation"} for f in findings)


def test_missing_basics_are_reported(tmp_path):
    titles = {f.title for f in scan_repository(tmp_path)}
    assert {"Missing README", "Missing LICENSE", "Missing .gitignore", "No obvious test files found"} <= titles


def test_secret_value_is_not_in_finding(tmp_path):
    repo = make_repo(tmp_path)
    token = "ghp_" + "A" * 36
    (repo / "settings.py").write_text(f'TOKEN = "{token}"\n', encoding="utf-8")
    findings = scan_repository(repo)
    secret_findings = [f for f in findings if f.check == "secret_hygiene"]
    assert secret_findings
    assert token not in repr(secret_findings)
    assert secret_findings[0].severity == "high"


def test_json_summary_counts_are_stable(tmp_path):
    findings = scan_repository(tmp_path)
    summary = summarize(findings)
    assert set(summary) == {"high", "warning", "info"}
    assert sum(summary.values()) == len(findings)


def test_tracked_env_file_is_reported(tmp_path):
    import subprocess

    repo = make_repo(tmp_path)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / ".env").write_text("APP_MODE=development\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-f", ".env"], check=True)
    findings = scan_repository(repo)
    assert any(f.title == "Environment file is tracked by Git" for f in findings)


def test_invalid_target_raises_value_error(tmp_path):
    import pytest

    with pytest.raises(ValueError, match="Not a directory"):
        scan_repository(tmp_path / "missing")


def test_negative_file_limit_is_rejected(tmp_path):
    import pytest

    with pytest.raises(ValueError, match="max_file_bytes"):
        scan_repository(tmp_path, max_file_bytes=-1)


def test_untracked_env_file_is_not_reported_as_committed(tmp_path):
    import subprocess

    repo = make_repo(tmp_path)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / ".env").write_text("APP_MODE=development\n", encoding="utf-8")
    findings = scan_repository(repo)
    assert not any(f.title == "Environment file is tracked by Git" for f in findings)


def test_env_example_is_not_reported_when_tracked(tmp_path):
    import subprocess

    repo = make_repo(tmp_path)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / ".env.example").write_text("APP_MODE=development\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", ".env.example"], check=True)
    findings = scan_repository(repo)
    assert not any(f.title == "Environment file is tracked by Git" for f in findings)


def test_tracked_env_checks_are_scoped_to_selected_subdirectory(tmp_path):
    import subprocess

    repo = make_repo(tmp_path)
    selected = repo / "packages" / "app"
    selected.mkdir(parents=True)
    (repo / ".env").write_text("ROOT_SECRET=not-a-real-value\n", encoding="utf-8")
    (selected / "app.py").write_text("print('hello')\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-f", ".env"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "packages/app/app.py"], check=True)

    findings = scan_repository(selected)
    assert not any(f.title == "Environment file is tracked by Git" for f in findings)

    (selected / ".env").write_text("APP_MODE=development\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-f", "packages/app/.env"], check=True)
    findings = scan_repository(selected)
    env_findings = [f for f in findings if f.title == "Environment file is tracked by Git"]
    assert len(env_findings) == 1
    assert env_findings[0].path == ".env"


def test_large_file_is_reported(tmp_path):
    repo = make_repo(tmp_path)
    large = repo / "archive.bin"
    with large.open("wb") as handle:
        handle.truncate(10_000_001)
    findings = scan_repository(repo)
    assert any(f.title == "Large file in repository" and f.path == "archive.bin" for f in findings)


def test_secret_scan_respects_file_size_limit(tmp_path):
    repo = make_repo(tmp_path)
    token = "ghp_" + "A" * 36
    (repo / "settings.py").write_text(f'TOKEN = "{token}"\n', encoding="utf-8")
    findings = scan_repository(repo, max_file_bytes=1)
    assert not any(f.check == "secret_hygiene" for f in findings)


def test_zero_file_size_limit_is_valid(tmp_path):
    repo = make_repo(tmp_path)
    findings = scan_repository(repo, max_file_bytes=0)
    assert isinstance(findings, list)


def test_unresolved_merge_conflict_markers_are_reported(tmp_path):
    repo = make_repo(tmp_path)
    source = repo / "app.py"
    source.write_text(
        "def value():\n"
        "<<<<<<< HEAD\n"
        "    return 1\n"
        "=======\n"
        "    return 2\n"
        ">>>>>>> feature-branch\n",
        encoding="utf-8",
    )

    findings = scan_repository(repo)
    conflicts = [f for f in findings if f.title == "Unresolved merge-conflict marker"]

    assert len(conflicts) == 2
    assert {f.line for f in conflicts} == {2, 6}
    assert all(f.severity == "warning" for f in conflicts)


def test_markdown_horizontal_rule_is_not_a_conflict_marker(tmp_path):
    repo = make_repo(tmp_path)
    (repo / "notes.md").write_text("# Notes\n\n---\n", encoding="utf-8")

    findings = scan_repository(repo)
    assert not any(f.title == "Unresolved merge-conflict marker" for f in findings)


def test_additional_provider_token_formats_are_detected(tmp_path):
    repo = make_repo(tmp_path)
    (repo / "settings.py").write_text(
        'SLACK_TOKEN = "xoxb-' + "A" * 20 + '"\n'
        'STRIPE_KEY = "sk_live_' + "B" * 24 + '"\n',
        encoding="utf-8",
    )

    findings = scan_repository(repo)
    titles = {f.title for f in findings}

    assert "Possible Slack token" in titles
    assert "Possible Stripe secret key" in titles


def test_private_key_headers_are_detected_in_pem_and_key_files(tmp_path):
    repo = make_repo(tmp_path)
    fixtures = {
        "rsa.pem": "-----BEGIN RSA PRIVATE KEY-----",
        "service.key": "-----BEGIN PRIVATE KEY-----",
        "legacy.pem": "-----BEGIN DSA PRIVATE KEY-----",
        "encrypted.pem": "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    }
    for filename, header in fixtures.items():
        (repo / filename).write_text(header + "\\nsynthetic-test-material\\n", encoding="utf-8")

    findings = [f for f in scan_repository(repo) if f.title == "Possible Private key material"]
    assert {f.path for f in findings} == set(fixtures)
    assert all(f.severity == "high" for f in findings)


def test_environment_lookups_and_obvious_placeholders_are_not_reported(tmp_path):
    repo = make_repo(tmp_path)
    (repo / "settings.py").write_text(
        'API_KEY = os.environ.get("API_KEY")\n'
        'SECRET = "replace-me-with-your-real-secret-value"\n'
        'PASSWORD = "changeme"\n',
        encoding="utf-8",
    )

    findings = scan_repository(repo)
    assert not any(f.check == "secret_hygiene" for f in findings)


def test_dependency_and_build_directories_are_skipped(tmp_path):
    repo = make_repo(tmp_path)
    for directory in (".venv", "node_modules", "dist", "build", "__pycache__"):
        nested = repo / directory
        nested.mkdir()
        (nested / "leaked.py").write_text(
            'API_KEY = "' + "Z" * 24 + '"\n', encoding="utf-8"
        )

    findings = scan_repository(repo)
    assert not any(f.path and any(part in f.path.split("/") for part in
                                  (".venv", "node_modules", "dist", "build", "__pycache__"))
                   for f in findings)


def test_symlinked_file_is_not_scanned(tmp_path):
    repo = make_repo(tmp_path)
    outside = tmp_path.parent / "outside-secret.py"
    outside.write_text('API_KEY = "' + "Q" * 24 + '"\n', encoding="utf-8")
    link = repo / "linked.py"
    link.symlink_to(outside)

    findings = scan_repository(repo)
    assert not any(f.path == "linked.py" for f in findings)
    outside.unlink()


def test_symlinked_directory_is_not_traversed(tmp_path):
    repo = make_repo(tmp_path)
    outside = tmp_path.parent / "outside-tree"
    outside.mkdir()
    (outside / "leaked.py").write_text(
        'API_KEY = "' + "R" * 24 + '"\n', encoding="utf-8"
    )
    (repo / "linked-tree").symlink_to(outside, target_is_directory=True)

    findings = scan_repository(repo)
    assert not any(f.path and f.path.startswith("linked-tree/") for f in findings)


def test_pytest_alternate_test_filename_is_recognised(tmp_path):
    (tmp_path / "module_test.py").write_text("def test_ok():\n    pass\n", encoding="utf-8")
    titles = {f.title for f in scan_repository(tmp_path)}
    assert "No obvious test files found" not in titles


def test_javascript_test_and_spec_files_are_recognised(tmp_path):
    (tmp_path / "component.test.tsx").write_text("export {}\n", encoding="utf-8")
    (tmp_path / "service.spec.js").write_text("module.exports = {}\n", encoding="utf-8")
    titles = {f.title for f in scan_repository(tmp_path)}
    assert "No obvious test files found" not in titles


def test_readme_directory_and_license_symlink_do_not_count_as_project_files(tmp_path):
    (tmp_path / "README.md").mkdir()
    outside_license = tmp_path.parent / "outside-license"
    outside_license.write_text("MIT\n", encoding="utf-8")
    (tmp_path / "LICENSE").symlink_to(outside_license)

    titles = {f.title for f in scan_repository(tmp_path)}
    assert "Missing README" in titles
    assert "Missing LICENSE" in titles
    outside_license.unlink()


def test_generic_secret_assignment_is_detected_without_exposing_value(tmp_path):
    repo = make_repo(tmp_path)
    secret = "Ab9_" + "C" * 28
    (repo / "settings.py").write_text(f'SECRET_KEY = "{secret}"\n', encoding="utf-8")

    findings = [f for f in scan_repository(repo) if f.title == "Possible Generic credential assignment"]
    assert len(findings) == 1
    assert secret not in repr(findings)


def test_generic_placeholder_values_are_not_reported(tmp_path):
    repo = make_repo(tmp_path)
    (repo / "settings.py").write_text(
        'SECRET_KEY = "replace-me-with-your-real-secret-value"\n'
        'API_KEY = "example_api_key_value_12345"\n'
        'PASSWORD = "dummy-password-value-123456"\n',
        encoding="utf-8",
    )

    findings = [f for f in scan_repository(repo) if f.check == "secret_hygiene"]
    assert not findings


def test_generic_secret_detection_keeps_specific_provider_detection(tmp_path):
    repo = make_repo(tmp_path)
    token = "ghp_" + "A" * 36
    (repo / "settings.py").write_text(f'TOKEN = "{token}"\n', encoding="utf-8")

    findings = [f for f in scan_repository(repo) if f.check == "secret_hygiene"]
    assert len(findings) == 1
    assert findings[0].title == "Possible GitHub personal access token"



def test_unreadable_directory_is_reported_as_incomplete_scan(tmp_path, monkeypatch):
    import repoguard.scanner as scanner

    repo = make_repo(tmp_path)
    blocked = repo / "restricted"

    def fake_walk(root, *, topdown, followlinks, onerror):
        onerror(PermissionError(13, "Permission denied", str(blocked)))
        return iter(())

    monkeypatch.setattr(scanner.os, "walk", fake_walk)
    findings = scan_repository(repo)

    coverage = [f for f in findings if f.check == "scan_coverage"]
    assert len(coverage) == 1
    assert coverage[0].title == "Could not inspect part of repository"
    assert coverage[0].path == "restricted"
    assert coverage[0].severity == "warning"



def test_inaccessible_repository_root_does_not_create_absence_warnings(tmp_path, monkeypatch):
    import repoguard.scanner as scanner

    repo = make_repo(tmp_path)
    original_iterdir = Path.iterdir

    def blocked_root_iterdir(path):
        if path == repo:
            raise PermissionError(13, "Permission denied", str(repo))
        return original_iterdir(path)

    monkeypatch.setattr(Path, "iterdir", blocked_root_iterdir)
    findings = scan_repository(repo)

    assert any(f.check == "scan_coverage" for f in findings)
    assert not any(f.title.startswith("Missing ") for f in findings)
    assert not any(f.title in {"No obvious test files found", "No GitHub Actions workflow found"} for f in findings)
