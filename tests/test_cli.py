import json
from pathlib import Path

from repoguard.cli import _remediation, main
from repoguard.scanner import Finding


def test_json_output_is_machine_readable(tmp_path, capsys):
    exit_code = main([str(tmp_path), "--json"])
    output = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert output["tool"] == "repoguard"
    assert output["summary"]["warning"] >= 1
    assert isinstance(output["findings"], list)


def test_human_output_includes_actionable_next_steps(tmp_path, capsys):
    main([str(tmp_path)])
    output = capsys.readouterr().out

    assert "Findings:" in output
    assert "Next step:" in output
    assert "README" in output


def test_warning_threshold_changes_exit_code(tmp_path, capsys):
    assert main([str(tmp_path)]) == 0
    capsys.readouterr()

    assert main([str(tmp_path), "--fail-on", "warning"]) == 1
    capsys.readouterr()


def test_never_threshold_always_returns_zero_for_findings(tmp_path, capsys):
    (tmp_path / ".env").write_text("APP_MODE=development\n", encoding="utf-8")
    assert main([str(tmp_path), "--fail-on", "never"]) == 0
    capsys.readouterr()


def test_invalid_path_returns_usage_error_code(tmp_path, capsys):
    missing = tmp_path / "does-not-exist"
    assert main([str(missing)]) == 2
    assert "Not a directory" in capsys.readouterr().err



def test_incomplete_scan_has_specific_remediation():
    finding = Finding(
        "scan_coverage", "warning", "Could not inspect part of repository",
        "The operating system denied access or returned an I/O error.",
        "restricted",
    )
    assert "permissions" in _remediation(finding)
    assert "rerun RepoGuard" in _remediation(finding)
