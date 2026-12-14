import json
from pathlib import Path

from auditor.__main__ import main
from auditor.checks.ssh import check_ssh
from auditor.models import Finding

FIXTURES = Path(__file__).parent / "fixtures"
EXPECTED_CHECK_IDS = {
    "ssh.permit_root_login",
    "ssh.password_authentication",
    "ssh.permit_empty_passwords",
    "ssh.x11_forwarding",
    "ssh.max_auth_tries",
}
EXPECTED_JSON_FIELDS = {
    "check_id",
    "title",
    "status",
    "severity",
    "expected",
    "actual",
    "evidence",
    "cis_id",
}


def _statuses(findings):
    return {finding.check_id: finding.status for finding in findings}


def _actuals(findings):
    return {finding.check_id: finding.actual for finding in findings}


def test_finding_defaults_cis_id_to_none():
    finding = Finding(
        check_id="example",
        title="Example",
        status="pass",
        severity="low",
        expected="something",
        actual="something",
        evidence="example line",
    )

    assert finding.cis_id is None


def test_hardened_config_passes_every_check():
    findings = check_ssh(str(FIXTURES / "sshd_config_hardened"))

    assert len(findings) == 5
    assert {finding.check_id for finding in findings} == EXPECTED_CHECK_IDS
    assert all(finding.status == "pass" for finding in findings)
    assert all(finding.cis_id is None for finding in findings)


def test_weak_config_fails_every_check():
    findings = check_ssh(str(FIXTURES / "sshd_config_weak"))

    assert len(findings) == 5
    assert all(finding.status == "fail" for finding in findings)
    assert _actuals(findings) == {
        "ssh.permit_root_login": "yes",
        "ssh.password_authentication": "yes",
        "ssh.permit_empty_passwords": "yes",
        "ssh.x11_forwarding": "yes",
        "ssh.max_auth_tries": "10",
    }


def test_missing_keywords_use_openssh_defaults():
    findings = check_ssh(str(FIXTURES / "sshd_config_minimal"))

    assert _statuses(findings) == {
        "ssh.permit_root_login": "pass",
        "ssh.password_authentication": "fail",
        "ssh.permit_empty_passwords": "pass",
        "ssh.x11_forwarding": "pass",
        "ssh.max_auth_tries": "fail",
    }
    assert _actuals(findings) == {
        "ssh.permit_root_login": "prohibit-password",
        "ssh.password_authentication": "yes",
        "ssh.permit_empty_passwords": "no",
        "ssh.x11_forwarding": "no",
        "ssh.max_auth_tries": "6",
    }
    assert all("OpenSSH default" in finding.evidence for finding in findings)


def test_include_files_are_processed_in_order():
    findings = check_ssh(str(FIXTURES / "sshd_config_include"))

    assert all(finding.status == "pass" for finding in findings)
    assert _actuals(findings)["ssh.permit_root_login"] == "prohibit-password"
    assert _actuals(findings)["ssh.max_auth_tries"] == "2"

    max_auth_tries = next(
        finding
        for finding in findings
        if finding.check_id == "ssh.max_auth_tries"
    )
    assert max_auth_tries.evidence == "MaxAuthTries 2"


def test_absolute_include_pattern_is_supported(tmp_path):
    include_dir = FIXTURES / "sshd_config_include.d"
    config = tmp_path / "sshd_config"
    config.write_text(
        f"Include {include_dir}/*.conf\n",
        encoding="utf-8",
    )

    findings = check_ssh(str(config))

    assert all(finding.status == "pass" for finding in findings)
    assert _actuals(findings)["ssh.max_auth_tries"] == "2"


def test_first_value_wins_over_later_values():
    findings = check_ssh(str(FIXTURES / "sshd_config_first_wins"))

    assert all(finding.status == "fail" for finding in findings)
    assert _actuals(findings) == {
        "ssh.permit_root_login": "yes",
        "ssh.password_authentication": "yes",
        "ssh.permit_empty_passwords": "yes",
        "ssh.x11_forwarding": "yes",
        "ssh.max_auth_tries": "9",
    }
    assert findings[0].evidence == "PermitRootLogin yes"


def test_missing_file_returns_error_finding():
    missing = FIXTURES / "sshd_config_missing"
    assert not missing.exists()

    findings = check_ssh(str(missing))

    assert len(findings) == 1
    assert findings[0].status == "error"
    assert findings[0].check_id == "ssh.config"
    assert str(missing) in findings[0].actual
    assert findings[0].cis_id is None


def test_unreadable_path_returns_error_finding():
    findings = check_ssh(str(FIXTURES))

    assert len(findings) == 1
    assert findings[0].status == "error"
    assert findings[0].check_id == "ssh.config"


def test_cli_prints_a_table(capsys, monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        [
            "auditor",
            "ssh",
            "--config",
            str(FIXTURES / "sshd_config_hardened"),
        ],
    )

    main()

    output = capsys.readouterr().out
    assert "CHECK" in output
    assert "ssh.permit_root_login" in output
    assert "PASS" in output
    assert "5 passed, 0 failed, 0 error(s)" in output


def test_cli_prints_json(capsys, monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        [
            "auditor",
            "ssh",
            "--config",
            str(FIXTURES / "sshd_config_weak"),
            "--json",
        ],
    )

    main()

    output = capsys.readouterr().out
    data = json.loads(output)

    assert isinstance(data, list)
    assert len(data) == 5
    assert {item["status"] for item in data} == {"fail"}
    assert all(set(item) == EXPECTED_JSON_FIELDS for item in data)
    assert all(item["cis_id"] is None for item in data)


def test_cli_reports_missing_config_as_error(capsys, monkeypatch):
    monkeypatch.setattr(
        "sys.argv",
        [
            "auditor",
            "ssh",
            "--config",
            str(FIXTURES / "sshd_config_missing"),
        ],
    )

    main()

    output = capsys.readouterr().out
    assert "ssh.config" in output
    assert "ERROR" in output
    assert "1 error(s)" in output
