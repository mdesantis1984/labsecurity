"""The live-lab fixture: the SQL-injection fix closes exactly one dotnet-analyzers finding, not every one.

The fixture C# project plants more security findings than the SQL injection (Api/Hosting.cs disables TLS validation and
sets insecure cookies, Api/Crypto.cs uses MD5). Fixing Api/Program.cs must therefore close the CA2100 finding on that
file only; the live tests pick it by file instead of assuming it is the only (or the first) dotnet-analyzers finding.
"""

from __future__ import annotations

import subprocess

import pytest

import fixture_repo


def _finding(finding_id, tool, file, severity="High"):
    return {"id": finding_id, "tool": tool, "file": file, "line": 12, "severity": severity}


# Order as DefectDojo returned it on the live lab: the TLS findings of Hosting.cs come before the SQL injection.
LIVE_ORDER = [
    _finding(1, "opengrep", "Api/Hosting.cs"),
    _finding(2, "dotnet-analyzers", "Api/Hosting.cs"),
    _finding(3, "dotnet-analyzers", "Api/Hosting.cs"),
    _finding(4, "dotnet-analyzers", "Api/Program.cs"),
]


def test_sql_injection_finding_is_the_dotnet_one_on_the_fixed_file_whatever_the_order():
    assert fixture_repo.sql_injection_finding(LIVE_ORDER)["id"] == 4
    assert fixture_repo.sql_injection_finding(list(reversed(LIVE_ORDER)))["id"] == 4


def test_sql_injection_finding_ignores_other_tools_on_the_same_file():
    findings = [_finding(1, "opengrep", "Api/Program.cs"), _finding(2, "dotnet-analyzers", "Api/Program.cs")]
    assert fixture_repo.sql_injection_finding(findings)["id"] == 2


def test_sql_injection_finding_fails_loudly_when_the_scan_did_not_report_it():
    with pytest.raises(LookupError, match="Api/Program.cs"):
        fixture_repo.sql_injection_finding([_finding(1, "dotnet-analyzers", "Api/Hosting.cs")])


def test_other_dotnet_findings_still_block_after_the_fix():
    after_fix = [f for f in LIVE_ORDER if f["id"] != 4]
    assert fixture_repo.blocking_dotnet_files(after_fix) == ["Api/Hosting.cs"]
    assert fixture_repo.blocking_dotnet_files(LIVE_ORDER) == ["Api/Hosting.cs", "Api/Program.cs"]


def test_the_fix_commit_touches_only_the_sql_injection_file(tmp_path):
    repo = tmp_path / "fixture"
    fixture_repo.build_fixture(repo)
    fixture_repo.fix_sql_injection(repo)
    changed = subprocess.run(
        ["git", "-C", str(repo), "diff", "--name-only", "HEAD~1", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.split()
    assert changed == [fixture_repo.SQL_FIX_FILE]
    assert "ServerCertificateValidationCallback" in (repo / "Api" / "Hosting.cs").read_text()  # still planted
