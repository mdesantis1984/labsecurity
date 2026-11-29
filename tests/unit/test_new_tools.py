"""TruffleHog, OSV-Scanner, zizmor, Hadolint and Syft: registry, command lines, skip rules, reports, compose, docs."""

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from labsec import reports, scope as scope_mod, tools
from labsec.docker import RunResult
from labsec.dojo import DojoClient

ROOT = Path(__file__).resolve().parents[2]
NEW_TOOLS = ("trufflehog", "osv-scanner", "zizmor", "hadolint", "syft")
# A made-up value shaped like a credential. It must never survive in a report that leaves the tool run.
SECRET = "ghp_" + "Zx9Qw3Er5Ty7Ui1Op2As4Df6Gh8Jk0LmNbVc"


# ----------------------------------------------------------------------------- helpers
class FakeCompose:
    """Stands in for labsec.docker.Compose: records the call and lets the test write what the tool would write."""

    def __init__(self, returncode=0, output="", write=None):
        self.returncode, self.output, self.write, self.calls = returncode, output, write, []

    def run_tool(self, service, command, **kwargs):
        self.calls.append(SimpleNamespace(service=service, command=list(command), **kwargs))
        if self.write:
            self.write()
        return RunResult(self.returncode, self.output)


def make_ctx(tmp_path, files=(), *, git=True, branch="main", compose=None):
    project, work, raw = tmp_path / "proj", tmp_path / "work", tmp_path / "raw"
    for folder in (project, work, raw):
        folder.mkdir()
    if git:
        (project / ".git").mkdir()
    return SimpleNamespace(
        raw=raw,
        work=work,
        project=project,
        is_git=git,
        branch=branch,
        slug="demo",
        scope=scope_mod.Scope(files=list(files)),
        compose=compose or FakeCompose(),
        log=lambda message: None,
        paths=SimpleNamespace(root=ROOT),
    )


def verified_line(file="deploy/settings.txt", raw=SECRET, raw_v2="", line=1):
    return json.dumps(
        {
            "SourceMetadata": {"Data": {"Git": {"commit": "abc", "file": file, "repository": "file:///repo", "line": line}}},
            "DetectorName": "Github",
            "Verified": True,
            "Raw": raw,
            "RawV2": raw_v2,
            "Redacted": "ghp_Zx9Q***",
            "ExtraData": {"owner": "someone@example.invalid"},
            "StructuredData": {"token": raw},
            "SecretParts": {"key": raw},
        }
    )


# ----------------------------------------------------------------------------- registry (D4, D5)
def test_one_registry_table_lists_every_tool_with_its_category():
    categories = {spec.name: spec.category for spec in tools.TOOLS}
    assert categories == {
        "opengrep": "sast",
        "eslint": "sast",
        "dotnet-analyzers": "sast",
        "gitleaks": "secrets",
        "trufflehog": "secrets",
        "trivy": "sca",
        "osv-scanner": "sca",
        "zizmor": "iac",
        "hadolint": "iac",
        "syft": "sbom",
        "sonarqube": "quality",
        "zap": "dast",
    }


def test_trivy_keeps_its_secondary_categories_in_the_same_table():
    assert tools.spec("trivy").secondary == ("iac", "container")
    assert tools.spec("opengrep").secondary == ()


def test_registry_names_are_unique_and_every_runner_exists():
    names = [spec.name for spec in tools.TOOLS]
    assert len(names) == len(set(names))
    for spec in tools.TOOLS:
        if spec.runner is not None:
            assert callable(getattr(tools, spec.runner)), spec.name
    assert tools.spec("dotnet-analyzers").runner is None  # produced by the SonarQube runner, which returns both outcomes


def test_runners_are_listed_in_run_order_with_eslint_before_sonarqube():
    order = [name for name, _ in tools.runners()]
    assert order.index("eslint") < order.index("sonarqube")
    assert set(NEW_TOOLS) <= set(order) and "dotnet-analyzers" not in order


def test_the_pipeline_runs_what_the_registry_lists():
    source = (ROOT / "labsec" / "pipeline.py").read_text()
    assert "tools.runners()" in source


def test_defectdojo_scan_types_of_the_new_tools():
    assert tools.spec("trufflehog").scan_type == "Trufflehog Scan"
    assert tools.spec("osv-scanner").scan_type == "OSV Scan"
    assert tools.spec("zizmor").scan_type == "SARIF"
    assert tools.spec("hadolint").scan_type == "Hadolint Dockerfile check"
    assert tools.spec("syft").scan_type is None  # the SBOM is an artifact, never imported


# ----------------------------------------------------------------------------- close_old_findings is per test type (S7)
# Driver names the two SARIF tools put in `runs[].tool.driver.name`. zizmor 1.33.1 prints "zizmor" (also for a workflow
# with no findings: one run, zero results); the Roslyn compiler logs that merge_sarif keeps carry the compiler's name.
ZIZMOR_SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {"driver": {"name": "zizmor", "version": "1.33.1", "rules": [{"id": "zizmor/excessive-permissions"}]}},
            "results": [
                {
                    "ruleId": "zizmor/excessive-permissions",
                    "level": "error",
                    "message": {"text": "overly broad permissions"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".github/workflows/ci.yml"}, "region": {"startLine": 3}}}],
                }
            ],
        }
    ],
}
ROSLYN_SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {"driver": {"name": "Microsoft (R) Visual C# Compiler", "rules": [{"id": "CA3001", "properties": {"category": "Security"}}]}},
            "results": [
                {
                    "ruleId": "CA3001",
                    "ruleIndex": 0,
                    "level": "warning",
                    "message": {"text": "m"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///work/Api/P.cs"}, "region": {"startLine": 3}}}],
                }
            ],
        }
    ],
}


def driver_names(sarif):
    return [run["tool"]["driver"]["name"] for run in sarif["runs"]]


class DojoModel:
    """What DefectDojo 3.5.300 does on import with close_old_findings. Only findings of the SAME test type, in other
    tests, are closed (dojo/importers/default_importer.py:378-420, get_close_old_findings_queryset; the filter is
    `test__test_type=self.test.test_type` at line 390, product scope at 411). A SARIF report is a dynamic test type: the parser's get_tests names the
    test after the driver of each run (dojo/tools/sarif/parser.py:114-123), the importer keeps the FIRST run
    (dojo/importers/base_importer.py:465-470, consolidate_dynamic_tests) and the Test_Type is "<driver> Scan (SARIF)"
    (dojo/importers/test_type_names.py:11-38). The import's `test_title` only names the Test and never scopes closing."""

    def __init__(self):
        self.open = {}  # finding key -> test type

    @staticmethod
    def test_type(data, driver=None):
        if data["scan_type"] != "SARIF":
            return data["scan_type"]
        return f"{driver} Scan (SARIF)"

    def import_scan(self, data, keys, driver=None):
        assert data["close_old_findings"] == "true"
        kind = self.test_type(data, driver)
        for key in [k for k, t in self.open.items() if t == kind and k not in keys]:
            del self.open[key]
        self.open.update({key: kind for key in keys})


# What each SARIF tool sends, as read from its report (see the two fixtures above).
SARIF_DRIVER = {"zizmor": driver_names(ZIZMOR_SARIF)[0], "dotnet-analyzers": driver_names(ROSLYN_SARIF)[0]}


def test_importing_one_tool_never_closes_the_findings_of_another(tmp_path):
    sent = []

    class Capture(DojoClient):
        def _request(self, method, path, **kwargs):
            sent.append(kwargs["data"])
            return {"test": 1, "engagement_id": 2}

    client = Capture("http://dd.test", "token-not-real")
    report = tmp_path / "r.json"
    report.write_text("{}")
    imports = {}
    for spec in tools.TOOLS:
        if spec.scan_type is None:
            continue
        client.import_scan(scan_type=spec.scan_type, file_path=report, product="demo", engagement="main 1",
                           test_title=spec.test_title, branch="main", commit=None, build_id="1")
        imports[spec.name] = sent[-1]
    assert all(d["close_old_findings"] == "true" and d["close_old_findings_product_scope"] == "true" for d in imports.values())

    model = DojoModel()
    for name, data in imports.items():
        model.import_scan(data, {f"{name}:finding"}, SARIF_DRIVER.get(name))
    # A second lap of one tool that now reports nothing closes only its own findings.
    for name in (*NEW_TOOLS, "dotnet-analyzers"):
        if name == "syft":
            continue
        model.import_scan(imports[name], set(), SARIF_DRIVER.get(name))
        assert f"{name}:finding" not in model.open
        assert {k for k in model.open} == {f"{n}:finding" for n in imports if n != name and f"{n}:finding" in model.open}
        model.import_scan(imports[name], {f"{name}:finding"}, SARIF_DRIVER.get(name))
    assert set(model.open) == {f"{n}:finding" for n in imports}


def test_every_import_has_its_own_test_type_so_closing_stays_inside_one_tool():
    identities = [
        DojoModel.test_type({"scan_type": s.scan_type}, SARIF_DRIVER.get(s.name)) for s in tools.TOOLS if s.scan_type
    ]
    assert len(identities) == len(set(identities))
    assert set(SARIF_DRIVER) == {s.name for s in tools.TOOLS if s.scan_type == "SARIF"}  # a new SARIF tool must be added above


def test_sarif_reports_with_the_same_driver_name_would_share_a_test_type():
    """The failure this guards against: DefectDojo scopes by driver name, not by the title of the import."""
    data = {"scan_type": "SARIF", "close_old_findings": "true", "test_title": "zizmor"}
    model = DojoModel()
    model.import_scan(data, {"dotnet:finding"}, "same driver")
    model.import_scan({**data, "test_title": "dotnet-analyzers"}, set(), "same driver")
    assert model.open == {}


def test_sarif_driver_names_of_zizmor_and_dotnet_differ(tmp_path):
    for index, doc in enumerate([ROSLYN_SARIF]):
        (tmp_path / f"{index}.sarif").write_text(json.dumps(doc))
    merged = tmp_path / "dotnet-analyzers.sarif"
    assert reports.merge_sarif(sorted(tmp_path.glob("[0-9].sarif")), merged) == 1
    dotnet = set(driver_names(json.loads(merged.read_text())))
    zizmor = set(driver_names(ZIZMOR_SARIF))
    assert dotnet == {"Microsoft (R) Visual C# Compiler"} and zizmor == {"zizmor"}
    assert dotnet.isdisjoint(zizmor)
    # the test type DefectDojo derives from each report
    types = {DojoModel.test_type({"scan_type": "SARIF"}, name) for name in (*dotnet, *zizmor)}
    assert types == {"Microsoft (R) Visual C# Compiler Scan (SARIF)", "zizmor Scan (SARIF)"}


# ----------------------------------------------------------------------------- offline switch (D2)
@pytest.mark.parametrize("value,expected", [("1", True), ("true", True), ("0", False), ("", False)])
def test_offline_reads_labsec_offline(monkeypatch, value, expected):
    monkeypatch.setenv("LABSEC_OFFLINE", value)
    assert tools.offline() is expected


def test_offline_defaults_to_online(monkeypatch):
    monkeypatch.delenv("LABSEC_OFFLINE", raising=False)
    assert tools.offline() is False


# ----------------------------------------------------------------------------- file detection
def test_dockerfiles_are_found_by_name():
    files = ["Dockerfile", "deploy/Dockerfile", "ci/app.Dockerfile", "Containerfile", "docs/Dockerfile.md", "src/dockerfile.py", "a.txt"]
    assert sorted(tools.dockerfiles(files)) == sorted(["Dockerfile", "deploy/Dockerfile", "ci/app.Dockerfile", "Containerfile"])


def test_workflows_need_a_yaml_file_under_github_workflows():
    assert tools.workflow_files([".github/workflows/ci.yml", ".github/workflows/x.yaml", "a/.github/workflows/ci.yml"]) == [
        ".github/workflows/ci.yml",
        ".github/workflows/x.yaml",
    ]
    assert tools.workflow_files([".github/workflows/README.md", ".github/dependabot.yml", "ci.yml"]) == []


def test_lockfiles_are_recognized_by_name():
    files = ["web/package-lock.json", "api/packages.lock.json", "go.mod", "svc/requirements.txt", "uv.lock", "Cargo.lock", "web/package.json", "readme.md"]
    assert set(tools.lockfiles(files)) == {"web/package-lock.json", "api/packages.lock.json", "go.mod", "svc/requirements.txt", "uv.lock", "Cargo.lock"}
    assert tools.lockfiles(["web/package.json", "src/app.cs"]) == []


# ----------------------------------------------------------------------------- TruffleHog
def test_trufflehog_command_scans_the_branch_history_verified_only():
    command = tools.trufflehog_command(is_git=True, branch="feature/x")
    assert command[:2] == ["-c", tools.TRUFFLEHOG_SCRIPT]
    args = command[3:]  # after the `sh` that names $0
    assert command[2] == "sh"
    assert args[:2] == ["git", "file:///repo"] and "--branch=feature/x" in args
    assert "--results=verified" in args and "--json" in args and "--no-update" in args
    assert "--no-verification" not in args and "--fail" not in args


def test_trufflehog_script_keeps_the_findings_out_of_the_captured_output():
    assert tools.TRUFFLEHOG_SCRIPT.count("/out/trufflehog.jsonl") == 1
    assert "umask 077" in tools.TRUFFLEHOG_SCRIPT and 'exec /usr/bin/trufflehog "$@"' in tools.TRUFFLEHOG_SCRIPT


def test_trufflehog_without_git_scans_the_work_copy():
    args = tools.trufflehog_command(is_git=False, branch="no-git")[3:]
    assert args[:2] == ["filesystem", "/repo"] and "--results=verified" in args


def test_trufflehog_is_skipped_offline_without_starting_a_container(tmp_path, monkeypatch):
    monkeypatch.setenv("LABSEC_OFFLINE", "1")
    ctx = make_ctx(tmp_path)
    out = tools.run_trufflehog(ctx)
    assert (out.name, out.status, out.reason) == ("trufflehog", "skipped", "offline: verification needs the provider")
    assert ctx.compose.calls == []


def test_trufflehog_runs_like_gitleaks_on_the_repository_history(tmp_path, monkeypatch):
    monkeypatch.delenv("LABSEC_OFFLINE", raising=False)
    ctx = make_ctx(tmp_path, branch="feature/x")
    ctx.compose.write = lambda: (ctx.raw / "trufflehog.jsonl").write_text(verified_line() + "\n")
    out = tools.run_trufflehog(ctx)
    call = ctx.compose.calls[0]
    assert call.service == "trufflehog" and call.entrypoint == "sh"
    assert (str(ctx.project), "/repo", "ro") in call.mounts and (str(ctx.raw), "/out", "rw") in call.mounts
    assert call.env["GIT_CONFIG_VALUE_0"] == "*" and call.env["HOME"] == "/out/.home"
    assert out.status == "ok" and out.scan_type == "Trufflehog Scan" and out.test_title == "trufflehog"
    assert out.report == ctx.raw / "trufflehog.jsonl"


def test_trufflehog_outside_git_mounts_the_work_copy(tmp_path, monkeypatch):
    monkeypatch.delenv("LABSEC_OFFLINE", raising=False)
    ctx = make_ctx(tmp_path, git=False)
    ctx.compose.write = lambda: (ctx.raw / "trufflehog.jsonl").write_text("")
    tools.run_trufflehog(ctx)
    assert (str(ctx.work), "/repo", "ro") in ctx.compose.calls[0].mounts


def test_trufflehog_report_keeps_no_secret_value_and_stays_stable(tmp_path):
    report = tmp_path / "t.jsonl"
    report.write_text(verified_line() + "\n" + verified_line(file="/repo/other.txt", raw_v2=SECRET + "x", line=3) + "\n")
    assert reports.normalize_trufflehog(report) == 2
    text = report.read_text()
    assert SECRET not in text and "someone@example.invalid" not in text
    first, second = (json.loads(line) for line in text.splitlines())
    assert first["Verified"] is True and first["DetectorName"] == "Github" and first["Redacted"] == "ghp_Zx9Q***"
    assert first["Raw"] == hashlib.sha256(SECRET.encode()).hexdigest()  # one-way: DefectDojo still tells secrets apart
    assert first["StructuredData"] == {} and first["SecretParts"] == {} and first["ExtraData"] == {}
    assert second["SourceMetadata"]["Data"]["Git"]["file"] == "other.txt"
    assert second["RawV2"] == hashlib.sha256((SECRET + "x").encode()).hexdigest()


def test_trufflehog_report_without_results_is_not_an_empty_file(tmp_path):
    report = tmp_path / "t.jsonl"
    report.write_text("")
    assert reports.normalize_trufflehog(report) == 0
    assert report.read_text().strip() == "{}"  # DefectDojo refuses a zero-byte upload; the parser reads {} as no findings


def test_trufflehog_failure_is_reported_with_its_exit_code(tmp_path, monkeypatch):
    monkeypatch.delenv("LABSEC_OFFLINE", raising=False)
    ctx = make_ctx(tmp_path)
    ctx.compose.returncode, ctx.compose.output = 1, "boom"
    out = tools.run_trufflehog(ctx)
    assert out.status == "failed" and out.reason == "exit 1: boom"


# ----------------------------------------------------------------------------- OSV-Scanner
def test_osv_command_is_a_json_source_scan_with_the_lab_config():
    command = tools.osv_command()
    assert command[:3] == ["scan", "source", "-r"]
    assert command[command.index("--format") + 1] == "json"
    assert command[command.index("--output-file") + 1] == "/out/osv-scanner.json"
    assert command[command.index("--config") + 1] == "/config/osv-scanner.toml"
    assert command[-1] == "/src" and "--offline" not in command


def test_osv_is_skipped_offline(tmp_path, monkeypatch):
    monkeypatch.setenv("LABSEC_OFFLINE", "1")
    ctx = make_ctx(tmp_path, ["web/package-lock.json"])
    out = tools.run_osv_scanner(ctx)
    assert (out.status, out.reason) == ("skipped", "offline: OSV-Scanner queries api.osv.dev")
    assert ctx.compose.calls == []


def test_osv_is_skipped_without_lockfiles(tmp_path, monkeypatch):
    monkeypatch.delenv("LABSEC_OFFLINE", raising=False)
    ctx = make_ctx(tmp_path, ["web/package.json", "src/app.cs"])
    out = tools.run_osv_scanner(ctx)
    assert (out.status, out.reason) == ("skipped", "no lockfile or manifest in scope")
    assert ctx.compose.calls == []


def test_osv_exit_1_means_vulnerabilities_and_paths_become_relative(tmp_path, monkeypatch):
    monkeypatch.delenv("LABSEC_OFFLINE", raising=False)
    ctx = make_ctx(tmp_path, ["web/package-lock.json"])
    body = {"results": [{"source": {"path": "/src/web/package-lock.json", "type": "lockfile"}, "packages": []}]}
    ctx.compose.returncode = 1
    ctx.compose.write = lambda: (ctx.raw / "osv-scanner.json").write_text(json.dumps(body))
    out = tools.run_osv_scanner(ctx)
    call = ctx.compose.calls[0]
    assert out.status == "ok" and out.scan_type == "OSV Scan" and out.test_title == "osv-scanner"
    assert (str(ctx.work), "/src", "ro") in call.mounts and (str(ROOT / "config" / "osv-scanner.toml"), "/config/osv-scanner.toml", "ro") in call.mounts
    assert json.loads(out.report.read_text())["results"][0]["source"]["path"] == "web/package-lock.json"


def test_osv_finding_nothing_to_scan_is_a_skip_not_a_failure(tmp_path, monkeypatch):
    monkeypatch.delenv("LABSEC_OFFLINE", raising=False)
    ctx = make_ctx(tmp_path, ["pom.xml"])
    ctx.compose.returncode, ctx.compose.output = 128, "No package sources found, --help for usage information."
    out = tools.run_osv_scanner(ctx)
    assert (out.status, out.reason) == ("skipped", "no lockfile or manifest in scope")


@pytest.mark.parametrize("code", [2, 127])
def test_osv_other_exit_codes_are_failures(tmp_path, monkeypatch, code):
    monkeypatch.delenv("LABSEC_OFFLINE", raising=False)
    ctx = make_ctx(tmp_path, ["uv.lock"])
    ctx.compose.returncode, ctx.compose.output = code, "api.osv.dev unreachable"
    out = tools.run_osv_scanner(ctx)
    assert out.status == "failed" and out.reason == f"exit {code}: api.osv.dev unreachable"


# ----------------------------------------------------------------------------- zizmor
def test_zizmor_command_audits_offline_without_project_config_or_token():
    command = tools.zizmor_command()
    assert command[:2] == ["-c", tools.ZIZMOR_SCRIPT]
    args = command[3:]
    assert command[2] == "sh" and "--offline" in args and "--no-config" in args and "--no-ignores" in args
    assert args[args.index("--format") + 1] == "sarif" and args[-1] == "/src"
    assert "/out/zizmor.sarif" in tools.ZIZMOR_SCRIPT and "GH_TOKEN" not in " ".join(command)


def test_zizmor_is_skipped_without_workflows(tmp_path):
    ctx = make_ctx(tmp_path, ["Dockerfile", "src/a.py"])
    out = tools.run_zizmor(ctx)
    assert (out.status, out.reason) == ("skipped", "no .github/workflows in scope")
    assert ctx.compose.calls == []


def test_zizmor_imports_the_sarif_as_a_test_of_its_own(tmp_path):
    ctx = make_ctx(tmp_path, [".github/workflows/ci.yml"])
    ctx.compose.write = lambda: (ctx.raw / "zizmor.sarif").write_text('{"version": "2.1.0", "runs": []}')
    out = tools.run_zizmor(ctx)
    call = ctx.compose.calls[0]
    assert call.service == "zizmor" and call.entrypoint == "sh" and (str(ctx.work), "/src", "ro") in call.mounts
    assert (out.status, out.scan_type, out.test_title, out.report) == ("ok", "SARIF", "zizmor", ctx.raw / "zizmor.sarif")


def test_zizmor_without_a_report_fails(tmp_path):
    ctx = make_ctx(tmp_path, [".github/workflows/ci.yml"])
    ctx.compose.returncode, ctx.compose.output = 1, "invalid workflow"
    out = tools.run_zizmor(ctx)
    assert out.status == "failed" and out.reason == "exit 1: invalid workflow"


# ----------------------------------------------------------------------------- Hadolint
def test_hadolint_command_lists_each_dockerfile_and_ignores_inline_pragmas():
    command = tools.hadolint_command(["Dockerfile", "ci/app.Dockerfile"])
    assert command[0] == "/bin/hadolint"
    assert command[command.index("--format") + 1] == "json" and "--no-fail" in command
    assert "--disable-ignore-pragma" in command
    assert command[command.index("--config") + 1] == "/config/hadolint.yaml"
    assert command[command.index("--output") + 1] == "/out/hadolint.json"
    assert command[-2:] == ["Dockerfile", "ci/app.Dockerfile"]


def test_hadolint_is_skipped_without_a_dockerfile(tmp_path):
    ctx = make_ctx(tmp_path, ["src/a.py", "docs/Dockerfile.md"])
    out = tools.run_hadolint(ctx)
    assert (out.status, out.reason) == ("skipped", "no Dockerfile or Containerfile in scope")
    assert ctx.compose.calls == []


def test_hadolint_runs_on_the_dockerfiles_of_the_scope(tmp_path):
    ctx = make_ctx(tmp_path, ["deploy/Dockerfile", "src/a.py"])
    ctx.compose.write = lambda: (ctx.raw / "hadolint.json").write_text("[]")
    out = tools.run_hadolint(ctx)
    call = ctx.compose.calls[0]
    assert call.service == "hadolint" and call.workdir == "/src" and call.command[-1] == "deploy/Dockerfile"
    assert (str(ROOT / "config" / "hadolint.yaml"), "/config/hadolint.yaml", "ro") in call.mounts
    assert (out.status, out.scan_type, out.test_title) == ("ok", "Hadolint Dockerfile check", "hadolint")


def test_hadolint_empty_report_becomes_an_empty_list(tmp_path):
    ctx = make_ctx(tmp_path, ["Dockerfile"])
    ctx.compose.write = lambda: (ctx.raw / "hadolint.json").write_text("")
    out = tools.run_hadolint(ctx)
    assert out.status == "ok" and out.report.read_text().strip() == "[]"


def dd_hadolint_severity(level):
    """DefectDojo 3.5.300, dojo/tools/hadolint/parser.py:39-50: error -> Critical, warning -> High, anything else -> Info."""
    return {"error": "Critical", "warning": "High"}.get(level, "Info")


def hadolint_report(path, *entries):
    path.write_text(json.dumps(list(entries)))
    return path


def hl(code, level, message="msg", line=3):
    return {"code": code, "level": level, "message": message, "file": "Dockerfile", "line": line, "column": 1}


def test_a_hadolint_style_rule_is_reported_as_info_and_never_blocks(tmp_path):
    report = hadolint_report(tmp_path / "hadolint.json", hl("DL3018", "warning", "Pin versions in apk add"), hl("DL3059", "info"), hl("DL3000", "error", "Use absolute WORKDIR."))
    counts = reports.normalize_hadolint(report)
    by_code = {item["code"]: item for item in json.loads(report.read_text())}
    for code in ("DL3018", "DL3000"):
        assert by_code[code]["level"] == "info" and dd_hadolint_severity(by_code[code]["level"]) == "Info"
    assert by_code["DL3059"]["level"] == "info" and by_code["DL3059"]["message"] == "msg"  # already Info: untouched
    assert counts == {"security": 0, "style": 2, "unchanged": 1}


def test_the_original_hadolint_level_is_kept_in_the_text_so_nothing_is_hidden(tmp_path):
    report = hadolint_report(tmp_path / "hadolint.json", hl("DL3018", "warning", "Pin versions in apk add"), hl("DL3000", "error", "Use absolute WORKDIR."))
    reports.normalize_hadolint(report)
    by_code = {item["code"]: item for item in json.loads(report.read_text())}
    assert by_code["DL3018"]["message"].startswith("Pin versions in apk add") and "hadolint level: warning, reported as Info: style rule" in by_code["DL3018"]["message"]
    assert "hadolint level: error, reported as Info: style rule" in by_code["DL3000"]["message"]
    assert by_code["DL3018"]["line"] == 3 and by_code["DL3018"]["file"] == "Dockerfile"  # location and identity are untouched


def test_hadolint_security_rules_keep_the_level_that_blocks(tmp_path):
    report = hadolint_report(
        tmp_path / "hadolint.json",
        hl("DL3002", "warning", "Last user should not be root."),
        hl("DL3020", "error", "Use COPY instead of ADD"), hl("DL3064", "warning", "Potentially sensitive data"), hl("DL3026", "error", "registry"),
    )
    before = json.loads(report.read_text())
    counts = reports.normalize_hadolint(report)
    after = json.loads(report.read_text())
    assert after == before and counts == {"security": 4, "style": 0, "unchanged": 0}
    assert [dd_hadolint_severity(item["level"]) for item in after] == ["High", "Critical", "High", "Critical"]


def test_dl3004_sudo_is_a_style_rule_because_no_security_source_calls_it_a_risk(tmp_path):
    """Docker's best practices say to avoid sudo for its TTY and signal-forwarding behavior, which is reliability, not security."""
    report = hadolint_report(tmp_path / "hadolint.json", hl("DL3004", "error", "Do not use sudo"))
    assert reports.normalize_hadolint(report) == {"security": 0, "style": 1, "unchanged": 0}
    assert json.loads(report.read_text())[0]["level"] == "info"


def test_the_hadolint_security_allowlist_is_exactly_the_documented_one():
    assert reports.HADOLINT_SECURITY_RULES == frozenset({"DL3002", "DL3020", "DL3026", "DL3064"})
    rules = (ROOT / "docs" / "RULES.md").read_text()
    for code in reports.HADOLINT_SECURITY_RULES:
        assert f"https://github.com/hadolint/hadolint/wiki/{code}" in rules


def test_hadolint_normalization_is_idempotent_and_ignores_entries_it_does_not_know(tmp_path):
    report = hadolint_report(tmp_path / "hadolint.json", hl("DL3018", "warning"), "text", {"level": "warning"})
    reports.normalize_hadolint(report)
    once = report.read_text()
    reports.normalize_hadolint(report)
    assert report.read_text() == once and json.loads(once)[1:] == ["text", {"level": "warning"}]


def test_run_hadolint_rewrites_the_report_before_the_import(tmp_path):
    ctx = make_ctx(tmp_path, ["Dockerfile"])
    ctx.compose.write = lambda: (ctx.raw / "hadolint.json").write_text(json.dumps([hl("DL3018", "warning"), hl("DL3002", "warning")]))
    out = tools.run_hadolint(ctx)
    items = {item["code"]: item for item in json.loads(out.report.read_text())}
    assert out.status == "ok" and items["DL3018"]["level"] == "info" and items["DL3002"]["level"] == "warning"


def test_a_lowered_hadolint_finding_is_reported_and_becomes_a_task_but_never_blocks():
    """Owner decision: Hadolint style findings are reported and turned into tasks (like Medium), and never block."""
    from fake_dojo import FakeDojo, finding

    from labsec import report, tasks, triage

    text = "DL3018 Pin versions in apk add (hadolint level: warning, reported as Info: style rule, not a Dockerfile security rule)"
    lab = FakeDojo(
        [
            finding(1, "Info", text, file="Dockerfile", line=3, cwe=None, test=1, tags=[triage.TAG_TP]),
            finding(2, "Info", text, file="Dockerfile", line=9, cwe=None, test=1),
        ],
        tests={1: {"title": "hadolint", "engagement": 10}},
        engagements=[{"id": 10, "product": 1, "name": "main 20261117T100000Z", "branch_tag": "main"}],
    )
    data = report.build_report(lab, "demo")
    assert data["counts"]["open_by_severity"]["info"] == 2 and data["counts"]["new_by_severity"]["info"] == 2
    assert data["counts"]["blocking"] == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert data["blocked"] is False
    assert "| Info | 2 | 2 | 0 |" in report.render_markdown(data)
    views = tasks.true_positives(lab, "demo")
    assert [v["severity"] for v in views] == ["Info"]
    document, added, _ = tasks.merge_document(None, views)
    assert added == [1] and "SEC-1 - Info" in document and "(blocks the PR)" not in document


# ----------------------------------------------------------------------------- Syft
def test_syft_command_writes_a_cyclonedx_json_sbom_of_the_work_copy():
    command = tools.syft_command("demo")
    assert command[0] == "dir:/src"
    assert command[command.index("-o") + 1] == "cyclonedx-json=/out/syft-sbom.cdx.json"
    assert command[command.index("--source-name") + 1] == "demo" and "--quiet" in command


def test_syft_keeps_the_sbom_next_to_the_raw_outputs_and_imports_nothing(tmp_path):
    ctx = make_ctx(tmp_path, ["a.py"])
    ctx.compose.write = lambda: (ctx.raw / "syft-sbom.cdx.json").write_text('{"bomFormat": "CycloneDX"}')
    out = tools.run_syft(ctx)
    call = ctx.compose.calls[0]
    assert call.service == "syft" and (str(ctx.work), "/src", "ro") in call.mounts and call.env["SYFT_CHECK_FOR_APP_UPDATE"] == "false"
    assert out.status == "ok" and out.report is None and out.scan_type is None
    assert out.artifact == ctx.raw / "syft-sbom.cdx.json"


def test_syft_without_an_sbom_fails(tmp_path):
    ctx = make_ctx(tmp_path, ["a.py"])
    ctx.compose.returncode, ctx.compose.output = 1, "no catalogers"
    out = tools.run_syft(ctx)
    assert out.status == "failed" and out.reason == "exit 1: no catalogers"


# ----------------------------------------------------------------------------- compose.yaml
COMPOSE = yaml.safe_load((ROOT / "compose.yaml").read_text())
SERVICE_OF = {"trufflehog": "trufflehog", "osv-scanner": "osv-scanner", "zizmor": "zizmor", "hadolint": "hadolint", "syft": "syft"}


@pytest.mark.parametrize("name", NEW_TOOLS)
def test_scanner_service_is_a_pinned_one_shot_in_the_tools_profile(name):
    service = COMPOSE["services"][SERVICE_OF[name]]
    assert service["profiles"] == ["tools"]
    assert "@sha256:" in service["image"] and len(service["image"].split("@sha256:")[1]) == 64
    for key in ("ports", "restart", "depends_on"):
        assert key not in service, key


@pytest.mark.parametrize("name", ["zizmor", "hadolint", "syft"])
def test_scanners_that_need_no_network_run_without_one(name):
    assert COMPOSE["services"][name]["network_mode"] == "none"


@pytest.mark.parametrize("name", ["trufflehog", "osv-scanner"])
def test_scanners_that_call_a_provider_keep_the_network(name):
    assert "network_mode" not in COMPOSE["services"][name]


def test_images_are_documented_with_the_digest_that_compose_pins():
    versions = (ROOT / "docs" / "VERSIONS.md").read_text()
    for name in NEW_TOOLS:
        digest = COMPOSE["services"][SERVICE_OF[name]]["image"].split("@sha256:")[1]
        assert digest[:8] in versions and digest[-6:] in versions, name


def test_copyleft_tools_are_declared_as_unmodified_upstream_images():
    notices = (ROOT / "THIRD_PARTY_NOTICES.md").read_text()
    assert "TruffleHog" in notices and "AGPL-3.0" in notices and "Hadolint" in notices and "GPL-3.0" in notices
    assert "unmodified" in notices.lower()
    for name in ("OSV-Scanner", "zizmor", "Syft"):
        assert name in notices


def test_lab_configs_for_osv_and_hadolint_exist():
    assert (ROOT / "config" / "osv-scanner.toml").is_file()
    assert yaml.safe_load((ROOT / "config" / "hadolint.yaml").read_text()) is not None


# ----------------------------------------------------------------------------- summary stays additive (S7)
def test_summary_tool_rows_carry_the_sbom_path_only_when_there_is_one():
    from labsec.summary import build_summary

    counts = {"new": 0, "open": 0, "closed": 0, "blocking": {}}
    summary = build_summary(project="demo", branch="main", run_id="1", engagement_url=None, counts=counts, blocking_findings=[], errors=[],
                            tools=[{"name": "syft", "status": "ok", "findings": 0, "artifact": "/runs/demo/1/raw/syft-sbom.cdx.json"},
                                   {"name": "trivy", "status": "ok", "findings": 2}])
    assert summary["schema"] == "labsec.summary/v1"
    assert summary["tools"][0]["artifact"] == "/runs/demo/1/raw/syft-sbom.cdx.json"
    assert summary["tools"][1] == {"name": "trivy", "status": "ok", "findings": 2}


# ----------------------------------------------------------------------------- linked git worktrees
def make_worktree(tmp_path):
    """A linked worktree like `git worktree add` makes: `.git` is a file that points into the main repository."""
    common = tmp_path / "main" / ".git"
    gitdir = common / "worktrees" / "feature"
    gitdir.mkdir(parents=True)
    (gitdir / "commondir").write_text("../..\n")
    (common / "HEAD").write_text("ref: refs/heads/main\n")
    (common / "objects").mkdir()
    project = tmp_path / "proj"
    (gitdir / "gitdir").write_text(f"{project / '.git'}\n")
    (project / ".git").rmdir()
    (project / ".git").write_text(f"gitdir: {gitdir}\n")
    return common.resolve()


def test_a_git_file_pointing_outside_a_real_worktree_layout_mounts_nothing(tmp_path):
    """The scanned repository controls its own .git file: it must not get any host directory mounted into a container."""
    ctx = make_ctx(tmp_path)
    home = tmp_path / "home"
    (home / "secrets").mkdir(parents=True)
    (home / "secrets" / "commondir").write_text("..\n")
    (ctx.project / ".git").rmdir()
    (ctx.project / ".git").write_text(f"gitdir: {home / 'secrets'}\n")
    assert tools.git_metadata_mounts(ctx.project) == []


def test_a_worktree_entry_that_does_not_point_back_at_the_project_mounts_nothing(tmp_path):
    ctx = make_ctx(tmp_path)
    common = make_worktree(tmp_path)
    (common / "worktrees" / "feature" / "gitdir").write_text(f"{tmp_path / 'elsewhere' / '.git'}\n")
    assert tools.git_metadata_mounts(ctx.project) == []


def test_a_normal_repository_needs_no_extra_git_mount(tmp_path):
    ctx = make_ctx(tmp_path)
    assert tools.git_metadata_mounts(ctx.project) == []


def test_a_linked_worktree_mounts_the_main_git_directory_read_only_at_its_own_path(tmp_path):
    ctx = make_ctx(tmp_path)
    common = make_worktree(tmp_path)
    assert tools.git_metadata_mounts(ctx.project) == [(str(common), str(common), "ro")]


def test_a_broken_git_file_adds_no_mount(tmp_path):
    ctx = make_ctx(tmp_path)
    (ctx.project / ".git").rmdir()
    (ctx.project / ".git").write_text("not a gitdir line\n")
    assert tools.git_metadata_mounts(ctx.project) == []


def test_trufflehog_and_gitleaks_can_read_a_linked_worktree(tmp_path, monkeypatch):
    monkeypatch.delenv("LABSEC_OFFLINE", raising=False)
    ctx = make_ctx(tmp_path)
    common = make_worktree(tmp_path)
    ctx.compose.write = lambda: (ctx.raw / "trufflehog.jsonl").write_text("")
    tools.run_trufflehog(ctx)
    ctx.compose.write = lambda: (ctx.raw / "gitleaks.json").write_text("[]")
    tools.run_gitleaks(ctx)
    for call in ctx.compose.calls:
        assert (str(common), str(common), "ro") in call.mounts
        assert (str(ctx.project), "/repo", "ro") in call.mounts


def test_opengrep_home_is_a_private_folder_of_the_run_not_tmp(tmp_path):
    """Sonar S5443: HOME in a publicly writable directory. Opengrep's HOME is a 0700 folder of the private run directory."""
    ctx = make_ctx(tmp_path, files=("app.py",))
    ctx.langs = {"python": 1}
    ctx.appsec = SimpleNamespace(rules=[])
    ctx.compose.write = lambda: (ctx.raw / "opengrep.json").write_text('{"results": [], "errors": []}')
    tools.run_opengrep(ctx)
    call = next(c for c in ctx.compose.calls if c.service == "opengrep")
    assert call.env["HOME"] == "/out/.home" and (str(ctx.raw), "/out", "rw") in call.mounts
    assert oct((ctx.raw / ".home").stat().st_mode & 0o777) == "0o700"


def test_no_scanner_container_gets_a_shared_tmp_as_home():
    import inspect

    source = inspect.getsource(tools)
    assert '"HOME": "/tmp"' not in source and "mktemp /tmp" not in source


def test_the_eslint_image_declares_a_non_root_user_and_a_new_tag():
    root = Path(__file__).resolve().parents[2]
    dockerfile = (root / "docker/eslint/Dockerfile").read_text()
    assert "\nUSER node\n" in dockerfile and dockerfile.index("USER node") < dockerfile.index("ENTRYPOINT")
    assert "image: labsecurity/eslint:10.16.0-r1" in (root / "compose.yaml").read_text()
