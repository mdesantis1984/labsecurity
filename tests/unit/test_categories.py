"""Scans by category (D5): `scan --category`, `scan --list-categories`, partial summaries, gate refusal."""

import json
import re
from types import SimpleNamespace

import pytest

import pipeline_harness as h
from labsec import cli, gate, pipeline, summary as summary_mod, tools
from labsec.appsec import AppSecError, load_appsec
from labsec.docker import RunResult

from test_new_tools import FakeCompose, make_ctx

ROOT = h.Path(__file__).resolve().parents[2]
ALL = ("secrets", "sast", "quality", "sca", "iac", "container", "dast", "sbom")
ORDER = [row.name for row in tools.TOOLS]


def lap(tmp_path, monkeypatch, categories=None, *, lab=None, as_json=True, sonar_up=True, findings=None, skipped=(), project=None, capsys=None):
    """One run_scan with fakes: (exit code, printed output, lab, runners that ran)."""
    lab = lab or h.FakeDojoLab()
    reports = tmp_path / "reports"
    reports.mkdir(exist_ok=True)
    ran = h.install(monkeypatch, lab, sonar_up=sonar_up, reports_dir=reports, findings_by_tool=findings, skipped=skipped)
    kwargs = {} if categories is None else {"categories": categories}
    code = pipeline.run_scan(str(project or h.make_project(tmp_path)), as_json=as_json, branch_arg="main", paths=h.make_paths(tmp_path), **kwargs)
    printed = capsys.readouterr().out if capsys else ""
    return code, printed, lab, ran


# ----------------------------------------------------------------------------- the category table
def test_categories_are_the_eight_of_the_design_in_order():
    assert tuple(tools.CATEGORIES) == ALL
    assert all(description and "\n" not in description for description in tools.CATEGORIES.values())


def test_every_registry_category_is_a_known_category():
    for row in tools.TOOLS:
        assert {row.category, *row.secondary} <= set(tools.CATEGORIES), row.name


@pytest.mark.parametrize(
    "category,expected",
    [
        ("secrets", {"gitleaks", "trufflehog"}),
        ("sast", {"opengrep", "eslint", "dotnet-analyzers"}),
        ("quality", {"sonarqube"}),
        ("sca", {"trivy", "osv-scanner"}),
        ("iac", {"trivy", "zizmor", "hadolint"}),
        ("container", {"trivy"}),
        ("dast", {"zap"}),
        ("sbom", {"syft"}),
    ],
)
def test_a_tool_is_selected_when_any_of_its_categories_is(category, expected):
    assert set(tools.tools_for((category,))) == expected


def test_no_selection_means_every_tool_in_registry_order():
    assert tools.tools_for(None) == ORDER


def test_the_sonarqube_runner_serves_dotnet_analyzers_only_on_csharp():
    assert tools.runner_names(("sast",)) == {"opengrep", "eslint", "dotnet-analyzers"}
    assert tools.runner_names(("quality",)) == {"sonarqube", "eslint"}  # ESLint feeds SonarQube external issues
    assert tools.runner_names(("secrets",)) == {"gitleaks", "trufflehog"}
    assert tools.runner_names(("sast",), csharp=True) == {"opengrep", "eslint", "dotnet-analyzers", "sonarqube"}
    assert tools.runner_names(None) == set(ORDER)


def test_selected_tools_keep_registry_order_and_eslint_stays_before_sonarqube():
    names = tools.tools_for(("quality", "sast"))
    assert names == [n for n in ORDER if n in names]
    assert names.index("eslint") < names.index("sonarqube")


# ----------------------------------------------------------------------------- parsing
def test_parse_accepts_commas_repeats_case_and_spaces_and_keeps_table_order():
    assert tools.parse_categories(["sast, Secrets", "iac", "secrets"]) == ("secrets", "sast", "iac")


@pytest.mark.parametrize("given", [None, []])
def test_parse_without_values_means_all(given):
    assert tools.parse_categories(given) is None


@pytest.mark.parametrize("given", [["nope"], ["secrets,nope"], ["secrets,"], [""], ["a b"]])
def test_parse_rejects_unknown_and_empty_names_listing_the_valid_ones(given):
    with pytest.raises(tools.CategoryError) as caught:
        tools.parse_categories(given)
    assert "valid categories: " + ", ".join(ALL) in str(caught.value)


# ----------------------------------------------------------------------------- CLI options
def test_scan_parser_has_category_and_list_categories():
    args = cli.build_parser().parse_args(["proj", "--category", "secrets,sast", "--category", "iac"])
    assert args.category == ["secrets,sast", "iac"] and args.list_categories is False
    assert cli.build_parser().parse_args(["--list-categories"]).list_categories is True
    assert cli.build_parser().parse_args(["proj"]).category is None


def test_list_categories_text(capsys):
    assert cli.main(["--list-categories"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert [line.split()[0] for line in out if line and not line.startswith(" ")][: len(ALL)] == list(ALL)
    assert any(line.startswith("iac") and "hadolint" in line and "zizmor" in line and "trivy" in line for line in out)
    assert any(line.startswith("container") and "trivy" in line for line in out)


def test_list_categories_json(capsys):
    assert cli.main(["--list-categories", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["schema"] == "labsec.categories/v1"
    assert [c["name"] for c in data["categories"]] == list(ALL)
    sast = data["categories"][1]
    assert sast["tools"] == ["opengrep", "eslint", "dotnet-analyzers"] and sast["also"] == [] and sast["description"]
    iac = {c["name"]: c for c in data["categories"]}["iac"]
    assert iac["tools"] == ["zizmor", "hadolint"] and iac["also"] == ["trivy"]


@pytest.mark.parametrize("extra", [["--doctor"], ["--bootstrap"], ["--list-categories"]])
def test_category_cannot_be_combined_with_other_commands(extra, capsys):
    with pytest.raises(SystemExit) as caught:
        cli.main(["--category", "secrets", *extra])
    assert caught.value.code == 2 and "--category" in capsys.readouterr().err


def test_unknown_category_exits_1_with_the_valid_list_and_runs_nothing(tmp_path, monkeypatch, capsys):
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["secrets,bogus"], capsys=capsys)
    data = json.loads(out)
    assert code == 1 and ran == [] and lab.imports == []
    assert data["errors"] == ["unknown category 'bogus'; valid categories: " + ", ".join(ALL)]
    assert "partial" not in data


def test_unknown_category_in_text_mode_prints_the_valid_list(tmp_path, monkeypatch, capsys):
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["bogus"], as_json=False, capsys=capsys)
    assert code == 1 and "valid categories: " + ", ".join(ALL) in out and ran == []


def test_main_passes_the_option_to_the_scan(monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setattr(pipeline, "run_scan", lambda path, **kw: seen.update(kw, path=path) or 0)
    assert cli.main([str(tmp_path), "--category", "secrets,sast", "--category", "iac"]) == 0
    assert seen["categories"] == ["secrets,sast", "iac"]
    cli.main([str(tmp_path)])
    assert seen["categories"] is None


# ----------------------------------------------------------------------------- what runs
@pytest.mark.parametrize(
    "categories,expected",
    [
        (["secrets"], ["gitleaks", "trufflehog"]),
        (["sast"], ["opengrep", "eslint"]),
        (["quality"], ["eslint", "sonarqube"]),
        (["sca"], ["trivy", "osv-scanner"]),
        (["iac"], ["trivy", "zizmor", "hadolint"]),
        (["container"], ["trivy"]),
        (["dast"], ["zap"]),
        (["sbom"], ["syft"]),
        (["secrets,sca"], ["gitleaks", "trufflehog", "trivy", "osv-scanner"]),
    ],
)
def test_only_the_selected_tools_run(tmp_path, monkeypatch, capsys, categories, expected):
    code, out, lab, ran = lap(tmp_path, monkeypatch, categories, capsys=capsys)
    assert ran == [n for n in ORDER if n in expected]
    imported = [n for n in ran if n != "syft"]
    if categories == ["quality"]:
        imported.remove("eslint")  # runs only so SonarQube keeps its external issues; its own report is not imported
    assert [i["test_title"] for i in lab.imports] == imported


def test_eslint_runs_before_sonarqube_when_both_are_selected(tmp_path, monkeypatch, capsys):
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["quality,sast"], capsys=capsys)
    assert ran == ["opengrep", "eslint", "sonarqube"]


def test_sonarqube_without_eslint_adds_no_external_issues_report(tmp_path):
    calls = []

    class Sonar:
        def wait_for_analysis(self, *a, **k):
            return None

        def export_for_dojo(self, slug):
            return {"issues": []}

    ctx = make_ctx(tmp_path, compose=FakeCompose())
    ctx.langs, ctx.sonar, ctx.sonar_token, ctx.started = {"python": 1}, Sonar(), "token-not-real", None
    ctx.compose.run_tool = lambda service, command, **kw: calls.append(list(command)) or RunResult(0, "")
    outcomes = tools.run_sonar(ctx)
    assert [o.name for o in outcomes] == ["sonarqube"] and outcomes[0].status == "ok"
    assert not any("externalIssuesReportPaths" in part for part in calls[0])


def quality_lap(tmp_path, monkeypatch, capsys, *, eslint_status="ok", lab=None):
    """`--category quality` with the real SonarQube runner on a recording compose: what does the scanner receive?"""
    calls, lab = [], lab or h.FakeDojoLab()
    h.install(monkeypatch, lab, reports_dir=tmp_path, findings_by_tool={})
    ran = []

    class Compose:
        def __init__(self, paths, known=()):
            pass

        def run_tool(self, service, command, **kw):
            calls.append(list(command))
            return RunResult(0, "")

    class Sonar(h.FakeSonar):
        def wait_for_analysis(self, *a, **k):
            return None

        def export_for_dojo(self, slug):
            return {"findings": []}

    def eslint(ctx):
        ran.append("eslint")
        if eslint_status == "failed":
            return tools.ToolOutcome("eslint", "failed", reason="exit 2: boom")
        (ctx.raw / "eslint-sonar.json").write_text("{}")
        report = tmp_path / "eslint.json"
        report.write_text(json.dumps({"findings": []}))
        return tools.ToolOutcome("eslint", "ok", report=report, scan_type="ESLint Scan", test_title="eslint")

    def sonar(ctx):
        ran.append("sonarqube")
        return tools.run_sonar(ctx)

    monkeypatch.setattr(pipeline, "Compose", Compose)
    monkeypatch.setattr(pipeline, "SonarClient", lambda url, token=None: Sonar())
    monkeypatch.setattr(tools, "runners", lambda: [("eslint", eslint), ("sonarqube", sonar)])
    code = pipeline.run_scan(str(h.make_project(tmp_path)), as_json=True, branch_arg="main", paths=h.make_paths(tmp_path), categories=["quality"])
    return code, json.loads(capsys.readouterr().out), lab, ran, calls


def test_quality_alone_runs_eslint_so_sonar_keeps_its_external_issues(tmp_path, monkeypatch, capsys):
    code, data, lab, ran, calls = quality_lap(tmp_path, monkeypatch, capsys)
    assert ran == ["eslint", "sonarqube"]
    assert any(part == "-Dsonar.externalIssuesReportPaths=/out/eslint-sonar.json" for part in calls[0])
    assert [i["test_title"] for i in lab.imports] == ["sonarqube"]  # no ESLint import: the category was not selected
    rows = {t["name"]: t for t in data["tools"]}
    assert rows["eslint"] == {"name": "eslint", "status": "skipped", "findings": 0, "reason": "category not selected"}
    assert rows["sonarqube"]["status"] == "ok" and code == 0 and data["partial"] is True


def test_quality_alone_surfaces_an_eslint_failure_instead_of_closing_its_sonar_issues_silently(tmp_path, monkeypatch, capsys):
    code, data, lab, ran, calls = quality_lap(tmp_path, monkeypatch, capsys, eslint_status="failed")
    rows = [t for t in data["tools"] if t["name"] == "eslint"]
    assert len(rows) == 1 and rows[0]["status"] == "failed" and "exit 2: boom" in rows[0]["reason"]
    assert not any("externalIssuesReportPaths" in part for part in calls[0]) and code == 3


def test_trivy_runs_whole_when_only_iac_or_container_is_selected_and_says_so(tmp_path, monkeypatch, capsys):
    for category in ("iac", "container"):
        code, out, lab, ran = lap(tmp_path, monkeypatch, [category], capsys=capsys)
        row = {t["name"]: t for t in json.loads(out)["tools"]}["trivy"]
        assert row["status"] == "ok" and "whole" in row["reason"] and "vuln,misconfig" in row["reason"]
    assert "vuln,misconfig" in " ".join(tools.trivy_command())  # the command itself never narrows


def test_trivy_selected_by_its_primary_category_needs_no_note(tmp_path, monkeypatch, capsys):
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["sca,iac,container"], capsys=capsys)
    assert "reason" not in {t["name"]: t for t in json.loads(out)["tools"]}["trivy"]


def test_sast_on_a_csharp_project_runs_the_dotnet_step_but_imports_only_dotnet_analyzers(tmp_path, monkeypatch, capsys):
    project = h.make_project(tmp_path)
    (project / "Program.cs").write_text("class P {}\n")
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["sast"], project=project, capsys=capsys)
    rows = {t["name"]: t for t in json.loads(out)["tools"]}
    assert ran == ["opengrep", "eslint", "sonarqube"]
    assert rows["dotnet-analyzers"]["status"] == "ok" and rows["sonarqube"] == {"name": "sonarqube", "status": "skipped", "findings": 0, "reason": "category not selected"}
    assert [i["test_title"] for i in lab.imports] == ["opengrep", "eslint", "dotnet-analyzers"]


# ----------------------------------------------------------------------------- preflight
def test_a_run_without_quality_does_not_need_sonarqube(tmp_path, monkeypatch, capsys):
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["secrets"], sonar_up=False, capsys=capsys)
    assert code == 0 and ran == ["gitleaks", "trufflehog"]


@pytest.mark.parametrize("categories", [None, ["quality"], ["secrets,quality"]])
def test_sonarqube_down_blocks_every_run_that_uses_it(tmp_path, monkeypatch, capsys, categories):
    code, out, lab, ran = lap(tmp_path, monkeypatch, categories, sonar_up=False, capsys=capsys)
    assert code == 3 and ran == [] and "SonarQube is not UP" in json.loads(out)["errors"][0]


def test_sast_needs_sonarqube_only_for_csharp(tmp_path, monkeypatch, capsys):
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["sast"], sonar_up=False, capsys=capsys)
    assert code == 0 and ran == ["opengrep", "eslint"]
    project = tmp_path / "cs"
    project.mkdir()
    (project / "Program.cs").write_text("class P {}\n")
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["sast"], sonar_up=False, project=project, capsys=capsys)
    assert code == 3 and ran == [] and "SonarQube is not UP" in json.loads(out)["errors"][0]


def test_defectdojo_is_always_required(tmp_path, monkeypatch, capsys):
    lab = h.FakeDojoLab()
    lab.check = lambda: (_ for _ in ()).throw(RuntimeError("DefectDojo is down"))
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["secrets"], lab=lab, capsys=capsys)
    assert code == 3 and ran == [] and "DefectDojo is down" in json.loads(out)["errors"][0]


# ----------------------------------------------------------------------------- the summary of a partial run
def test_a_partial_summary_says_what_was_and_was_not_evaluated(tmp_path, monkeypatch, capsys):
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["secrets"], capsys=capsys)
    data = json.loads(out)
    assert data["partial"] is True
    assert data["categories"] == {"selected": ["secrets"], "not_evaluated": [c for c in ALL if c != "secrets"]}
    rows = {t["name"]: t for t in data["tools"]}
    assert [t["name"] for t in data["tools"]] == ORDER  # the table stays complete, in registry order
    for name in set(ORDER) - {"gitleaks", "trufflehog"}:
        assert rows[name] == {"name": name, "status": "skipped", "findings": 0, "reason": "category not selected"}
    assert rows["gitleaks"]["status"] == "ok" and data["schema"] == "labsec.summary/v1"


def test_a_partial_run_is_written_to_the_run_folder_with_the_same_fields(tmp_path, monkeypatch, capsys):
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["sbom"], capsys=capsys)
    written = [p for p in (tmp_path / "data" / "runs").rglob("summary.json")]
    assert len(written) == 1 and json.loads(written[0].read_text()) == json.loads(out)


def test_the_text_summary_leads_with_a_partial_line(tmp_path, monkeypatch, capsys):
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["secrets,sast"], as_json=False, capsys=capsys)
    lines = out.splitlines()
    assert lines[1] == "PARTIAL RUN - not a pass. Not evaluated: quality, sca, iac, container, dast, sbom (only `labsec gate` answers PASS)"
    assert lines[0].startswith("LabSecurity | proj @ main")


def test_the_partial_run_keeps_exit_0_when_clean_but_says_partial(tmp_path, monkeypatch, capsys):
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["secrets"], capsys=capsys)
    assert code == 0 and json.loads(out)["partial"] is True


def test_a_partial_run_still_exits_2_for_blocking_findings_and_3_for_failures(tmp_path, monkeypatch, capsys):
    findings = {"gitleaks": [{"id": 1, "severity": "Critical"}]}
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["secrets"], findings=findings, capsys=capsys)
    assert code == 2 and json.loads(out)["blocking_findings"][0]["tool"] == "gitleaks"
    broken = h.FakeDojoLab()
    broken.import_scan = lambda **kw: (_ for _ in ()).throw(h.DojoError("boom"))
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["secrets"], lab=broken, capsys=capsys)
    assert code == 3


def test_the_product_wide_blocking_count_is_split_between_tools_run_and_not_run(tmp_path, monkeypatch, capsys):
    lab = h.FakeDojoLab([h.finding(5, "opengrep", "High"), h.finding(6, "gitleaks", "Critical")])
    findings = {"gitleaks": [{"id": 6, "severity": "Critical"}]}
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["secrets"], lab=lab, findings=findings, capsys=capsys)
    data = json.loads(out)
    assert code == 2 and data["counts"]["blocking"]["critical"] == 1 and data["counts"]["blocking"]["high"] == 1
    assert data["blocking_split"] == {"from_tools_run": 1, "from_tools_not_run": 1}


def test_the_text_summary_labels_the_blocking_count_of_a_partial_run(tmp_path, monkeypatch, capsys):
    lab = h.FakeDojoLab([h.finding(5, "opengrep", "High")])
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["secrets"], lab=lab, as_json=False, capsys=capsys)
    assert "blocking 1 (critical 0, high 1, medium 0, low 0, info 0) product-wide: 0 from tools run, 1 from tools not run" in out
    assert "no result for the categories not run" not in out


# ----------------------------------------------------------------------------- DefectDojo import of a partial run
def test_a_partial_run_imports_only_the_selected_tools_and_closes_nothing_else(tmp_path, monkeypatch, capsys):
    lab = h.FakeDojoLab(
        [
            h.finding(1, "gitleaks", "Critical"),  # secrets: this run reports it gone
            h.finding(2, "opengrep", "High"),
            h.finding(3, "trivy", "High"),
            h.finding(4, "sonarqube", "High"),
            h.finding(5, "zap", "High"),
        ]
    )
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["secrets"], lab=lab, capsys=capsys)
    assert [i["test_title"] for i in lab.imports] == ["gitleaks", "trufflehog"]
    assert lab.closed == [1] and set(lab.open) == {2, 3, 4, 5}


def test_a_partial_run_that_selects_iac_never_closes_the_dotnet_sarif_findings(tmp_path, monkeypatch, capsys):
    lab = h.FakeDojoLab([{"id": 9, "severity": "High", "title": "x", "tool": "dotnet-analyzers", "kind": h.FakeDojoLab.test_type("SARIF", "dotnet-analyzers")}])
    code, out, lab, ran = lap(tmp_path, monkeypatch, ["iac"], lab=lab, capsys=capsys)
    assert 9 in lab.open and lab.closed == []


# ----------------------------------------------------------------------------- the default run is today's run
GOLDEN_TOOLS = [
    {"name": "opengrep", "status": "ok", "findings": 1},
    {"name": "gitleaks", "status": "ok", "findings": 1},
    {"name": "trufflehog", "status": "ok", "findings": 0},
    {"name": "trivy", "status": "ok", "findings": 0},
    {"name": "osv-scanner", "status": "ok", "findings": 0},
    {"name": "zizmor", "status": "skipped", "findings": 0, "reason": "nothing to look at"},
    {"name": "hadolint", "status": "ok", "findings": 0},
    {"name": "syft", "status": "ok", "findings": 0, "artifact": None},
    {"name": "eslint", "status": "ok", "findings": 0},
    {"name": "sonarqube", "status": "ok", "findings": 0},
    {"name": "zap", "status": "skipped", "findings": 0, "reason": "nothing to look at"},
]
GOLDEN_TEXT = """\
LabSecurity | proj @ main | run RUN
tools: opengrep ok (1), gitleaks ok (1), trufflehog ok (0), trivy ok (0), osv-scanner ok (0), zizmor skipped, hadolint ok (0), syft ok (0), eslint ok (0), sonarqube ok (0), zap skipped
new 8 | open 2 | closed 0 | blocking 2 (critical 1, high 1, medium 0, low 0, info 0)
scope: 1 files scanned; excluded: none
BLOCKED: 2 open Critical/High finding(s) not marked false positive or accepted
  Critical a.py:1 t [gitleaks] (id 1)
  High a.py:1 t [opengrep] (id 2)
engagement: http://dd.test/engagement/7"""


def golden_lap(tmp_path, monkeypatch, capsys, categories=None, as_json=True):
    lab = h.FakeDojoLab([h.finding(1, "gitleaks", "Critical"), h.finding(2, "opengrep", "High")])
    findings = {"gitleaks": [{"id": 1, "severity": "Critical"}], "opengrep": [{"id": 2, "severity": "High"}]}
    return lap(tmp_path, monkeypatch, categories, lab=lab, findings=findings, skipped=("zap", "zizmor"), as_json=as_json, capsys=capsys)


def test_the_default_run_is_unchanged_except_for_the_additive_fields(tmp_path, monkeypatch, capsys):
    code, out, lab, ran = golden_lap(tmp_path, monkeypatch, capsys)
    data = json.loads(out)
    assert code == 2 and ran == [n for n in ORDER if n != "dotnet-analyzers"]
    assert data.pop("partial") is False
    assert data.pop("categories") == {"selected": list(ALL), "not_evaluated": []}
    data["tools"] = [{**t, "artifact": None} if t["name"] == "syft" else t for t in data["tools"]]
    assert data.pop("run_id")
    assert list(data) == ["schema", "project", "branch", "engagement_url", "tools", "counts", "blocking_findings", "errors", "scope"]
    assert data["tools"] == GOLDEN_TOOLS
    assert data["counts"] == {"new": 8, "open": 2, "closed": 0, "blocking": {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0}}
    assert data["errors"] == [] and "blocking_split" not in data


def test_the_default_text_summary_is_byte_for_byte_the_same(tmp_path, monkeypatch, capsys):
    code, out, lab, ran = golden_lap(tmp_path, monkeypatch, capsys, as_json=False)
    assert re.sub(r"run \d{8}T\d{6}Z", "run RUN", out.rstrip("\n")) == GOLDEN_TEXT


def test_naming_every_category_is_the_default_run(tmp_path, monkeypatch, capsys):
    code, out, lab, ran = golden_lap(tmp_path, monkeypatch, capsys, categories=[",".join(ALL)], as_json=False)
    assert re.sub(r"run \d{8}T\d{6}Z", "run RUN", out.rstrip("\n")) == GOLDEN_TEXT


def test_build_summary_without_categories_has_no_new_fields():
    data = summary_mod.build_summary(project="p", branch="b", run_id="1", engagement_url=None, tools=[], counts={}, blocking_findings=[], errors=[])
    assert "partial" not in data and "categories" not in data and "blocking_split" not in data


# ----------------------------------------------------------------------------- the gate is always the full lap
@pytest.mark.parametrize("option", [["--category", "secrets"], ["--category=secrets"], ["--list-categories"]])
def test_gate_has_no_category_option_and_exits_1(option, capsys):
    assert cli.main(["gate", "proj", *option]) == 1
    err = capsys.readouterr().err
    assert "gate always runs the full lap" in err


def test_gate_json_error_for_the_category_option(capsys):
    assert cli.main(["gate", "proj", "--json", "--category", "secrets"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["schema"] == "labsec.error/v1" and data["exit_code"] == 1


def partial_summary():
    from test_gate import summary

    data = summary()
    data["partial"] = True
    data["categories"] = {"selected": ["secrets"], "not_evaluated": ["sast"]}
    return data


def test_evaluate_refuses_a_partial_summary_even_when_everything_else_is_green():
    code, problems = gate.evaluate(partial_summary(), 0, csharp=False, zap_declared=False)
    assert code == 3 and problems == ["the lap was partial (categories not evaluated: sast): the gate needs the full lap"]


def test_evaluate_accepts_a_summary_flagged_not_partial():
    from test_gate import summary

    data = summary()
    data["partial"] = False
    assert gate.evaluate(data, 0, csharp=False, zap_declared=False) == (0, [])


def test_run_gate_blocks_when_the_lap_comes_back_partial(tmp_path, capsys):
    from test_gate import fake_scan, run

    code, out = run(tmp_path, capsys, fake_scan(partial_summary(), 0))
    data = json.loads(out.out)
    assert code == 3 and data["verdict"] == "BLOCKED" and "the lap was partial" in data["problems"][0]


def test_run_gate_calls_the_scan_without_categories(tmp_path, capsys):
    from test_gate import fake_scan, summary, run

    scan = fake_scan(summary(), 0)
    run(tmp_path, capsys, scan)
    assert len(scan.calls) == 1  # the fake accepts no `categories` keyword: the gate never passes one


# ----------------------------------------------------------------------------- .appsec.yml and docs
def test_appsec_yml_has_no_categories_key(tmp_path):
    (tmp_path / ".appsec.yml").write_text("categories: [secrets]\n")
    with pytest.raises(AppSecError, match="unknown key"):
        load_appsec(tmp_path)


def test_cli_docs_list_every_category_and_the_partial_exit_semantics():
    text = (ROOT / "docs" / "CLI.md").read_text()
    for category in ALL:
        assert f"| `{category}` |" in text
    assert "--category" in text and "--list-categories" in text and "partial" in text
    gate_doc = (ROOT / "docs" / "GATE.md").read_text()
    assert "full lap" in gate_doc and "--category" in gate_doc and "partial" in gate_doc
