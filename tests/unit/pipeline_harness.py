"""A whole `run_scan` lap with fakes: no Docker, no DefectDojo, no SonarQube. Used by the category tests."""

from __future__ import annotations

import json
from pathlib import Path

from labsec import pipeline, tools
from labsec.config import Paths
from labsec.dojo import DojoError  # noqa: F401 - re-exported for the tests
from labsec.tools import ToolOutcome

SEVERITIES = ("critical", "high", "medium", "low", "info")


class FakeSonar:
    def __init__(self, up=True):
        self.up = up

    def status(self):
        return "UP" if self.up else "DOWN"

    def token_valid(self):
        return True


class FakeDojoLab:
    """DefectDojo as the pipeline sees it. Import closes old findings per test type like 3.5.300: a SARIF report's test
    type is "<driver name> Scan (SARIF)", taken from the report (dojo/tools/sarif/parser.py get_tests), not from the title."""

    def __init__(self, open_findings=()):
        self.open = {fid: dict(f) for fid, f in ((f["id"], f) for f in open_findings)}  # id -> {tool, severity, ...}
        self.imports: list[dict] = []
        self.closed: list[int] = []
        self._tests: dict[int, str] = {}

    def check(self):
        return None

    # Driver names of the SARIF tools, as their real reports carry them (tests/unit/test_new_tools.py ZIZMOR_SARIF, ROSLYN_SARIF).
    SARIF_DRIVER = {"zizmor": "zizmor", "dotnet-analyzers": "Microsoft (R) Visual C# Compiler"}

    @classmethod
    def test_type(cls, scan_type, title):
        return f"{cls.SARIF_DRIVER[title]} Scan (SARIF)" if scan_type == "SARIF" else scan_type

    def import_scan(self, *, scan_type, file_path, product, engagement, test_title, branch, commit, build_id):
        kind = self.test_type(scan_type, test_title)
        reported = json.loads(Path(file_path).read_text())["findings"]
        for fid in [i for i, f in self.open.items() if f["kind"] == kind and i not in {r["id"] for r in reported}]:
            self.closed.append(fid)
            del self.open[fid]
        for r in reported:
            self.open[r["id"]] = {**r, "kind": kind, "tool": test_title}
        test_id = len(self.imports) + 1
        self._tests[test_id] = test_title
        self.imports.append({"scan_type": scan_type, "test_title": test_title, "engagement": engagement, "product": product})
        return {"test_id": test_id, "engagement_id": 7, "product_id": 1}

    def product_id_of(self, engagement_id):
        return 1

    def engagement_url(self, engagement_id):
        return f"http://dd.test/engagement/{engagement_id}"

    def wait_stable(self, engagement_id, product_id):
        return True

    def summarize(self, engagement_id, product_id, run_started, test_tools):
        blocking = [f for f in self.open.values() if f["severity"] in ("Critical", "High")]
        by_sev = dict.fromkeys(SEVERITIES, 0)
        for f in blocking:
            by_sev[f["severity"].lower()] += 1
        per_test = {test_id: sum(1 for f in self.open.values() if f["tool"] == name) for test_id, name in test_tools.items()}
        return {
            "new": len(test_tools),
            "open": len(self.open),
            "closed": len(self.closed),
            "blocking": by_sev,
            "blocking_findings": [
                {"id": f["id"], "severity": f["severity"], "title": f.get("title", "t"), "file": "a.py", "line": 1, "cwe": None, "tool": f["tool"]}
                for f in blocking
            ],
            "per_test": per_test,
        }


def finding(fid, tool, severity="High"):
    kind = tools.spec(tool)
    return {"id": fid, "severity": severity, "title": f"{tool} finding", "tool": tool, "kind": FakeDojoLab.test_type(kind.scan_type, kind.test_title)}


def make_paths(tmp_path: Path) -> Paths:
    paths = Paths(tmp_path, tmp_path / "config", tmp_path / "data", tmp_path / "cache", tmp_path / "state")
    paths.config_dir.mkdir(parents=True, exist_ok=True)
    paths.cli_vars.write_text("DD_URL=http://dd.test\nSONAR_URL=http://sonar.test\nDD_API_TOKEN=dd-not-real\nSONAR_TOKEN=sonar-not-real\n")
    return paths


def make_project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    root.mkdir(exist_ok=True)
    (root / "a.py").write_text("x = 1\n")
    return root


def install(monkeypatch, lab: FakeDojoLab, *, sonar_up=True, reports_dir: Path, findings_by_tool=None, skipped=()):
    """Replace the lab and the runners. Returns the list that records which runners ran, in order."""
    ran: list[str] = []
    findings_by_tool = findings_by_tool or {}

    def runner_for(name):
        def run(ctx):
            ran.append(name)
            if name in skipped:
                return ToolOutcome(name, "skipped", reason="nothing to look at")
            row = tools.spec(name)
            report = reports_dir / f"{name}.json"
            report.write_text(json.dumps({"findings": findings_by_tool.get(name, [])}))
            if row.scan_type is None:  # Syft: an artifact, never imported
                return ToolOutcome(name, "ok", artifact=report)
            outcomes = [ToolOutcome(name, "ok", report=report, scan_type=row.scan_type, test_title=row.test_title)]
            if name == "sonarqube" and getattr(ctx, "langs", {}).get("csharp"):
                outcomes.append(ToolOutcome("dotnet-analyzers", "ok", report=report, scan_type="SARIF", test_title="dotnet-analyzers"))
            return outcomes if len(outcomes) > 1 else outcomes[0]

        return run

    class Compose:
        def __init__(self, paths, known=()):
            pass

    monkeypatch.setattr(pipeline, "DojoClient", lambda url, token: lab)
    monkeypatch.setattr(pipeline, "SonarClient", lambda url, token=None: FakeSonar(sonar_up))
    monkeypatch.setattr(pipeline, "Compose", Compose)
    monkeypatch.setattr(tools, "prepare_work_copy", lambda ctx: None)
    monkeypatch.setattr(tools, "runners", lambda: [(row.name, runner_for(row.name)) for row in tools.TOOLS if row.runner])
    return ran
