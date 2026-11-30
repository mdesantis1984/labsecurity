"""D9: a coordinator decides, with two blind judgment agents, what the automatic evidence rules cannot settle.

`labsec mark-fp <id> --judgment <file.json>` validates the record, fetches its evidence together with the CLI sources and, when
the automatic decision only fails for lack of evidence (not enough groups, no anchor), lets the coordinator's accept stand. A check
(KEV, EPSS, OSV, verified secret) or a bad source is never overridden. Also: Medium/Low/Info need one verified source, neutral
wording, and the headers the fetcher sends.

Offline: the HTTP client is the injected fake, DefectDojo is the in-memory fake.
"""

import copy
import json
import re
from pathlib import Path

import pytest
from fake_dojo import FakeDojo, finding
from fake_http import FakeHttp, clean_evidence, epss_body, kev_feed, ok, osv_record
from test_evidence import http_with
from test_fp_sources import (CVE, DOCKER, EPSS, KEV, OSV_CVE, PYTHON, Q_DOCKER, Q_PYTHON, REASON, cve_lab, good_feeds, lab, mark, page, sources_routes)

from labsec import __version__, cli, commands, evidence, judgment, triage
from labsec.evidence import HttpError
from labsec.project import UsageError
from labsec.triage import TAG_FP

REPO = Path(__file__).resolve().parents[2]
RATIONALE_A = "The argv is a list of constants built in the module, and no shell is involved, so no input reaches a command line."
RATIONALE_B = "Every element of the list comes from the tool registry and the lab root; nothing the caller types is interpolated."
RATIONALE_C = "Both judges checked the call sites and the sources: the finding does not describe a reachable injection at all."
NO_ANCHOR_DOCKER = ("GET", DOCKER)


@pytest.fixture(autouse=True)
def fixed_today(monkeypatch):
    monkeypatch.setattr(triage, "_today", lambda: "2026-11-30")
    monkeypatch.delenv("LABSEC_ACTOR", raising=False)
    monkeypatch.delenv("LABSEC_OFFLINE", raising=False)
    monkeypatch.setattr(triage, "os_user", lambda: "tester")


def judge(name, verdict="false_positive", rationale=RATIONALE_A, checked=("Api/Repo.cs:5-20",)):
    return {"name": name, "verdict": verdict, "rationale": rationale, "checked": list(checked)}


def doc(**over):
    base = {
        "finding_id": 1,
        "judges": [judge("judge-a"), judge("judge-b", rationale=RATIONALE_B, checked=("Api/Repo.cs:10", "Api/Other.cs:3"))],
        "coordinator": {"decision": "accept", "rationale": RATIONALE_C},
        "evidence": [{"url": PYTHON, "quote": Q_PYTHON}, {"url": DOCKER, "quote": Q_DOCKER}],
        "code_evidence": ["Api/Repo.cs:10", "Api/Repo.cs:12-14"],
    }
    base.update(over)
    return base


def write(tmp_path, data, name="judgment.json"):
    path = tmp_path / name
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return path


def load(tmp_path, data):
    return judgment.load(write(tmp_path, data))


def said(result):
    return " | ".join(result["reasons"])


def body(text):
    return f"<html><body><p>{text}</p></body></html>"


def untouched(d, before):
    assert d.writes() == [] and d.store == before and d.notes_store == {}


# ----------------------------------------------------------------------------- 1a. the record: schema and limits
@pytest.mark.parametrize(
    "bad, needle",
    [
        (lambda: "{not json", "JSON"),
        (lambda: "[1, 2]", "object"),
        (lambda: doc(extra="x"), "unknown"),
        (lambda: {k: v for k, v in doc().items() if k != "coordinator"}, "coordinator"),
        (lambda: doc(finding_id="1"), "finding_id"),
        (lambda: doc(finding_id=True), "finding_id"),
        (lambda: doc(judges=[judge("a")]), "exactly 2"),
        (lambda: doc(judges=[judge("a"), judge("b"), judge("c")]), "exactly 2"),
        (lambda: doc(judges=[judge("Judge-A"), judge("judge-a")]), "distinct"),
        (lambda: doc(judges=[judge("a"), judge("b", verdict="maybe")]), "verdict"),
        (lambda: doc(judges=[judge("a"), judge("b", rationale="too short to be a rationale")]), "40"),
        (lambda: doc(judges=[judge("a"), judge("b", rationale="x" * 39)]), "40"),
        (lambda: doc(judges=[judge("a"), judge("", rationale=RATIONALE_B)]), "name"),
        (lambda: doc(judges=[judge("a"), judge("b", checked="Api/Repo.cs:5")]), "checked"),
        (lambda: doc(judges=[judge("a"), judge("b", checked=["no-line-number"])]), "path:line"),
        (lambda: doc(judges=[judge("a"), judge("b", checked=["Api/Repo.cs:0"])]), "path:line"),
        (lambda: doc(judges=[judge("a"), judge("b", checked=["Api/Repo.cs:9-3"])]), "path:line"),
        (lambda: doc(judges=[judge("a"), {"name": "b", "verdict": "false_positive", "rationale": RATIONALE_B}]), "checked"),
        (lambda: doc(coordinator={"decision": "maybe", "rationale": RATIONALE_C}), "decision"),
        (lambda: doc(coordinator={"decision": "accept", "rationale": "short"}), "40"),
        (lambda: doc(evidence=[]), "evidence"),
        (lambda: doc(evidence=[{"url": PYTHON}]), "quote"),
        (lambda: doc(evidence=[{"url": "http://docs.python.org/x", "quote": Q_PYTHON}]), "https"),
        (lambda: doc(code_evidence=[]), "code_evidence"),
        (lambda: doc(code_evidence=["Api/Repo.cs"]), "path:line"),
    ],
)
def test_a_malformed_record_is_a_usage_error(tmp_path, bad, needle):
    with pytest.raises(UsageError) as caught:
        load(tmp_path, bad())
    assert needle in str(caught.value), str(caught.value)


def test_a_record_over_64_kib_is_refused_before_it_is_parsed(tmp_path):
    padded = doc(code_evidence=["Api/Repo.cs:10"] + ["x" * 100] * 1000)
    with pytest.raises(UsageError) as caught:
        load(tmp_path, padded)
    assert "64 KiB" in str(caught.value)


def test_a_record_that_is_not_utf8_json_is_refused(tmp_path):
    path = tmp_path / "judgment.json"
    path.write_bytes(b'{"finding_id": 1, "x": "\xff\xfe"}')
    with pytest.raises(UsageError) as caught:
        judgment.load(path)
    assert "UTF-8" in str(caught.value)


def test_a_missing_or_non_file_record_is_a_usage_error(tmp_path):
    for target in (tmp_path / "absent.json", tmp_path):
        with pytest.raises(UsageError):
            judgment.load(target)


def test_a_duplicate_key_is_refused(tmp_path):
    with pytest.raises(UsageError) as caught:
        load(tmp_path, '{"finding_id": 1, "finding_id": 2}')
    assert "duplicate" in str(caught.value)


def test_a_valid_record_parses_and_reports_agreement(tmp_path):
    record = load(tmp_path, doc())
    assert record.finding_id == 1 and [j.name for j in record.judges] == ["judge-a", "judge-b"] and record.unanimous is True
    assert record.decision == "accept" and record.evidence == [(PYTHON, Q_PYTHON), (DOCKER, Q_DOCKER)]
    split = load(tmp_path, doc(judges=[judge("a"), judge("b", verdict="true_positive", rationale=RATIONALE_B)]))
    assert split.unanimous is False


def test_the_record_must_match_the_finding_and_name_its_file(tmp_path):
    d = lab()
    before = copy.deepcopy(d.store)
    with pytest.raises(UsageError) as caught:
        mark(d, judgment=load(tmp_path, doc(finding_id=2)))
    assert "finding_id" in str(caught.value) and "2" in str(caught.value)
    with pytest.raises(UsageError) as caught:
        mark(d, judgment=load(tmp_path, doc(judges=[judge("a", checked=["Api/Other.cs:5"]), judge("b", rationale=RATIONALE_B)])))
    assert "Api/Repo.cs" in str(caught.value) and "judge a" in str(caught.value)
    with pytest.raises(UsageError) as caught:
        mark(d, judgment=load(tmp_path, doc(code_evidence=["Api/Other.cs:5"])))
    assert "code_evidence" in str(caught.value) and "Api/Repo.cs" in str(caught.value)
    untouched(d, before)


def test_a_coordinator_accept_when_both_judges_ruled_true_positive_is_an_inconsistent_record(tmp_path):
    d = lab()
    both_tp = doc(judges=[judge("a", verdict="true_positive"), judge("b", verdict="true_positive", rationale=RATIONALE_B)])
    with pytest.raises(UsageError) as caught:
        mark(d, judgment=load(tmp_path, both_tp))
    assert "true_positive" in str(caught.value) and d.writes() == []


# ----------------------------------------------------------------------------- 1b. the decision flow
def test_a_coordinator_reject_is_a_rejection_that_writes_and_fetches_nothing(tmp_path):
    d = lab()
    before = copy.deepcopy(d.store)
    runner = clean_evidence(sources_routes())
    record = load(tmp_path, doc(coordinator={"decision": "reject", "rationale": RATIONALE_C}))
    result = mark(d, sources=None, runner=runner, judgment=record)
    assert result["outcome"] == "rejected" and result["changed"] is False and result["transient"] is False
    assert result["reasons"] == [f"coordinator rejected: {RATIONALE_C}"]
    assert result["judgment_accepted"] is False and runner.http.requests == []
    untouched(d, before)


def test_when_the_automatic_decision_accepts_the_judgment_is_recorded_too(tmp_path):
    d = lab()
    result = mark(d, sources=None, judgment=load(tmp_path, doc()))
    assert result["outcome"] == "accepted" and result["auto_accepted"] is True and result["judgment_accepted"] is False
    assert result["judgment_recorded"] is True and result["judges_agree"] is True
    note = d.notes_store[1][0]["entry"]
    assert note.startswith("LabSecurity 2026-11-30:") and "AUTO-ACCEPTED" in note and "JUDGMENT-ACCEPTED" not in note
    for expected in ("judge-a", "judge-b", RATIONALE_A, RATIONALE_B, RATIONALE_C, "unanimous", "Api/Repo.cs:5-20", "Api/Repo.cs:12-14"):
        assert expected in note, expected


def test_the_judgment_evidence_and_the_cli_sources_are_fetched_together(tmp_path):
    d = lab()
    runner = clean_evidence(sources_routes())
    record = load(tmp_path, doc(evidence=[{"url": DOCKER, "quote": Q_DOCKER}]))
    result = mark(d, sources=[(PYTHON, Q_PYTHON)], runner=runner, judgment=record)
    assert result["outcome"] == "accepted" and result["auto_accepted"] is True and len(result["sources"]) == 2
    assert [u for u in runner.http.urls() if u.startswith("https://docs.")] == [PYTHON, DOCKER]


ONE_VERIFIED = {("GET", DOCKER): page(body(Q_DOCKER))}  # a page without the finding's CWE: no_anchor


def test_a_judgment_overrides_an_insufficient_source_set_when_one_source_is_verified(tmp_path):
    d = lab()
    result = mark(d, sources=None, routes=sources_routes(ONE_VERIFIED), judgment=load(tmp_path, doc()))
    assert [s["status"] for s in result["sources"]] == ["verified", "no_anchor"]
    stored = d.store[1]
    assert result["outcome"] == "accepted" and result["changed"] is True and result["judgment_accepted"] is True and result["judges_agree"] is True
    assert result["auto_accepted"] is False and result["reasons"] == []
    assert stored["false_p"] is True and stored["active"] is False and TAG_FP in stored["tags"]
    assert [(m, p) for m, p, _ in d.writes()] == [("POST", "/api/v2/findings/1/notes/"), ("PATCH", "/api/v2/findings/1/")]
    assert triage.list_findings(d, "demo", view="blocking")["total"] == 0


def test_a_judgment_overrides_not_enough_groups(tmp_path):
    d = lab()
    record = load(tmp_path, doc(evidence=[{"url": PYTHON, "quote": Q_PYTHON}]))
    result = mark(d, sources=None, judgment=record)
    assert result["outcome"] == "accepted" and result["judgment_accepted"] is True and [s["status"] for s in result["sources"]] == ["verified"]


def test_a_judgment_accepted_note_records_everything_and_is_redacted(tmp_path, monkeypatch):
    monkeypatch.setenv("LABSEC_ACTOR", "coordinator-7")
    d = lab()
    secret = "AKIAIOSFODNN7EXAMPLE"
    noisy = doc(judges=[judge("judge-a", rationale=RATIONALE_A + f" key {secret} was seen."),
                                judge("judge-b", rationale=RATIONALE_B, checked=("Api/Repo.cs:10", "Api/Other.cs:3"))])
    mark(d, sources=None, routes=sources_routes(ONE_VERIFIED), judgment=load(tmp_path, noisy))
    note = d.notes_store[1][0]["entry"]
    assert note.startswith("JUDGMENT-ACCEPTED (unanimous)")
    for expected in ("judge-a", "judge-b", "false_positive", RATIONALE_B, "Api/Repo.cs:5-20", "Api/Other.cs:3", RATIONALE_C, "Api/Repo.cs:12-14",
                     PYTHON, DOCKER, "verified", "no_anchor", "Actor: coordinator-7", "OS user: tester", "Review by: 2027-02-28", "labsec unmark-fp 1",
                     "Justification: rule_misfire", f"Reason: {REASON}", "accept"):
        assert expected in note, expected
    assert secret not in note
    assert triage.reason_of(d, 1) == REASON  # the judgment block never leaks into the parsed reason


def test_split_judges_are_recorded_as_split(tmp_path):
    d = lab()
    split = doc(judges=[judge("a"), judge("b", verdict="true_positive", rationale=RATIONALE_B)])
    result = mark(d, sources=None, routes=sources_routes(ONE_VERIFIED), judgment=load(tmp_path, split))
    assert result["outcome"] == "accepted" and result["judges_agree"] is False and result["judgment_accepted"] is True
    note = d.notes_store[1][0]["entry"]
    assert note.startswith("JUDGMENT-ACCEPTED (split)") and "true_positive" in note and "split" in note


def test_no_verified_source_means_the_judgment_cannot_override(tmp_path):
    d = lab()
    before = copy.deepcopy(d.store)
    routes = sources_routes({("GET", PYTHON): page(body(Q_PYTHON)), ("GET", DOCKER): page(body(Q_DOCKER))})
    result = mark(d, sources=None, routes=routes, judgment=load(tmp_path, doc()))
    assert result["outcome"] == "rejected" and "no_anchor" in said(result) and result["judgment_accepted"] is False
    untouched(d, before)


def test_a_transient_source_is_a_transient_rejection_even_with_a_judgment(tmp_path):
    d = lab()
    before = copy.deepcopy(d.store)
    result = mark(d, sources=None, routes=sources_routes({("GET", DOCKER): HttpError("docs.docker.com unreachable (Timeout)")}), judgment=load(tmp_path, doc()))
    assert result["outcome"] == "rejected" and result["transient"] is True and result["reasons"][0].startswith("evidence unavailable, retry later")
    untouched(d, before)


@pytest.mark.parametrize(
    "status, routes, needle",
    [
        ("negated", {("GET", DOCKER): page(body(f"CWE-89. It is not true that {Q_DOCKER}."))}, "negated"),
        ("quote_missing", {("GET", DOCKER): page(body("CWE-89 and nothing else of interest on this page"))}, "quote_missing"),
        ("http_error", {("GET", DOCKER): page("gone", 404)}, "404"),
    ],
)
def test_a_bad_source_is_never_overridden_and_its_rule_is_named(tmp_path, status, routes, needle):
    d = lab()
    before = copy.deepcopy(d.store)
    result = mark(d, sources=None, routes=sources_routes(routes), judgment=load(tmp_path, doc()))
    assert result["outcome"] == "rejected" and result["judgment_accepted"] is False and needle in said(result) and result["transient"] is False
    untouched(d, before)


def test_a_source_that_is_not_official_is_never_overridden(tmp_path):
    d = lab()
    before = copy.deepcopy(d.store)
    record = load(tmp_path, doc(evidence=[{"url": PYTHON, "quote": Q_PYTHON}, {"url": "https://example.org/x", "quote": "some quote that is long enough here"}]))
    result = mark(d, sources=None, judgment=record)
    assert result["outcome"] == "rejected" and "not_official" in said(result) and "example.org" in said(result)
    untouched(d, before)


def test_a_quote_the_url_echoes_is_never_overridden(tmp_path):
    d = lab()
    before = copy.deepcopy(d.store)
    echo = f"https://docs.docker.com/search?q={Q_DOCKER.replace(' ', '+')}"
    result = mark(d, sources=None, judgment=load(tmp_path, doc(evidence=[{"url": PYTHON, "quote": Q_PYTHON}, {"url": echo, "quote": Q_DOCKER}])))
    assert result["outcome"] == "rejected" and "quote_in_url" in said(result)
    untouched(d, before)


# ----------------------------------------------------------------------------- 1c. the checks are never overridden
def clean_judgment(tmp_path, file="pom.xml"):
    where = [f"{file}:1-30"]
    return load(tmp_path, doc(judges=[judge("a", checked=where), judge("b", rationale=RATIONALE_B, checked=where)], code_evidence=[f"{file}:12"]))


def test_kev_is_never_overridden(tmp_path):
    d = cve_lab("Critical")
    before = copy.deepcopy(d.store)
    result = mark(d, sources=None, runner=clean_evidence(good_feeds({KEV: ok(kev_feed(CVE))})), judgment=clean_judgment(tmp_path))
    assert result["outcome"] == "rejected" and "kev" in said(result) and result["judgment_accepted"] is False
    untouched(d, before)


def test_a_high_epss_is_never_overridden(tmp_path):
    d = cve_lab()
    before = copy.deepcopy(d.store)
    result = mark(d, sources=None, runner=clean_evidence(good_feeds({EPSS: ok(epss_body(CVE_2021_44228=0.5))})), judgment=clean_judgment(tmp_path))
    assert result["outcome"] == "rejected" and "epss" in said(result)
    untouched(d, before)


def test_an_osv_contradiction_is_never_overridden(tmp_path):
    d = cve_lab()
    before = copy.deepcopy(d.store)
    runner = clean_evidence(good_feeds({OSV_CVE: ok(osv_record(CVE, "org.apache.logging.log4j:log4j-core", ["2.14.1"]))}))
    result = mark(d, sources=None, runner=runner, judgment=clean_judgment(tmp_path), label="component_not_present")
    assert result["outcome"] == "rejected" and "osv" in said(result)
    untouched(d, before)


def test_a_verified_secret_is_never_overridden(tmp_path):
    d = FakeDojo([finding(1, "Critical", "Hard Coded AWS secret", file="deploy/app.env", line=7, test=1),
                  finding(2, "Critical", "Hard Coded AWS secret", file="deploy/app.env", line=7, test=3)],
                 tests={1: {"title": "opengrep", "engagement": 10}, 3: {"title": "trufflehog", "engagement": 10}})
    before = copy.deepcopy(d.store)
    record = load(tmp_path, doc(judges=[judge("a", checked=["deploy/app.env:7"]), judge("b", rationale=RATIONALE_B, checked=["deploy/app.env:7"])],
                                code_evidence=["deploy/app.env:7"]))
    result = mark(d, sources=None, judgment=record, reason="deploy/app.env:7 - a placeholder that the example file ships with")
    assert result["outcome"] == "rejected" and "trufflehog" in said(result)
    untouched(d, before)


def test_offline_stays_evidence_unavailable_with_a_judgment(tmp_path, monkeypatch):
    monkeypatch.setenv("LABSEC_OFFLINE", "1")
    runner = evidence.Evidence(http=FakeHttp(sources_routes()), cache=evidence.FeedCache(None))
    d = lab()
    before = copy.deepcopy(d.store)
    result = mark(d, sources=None, runner=runner, judgment=load(tmp_path, doc()))
    assert result["outcome"] == "rejected" and result["transient"] is True and result["reasons"][0].startswith("evidence unavailable, retry later")
    assert runner.http.requests == []
    untouched(d, before)


# ----------------------------------------------------------------------------- 1d. the CLI
@pytest.fixture
def cli_lab(monkeypatch, tmp_path):
    monkeypatch.setenv("LABSEC_HOME", str(tmp_path / "home"))
    d = FakeDojo([finding(1, "High"), finding(2, "Medium")])
    monkeypatch.setattr(commands, "connect", lambda: d)
    holder = {"ev": clean_evidence(sources_routes(ONE_VERIFIED))}
    monkeypatch.setattr(commands, "make_evidence", lambda: holder["ev"])
    d.holder = holder
    return d


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


BASE = ("mark-fp", "1", "--reason", REASON, "--justification", "rule_misfire")


def test_cli_judgment_accepted_exits_0_and_json_says_so(cli_lab, capsys, tmp_path):
    path = write(tmp_path, doc())
    code, out, err = run(capsys, *BASE, "--judgment", str(path), "--json")
    data = json.loads(out)
    assert code == 0 and data["outcome"] == "accepted" and data["judgment_accepted"] is True and data["judges_agree"] is True
    assert cli_lab.store[1]["false_p"] is True


def test_cli_judgment_accepted_text_says_the_coordinator_decided(cli_lab, capsys, tmp_path):
    code, out, err = run(capsys, *BASE, "--judgment", str(write(tmp_path, doc())))
    assert code == 0 and "judgment-accepted" in out and "unanimous" in out and "judge-a" in out and "labsec unmark-fp 1" in out


def test_cli_coordinator_reject_exits_2_and_writes_nothing(cli_lab, capsys, tmp_path):
    record = doc(coordinator={"decision": "reject", "rationale": RATIONALE_C})
    code, out, err = run(capsys, *BASE, "--judgment", str(write(tmp_path, record)))
    assert code == 2 and out == "" and cli_lab.writes() == [] and "coordinator rejected" in err


@pytest.mark.parametrize("bad", ["{broken", json.dumps({"finding_id": 1})])
def test_cli_a_bad_record_exits_1_with_a_clear_message_and_writes_nothing(cli_lab, capsys, tmp_path, bad):
    code, out, err = run(capsys, *BASE, "--judgment", str(write(tmp_path, bad)))
    assert code == 1 and out == "" and err.startswith("labsec: ") and cli_lab.writes() == []


def test_cli_a_record_for_another_finding_exits_1(cli_lab, capsys, tmp_path):
    code, out, err = run(capsys, *BASE, "--judgment", str(write(tmp_path, doc(finding_id=2))))
    assert code == 1 and "finding_id" in err and cli_lab.writes() == []


def test_cli_a_missing_record_file_exits_1(cli_lab, capsys, tmp_path):
    code, out, err = run(capsys, *BASE, "--judgment", str(tmp_path / "absent.json"))
    assert code == 1 and "absent.json" in err and cli_lab.writes() == []


def test_cli_without_judgment_is_unchanged(cli_lab, capsys):
    code, out, err = run(capsys, *BASE, "--json")
    data = json.loads(out)
    assert code == 2 and data["outcome"] == "rejected" and data.get("judgment_accepted") is False and data.get("judges_agree") is None


def test_the_help_documents_judgment(capsys):
    with pytest.raises(SystemExit):
        cli.main(["mark-fp", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "--judgment FILE" in text and "two blind judges" in text and "coordinator" in text
    assert "--judgment" in commands.build_parser().format_help()


# ----------------------------------------------------------------------------- 1e. fp-review
def test_fp_review_lists_the_judgment_accepted_ones(tmp_path):
    d = FakeDojo([finding(1, "High"), finding(3, "High", file="Api/Other.cs", line=3)])
    mark(d, sources=None, routes=sources_routes(ONE_VERIFIED), judgment=load(tmp_path, doc()))
    split = doc(judges=[judge("a", checked=["Api/Other.cs:3"]), judge("b", verdict="true_positive", rationale=RATIONALE_B, checked=["Api/Other.cs:3"])],
                finding_id=3, code_evidence=["Api/Other.cs:3"])
    triage.mark_false_positive(d, 3, "Api/Other.cs:3 - the value is constant and never user input", justification="rule_misfire", sources=None,
                               runner=clean_evidence(sources_routes(ONE_VERIFIED)), judgment=load(tmp_path, split))
    data = triage.fp_review(d, "demo")
    rows = {row["id"]: row for row in data["judgment_accepted"]}
    assert set(rows) == {1, 3}
    assert rows[1]["judges"] == "unanimous" and rows[3]["judges"] == "split"
    assert rows[1]["severity"] == "High" and rows[1]["file"] == "Api/Repo.cs" and rows[1]["line"] == 10 and rows[1]["actor"] == "agent"
    assert rows[1]["title"] and set(rows[1]) >= {"id", "severity", "title", "file", "line", "judges", "actor"}
    text = triage.render_fp_review_text(data)
    assert "judgment-accepted" in text and "unanimous" in text and "split" in text and "unmark-fp 1" in text


def test_fp_review_does_not_list_automatic_or_judgment_recorded_acceptances(tmp_path):
    d = lab()
    mark(d, sources=None, judgment=load(tmp_path, doc()))  # accepted by the automatic rules; the record is only attached
    assert triage.fp_review(d, "demo")["judgment_accepted"] == []
    assert len(triage.fp_review(d, "demo")["auto_accepted"]) == 1


def test_fp_review_without_any_has_an_empty_list():
    assert triage.fp_review(lab(), "demo")["judgment_accepted"] == []


# ----------------------------------------------------------------------------- 2. Medium/Low/Info need one verified official source
@pytest.mark.parametrize("severity", ["Medium", "Low", "Info"])
def test_a_low_severity_without_a_source_is_rejected(severity):
    d = lab(severity)
    before = copy.deepcopy(d.store)
    result = mark(d, sources=None)
    assert result["outcome"] == "rejected" and result["changed"] is False and result["transient"] is False
    assert result["reasons"] == [f"severity {severity}: at least one official --source/--quote is required"]
    untouched(d, before)


@pytest.mark.parametrize("severity", ["Medium", "Low", "Info"])
def test_a_low_severity_with_one_verified_source_is_accepted(severity):
    d = lab(severity)
    result = mark(d, sources=[(PYTHON, Q_PYTHON)])
    assert result["outcome"] == "accepted" and d.store[1]["false_p"] is True and result["auto_accepted"] is False


def test_a_low_severity_whose_only_source_fails_is_rejected_with_the_rule():
    d = lab("Medium")
    before = copy.deepcopy(d.store)
    result = mark(d, sources=[(DOCKER, "A sentence that is not on that page at all")])
    assert result["outcome"] == "rejected" and "at least one official --source/--quote" in said(result) and "quote_missing" in said(result)
    untouched(d, before)


def test_a_low_severity_whose_only_source_did_not_answer_is_a_transient_rejection():
    d = lab("Low")
    before = copy.deepcopy(d.store)
    result = mark(d, sources=[(DOCKER, Q_DOCKER)], routes=sources_routes({("GET", DOCKER): HttpError("docs.docker.com unreachable (Timeout)")}))
    assert result["outcome"] == "rejected" and result["transient"] is True and result["reasons"][0].startswith("evidence unavailable, retry later")
    untouched(d, before)


def test_a_low_severity_still_needs_clean_checks_before_its_source_counts():
    d = cve_lab("Medium")
    before = copy.deepcopy(d.store)
    result = mark(d, sources=[(PYTHON, Q_PYTHON)], runner=clean_evidence(good_feeds({EPSS: ok(epss_body(CVE_2021_44228=0.9))})))
    assert result["outcome"] == "rejected" and "epss" in said(result)
    untouched(d, before)


def test_a_low_severity_with_a_judgment_counts_its_evidence():
    d = lab("Medium")
    record = judgment.parse(doc(evidence=[{"url": PYTHON, "quote": Q_PYTHON}]))
    result = mark(d, sources=None, judgment=record)
    assert result["outcome"] == "accepted" and result["judgment_accepted"] is False


# ----------------------------------------------------------------------------- 3. neutral wording
def test_a_high_epss_rejection_points_at_the_judgment_record_or_a_person():
    d = cve_lab()
    result = mark(d, runner=clean_evidence(good_feeds({EPSS: ok(epss_body(CVE_2021_44228=0.5))})))
    text = said(result)
    assert "the claim needs a judgment record (--judgment) or a person (approve-fp)" in text
    assert "human" not in text.lower() and "must decide" not in text


def test_a_proxied_source_points_at_the_judgment_record_or_a_person():
    class Proxied(FakeHttp):
        proxied = True

    runner = evidence.Evidence(http=Proxied(sources_routes()), cache=evidence.FeedCache(None), offline=False)
    result = mark(lab(), runner=runner)
    assert "proxied" in said(result) and "the claim needs a judgment record (--judgment) or a person (approve-fp)" in said(result)
    assert "human" not in said(result).lower()


def test_no_check_or_source_text_says_a_human_decides():
    source = (REPO / "labsec" / "evidence.py").read_text(encoding="utf-8")
    for phrase in ("a human decides", "human must decide", "a person must decide"):
        assert phrase not in source, phrase


# ----------------------------------------------------------------------------- 4. the fetcher sends ordinary honest headers (CISA answered 403 to the old ones)
def test_the_client_sends_ordinary_honest_headers():
    _, session = http_with(page("x"))
    headers = session.headers
    assert headers["User-Agent"] == f"LabSecurity/{__version__} (+https://github.com/mdesantis1984/labsecurity)"
    assert headers["Accept"] == "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"
    assert headers["Accept-Language"] == "en"
    assert not re.search(r"[\w.+-]+@[\w-]+\.", " ".join(map(str, headers.values())))


# ----------------------------------------------------------------------------- limits
def test_the_record_module_exposes_its_limits():
    assert judgment.MAX_BYTES == 64 * 1024 and judgment.MIN_RATIONALE == 40 and judgment.JUDGES == 2


# ----------------------------------------------------------------------------- 3. advisories of the D9 verification
def test_a_deeply_nested_record_is_a_usage_error_not_a_traceback(tmp_path):
    with pytest.raises(UsageError) as caught:
        load(tmp_path, "[" * 30000 + "]" * 30000)
    assert "JSON" in str(caught.value)


def test_cli_a_deeply_nested_record_exits_1(cli_lab, capsys, tmp_path):
    code, out, err = run(capsys, *BASE, "--judgment", str(write(tmp_path, "[" * 30000 + "]" * 30000)))
    assert code == 1 and out == "" and err.startswith("labsec: ") and "Traceback" not in err and cli_lab.writes() == []


FILE = {"id": 1, "file_path": "Api/Repo.cs"}


def named(path, tmp_path, finding=FILE):
    record = load(tmp_path, doc(judges=[judge("a", checked=[path]), judge("b", rationale=RATIONALE_B, checked=[path])], code_evidence=[path]))
    record.check_finding(finding)


@pytest.mark.parametrize("entry", ["Api/Repo.cs:10", "./Api/Repo.cs:10", "Api/Repo.cs:10-12", "Api/./Repo.cs:3"])
def test_the_exact_repository_relative_path_names_the_file(tmp_path, entry):
    named(entry, tmp_path)


@pytest.mark.parametrize("entry", ["Repo.cs:10", "../Api/Repo.cs:10", "/Api/Repo.cs:10", "Other/Api/Repo.cs:10", "Api/../Api/Repo.cs:10",
                                   "src/Api/Repo.cs:10", "Api/Repo.cs.bak:10", "pi/Repo.cs:10"])
def test_a_path_that_is_not_the_findings_exact_path_does_not_name_it(tmp_path, entry):
    with pytest.raises(UsageError) as caught:
        named(entry, tmp_path)
    assert "Api/Repo.cs" in str(caught.value)


def test_checked_and_code_evidence_may_list_other_files_as_long_as_the_finding_is_named(tmp_path):
    record = load(tmp_path, doc(judges=[judge("a", checked=["Repo.cs:1", "../x/Api/Repo.cs:2", "Api/Repo.cs:9"]), judge("b", rationale=RATIONALE_B, checked=["Api/Repo.cs:1", "Z.cs:4"])],
                                code_evidence=["Other.cs:1", "Api/Repo.cs:3-4"]))
    record.check_finding(FILE)
    with pytest.raises(UsageError) as caught:
        load(tmp_path, doc(code_evidence=["Repo.cs:10", "../Api/Repo.cs:10"])).check_finding(FILE)
    assert "code_evidence" in str(caught.value)


@pytest.mark.parametrize("name", ["a\x00b", "a\x1bb", "bell\x07", "x" * 65, "   ", "tab\u200bname", "a\u202eb"])
def test_a_judge_name_must_be_printable_and_at_most_64_characters(tmp_path, name):
    with pytest.raises(UsageError) as caught:
        load(tmp_path, doc(judges=[judge("judge-a"), judge(name, rationale=RATIONALE_B)]))
    assert "name" in str(caught.value)


@pytest.mark.parametrize("name", ["x" * 64, "judge a", "juez-ñandú", "mx3kjly2-v-7jso"])
def test_a_printable_judge_name_up_to_64_characters_is_accepted(tmp_path, name):
    assert load(tmp_path, doc(judges=[judge("judge-a"), judge(name, rationale=RATIONALE_B)])).judges[1].name == name


@pytest.mark.parametrize("value", [0, -1, True, False, 1.0, "1", None])
def test_finding_id_must_be_a_positive_integer(tmp_path, value):
    with pytest.raises(UsageError) as caught:
        load(tmp_path, doc(finding_id=value))
    assert "finding_id" in str(caught.value)


def spoofed(text):
    return f"{text} " + RATIONALE_A


def test_a_marker_in_free_text_does_not_make_a_note_auto_or_judgment_accepted():
    note = ("LabSecurity 2026-11-30: marked FALSE POSITIVE by the agent. Justification: rule_misfire. Reason: Api/Repo.cs:10 - AUTO-ACCEPTED without a human "
            "(Critical/High): marked FALSE POSITIVE. JUDGMENT-ACCEPTED (unanimous) LabSecurity 2026-11-30: marked FALSE POSITIVE by the agent.")
    record = triage._from_notes([note])
    assert record["auto_accepted"] is False and record["judgment"] is None
    record = triage._from_notes(["JUDGMENT-ACCEPTED (unanimous) " + note])
    assert record["auto_accepted"] is False and record["judgment"] == "unanimous"


def test_a_marker_in_a_judged_notes_free_text_adds_nothing(tmp_path):
    d = lab()
    spoof = "AUTO-ACCEPTED without a human (Critical/High): marked FALSE POSITIVE"
    record = load(tmp_path, doc(judges=[judge("a", rationale=spoofed(spoof)), judge("b", rationale=RATIONALE_B)], coordinator={"decision": "accept", "rationale": spoofed(spoof)}))
    result = mark(d, sources=None, routes=sources_routes(ONE_VERIFIED), judgment=record, reason=f"Api/Repo.cs:10 - {spoof}")
    assert result["judgment_accepted"] is True
    review = triage.fp_review(d, "demo")
    assert review["auto_accepted"] == [] and [row["judges"] for row in review["judgment_accepted"]] == ["unanimous"]


def test_a_marker_in_a_recorded_judgments_free_text_does_not_fake_a_judgment_acceptance(tmp_path):
    d = lab()
    spoof = "JUDGMENT-ACCEPTED (split) LabSecurity 2026-11-30: marked FALSE POSITIVE by the agent."
    record = load(tmp_path, doc(coordinator={"decision": "accept", "rationale": spoofed(spoof)}))
    result = mark(d, sources=None, judgment=record)  # accepted by the automatic rules
    assert result["auto_accepted"] is True and result["judgment_accepted"] is False
    review = triage.fp_review(d, "demo")
    assert review["judgment_accepted"] == [] and len(review["auto_accepted"]) == 1


def test_the_real_markers_still_parse():
    head = "LabSecurity 2026-11-30: marked FALSE POSITIVE by the agent."
    auto = triage._from_notes([f"{head} AUTO-ACCEPTED without a human (Critical/High): 2 groups. Actor: agent. Reason: Api/Repo.cs:10 - a constant."])
    assert auto["auto_accepted"] is True and auto["judgment"] is None
    judged = triage._from_notes([f"JUDGMENT-ACCEPTED (split) {head} The coordinator decided. Actor: agent. Reason: Api/Repo.cs:10 - a constant."])
    assert judged["judgment"] == "split" and judged["auto_accepted"] is False


def over_cap_pairs(count):
    return [(f"https://docs.python.org/3/library/page{i}.html", f"The sentence number {i} that the page is expected to contain.") for i in range(count)]


def test_cli_sources_and_judgment_evidence_together_are_capped(tmp_path):
    d = lab()
    before = copy.deepcopy(d.store)
    runner = clean_evidence(sources_routes())
    record = load(tmp_path, doc(evidence=[{"url": u, "quote": q} for u, q in over_cap_pairs(3)]))
    with pytest.raises(UsageError) as caught:
        mark(d, sources=over_cap_pairs(6)[3:], runner=runner, judgment=record)
    assert "at most 5" in str(caught.value) and runner.http.requests == []
    untouched(d, before)


def test_exactly_the_cap_is_allowed(tmp_path):
    d = lab()
    record = load(tmp_path, doc(evidence=[{"url": u, "quote": q} for u, q in over_cap_pairs(3)]))
    assert mark(d, sources=over_cap_pairs(5)[3:], judgment=record)["outcome"] == "rejected"


def test_cli_the_combined_source_cap_exits_1_before_any_fetch(cli_lab, capsys, tmp_path):
    record = doc(evidence=[{"url": u, "quote": q} for u, q in over_cap_pairs(3)])
    args = [part for u, q in over_cap_pairs(6)[3:] for part in ("--source", u, "--quote", q)]
    code, out, err = run(capsys, *BASE, "--judgment", str(write(tmp_path, record)), *args)
    assert code == 1 and out == "" and "at most 5" in err and cli_lab.writes() == [] and cli_lab.holder["ev"].http.requests == []
