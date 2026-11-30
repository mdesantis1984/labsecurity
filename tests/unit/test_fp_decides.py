"""D8: `mark-fp` always decides. accepted (closed) or rejected (exit 2, nothing written); no new claim ends proposed.

Offline: the HTTP client is the injected fake, DefectDojo is the in-memory fake.
"""

import copy
import json

import pytest
from fake_dojo import FakeDojo, finding, seed_proposal
from fake_http import FakeHttp, clean_evidence, epss_body, kev_feed, ok, osv_record
from test_fp_sources import (CVE, DOCKER, EPSS, GOOD, KEV, OSV_CVE, PAGE_DOCKER, PAGE_PYTHON, PYTHON, Q_DOCKER, Q_PYTHON, REASON, cve_lab,
                             good_feeds, lab, mark, page, sources_routes)

from labsec import cli, commands, evidence, report, triage
from labsec.evidence import HttpError, Response
from labsec.project import UsageError
from labsec.triage import TAG_CONFIRM, TAG_FP, TAG_FP_PROPOSED

OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html"
Q_OWASP = "Do not expose the Docker daemon socket to a container"


@pytest.fixture(autouse=True)
def fixed_today(monkeypatch):
    monkeypatch.setattr(triage, "_today", lambda: "2026-11-29")
    monkeypatch.delenv("LABSEC_ACTOR", raising=False)
    monkeypatch.delenv("LABSEC_OFFLINE", raising=False)
    monkeypatch.setattr(triage, "os_user", lambda: "tester")


def body(text):
    return f"<html><body><p>{text}</p></body></html>"


def said(result):
    return " | ".join(result["reasons"])


def assert_rejected_and_untouched(d, result, before, *needles):
    assert result["outcome"] == "rejected" and result["changed"] is False, result
    assert d.writes() == [] and d.store == before and d.notes_store == {}
    for needle in needles:
        assert needle in said(result), (needle, said(result))


# ----------------------------------------------------------------------------- 1. mark-fp never proposes
@pytest.mark.parametrize("severity", ["Critical", "High"])
def test_a_critical_or_high_without_sources_is_rejected_not_proposed(severity):
    d = lab(severity)
    before = copy.deepcopy(d.store)
    assert_rejected_and_untouched(d, mark(d, sources=None), before, "not enough groups", "at least 2")


def test_one_source_is_rejected_with_not_enough_groups():
    d = lab()
    before = copy.deepcopy(d.store)
    result = mark(d, sources=[(PYTHON, Q_PYTHON)])
    assert_rejected_and_untouched(d, result, before, "not enough groups", "1 distinct group")
    assert [s["status"] for s in result["sources"]] == ["verified"]


def test_two_sources_of_one_group_are_rejected_with_not_enough_groups():
    peps = "https://peps.python.org/pep-0324/"
    d = lab()
    before = copy.deepcopy(d.store)
    result = mark(d, sources=[(PYTHON, Q_PYTHON), (peps, Q_PYTHON + " ")], routes={("GET", PYTHON): page(PAGE_PYTHON), ("GET", peps): page(PAGE_PYTHON)})
    assert result["outcome"] == "rejected" and "not enough groups" in said(result) and d.writes() == [] and d.store == before


def test_a_source_without_an_anchor_is_rejected_and_the_reason_names_the_rule():
    d = lab()
    before = copy.deepcopy(d.store)
    result = mark(d, routes=sources_routes({("GET", PYTHON): page(body(Q_PYTHON))}))
    assert_rejected_and_untouched(d, result, before, "no_anchor", "CWE-89")


def test_a_missing_quote_is_rejected_and_the_reason_names_the_rule():
    d = lab()
    before = copy.deepcopy(d.store)
    result = mark(d, sources=[(PYTHON, Q_PYTHON), (DOCKER, "A sentence that is not on that page at all")])
    assert_rejected_and_untouched(d, result, before, "quote_missing", DOCKER)


def test_a_negated_quote_is_rejected_and_the_reason_names_the_rule():
    d = lab()
    before = copy.deepcopy(d.store)
    result = mark(d, routes=sources_routes({("GET", PYTHON): page(body(f"CWE-89. It is not true that {Q_PYTHON}."))}))
    assert_rejected_and_untouched(d, result, before, "negated")


def test_a_source_that_is_not_official_is_rejected_and_the_reason_names_the_rule():
    d = lab()
    before = copy.deepcopy(d.store)
    result = mark(d, sources=[(PYTHON, Q_PYTHON), ("https://example.org/x", "some quote that is long enough here")])
    assert_rejected_and_untouched(d, result, before, "not_official", "example.org")


def test_kev_is_rejected_and_names_kev():
    d = cve_lab("Critical")
    before = copy.deepcopy(d.store)
    result = mark(d, runner=clean_evidence(good_feeds({KEV: ok(kev_feed(CVE))})))
    assert_rejected_and_untouched(d, result, before, "kev", "Known Exploited")
    assert "evidence unavailable" not in said(result)


def test_a_high_epss_is_rejected_and_names_epss():
    d = cve_lab()
    before = copy.deepcopy(d.store)
    result = mark(d, runner=clean_evidence(good_feeds({EPSS: ok(epss_body(CVE_2021_44228=0.5))})))
    assert_rejected_and_untouched(d, result, before, "epss", "0.5000")


def test_an_osv_contradiction_is_rejected_and_names_osv():
    d = cve_lab()
    before = copy.deepcopy(d.store)
    result = mark(d, runner=clean_evidence(good_feeds({OSV_CVE: ok(osv_record(CVE, "org.apache.logging.log4j:log4j-core", ["2.14.1"]))})), label="component_not_present")
    assert_rejected_and_untouched(d, result, before, "osv", "2.14.1")


def test_a_verified_secret_is_rejected_and_names_trufflehog():
    d = FakeDojo([finding(1, "Critical", "Hard Coded AWS secret", file="deploy/app.env", line=7, test=1),
                  finding(2, "Critical", "Hard Coded AWS secret", file="deploy/app.env", line=7, test=3)],
                 tests={1: {"title": "opengrep", "engagement": 10}, 3: {"title": "trufflehog", "engagement": 10}})
    before = copy.deepcopy(d.store)
    result = mark(d, reason="deploy/app.env:7 - a placeholder that the example file ships with")
    assert_rejected_and_untouched(d, result, before, "trufflehog", "verified secret")


def test_a_medium_with_clean_checks_needs_one_verified_source():
    d = lab("Medium")
    rejected = mark(d, sources=None)
    assert rejected["outcome"] == "rejected" and d.store[1]["false_p"] is False and d.writes() == []
    assert "severity Medium: at least one official --source/--quote is required" in rejected["reasons"][0]
    assert mark(d, sources=[(PYTHON, Q_PYTHON)])["outcome"] == "accepted" and d.store[1]["false_p"] is True


def test_a_medium_contradicted_by_osv_is_rejected():
    d = cve_lab("Medium")
    before = copy.deepcopy(d.store)
    result = mark(d, runner=clean_evidence(good_feeds({OSV_CVE: ok(osv_record(CVE, "org.apache.logging.log4j:log4j-core", ["2.14.1"]))})), label="component_not_present", sources=None)
    assert_rejected_and_untouched(d, result, before, "osv")


def test_a_medium_that_a_check_cannot_settle_is_rejected_not_proposed():
    d = cve_lab("Medium")
    before = copy.deepcopy(d.store)
    result = mark(d, runner=clean_evidence(good_feeds({EPSS: ok(epss_body(CVE_2021_44228=0.9))})), sources=None)
    assert_rejected_and_untouched(d, result, before, "epss")


def test_no_outcome_of_mark_fp_is_ever_proposed():
    for severity in ("Critical", "High", "Medium", "Low", "Info", None):
        d = FakeDojo([finding(1, severity)])
        for sources in (None, GOOD[:1], GOOD):
            assert mark(d, sources=sources)["outcome"] in ("accepted", "rejected", "already_false_positive")
            d.store[1].update(false_p=False, active=True, tags=[])


def test_already_false_positive_is_kept():
    d = lab(false_p=True, active=False, tags=[TAG_FP])
    d.notes_store[1] = [{"id": 1, "entry": "LabSecurity 2026-11-01: marked FALSE POSITIVE by the agent. Justification: rule_misfire. Reason: Api/Repo.cs:10 - a constant value here."}]
    result = mark(d)
    assert result["outcome"] == "already_false_positive" and result["changed"] is False and d.writes() == []


# ----------------------------------------------------------------------------- 1b. transient failures are not evidence
def assert_transient(d, result, before):
    assert result["outcome"] == "rejected" and result["reasons"][0].startswith("evidence unavailable, retry later"), result
    assert d.writes() == [] and d.store == before and d.notes_store == {}


def test_offline_is_rejected_as_evidence_unavailable_and_sends_nothing(monkeypatch):
    monkeypatch.setenv("LABSEC_OFFLINE", "1")
    runner = evidence.Evidence(http=FakeHttp(sources_routes()), cache=evidence.FeedCache(None))
    d = lab()
    before = copy.deepcopy(d.store)
    result = mark(d, runner=runner)
    assert_transient(d, result, before)
    assert runner.http.requests == [] and "LABSEC_OFFLINE" in said(result)


def test_a_feed_that_is_down_is_rejected_as_evidence_unavailable():
    d = cve_lab()
    before = copy.deepcopy(d.store)
    assert_transient(d, mark(d, runner=clean_evidence(good_feeds({KEV: HttpError("down")}))), before)


@pytest.mark.parametrize("bad", [HttpError("docs.docker.com unreachable (Timeout)"), page("busy", 503)])
def test_an_unreachable_source_is_rejected_as_evidence_unavailable(bad):
    d = lab()
    before = copy.deepcopy(d.store)
    assert_transient(d, mark(d, routes=sources_routes({("GET", DOCKER): bad})), before)


def test_a_definitive_rejection_is_not_reported_as_transient():
    d = lab()
    result = mark(d, routes=sources_routes({("GET", DOCKER): page("gone", 404)}))
    assert result["outcome"] == "rejected" and not result["reasons"][0].startswith("evidence unavailable")


# ----------------------------------------------------------------------------- 1c. retry of an old proposal re-decides
def test_retrying_an_old_proposal_with_good_sources_accepts_and_closes_it():
    d = lab()
    seed_proposal(d, 1)
    result = mark(d)
    stored = d.store[1]
    assert result["outcome"] == "accepted" and stored["false_p"] is True and stored["active"] is False
    assert TAG_FP in stored["tags"] and TAG_FP_PROPOSED not in stored["tags"] and TAG_CONFIRM not in stored["tags"]


def test_retrying_an_old_proposal_without_enough_evidence_is_rejected_and_removes_nothing():
    d = lab()
    seed_proposal(d, 1)
    before, notes = copy.deepcopy(d.store), copy.deepcopy(d.notes_store)
    result = mark(d, sources=None)
    assert result["outcome"] == "rejected" and "not enough groups" in said(result)
    assert d.writes() == [] and d.store == before and d.notes_store == notes and TAG_FP_PROPOSED in d.store[1]["tags"]


def test_approve_fp_and_reject_fp_still_work_on_an_old_proposal(monkeypatch):
    d = lab()
    seed_proposal(d, 1)
    assert triage.reject_false_positive(d, 1, "the reviewer found the code reachable")["action"] == "reject-fp"
    seed_proposal(d, 1)
    result = triage.approve_false_positive(d, 1, "marco")
    assert result["changed"] is True and d.store[1]["false_p"] is True and TAG_FP_PROPOSED not in d.store[1]["tags"]


# ----------------------------------------------------------------------------- 2. the anchor paths
def cwe78(**kw):
    return FakeDojo([finding(1, "High", "Use of subprocess with shell=True", cwe=78, **kw)])


def topic_pages(extra=()):
    routes = {
        ("GET", PYTHON): page(body(f"The subprocess module. {Q_PYTHON}")),
        ("GET", DOCKER): page(body(f"Run subprocess in a container. {Q_DOCKER}")),
        ("GET", OWASP): page(body(f"Docker and subprocess. {Q_OWASP}")),
    }
    return {**routes, **dict(extra)}


THREE = [(PYTHON, Q_PYTHON), (DOCKER, Q_DOCKER), (OWASP, Q_OWASP)]


def test_a_topic_is_allowed_for_a_finding_with_a_cwe_when_no_source_names_it_and_three_groups_accept():
    d = cwe78()
    result = mark(d, sources=THREE, routes=topic_pages(), topics=["subprocess"])
    assert result["outcome"] == "accepted" and d.store[1]["false_p"] is True
    assert [s["anchors"] for s in result["sources"]] == [["subprocess"]] * 3
    assert "AUTO-ACCEPTED" in d.notes_store[1][0]["entry"]


def test_the_topic_path_with_only_two_groups_is_rejected_and_says_three_are_needed():
    d = cwe78()
    before = copy.deepcopy(d.store)
    result = mark(d, sources=GOOD, routes=topic_pages(), topics=["subprocess"])
    assert_rejected_and_untouched(d, result, before, "not enough groups", "topic", "at least 3", "CWE-78")


def test_a_cwe_finding_without_a_topic_and_pages_that_do_not_name_the_cwe_is_rejected_and_hints_the_topic():
    d = cwe78()
    before = copy.deepcopy(d.store)
    assert_rejected_and_untouched(d, mark(d, sources=GOOD, routes=topic_pages()), before, "no_anchor", "--topic")


def test_a_topic_is_still_validated_for_a_cwe_finding():
    for bad in ("security", "kubernetes", "abc"):
        d = cwe78()
        with pytest.raises(UsageError):
            mark(d, sources=THREE, routes=topic_pages(), topics=[bad])
        assert d.writes() == []


def test_a_topic_must_be_near_the_quote_on_every_page_of_the_topic_path():
    far = body("The subprocess module. " + "x " * 600 + Q_PYTHON)
    d = cwe78()
    before = copy.deepcopy(d.store)
    result = mark(d, sources=THREE, routes=topic_pages({("GET", PYTHON): page(far)}), topics=["subprocess"])
    assert_rejected_and_untouched(d, result, before, "no_anchor")


def test_the_strong_path_keeps_two_groups_even_when_a_topic_is_also_given():
    d = cwe78()
    pages = {("GET", PYTHON): page(body(f"CWE-78 and subprocess. {Q_PYTHON}")), ("GET", DOCKER): page(body(f"CWE-78. {Q_DOCKER}"))}
    result = mark(d, sources=GOOD, routes=pages, topics=["subprocess"])
    assert result["outcome"] == "accepted"


def test_a_finding_without_a_strong_id_keeps_two_groups_with_a_topic():
    d = FakeDojo([finding(1, "High", "Use of subprocess with shell=True", cwe=None)])
    result = mark(d, sources=GOOD, routes=topic_pages(), topics=["subprocess"])
    assert result["outcome"] == "accepted"


def test_the_topic_path_does_not_apply_to_cve_findings_whose_sources_name_the_cve():
    d = cve_lab()
    pages = good_feeds({("GET", PYTHON): page(body(f"{CVE} and log4j. {Q_PYTHON}")), ("GET", DOCKER): page(body(f"{CVE}. {Q_DOCKER}"))})
    assert mark(d, runner=clean_evidence(pages), label="vulnerable_code_not_present")["outcome"] == "accepted"


# ----------------------------------------------------------------------------- 3. the CLI
@pytest.fixture
def cli_lab(monkeypatch, tmp_path):
    monkeypatch.setenv("LABSEC_HOME", str(tmp_path / "home"))
    d = FakeDojo([finding(1, "High"), finding(2, "Medium")])
    monkeypatch.setattr(commands, "connect", lambda: d)
    holder = {"ev": clean_evidence(sources_routes())}
    monkeypatch.setattr(commands, "make_evidence", lambda: holder["ev"])
    d.holder = holder
    return d


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_cli_rejected_exits_2_prints_every_reason_on_stderr_and_writes_nothing(cli_lab, capsys):
    code, out, err = run(capsys, "mark-fp", "1", "--reason", REASON, "--justification", "rule_misfire")
    assert code == 2 and out == "" and cli_lab.writes() == []
    assert err.splitlines()[0].startswith("labsec: REJECTED false positive: #1 High Api/Repo.cs:10")
    assert "not enough groups" in err and "nothing was changed" in err and "fix the code" in err
    assert "approve-fp" not in err and "human" not in err.lower()


def test_cli_transient_rejection_says_retry_later(cli_lab, capsys, monkeypatch):
    monkeypatch.setenv("LABSEC_OFFLINE", "1")
    cli_lab.holder["ev"] = evidence.Evidence(http=FakeHttp(sources_routes()), cache=evidence.FeedCache(None))
    code, out, err = run(capsys, "mark-fp", "1", "--reason", REASON, "--justification", "rule_misfire",
                         "--source", PYTHON, "--quote", Q_PYTHON, "--source", DOCKER, "--quote", Q_DOCKER)
    assert code == 2 and "evidence unavailable, retry later" in err and cli_lab.writes() == []


def test_cli_json_of_a_rejection_has_the_reasons(cli_lab, capsys):
    code, out, err = run(capsys, "mark-fp", "1", "--reason", REASON, "--justification", "rule_misfire", "--json")
    data = json.loads(out)
    assert code == 2 and data["outcome"] == "rejected" and data["changed"] is False and any("not enough groups" in r for r in data["reasons"])


def test_cli_accepted_exits_0(cli_lab, capsys):
    code, out, err = run(capsys, "mark-fp", "1", "--reason", REASON, "--justification", "rule_misfire",
                         "--source", PYTHON, "--quote", Q_PYTHON, "--source", DOCKER, "--quote", Q_DOCKER)
    assert code == 0 and out.startswith("marked FALSE POSITIVE") and cli_lab.store[1]["false_p"] is True


def test_the_help_says_mark_fp_decides_and_approve_fp_is_a_manual_override(capsys):
    with pytest.raises(SystemExit):
        cli.main(["mark-fp", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "accepted or rejected" in text and "proposed" not in text.replace("proposed.", "")
    assert "at least 3" in text and "--topic TERM" in text
    assert "human" not in text.lower().replace("no human", "")
    top = commands.build_parser().format_help()
    assert "optional manual override" in top and "approve-fp" in top


# ----------------------------------------------------------------------------- 4. report wording for an old proposal
def test_the_report_explains_an_old_proposal_without_asking_for_a_human_decision():
    d = FakeDojo([finding(2, "High")])
    seed_proposal(d, 2)
    text = report.render_markdown(report.build_report(d, "demo"))
    assert "old FP proposal" in text and "labsec mark-fp 2" in text and "approve-fp" in text and "manual override" in text
