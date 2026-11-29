"""D7: a Critical/High false positive is accepted without a human only with >= 2 fetched sources on different domains.

Offline: the HTTP client is the injected fake, DefectDojo is the in-memory fake.
"""

import copy
import json

import pytest
from fake_dojo import FakeDojo, finding
from fake_http import FakeHttp, clean_evidence, epss_body, kev_feed, ok, osv_record
from test_evidence import FakeResponse, http_with

from labsec import cli, commands, evidence, triage
from labsec.evidence import HttpError, Response
from labsec.project import UsageError
from labsec.triage import TAG_CONFIRM, TAG_FP, TAG_FP_PROPOSED

REASON = "Api/Repo.cs:10 - the value is a compile-time constant, never user input"
CVE = "CVE-2021-44228"
COMPONENT = "org.apache.logging.log4j:log4j-core"
KEV = ("GET", evidence.KEV_URL)
EPSS = ("GET", f"{evidence.EPSS_URL}?cve={CVE}")
OSV_CVE = ("GET", f"{evidence.OSV_URL}{CVE}")

PYTHON = "https://docs.python.org/3/library/subprocess.html"
PYTHON_PEPS = "https://peps.python.org/pep-0324/"
DOCKER = "https://docs.docker.com/engine/security/"
Q_PYTHON = "Using shell=False is the recommended way to run a program"
Q_DOCKER = "Docker containers are secure by default when the daemon runs"
PAGE_PYTHON = "<html><body><h1>CWE-89 notes</h1><p>Warning: <code>Using</code> shell=False is the&nbsp;recommended\n way to run a program &amp; its args.</p></body></html>"
PAGE_DOCKER = "<html><head><title>x</title></head><body><h1>Security (CWE-89)</h1><p>DOCKER containers are SECURE by default when the daemon runs.</p></body></html>"


@pytest.fixture(autouse=True)
def fixed_today(monkeypatch):
    monkeypatch.setattr(triage, "_today", lambda: "2026-11-29")
    monkeypatch.delenv("LABSEC_ACTOR", raising=False)
    monkeypatch.delenv("LABSEC_OFFLINE", raising=False)
    monkeypatch.setattr(triage, "os_user", lambda: "tester")


def page(text, status=200):
    return Response(status, text=text, url=None)


def sources_routes(extra=None):
    return {("GET", PYTHON): page(PAGE_PYTHON), ("GET", DOCKER): page(PAGE_DOCKER), **(extra or {})}


GOOD = [(PYTHON, Q_PYTHON), (DOCKER, Q_DOCKER)]


def lab(severity="High", **kw):
    return FakeDojo([finding(1, severity, **kw)])


def mark(d, sources=GOOD, routes=None, runner=None, label="rule_misfire", **kw):
    runner = runner or clean_evidence(routes if routes is not None else sources_routes())
    return triage.mark_false_positive(d, 1, kw.pop("reason", REASON), justification=label, sources=sources, runner=runner, **kw)


def cve_lab(severity="High"):
    return FakeDojo([finding(1, severity, f"{CVE} log4j-core", file="pom.xml", line=0, vulnerability_ids=[{"vulnerability_id": CVE}],
                             component_name=COMPONENT, component_version="2.14.1")])


def good_feeds(extra=None):
    return {KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(epss_body(CVE_2021_44228=0.01)), OSV_CVE: ok(osv_record(CVE, COMPONENT, ["2.15.0"])),
            **sources_routes(), **(extra or {})}


# ----------------------------------------------------------------------------- accepted
@pytest.mark.parametrize("severity", ["High", "Critical"])
def test_two_verified_sources_on_different_domains_accept_a_critical_or_high_without_a_human(severity):
    d = lab(severity)
    result = mark(d)
    stored = d.store[1]
    assert result["outcome"] == "accepted" and result["changed"] is True
    assert stored["false_p"] is True and stored["active"] is False and TAG_FP in stored["tags"] and TAG_FP_PROPOSED not in stored["tags"]
    assert [(m, p) for m, p, _ in d.writes()] == [("POST", "/api/v2/findings/1/notes/"), ("PATCH", "/api/v2/findings/1/")]
    assert triage.list_findings(d, "demo", view="blocking")["total"] == 0


def test_the_note_records_every_source_quote_status_domain_actor_os_user_and_revert(monkeypatch):
    monkeypatch.setenv("LABSEC_ACTOR", "claude-session-7")
    d = lab()
    mark(d)
    note = d.notes_store[1][0]["entry"]
    for expected in (PYTHON, DOCKER, Q_PYTHON, Q_DOCKER, "python.org", "docker.com", "verified", "HTTP 200", "Actor: claude-session-7",
                     "OS user: tester", "AUTO-ACCEPTED", "Review by: 2027-02-27", "labsec unmark-fp 1", "Justification: rule_misfire", f"Reason: {REASON}"):
        assert expected in note, expected
    assert triage.reason_of(d, 1) == REASON  # the sources block never leaks into the parsed reason


def test_json_sources_field_is_additive_and_outcome_stays_in_the_old_vocabulary():
    d = lab()
    result = mark(d)
    assert result["outcome"] == "accepted"
    assert result["source_domains"] == ["docker.com", "python.org"]
    assert result["source_orgs"] == ["Docker, Inc.", "Python Software Foundation"]
    assert result["sources"] == [
        {"url": PYTHON, "domain": "python.org", "org": "Python Software Foundation", "quote": Q_PYTHON, "status": "verified", "http_status": 200,
         "detail": "the quote is on the page", "anchors": ["CWE-89"], "group": "Python Software Foundation"},
        {"url": DOCKER, "domain": "docker.com", "org": "Docker, Inc.", "quote": Q_DOCKER, "status": "verified", "http_status": 200,
         "detail": "the quote is on the page", "anchors": ["CWE-89"], "group": "Docker, Inc."},
    ]
    assert {c["name"] for c in result["checks"]} == {"kev", "epss", "osv", "trufflehog", "evidence_url"}


def test_only_the_source_urls_are_fetched_for_a_finding_without_a_cve():
    runner = clean_evidence(sources_routes())
    mark(lab(), runner=runner)
    assert runner.http.urls() == [PYTHON, DOCKER]
    assert all(m == "GET" and body is None for m, _, body in runner.http.requests)


def test_a_cve_finding_with_clean_feeds_and_good_sources_is_accepted_as_high():
    d = cve_lab()
    result = mark(d, runner=clean_evidence(good_feeds()), label="vulnerable_code_not_present")
    assert result["outcome"] == "accepted" and d.store[1]["false_p"] is True


def test_quotes_match_after_tag_entity_case_and_whitespace_normalization():
    runner = clean_evidence({("GET", PYTHON): page("<P>CWE-89 Warning:&#32;<B>USING</B>   shell=False&nbsp;is the <a href='x'>recommended</a>\n\tway to run a program</P>")})
    found = runner.check_sources([(PYTHON, Q_PYTHON)], anchors=["CWE-89"])
    assert found[0].status == "verified"


def test_a_quote_inside_a_script_comment_or_attribute_does_not_count():
    html = f"<script>var q='{Q_PYTHON}'</script><!-- {Q_PYTHON} --><div title='{Q_PYTHON}'>nothing here</div>"
    found = clean_evidence({("GET", PYTHON): page(html)}).check_sources([(PYTHON, Q_PYTHON)], anchors=["CWE-89"])
    assert found[0].status == "quote_missing"


# ----------------------------------------------------------------------------- proposed (fail closed)
def assert_proposed_and_still_blocking(d, result, *needles):
    assert result["outcome"] == "proposed", result
    stored = d.store[1]
    assert stored["false_p"] is False and stored["active"] is True
    assert TAG_CONFIRM in stored["tags"] and TAG_FP_PROPOSED in stored["tags"] and TAG_FP not in stored["tags"]
    note = d.notes_store[1][0]["entry"]
    assert "PROPOSED FALSE POSITIVE" in note and "labsec approve-fp 1" in note and "AUTO-ACCEPTED" not in note
    for needle in needles:
        assert needle in note + " ".join(result["reasons"]), needle
    assert triage.list_findings(d, "demo", view="blocking")["total"] == 1


def test_the_same_registrable_domain_twice_counts_once_and_is_proposed():
    routes = {("GET", PYTHON): page(PAGE_PYTHON), ("GET", PYTHON_PEPS): page(PAGE_PYTHON)}
    d = lab()
    result = mark(d, sources=[(PYTHON, Q_PYTHON), (PYTHON_PEPS, Q_PYTHON)], routes=routes)
    assert_proposed_and_still_blocking(d, result, "python.org", "distinct")
    assert result["source_domains"] == ["python.org"]


def test_the_same_url_twice_is_one_domain_and_proposed():
    d = lab()
    result = mark(d, sources=[(PYTHON, Q_PYTHON), (PYTHON, Q_PYTHON)])
    assert_proposed_and_still_blocking(d, result, "distinct")


def test_a_single_source_is_proposed():
    d = lab()
    assert_proposed_and_still_blocking(d, mark(d, sources=[(PYTHON, Q_PYTHON)]), "2")


def test_no_sources_keeps_the_old_behaviour_a_critical_or_high_is_proposed():
    d = lab()
    assert_proposed_and_still_blocking(d, mark(d, sources=None), "severity High")
    assert mark(d, sources=None)["sources"] == []


def test_one_quote_missing_is_proposed_and_the_note_says_which():
    d = lab()
    result = mark(d, sources=[(PYTHON, Q_PYTHON), (DOCKER, "A sentence that is not on that page at all")])
    assert_proposed_and_still_blocking(d, result, DOCKER, "quote_missing", "A sentence that is not on that page at all")
    assert [s["status"] for s in result["sources"]] == ["verified", "quote_missing"]


@pytest.mark.parametrize(
    "bad, status",
    [(page("gone", 404), "http_error"), (page("oops", 500), "http_error"), (HttpError("docs.docker.com unreachable (Timeout)"), "unreachable"),
     (evidence.HttpRefused("docs.docker.com resolves to a non-public address"), "refused"), (Response(200, text=None), "unreadable")],
)
def test_an_unreachable_or_non_2xx_source_is_proposed(bad, status):
    d = lab()
    result = mark(d, routes=sources_routes({("GET", DOCKER): bad}))
    assert_proposed_and_still_blocking(d, result, DOCKER, status)
    assert result["sources"][1]["status"] == status


def test_a_redirect_to_another_domain_is_not_the_cited_source():
    d = lab()
    moved = Response(200, text=PAGE_DOCKER, url="https://evil.example.net/copy")
    result = mark(d, routes=sources_routes({("GET", DOCKER): moved}))
    assert_proposed_and_still_blocking(d, result, "redirected")


def test_a_redirect_inside_the_same_organisation_is_fine():
    d = lab()
    moved = Response(200, text=PAGE_DOCKER, url="https://docs.docker.com/security/")
    assert mark(d, routes=sources_routes({("GET", DOCKER): moved}))["outcome"] == "accepted"


def test_every_supplied_source_must_verify_not_just_two_of_them():
    third = "https://owasp.org/www-community/attacks/x"
    d = lab()
    result = mark(d, sources=GOOD + [(third, "this sentence is not at the third source")], routes=sources_routes({("GET", third): page("empty")}))
    assert_proposed_and_still_blocking(d, result, third)


def test_offline_makes_every_source_unanswerable_and_sends_nothing(monkeypatch):
    monkeypatch.setenv("LABSEC_OFFLINE", "1")
    runner = evidence.Evidence(http=FakeHttp(sources_routes()), cache=evidence.FeedCache(None))
    d = lab()
    result = mark(d, runner=runner)
    assert_proposed_and_still_blocking(d, result, "offline")
    assert runner.http.requests == [] and {s["status"] for s in result["sources"]} == {"unavailable"}


def test_a_kev_hit_is_never_accepted_even_with_perfect_sources():
    d = cve_lab("Critical")
    routes = good_feeds({KEV: ok(kev_feed(CVE))})
    result = mark(d, runner=clean_evidence(routes))
    assert result["outcome"] == "proposed" and d.store[1]["false_p"] is False
    assert any(c["name"] == "kev" and c["status"] == "needs_human" for c in result["checks"])
    assert "AUTO-ACCEPTED" not in d.notes_store[1][0]["entry"]


def test_a_high_epss_is_never_accepted_even_with_perfect_sources():
    d = cve_lab()
    result = mark(d, runner=clean_evidence(good_feeds({EPSS: ok(epss_body(CVE_2021_44228=0.5))})))
    assert result["outcome"] == "proposed" and d.store[1]["false_p"] is False
    assert any(c["name"] == "epss" and c["status"] == "needs_human" for c in result["checks"])


def test_an_unanswered_check_is_never_accepted_even_with_perfect_sources():
    d = cve_lab()
    result = mark(d, runner=clean_evidence(good_feeds({KEV: HttpError("down")})))
    assert result["outcome"] == "proposed" and d.store[1]["false_p"] is False


def test_an_osv_contradiction_is_rejected_and_writes_nothing_even_with_perfect_sources():
    d = cve_lab()
    before = copy.deepcopy(d.store)
    result = mark(d, runner=clean_evidence(good_feeds({OSV_CVE: ok(osv_record(CVE, COMPONENT, ["2.14.1"]))})), label="component_not_present")
    assert result["outcome"] == "rejected" and result["changed"] is False
    assert d.writes() == [] and d.notes_store == {} and d.store == before


def test_a_verified_secret_at_the_same_line_is_rejected_even_with_perfect_sources():
    d = FakeDojo([finding(1, "High", file="deploy/app.env", line=7, test=1), finding(2, "Critical", "Hard Coded AWS secret", file="deploy/app.env", line=7, test=3)],
                 tests={1: {"title": "opengrep", "engagement": 10}, 3: {"title": "trufflehog", "engagement": 10}})
    result = mark(d)
    assert result["outcome"] == "rejected" and d.writes() == []


# ----------------------------------------------------------------------------- input validation: nothing changes
@pytest.mark.parametrize(
    "sources, message",
    [([("http://docs.python.org/x", Q_PYTHON), (DOCKER, Q_DOCKER)], "--source must be a plain https URL"),
     ([("ftp://docs.python.org/x", Q_PYTHON)], "--source must be a plain https URL"),
     ([("https://user:pw@docs.python.org/x", Q_PYTHON)], "--source must be a plain https URL"),
     ([("https://203.0.113.9/x", Q_PYTHON)], "host name"),
     ([(PYTHON, "too short")], "--quote"),
     ([(PYTHON, "x" * 401)], "--quote"),
     ([(PYTHON, "   ")], "--quote"),
     ([(PYTHON, Q_PYTHON)] * 6, "at most"),
     ([("https://docs.python.org/x" + "a" * 500, Q_PYTHON)], "--source must be a plain https URL")],
)
def test_an_invalid_source_is_refused_before_anything_is_fetched_or_written(sources, message):
    d = lab()
    before = copy.deepcopy(d.store)
    runner = clean_evidence(sources_routes())
    with pytest.raises(UsageError) as error:
        mark(d, sources=sources, runner=runner)
    assert message in str(error.value)
    assert d.writes() == [] and d.store == before and d.notes_store == {} and runner.http.requests == []


def test_sources_and_quotes_must_come_in_pairs():
    with pytest.raises(UsageError) as error:
        evidence.pair_sources([PYTHON, DOCKER], [Q_PYTHON])
    assert "pair" in str(error.value)
    with pytest.raises(UsageError):
        evidence.pair_sources([], [Q_PYTHON])
    assert evidence.pair_sources(None, None) == []
    assert evidence.pair_sources([PYTHON, DOCKER], [Q_PYTHON, Q_DOCKER]) == GOOD


def test_a_source_replaces_the_evidence_url_for_the_labels_that_need_a_document():
    d = lab()
    assert mark(d, label="inline_mitigations_already_exist")["outcome"] == "accepted"
    with pytest.raises(UsageError) as error:
        mark(lab(), sources=None, label="inline_mitigations_already_exist")
    assert "--evidence-url" in str(error.value) and "--source" in str(error.value)


# ----------------------------------------------------------------------------- Medium/Low/Info and the human path
def test_a_medium_with_no_sources_is_accepted_as_before_and_records_no_sources():
    d = lab("Medium")
    result = mark(d, sources=None)
    assert result["outcome"] == "accepted" and result["sources"] == [] and "AUTO-ACCEPTED" not in d.notes_store[1][0]["entry"]


def test_a_medium_keeps_todays_rule_and_a_failing_source_is_only_recorded():
    d = lab("Medium")
    result = mark(d, sources=[(PYTHON, "a sentence that is not on the python page")])
    assert result["outcome"] == "accepted" and result["sources"][0]["status"] == "quote_missing"
    assert "quote_missing" in d.notes_store[1][0]["entry"]


def test_a_proposed_high_is_upgraded_when_the_agent_comes_back_with_verified_sources():
    d = lab()
    assert mark(d, sources=None)["outcome"] == "proposed"
    result = mark(d)
    assert result["outcome"] == "accepted" and result["changed"] is True
    stored = d.store[1]
    assert stored["false_p"] is True and TAG_FP in stored["tags"] and TAG_FP_PROPOSED not in stored["tags"] and TAG_CONFIRM not in stored["tags"]


def test_a_proposed_high_retried_with_failing_sources_stays_proposed_and_records_the_attempt():
    d = lab()
    mark(d, sources=None)
    result = mark(d, sources=[(PYTHON, Q_PYTHON)])
    assert result["outcome"] == "proposed" and d.store[1]["false_p"] is False and TAG_FP_PROPOSED in d.store[1]["tags"]
    assert PYTHON in d.notes_store[1][-1]["entry"]


def test_a_proposed_high_retried_without_sources_is_still_idempotent():
    d = lab()
    mark(d, sources=None)
    again = mark(d, sources=None)
    assert again["outcome"] == "proposed" and again["changed"] is False and len(d.notes_store[1]) == 1


def test_the_note_of_a_proposal_with_sources_still_feeds_approve_fp():
    d = lab()
    mark(d, sources=[(PYTHON, Q_PYTHON)])
    data = triage.proposal(d, 1)
    assert data["justification"] == "rule_misfire" and data["reason"] == REASON and data["review_by"] == "2027-02-27"
    approved = triage.approve_false_positive(d, 1, "marco")
    assert approved["changed"] is True and d.store[1]["false_p"] is True


# ----------------------------------------------------------------------------- fp-review audit list
def test_fp_review_lists_the_auto_accepted_critical_and_high_with_their_sources():
    d = FakeDojo([finding(1, "High"), finding(2, "Medium", file="a.cs", line=3), finding(3, "Critical", file="b.cs", line=4)])
    runner = clean_evidence(sources_routes())
    triage.mark_false_positive(d, 1, REASON, justification="rule_misfire", sources=GOOD, runner=runner)
    triage.mark_false_positive(d, 2, "a.cs:3 - generated by the framework, never edited by hand", justification="generated_code", runner=runner)
    triage.mark_false_positive(d, 3, "b.cs:4 - only used by the tests of the project", justification="test_only", runner=runner)  # proposed
    data = triage.fp_review(d)
    assert [i["id"] for i in data["auto_accepted"]] == [1]
    item = data["auto_accepted"][0]
    assert item["severity"] == "High" and item["sources"] == [PYTHON, DOCKER] and item["review_by"] == "2027-02-27" and item["justification"] == "rule_misfire"
    text = triage.render_fp_review_text(data)
    assert "1 auto-accepted Critical/High" in text and f"#1 High" in text and PYTHON in text and DOCKER in text and "labsec unmark-fp 1" in text


def test_a_proposed_then_auto_accepted_high_keeps_the_newest_note_when_defectdojo_lists_the_newest_first():
    # Seen live: DefectDojo returns the notes newest first, so the older PROPOSED note must not hide the AUTO-ACCEPTED one.
    d = lab()
    assert mark(d, sources=None)["outcome"] == "proposed"
    assert mark(d)["outcome"] == "accepted"
    assert [n["id"] for n in d.notes(1)] == [2, 1]
    record = triage.fp_record(d, 1)
    assert record["auto_accepted"] is True and record["sources"] == [PYTHON, DOCKER]
    assert record["justification"] == "rule_misfire" and record["review_by"] == "2027-02-27"
    data = triage.fp_review(d)
    assert [i["id"] for i in data["auto_accepted"]] == [1] and data["auto_accepted"][0]["sources"] == [PYTHON, DOCKER]


def test_fp_review_lists_nothing_auto_accepted_for_a_human_approval():
    d = lab()
    mark(d, sources=None)
    triage.approve_false_positive(d, 1, "marco")
    assert triage.fp_review(d)["auto_accepted"] == []


# ----------------------------------------------------------------------------- the registrable domain
@pytest.mark.parametrize(
    "host, expected",
    [("docs.python.org", "python.org"), ("PEPS.Python.ORG.", "python.org"), ("python.org", "python.org"), ("docs.docker.com", "docker.com"),
     ("a.b.c.example.com", "example.com"), ("www.bbc.co.uk", "bbc.co.uk"), ("bbc.co.uk", "bbc.co.uk"), ("x.y.com.au", "y.com.au"),
     ("someone.github.io", "github.io"), ("a.b.readthedocs.io", "readthedocs.io"), ("xn--bcher-kva.example", "xn--bcher-kva.example"),
     ("bücher.example", "xn--bcher-kva.example")],
)
def test_registrable_domain_is_conservative(host, expected):
    assert evidence.registrable_domain(host) == expected


@pytest.mark.parametrize("host", ["localhost", "203.0.113.9", "[2001:db8::1]", "", "com", "a..b.com", "-bad.example.com", "a b.example.com"])
def test_registrable_domain_refuses_what_is_not_a_public_host_name(host):
    assert evidence.registrable_domain(host) is None


@pytest.mark.parametrize(
    "host, expected",
    [("someone.github.io", True), ("x.pages.dev", True), ("blog.medium.com", True), ("raw.githubusercontent.com", True), ("docs.python.org", False),
     ("github.com", False), ("docs.docker.com", False)],
)
def test_hosting_platforms_where_anyone_can_publish_are_not_official_sources(host, expected):
    assert evidence.user_content_host(host) is expected


def test_a_user_content_hosting_platform_cannot_be_a_source():
    d = lab()
    blog = "https://someone.github.io/post"
    quote = "a blog post that says the same thing here"
    result = mark(d, sources=[(PYTHON, Q_PYTHON), (blog, quote)], routes={("GET", PYTHON): page(PAGE_PYTHON), ("GET", blog): page(quote)})
    assert result["outcome"] == "proposed" and "anyone can publish" in " ".join(result["reasons"])
    assert result["sources"][1]["status"] == "refused"


# ----------------------------------------------------------------------------- the HTTP client reads text with limits
def test_the_client_returns_the_text_of_a_page_decoded_and_the_final_url():
    client, session = http_with(FakeResponse(301, b"", {"Location": "https://docs.docker.com/b"}),
                                FakeResponse(200, "<p>caf\u00e9</p>".encode(), {"Content-Type": "text/html; charset=utf-8"}))
    response = client.request("GET", "https://docs.docker.com/a", want_json=False, want_text=True, public_only=False)
    assert response.status == 200 and response.text == "<p>caf\u00e9</p>" and response.url == "https://docs.docker.com/b"


def test_the_client_refuses_a_page_over_the_size_cap_and_binary_content():
    client, _ = http_with(FakeResponse(200, b"x" * (evidence.MAX_SOURCE_BYTES + 1), {"Content-Type": "text/html"}))
    with pytest.raises(HttpError):
        client.request("GET", "https://docs.docker.com/a", want_json=False, want_text=True)
    client, _ = http_with(FakeResponse(200, b"%PDF-1.7", {"Content-Type": "application/pdf"}))
    assert client.request("GET", "https://docs.docker.com/a", want_json=False, want_text=True).text is None


def test_the_client_does_not_read_the_body_of_an_error_page():
    client, _ = http_with(FakeResponse(404, b"not found", {"Content-Type": "text/html"}))
    response = client.request("GET", "https://docs.docker.com/a", want_json=False, want_text=True)
    assert response.status == 404 and response.text is None


# ----------------------------------------------------------------------------- the CLI
@pytest.fixture
def cli_lab(monkeypatch, tmp_path):
    monkeypatch.setenv("LABSEC_HOME", str(tmp_path / "labsec-home"))
    d = FakeDojo([finding(1, "High"), finding(2, "Critical", file="b.cs", line=4), finding(3, "Medium", file="c.cs", line=5)])
    monkeypatch.setattr(commands, "connect", lambda: d)
    holder = {"ev": clean_evidence(sources_routes())}
    monkeypatch.setattr(commands, "make_evidence", lambda: holder["ev"])
    d.holder = holder
    return d


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def mark_args(fid=1, *extra):
    return ["mark-fp", str(fid), "--justification", "rule_misfire", "--reason", REASON, *extra]


PAIRS = ["--source", PYTHON, "--quote", Q_PYTHON, "--source", DOCKER, "--quote", Q_DOCKER]


def test_cli_accepted_with_sources_prints_them_and_exits_0(cli_lab, capsys):
    code, out, err = run(capsys, *mark_args(1, *PAIRS))
    assert code == 0 and err == ""
    assert out.splitlines()[0] == "marked FALSE POSITIVE (auto-accepted from 2 verified sources): #1 High Api/Repo.cs:10 SQL built by concatenation"
    assert f"source: {PYTHON} (python.org) verified" in out and f"source: {DOCKER} (docker.com) verified" in out
    assert "revert: labsec unmark-fp 1" in out and cli_lab.store[1]["false_p"] is True


def test_cli_json_has_sources_and_domains_and_the_same_outcome_contract(cli_lab, capsys):
    code, out, _ = run(capsys, *mark_args(1, *PAIRS), "--json")
    data = json.loads(out)
    assert code == 0 and data["outcome"] == "accepted" and data["schema"] == "labsec.mark/v1" and data["changed"] is True
    assert [s["url"] for s in data["sources"]] == [PYTHON, DOCKER] and data["source_domains"] == ["docker.com", "python.org"]


def test_cli_proposed_names_the_failing_source_and_exits_0(cli_lab, capsys):
    cli_lab.holder["ev"] = clean_evidence(sources_routes({("GET", DOCKER): page("", 404)}))
    code, out, err = run(capsys, *mark_args(1, *PAIRS))
    assert code == 0 and out.startswith("PROPOSED false positive (needs a human)") and f"source: {DOCKER} (docker.com) http_error" in out
    assert cli_lab.store[1]["false_p"] is False


def test_cli_a_non_https_source_exits_1_and_changes_nothing(cli_lab, capsys):
    code, out, err = run(capsys, *mark_args(1, "--source", "http://docs.python.org/x", "--quote", Q_PYTHON))
    assert code == 1 and out == "" and "--source must be a plain https URL" in err and cli_lab.writes() == []


def test_cli_unpaired_sources_exit_1_and_change_nothing(cli_lab, capsys):
    code, out, err = run(capsys, *mark_args(1, "--source", PYTHON, "--source", DOCKER, "--quote", Q_PYTHON))
    assert code == 1 and "pair" in err and cli_lab.writes() == []
    code, out, err = run(capsys, *mark_args(1, "--quote", Q_PYTHON))
    assert code == 1 and cli_lab.writes() == []


def test_cli_evidence_url_still_works_next_to_sources(cli_lab, capsys):
    url = "https://example.org/design"
    cli_lab.holder["ev"] = clean_evidence(sources_routes({("HEAD", url): ok(status=200)}))
    code, out, _ = run(capsys, *mark_args(1, "--evidence-url", url, *PAIRS), "--json")
    data = json.loads(out)
    assert code == 0 and data["outcome"] == "accepted" and data["evidence_url"] == url
    assert any(c["name"] == "evidence_url" and c["status"] == "pass" for c in data["checks"])


def test_cli_a_rejected_claim_exits_2_and_writes_nothing_even_with_sources(cli_lab, capsys):
    cli_lab.store[4] = finding(4, "Critical", "Hard Coded secret", file="deploy/app.env", line=7, test=3)
    cli_lab.tests[3] = {"title": "trufflehog", "engagement": 10}
    cli_lab.store[5] = finding(5, "High", file="deploy/app.env", line=7, test=1)
    before = copy.deepcopy(cli_lab.store)
    code, out, err = run(capsys, "mark-fp", "5", "--justification", "test_only", "--reason", "deploy/app.env:7 - only an example value", *PAIRS)
    assert code == 2 and "trufflehog" in err and cli_lab.writes() == [] and cli_lab.store == before


def test_cli_fp_review_lists_the_auto_accepted_ones(cli_lab, capsys):
    run(capsys, *mark_args(1, *PAIRS))
    code, out, _ = run(capsys, "fp-review", "--json")
    data = json.loads(out)
    assert code == 0 and [i["id"] for i in data["auto_accepted"]] == [1] and data["schema"] == "labsec.fp-review/v1"
    code, out, _ = run(capsys, "fp-review")
    assert "auto-accepted" in out and PYTHON in out


def test_the_help_documents_the_source_and_quote_pairs(capsys):
    with pytest.raises(SystemExit):
        cli.main(["mark-fp", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "--source URL" in text and "--quote TEXT" in text and "--evidence-url URL" in text
    assert "at least 2" in text and "different" in text
    usage = text.split("usage:", 1)[1].split("Critical", 1)[0]
    assert "[--source URL]" in usage and "[--quote TEXT]" in usage
