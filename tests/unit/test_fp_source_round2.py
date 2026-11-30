"""D7 hardening, round 2: exact hosts + path denylist (N1), anchors near the quote (N2), sentence-level negation (N3),
header deadline / proxy / registry groups (N4).

Offline: fakes for HTTP and sockets. Nothing here touches the network.
"""

import re
import threading
import time
import tomllib
from pathlib import Path

import pytest
from fake_dojo import FakeDojo, finding
from fake_http import FakeHttp, clean_evidence
from test_evidence import FakeResponse, FakeSession
from test_fp_source_hardening import body, verdict
from test_fp_sources import DOCKER, PAGE_DOCKER, PAGE_PYTHON, PYTHON, Q_DOCKER, Q_PYTHON, lab, mark, page, sources_routes

from labsec import evidence, triage
from labsec.evidence import HttpError
from labsec.project import UsageError

ROOT = Path(__file__).resolve().parents[2]
TOML = ROOT / "config/fp-sources.toml"


@pytest.fixture(autouse=True)
def fixed_today(monkeypatch):
    monkeypatch.setattr(triage, "_today", lambda: "2026-11-29")
    monkeypatch.delenv("LABSEC_ACTOR", raising=False)
    monkeypatch.delenv("LABSEC_OFFLINE", raising=False)
    monkeypatch.delenv("LABSEC_EVIDENCE_PROXY", raising=False)
    monkeypatch.setattr(triage, "os_user", lambda: "tester")


@pytest.fixture(autouse=True)
def no_reader_left_behind():
    yield
    for thread in threading.enumerate():
        if thread is not threading.main_thread() and thread.daemon:
            thread.join(3)


# ----------------------------------------------------------------------------- N1: exact hosts, path denylist
USER_CONTENT_URLS = [
    "https://discuss.kubernetes.io/t/x/1",
    "https://community.first.org/t/x",
    "https://lists.postgresql.org/x",
    "https://learn.microsoft.com/en-us/answers/questions/1/x",
    "https://learn.microsoft.com/en-us/answers/x",
    "https://semgrep.dev/playground/s/x",
    "https://semgrep.dev/s/abc",
    "https://www.postgresql.org/message-id/abc@example.com",
    "https://www.postgresql.org/list/pgsql-hackers/",
    "https://a.docs.python.org/3/library/subprocess.html",
    "https://evil.docs.docker.com/engine/security/",
    "https://learn.microsoft.com/EN-US/Answers/x",
    "https://learn.microsoft.com/en-us/%61nswers/x",
    "https://learn.microsoft.com/en-us/community/x",
    "https://owasp.org/www-community/attacks/x",
    "https://owasp.org/blog/x",
    "https://kubernetes.io/blog/2024/01/01/x/",
    "https://kubernetes.io/forum/x",
    "https://www.reddit.com/r/python/x",
    "https://learn.microsoft.com/en-us/users/someone/",
    "https://learn.microsoft.com/en-us/discussions/x",
]


@pytest.mark.parametrize("url", USER_CONTENT_URLS)
def test_user_content_is_not_official_and_is_never_fetched(url):
    allowed = evidence.load_allowlist()
    parts = re.match(r"https://([^/]+)(/.*)?", url)
    assert allowed.org_of(parts.group(1), parts.group(2) or "") is None, url
    assert allowed.org_of_url(url) is None, url
    runner = clean_evidence({})
    found = runner.check_sources([(url, Q_PYTHON)], anchors=["CWE-89"])[0]
    assert found.status == "not_official" and runner.http.requests == [], url


@pytest.mark.parametrize("url", [PYTHON, "https://docs.python.org/3/library/os.html", DOCKER, "https://learn.microsoft.com/en-us/dotnet/csharp/",
                                 "https://www.postgresql.org/docs/current/sql-syntax.html", "https://kubernetes.io/docs/concepts/security/",
                                 "https://owasp.org/Top10/A03_2021-Injection/", "https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html",
                                 "https://semgrep.dev/docs/writing-rules/overview/", "https://cwe.mitre.org/data/definitions/78.html"])
def test_official_documentation_stays_official(url):
    assert evidence.load_allowlist().org_of_url(url) is not None


def test_a_host_matches_the_exact_name_only_unless_the_entry_sets_subdomains():
    exact = evidence.Allowlist.of({"PSF": ["docs.python.org"]})
    assert exact.org_of("docs.python.org") == "PSF" and exact.org_of("DOCS.Python.ORG.") == "PSF"
    assert exact.org_of("a.docs.python.org") is None
    wide = evidence.Allowlist.of({"PSF": ["docs.python.org"]}, subdomains=["docs.python.org"])
    assert wide.org_of("a.docs.python.org") == "PSF" and wide.org_of("evildocs.python.org") is None


def test_a_per_organisation_denylist_and_the_global_one_both_apply():
    allowed = evidence.Allowlist.of({"A": ["a.example"], "B": ["b.example"]}, deny={"A": ["/wiki/"]}, deny_paths=["/forum"])
    assert allowed.org_of("a.example", "/docs/x") == "A" and allowed.org_of("a.example", "/wiki/x") is None
    assert allowed.org_of("b.example", "/wiki/x") == "B"  # B has no wiki rule
    assert allowed.org_of("b.example", "/docs/forum/x") is None and allowed.org_of("b.example", "/forums/x") is None
    assert allowed.org_of("b.example", "/forumulas/x") is None  # a prefix rule is a prefix of the path segment
    assert allowed.org_of("b.example", "/docs/x;wiki") == "B"


def test_a_path_rule_ending_in_a_slash_matches_the_whole_segment_only():
    allowed = evidence.Allowlist.of({"B": ["b.example"]}, deny_paths=["/r/", "/u/"])
    assert allowed.org_of("b.example", "/r/x") is None and allowed.org_of("b.example", "/en/r/x") is None
    assert allowed.org_of("b.example", "/reference/x") == "B" and allowed.org_of("b.example", "/user-guide/x") == "B"


def test_the_denylist_ignores_case_percent_encoding_and_dot_segments():
    allowed = evidence.Allowlist.of({"B": ["b.example"]}, deny_paths=["/answers/"])
    for path in ("/ANSWERS/x", "/%41nswers/x", "/en/./answers/x", "/en/x/../answers/x", "//answers//x", "/answers"):
        assert allowed.org_of("b.example", path) is None, path


def test_a_redirect_to_a_denied_path_of_the_same_organisation_is_refused(monkeypatch):
    start, target = "https://learn.microsoft.com/en-us/dotnet/x", "https://learn.microsoft.com/en-us/answers/x"
    runner = clean_evidence({("GET", start): page(PAGE_PYTHON)})
    allowed = runner.allowlist = evidence.load_allowlist()
    decide = runner.check_sources([(start, Q_PYTHON)], anchors=["CWE-89"])[0]
    assert decide.status == "verified"
    hop_ok = runner.http.options[0]["hop_ok"]
    assert hop_ok(start) is True and hop_ok(target) is False and allowed.org_of_url(target) is None


def test_the_final_answer_on_a_denied_path_is_not_the_cited_source():
    final = "https://learn.microsoft.com/en-us/answers/x"
    start = "https://learn.microsoft.com/en-us/dotnet/x"
    runner = clean_evidence({("GET", start): evidence.Response(200, text=PAGE_PYTHON, url=final)})
    found = runner.check_sources([(start, Q_PYTHON)], anchors=["CWE-89"])[0]
    assert found.status == "redirected"


def test_the_allowlist_file_has_exact_hosts_and_documents_every_wide_entry_and_every_denied_path():
    text = TOML.read_text(encoding="utf-8")
    raw = tomllib.loads(text)
    hosts = [h for e in raw["source"] for h in e["hosts"]]
    for forbidden in ("discuss.kubernetes.io", "community.first.org", "answers.microsoft.com", "lists.postgresql.org"):
        assert forbidden not in hosts
    assert not any(h.split(".")[0] in {"discuss", "community", "forum", "forums", "lists", "list", "groups", "mail", "mailarchive"} for h in hosts)
    for expected in ("/answers/", "/questions/", "/playground", "/message-id/", "/list/", "/lists/", "/forum", "/forums/", "/community",
                     "/discussions", "/r/", "/u/", "/user/", "/users/"):
        assert expected in raw["deny_paths"], expected
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if re.match(r"\s*subdomains\s*=\s*true", line):
            assert lines[i - 1].lstrip().startswith("#"), "subdomains = true needs a comment line right above saying why"
    assert all(e.get("subdomains", False) in (True, False) for e in raw["source"])
    kube = next(e for e in raw["source"] if "kubernetes.io" in e["hosts"])
    assert "/blog/" in kube["deny_paths"]


def test_a_malformed_denylist_or_subdomains_value_fails_closed(tmp_path):
    for content in ('deny_paths = "x"\n[[source]]\norg="A"\nhosts=["a.example"]\n',
                    '[[source]]\norg="A"\nhosts=["a.example"]\nsubdomains="yes"\n',
                    '[[source]]\norg="A"\nhosts=["a.example"]\ndeny_paths=[1]\n'):
        bad = tmp_path / "fp-sources.toml"
        bad.write_text(content, encoding="utf-8")
        allowed = evidence.load_allowlist(bad)
        assert allowed.error and allowed.org_of("a.example") is None, content


# ----------------------------------------------------------------------------- N2: anchors near the quote
def pad(words):
    return " ".join(["filler"] * words)


def test_an_anchor_inside_the_quote_itself_counts():
    quote = "Using shell=False on CWE-89 prone input is the recommended way to run a program"
    found = verdict(body(f"nothing about it. {quote}."), quote=quote, anchors=["CWE-89"])
    assert found.status == "verified" and found.anchors == ("CWE-89",)


def test_an_anchor_within_500_characters_of_the_quote_counts_before_and_after():
    assert verdict(body(f"CWE-89 {pad(60)}. {Q_PYTHON}.")).status == "verified"  # ~420 characters before
    assert verdict(body(f"{Q_PYTHON}. {pad(60)} CWE-89")).status == "verified"  # ~420 characters after


def test_an_anchor_only_in_the_footer_more_than_2000_characters_from_the_quote_is_no_anchor():
    found = verdict(body(f"{Q_PYTHON}. {pad(400)} footer CWE-89"))
    assert found.status == "no_anchor" and "CWE-89" in found.detail


def test_an_anchor_just_beyond_500_characters_does_not_count():
    assert verdict(body(f"CWE-89 {pad(100)}. {Q_PYTHON}.")).status == "no_anchor"  # ~700 characters before
    assert verdict(body(f"{Q_PYTHON}. {pad(100)} CWE-89")).status == "no_anchor"


def test_one_occurrence_of_the_quote_near_an_anchor_is_enough():
    far, near = f"{Q_PYTHON}. {pad(400)}", f"{pad(5)} CWE-89 {Q_PYTHON}."
    assert verdict(body(f"{far} {near}")).status == "verified"


def test_a_finding_with_a_cwe_cannot_be_anchored_by_its_rule_id_alone():
    f = finding(1, "High", cwe=78, vuln_id_from_tool="opt.labsec.rules.python.subprocess-shell")
    anchors = evidence.finding_anchors(f)
    assert anchors == ["CWE-78", "opt.labsec.rules.python.subprocess-shell"]
    rule_only = verdict(body(f"opt.labsec.rules.python.subprocess-shell. {Q_PYTHON}."), anchors=anchors)
    assert rule_only.status == "no_anchor" and "CWE-78" in rule_only.detail
    both = verdict(body(f"CWE-78. {Q_PYTHON}."), anchors=anchors)
    assert both.status == "verified" and both.anchors == ("CWE-78",)


def test_a_finding_with_a_cve_needs_the_cve_or_ghsa_not_a_topic_or_rule_id():
    anchors = ["CVE-2021-44228", "S5443"]
    assert verdict(body(f"S5443. {Q_PYTHON}."), anchors=anchors).status == "no_anchor"
    assert verdict(body(f"CVE-2021-44228. {Q_PYTHON}."), anchors=anchors).status == "verified"


def test_a_finding_without_cwe_cve_or_ghsa_may_be_anchored_by_a_rule_id_or_a_topic():
    assert verdict(body(f"rule DS-0002 says: {Q_PYTHON}."), anchors=["DS-0002"]).status == "verified"
    assert verdict(body(f"the subprocess module. {Q_PYTHON}."), anchors=["subprocess"]).status == "verified"
    assert verdict(body(f"{Q_PYTHON}."), anchors=["DS-0002", "subprocess"]).status == "no_anchor"


def test_a_tool_internal_rule_id_of_four_characters_is_an_anchor():
    f = finding(1, "High", cwe=0, vuln_id_from_tool="S5443")
    assert evidence.finding_anchors(f) == ["S5443"]
    assert evidence.finding_anchors(finding(2, "High", cwe=0, vuln_id_from_tool="S54")) == []


def test_a_topic_is_accepted_for_a_finding_that_has_a_cwe_cve_or_ghsa_but_then_three_groups_are_needed():
    for f in (finding(1, "High", "Use of subprocess with shell=True", cwe=78),
              finding(1, "High", "Use of subprocess with shell=True CVE-2021-44228", cwe=0),
              finding(1, "High", "Use of subprocess with shell=True GHSA-jfh8-c2jp-5v3q", cwe=0)):
        assert evidence.validate_topics(["subprocess"], f) == ["subprocess"]
    d = FakeDojo([finding(1, "High", "Use of subprocess with shell=True", cwe=78)])
    pages = sources_routes({("GET", PYTHON): page(body(f"The subprocess module. {Q_PYTHON}")), ("GET", DOCKER): page(body(f"subprocess. {Q_DOCKER}"))})
    result = mark(d, runner=clean_evidence(pages), topics=["subprocess"])
    assert result["outcome"] == "rejected" and "at least 3" in " ".join(result["reasons"]) and d.writes() == []


def test_a_cwe_finding_is_rejected_when_the_pages_only_name_a_topic_like_word_and_no_topic_was_given():
    d = FakeDojo([finding(1, "High", "Use of subprocess with shell=True", cwe=78)])
    pages = sources_routes({("GET", PYTHON): page(body(f"The subprocess module. {Q_PYTHON}")), ("GET", DOCKER): page(body(f"subprocess. {Q_DOCKER}"))})
    result = mark(d, routes=pages)
    assert result["outcome"] == "rejected" and [s["status"] for s in result["sources"]] == ["no_anchor", "no_anchor"] and "--topic" in " ".join(result["reasons"])
    assert d.store[1]["false_p"] is False


@pytest.mark.parametrize("topic", ["ecur", "secur", "ubproc", "sql"])
def test_a_topic_that_is_not_a_whole_word_of_the_finding_or_too_short_is_refused(topic):
    f = finding(1, "High", "Use of subprocess with shell=True and security issue", cwe=0)
    with pytest.raises(UsageError) as error:
        evidence.validate_topics([topic], f)
    assert "--topic" in str(error.value)


@pytest.mark.parametrize("topic", ["security", "vulnerability", "vulnerable", "injection", "docker", "python", "container", "attack", "exploit", "insecure",
                                   "unsafe", "warning", "error", "finding", "issue", "code", "file", "risk", "root", "user", "shell", "command", "Security", "COMMAND"])
def test_a_generic_topic_is_refused_even_when_the_finding_contains_it(topic):
    f = finding(1, "High", "Security vulnerability: command injection in docker python container, insecure unsafe code, root user shell, exploit attack risk in file; warning error finding issue",
                cwe=0, description="vulnerable")
    with pytest.raises(UsageError) as error:
        evidence.validate_topics([topic], f)
    assert "--topic" in str(error.value)
    assert topic.casefold() in evidence.TOPIC_STOPLIST or len(topic) < evidence.MIN_TOPIC


def test_a_topic_must_be_one_word_of_at_least_six_characters_that_is_not_generic():
    f = finding(1, "High", "Use of subprocess with shell=True", cwe=0)
    assert evidence.MIN_TOPIC == 6
    assert evidence.validate_topics(["subprocess", "SUBPROCESS"], f) == ["subprocess"]
    for bad in ("shell=True", "use of", "subproc", "s ubprocess"):
        with pytest.raises(UsageError):
            evidence.validate_topics([bad], f)


def test_a_topic_inside_a_longer_word_of_the_finding_is_not_a_whole_word():
    f = finding(1, "High", "subprocesses everywhere", cwe=0)
    with pytest.raises(UsageError):
        evidence.validate_topics(["subprocess"], f)


def test_the_mark_fp_note_and_json_keep_a_topic_only_when_it_was_valid():
    d = FakeDojo([finding(1, "High", "Use of subprocess with shell=True", cwe=0)])
    pages = sources_routes({("GET", PYTHON): page(body(f"The subprocess module. {Q_PYTHON}")), ("GET", DOCKER): page(body(f"subprocess. {Q_DOCKER}"))})
    result = mark(d, routes=pages, topics=["subprocess"])
    assert result["outcome"] == "accepted" and result["anchors"] == ["subprocess"]
    with pytest.raises(UsageError):
        mark(FakeDojo([finding(1, "High", "Use of subprocess with shell=True", cwe=0)]), routes=pages, topics=["security"])


# ----------------------------------------------------------------------------- N3: negation anywhere in the sentence
@pytest.mark.parametrize("text", [
    f"It is not true that {Q_PYTHON}.",
    f"It isn't the case: {Q_PYTHON}.",
    f"It isn\u2019t the case: {Q_PYTHON}.",
    f"{Q_PYTHON} is not true.",
    f"{Q_PYTHON}, which is not true in practice.",
    f"{Q_PYTHON}, but this no longer holds.",
    f"No longer: {Q_PYTHON}.",
    f"Never believe that {Q_PYTHON}.",
    f"{Q_PYTHON}, they say, but that is never so.",
    f"You do not get that {Q_PYTHON}.",
    f"Contrary to claims, {Q_PYTHON} - it doesn't.",
    f"{Q_PYTHON} and you must not rely on it.",
    f"{Q_PYTHON}, you should not trust that.",
    f"{Q_PYTHON}, but you cannot assume it.",
    f"Claims that {Q_PYTHON} do not hold.",
    f"<b>It is</b> <i>not</i> true that <code>{Q_PYTHON}</code>.",
])
def test_a_negation_anywhere_in_the_sentence_of_the_quote_negates_it(text):
    found = verdict(body(f"CWE-89. {text} Next sentence."))
    assert found.status == "negated", text


def test_a_negation_in_the_sentence_is_recorded_and_the_claim_is_rejected():
    d = lab()
    result = mark(d, routes=sources_routes({("GET", PYTHON): page(body(f"CWE-89. {Q_PYTHON}, which is not true."))}))
    assert result["outcome"] == "rejected" and result["sources"][0]["status"] == "negated"


QUOTE_WITH_NOT = "do not use shell=True when the command comes from a user"
QUOTE_WITH_CANT = "you can't pass untrusted input to shell=True"


def test_a_quote_that_itself_contains_the_negation_word_still_matches():
    assert verdict(body(f"CWE-89. Rule: {QUOTE_WITH_NOT}. Then more."), quote=QUOTE_WITH_NOT).status == "verified"
    assert verdict(body(f"CWE-89. Always {QUOTE_WITH_NOT}, ever."), quote=QUOTE_WITH_NOT).status == "verified"
    assert verdict(body(f"CWE-89. Remember: {QUOTE_WITH_CANT}."), quote=QUOTE_WITH_CANT).status == "verified"


def test_a_different_negation_than_the_one_in_the_quote_still_negates():
    assert verdict(body(f"CWE-89. It is never true that {QUOTE_WITH_NOT}."), quote=QUOTE_WITH_NOT).status == "negated"
    assert verdict(body(f"CWE-89. It isn't true that {QUOTE_WITH_NOT}."), quote=QUOTE_WITH_NOT).status == "negated"


@pytest.mark.parametrize("text", [
    f"You do not need to worry. {Q_PYTHON}. Never mind.",
    f"Do not panic! {Q_PYTHON}? No longer a question.",
    f"Nothing is known about it. {Q_PYTHON}. Knots are tied.",
    f"{Q_PYTHON}, which is the notable choice.",
    f"Another sentence, not this one.\n{Q_PYTHON}.",
])
def test_a_negation_in_another_sentence_or_inside_another_word_does_not_matter(text):
    assert verdict(body(f"CWE-89. {text}")).status == "verified", text


# ----------------------------------------------------------------------------- N4a: headers under the deadline
class SlowHeaders(FakeSession):
    """`request` blocks `pause` seconds before the status line arrives (a server that drips its headers)."""

    def __init__(self, pause, response):
        super().__init__()
        self.pause, self.response, self.late = pause, response, []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        time.sleep(self.pause)
        return self.response


def test_a_server_that_drips_its_headers_cannot_outlast_the_source_deadline(monkeypatch):
    monkeypatch.setattr(evidence, "SOURCE_DEADLINE", 0.3)
    slow = FakeResponse(200, body(f"CWE-89. {Q_PYTHON}").encode(), {"Content-Type": "text/html"})
    session = SlowHeaders(1.0, slow)
    client = evidence.RequestsHttp(session=session, sleep=lambda s: None, retries=0)
    started = time.monotonic()
    with pytest.raises(HttpError) as error:
        client.request("GET", PYTHON, want_json=False, want_text=True)
    assert time.monotonic() - started < 0.9 and "too long" in str(error.value)
    time.sleep(1.2)  # the abandoned request answers late: its response must be closed, not leaked
    assert slow.closed is True


def test_the_headers_deadline_is_the_deadline_the_caller_passes():
    session = SlowHeaders(1.0, FakeResponse(200, b"x", {"Content-Type": "text/html"}))
    client = evidence.RequestsHttp(session=session, sleep=lambda s: None, retries=0)
    started = time.monotonic()
    with pytest.raises(HttpError):
        client.request("GET", PYTHON, want_json=False, want_text=True, deadline=time.monotonic() + 0.2)
    assert time.monotonic() - started < 0.8


def test_a_source_whose_headers_drip_is_unreachable_and_the_claim_is_rejected(monkeypatch):
    monkeypatch.setattr(evidence, "SOURCE_DEADLINE", 0.3)
    monkeypatch.setattr(evidence, "_assert_public", lambda host: None)
    session = SlowHeaders(1.0, FakeResponse(200, b"x", {"Content-Type": "text/html"}))
    runner = evidence.Evidence(http=evidence.RequestsHttp(session=session, sleep=lambda s: None, retries=0), cache=evidence.FeedCache(None), offline=False)
    started = time.monotonic()
    found = runner.check_sources([(PYTHON, Q_PYTHON)], anchors=["CWE-89"])[0]
    assert found.status == "unreachable" and "too long" in found.detail and time.monotonic() - started < 1.0


def test_a_request_without_a_deadline_still_calls_the_session_directly():
    session = FakeSession(FakeResponse(200, b'{"a": 1}'))
    client = evidence.RequestsHttp(session=session, sleep=lambda s: None)
    assert client.request("GET", "https://api.osv.dev/v1/vulns/CVE-2021-44228").payload == {"a": 1}
    assert threading.active_count() == 1


# ----------------------------------------------------------------------------- N4b: a proxy hides the peer
class ProxiedHttp(FakeHttp):
    proxied = True


def test_the_client_knows_when_it_goes_through_a_proxy(monkeypatch):
    assert evidence.RequestsHttp(session=FakeSession(), proxy="http://proxy.invalid:3128").proxied is True
    assert evidence.RequestsHttp(session=FakeSession()).proxied is False
    monkeypatch.setenv("LABSEC_EVIDENCE_PROXY", "http://proxy.invalid:3128")
    assert evidence.RequestsHttp(session=FakeSession()).proxied is True


def test_a_source_fetched_through_a_proxy_does_not_count_and_the_high_claim_is_rejected():
    runner = evidence.Evidence(http=ProxiedHttp(sources_routes()), cache=evidence.FeedCache(None), offline=False)
    d = lab()
    result = mark(d, runner=runner)
    assert result["outcome"] == "rejected" and d.store[1]["false_p"] is False and d.store[1]["active"] is True
    assert [s["status"] for s in result["sources"]] == ["proxied", "proxied"]
    assert "LABSEC_EVIDENCE_PROXY" in result["sources"][0]["detail"] and "peer" in result["sources"][0]["detail"]
    assert evidence.assess_sources([evidence.SourceResult(**{**s, "anchors": tuple(s["anchors"])}) for s in result["sources"]])[0] is False


def test_a_proxy_does_not_count_for_a_medium_finding_either_and_it_is_rejected():
    runner = evidence.Evidence(http=ProxiedHttp(sources_routes()), cache=evidence.FeedCache(None), offline=False)
    result = mark(lab("Medium"), runner=runner)
    assert result["outcome"] == "rejected" and "at least one official --source/--quote is required" in result["reasons"][0]
    assert mark(lab("Medium"), sources=None)["outcome"] == "rejected"


def test_without_a_proxy_the_same_sources_are_accepted():
    assert mark(lab())["outcome"] == "accepted"


# ----------------------------------------------------------------------------- N4c: mirrors of one registry are one group
def test_the_allowlist_file_groups_registry_mirrors_together():
    raw = tomllib.loads(TOML.read_text(encoding="utf-8"))
    group = {e["org"]: e.get("group", e["org"]) for e in raw["source"]}
    registry = {e["org"] for e in raw["source"] if any(h in e["hosts"] for h in ("nvd.nist.gov", "cve.org", "cwe.mitre.org"))}
    assert len(registry) == 3 and len({group[o] for o in registry}) == 1 and group[next(iter(registry))] == "CVE registry"
    osv = {e["org"] for e in raw["source"] if any(h in e["hosts"] for h in ("osv.dev", "openssf.org"))}
    assert len(osv) == 2 and len({group[o] for o in osv}) == 1
    assert group["Python Software Foundation"] != group["Docker, Inc."]


def test_the_allowlist_exposes_the_group_of_a_host():
    allowed = evidence.load_allowlist()
    assert allowed.group_of("nvd.nist.gov") == allowed.group_of("www.cve.org") == allowed.group_of("cwe.mitre.org") == "CVE registry"
    assert allowed.group_of("osv.dev") == allowed.group_of("openssf.org")
    assert allowed.group_of("docs.python.org") != allowed.group_of("docs.docker.com")
    assert evidence.Allowlist.of({"A": ["a.example"]}).group_of("a.example") == "A"
    assert allowed.group_of("example.com") is None


REGISTRY_A = "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
REGISTRY_B = "https://www.cve.org/CVERecord?id=CVE-2021-44228"
REGISTRY_C = "https://cwe.mitre.org/data/definitions/78.html"
OSV_A = "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q"
OSSF = "https://openssf.org/resources/guides/"


Q_THIRD = "Prepared statements keep data apart from the query text"


def test_two_sources_of_the_same_registry_group_count_as_one():
    routes = {("GET", REGISTRY_A): page(PAGE_PYTHON), ("GET", REGISTRY_B): page(PAGE_DOCKER), ("GET", REGISTRY_C): page(body(f"CWE-89. {Q_THIRD}."))}
    runner = clean_evidence(routes)
    results = runner.check_sources([(REGISTRY_A, Q_PYTHON), (REGISTRY_B, Q_DOCKER), (REGISTRY_C, Q_THIRD)], anchors=["CWE-89"])
    assert [r.status for r in results] == ["verified", "verified", "verified"]
    assert {r.group for r in results} == {"CVE registry"} and len({r.org for r in results}) == 3
    enough, detail = evidence.assess_sources(results)
    assert enough is False and "1 distinct" in detail and "CVE registry" in detail


def test_a_registry_and_an_independent_organisation_are_two():
    runner = clean_evidence({("GET", REGISTRY_A): page(PAGE_PYTHON), ("GET", DOCKER): page(PAGE_DOCKER)})
    results = runner.check_sources([(REGISTRY_A, Q_PYTHON), (DOCKER, Q_DOCKER)], anchors=["CWE-89"])
    assert [r.group for r in results] == ["CVE registry", "Docker, Inc."]
    assert evidence.assess_sources(results)[0] is True


def test_osv_and_openssf_are_one_group_and_mark_fp_proposes_them():
    routes = {("GET", OSV_A): page(PAGE_PYTHON), ("GET", OSSF): page(PAGE_DOCKER)}
    d = lab()
    result = mark(d, sources=[(OSV_A, Q_PYTHON), (OSSF, Q_DOCKER)], routes=routes)
    assert [s["status"] for s in result["sources"]] == ["verified", "verified"]
    assert result["outcome"] == "rejected" and d.store[1]["false_p"] is False and "1 distinct" in " ".join(result["reasons"])
    assert {s["group"] for s in result["sources"]} == {evidence.load_allowlist().group_of("osv.dev")}
    assert result["source_groups"] == [evidence.load_allowlist().group_of("osv.dev")]


def test_the_group_is_recorded_in_the_json_and_the_note():
    d = lab()
    result = mark(d)
    assert [s["group"] for s in result["sources"]] == ["Python Software Foundation", "Docker, Inc."]
    assert result["source_groups"] == ["Docker, Inc.", "Python Software Foundation"]


def test_a_source_result_without_a_group_counts_by_its_organisation():
    a = evidence.SourceResult("u1", "d1", "q1", "verified", org="A")
    b = evidence.SourceResult("u2", "d2", "q2", "verified", org="B")
    assert evidence.assess_sources([a, b])[0] is True
    assert evidence.assess_sources([a, evidence.SourceResult("u3", "d3", "q3", "verified", org="A2", group="A")])[0] is False


# ----------------------------------------------------------------------------- docs say what the file does
def test_the_triage_doc_states_the_exact_host_and_entry_count_of_the_allowlist_file():
    raw = tomllib.loads(TOML.read_text(encoding="utf-8"))
    hosts = sum(len(e["hosts"]) for e in raw["source"])
    text = " ".join((ROOT / "docs/TRIAGE.md").read_text(encoding="utf-8").split())
    assert f"{hosts} hosts in {len(raw['source'])} entries" in text
    for needle in ("exact name", "deny_paths", "500", "TOPIC_STOPLIST", "proxied", "CVE registry", "OSV and OpenSSF", "anywhere in the same sentence", "CSS class"):
        assert needle in text, needle


def test_semgrep_docs_moved_to_docs_semgrep_dev_and_count_as_semgrep_with_the_same_denied_paths():
    # semgrep.dev/docs/... now redirects to docs.semgrep.dev; the redirect is checked per hop, so the new host must be listed itself.
    allowed = evidence.load_allowlist()
    assert allowed.org_of("docs.semgrep.dev", "/docs/contributing/contributing-to-semgrep-rules-repository") == allowed.org_of("semgrep.dev", "/docs/") == "Semgrep, Inc."
    assert allowed.org_of("docs.semgrep.dev", "/s/abc") is None and allowed.org_of("docs.semgrep.dev", "/blog/x") is None
