"""D7 hardening: sources must be official and about the finding, the page parser is linear, the download is bounded.

Offline: fakes for HTTP, DNS and sockets. Nothing here touches the network.
"""

import json
import threading
import time
import tomllib
from pathlib import Path

import pytest
from fake_dojo import FakeDojo, finding
from fake_http import FakeHttp, clean_evidence, epss_body, kev_feed, ok, osv_record
from test_evidence import FakeResponse, FakeSession, http_with
from test_fp_sources import (CVE, COMPONENT, DOCKER, GOOD, PAGE_DOCKER, PAGE_PYTHON, PYTHON, PYTHON_PEPS, Q_DOCKER, Q_PYTHON, REASON,
                             assert_rejected_and_still_blocking, cve_lab, good_feeds, lab, mark, page, sources_routes)

from labsec import cli, commands, evidence, triage
from labsec.evidence import HttpError, Response
from labsec.project import UsageError

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def fixed_today(monkeypatch):
    monkeypatch.setattr(triage, "_today", lambda: "2026-11-29")
    monkeypatch.delenv("LABSEC_ACTOR", raising=False)
    monkeypatch.delenv("LABSEC_OFFLINE", raising=False)
    monkeypatch.setattr(triage, "os_user", lambda: "tester")


def body(text):
    return f"<html><body><p>{text}</p></body></html>"


def verdict(markup, quote=Q_PYTHON, url=PYTHON, anchors=("CWE-89",), allowlist=None, **kw):
    """Run one source through Evidence over a fake page and return its SourceResult."""
    runner = clean_evidence({("GET", url): page(markup)}, **kw)
    if allowlist is not None:
        runner.allowlist = allowlist
    return runner.check_sources([(url, quote)], anchors=list(anchors))[0]


# ----------------------------------------------------------------------------- B1: the page parser is linear
@pytest.mark.parametrize("name, text", [("lt", "<" * 100_000), ("script", "<script " * 12_500), ("comment", "<!--" * 25_000),
                                        ("anchor", "<a " * 33_000), ("cdata", "<![CDATA[" * 11_000), ("close", "</" * 50_000),
                                        ("deep", "<div>" * 20_000 + "</x>" * 20_000), ("attr", '<a b="' * 16_000)])
def test_hostile_markup_of_100k_characters_is_parsed_in_under_a_second(name, text):
    started = time.monotonic()
    try:
        evidence.page_texts(text)
    except evidence.PageTooComplex:
        pass  # refusing a page is fine; taking long to decide is not
    assert time.monotonic() - started < 1.0, name


def test_a_page_that_exhausts_the_parse_budget_is_unreadable_not_accepted(monkeypatch):
    monkeypatch.setattr(evidence, "PARSE_BUDGET", 0.0)
    with pytest.raises(evidence.PageTooComplex):
        evidence.page_texts("<p>x</p>" * 10_000)
    found = verdict(PAGE_PYTHON * 2000)
    assert found.status == "unreadable" and "budget" in found.detail


def test_text_after_an_unclosed_construct_is_dropped_never_guessed():
    assert verdict(f"<!-- never closed <p>{Q_PYTHON} CWE-89</p>").status == "quote_missing"


# ----------------------------------------------------------------------------- B2: the allowlist
def test_the_allowlist_file_is_a_curated_data_file_of_official_organisations():
    raw = tomllib.loads((ROOT / "config/fp-sources.toml").read_text(encoding="utf-8"))
    entries = raw["source"]
    assert 25 <= sum(len(e["hosts"]) for e in entries) <= 60
    assert all(e["org"].strip() and e["hosts"] for e in entries)
    hosts = [h for e in entries for h in e["hosts"]]
    assert len(hosts) == len(set(hosts))
    assert all(h == h.lower() and "." in h and "/" not in h and not h.startswith("xn--") and ".xn--" not in h for h in hosts)
    for platform in ("github.io", "gitlab.io", "pages.dev", "readthedocs.io", "medium.com", "blogspot.com", "github.com", "gist.github.com", "docker.com", "python.org"):
        assert platform not in hosts, f"{platform} is user hosted or too broad"
    for expected in ("docs.python.org", "peps.python.org", "docs.docker.com", "owasp.org", "cwe.mitre.org", "nvd.nist.gov", "learn.microsoft.com"):
        assert expected in hosts
    text = (ROOT / "config/fp-sources.toml").read_text(encoding="utf-8")
    assert text.count("[[source]]") == len(entries) and text.lstrip().startswith("#")


def test_the_default_allowlist_loads_from_the_repo_and_maps_hosts_to_organisations():
    allowed = evidence.load_allowlist()
    assert allowed.error == ""
    assert allowed.org_of("docs.python.org") == allowed.org_of("peps.python.org") != None  # noqa: E711
    assert allowed.org_of("docs.docker.com") not in (None, allowed.org_of("docs.python.org"))


@pytest.mark.parametrize("host", ["docs.python.org", "DOCS.Python.ORG", "docs.python.org."])
def test_a_host_matches_on_the_exact_name_only(host):
    assert evidence.Allowlist.of({"PSF": ["docs.python.org"]}).org_of(host) == "PSF"


@pytest.mark.parametrize("host", ["evildocs.python.org", "docs.python.org.evil.example", "python.org", "xdocs.python.org", "docs-python.org", "", None,
                                  "xn--docs-python.org", "docs.xn--pythn-mua.org", "docs.pythön.org", "docs.python.org:443", "a.docs.python.org"])
def test_a_host_that_only_looks_like_an_allowlisted_one_is_not_official(host):
    assert evidence.Allowlist.of({"PSF": ["docs.python.org"]}).org_of(host) is None


def test_punycode_hosts_are_never_official_even_under_an_allowlisted_name():
    allowed = evidence.Allowlist.of({"PSF": ["python.org"]}, subdomains=["python.org"])
    assert allowed.org_of("xn--pyton-9qa.python.org") is None and allowed.org_of("python.org") == "PSF"


def test_a_source_not_on_the_allowlist_is_not_official_and_does_not_count():
    blog = "https://random-blog.example.com/post"
    d = lab()
    result = mark(d, sources=[(PYTHON, Q_PYTHON), (blog, Q_DOCKER)], routes={("GET", PYTHON): page(PAGE_PYTHON), ("GET", blog): page(PAGE_DOCKER)})
    assert_rejected_and_still_blocking(d, result, blog, "not_official")
    assert [s["status"] for s in result["sources"]] == ["verified", "not_official"]


def test_a_not_official_source_is_never_fetched():
    runner = clean_evidence({})
    found = runner.check_sources([("https://random-blog.example.com/post", Q_PYTHON)], anchors=["CWE-89"])[0]
    assert found.status == "not_official" and runner.http.requests == []


def test_an_idn_source_host_is_refused_outright_and_never_fetched():
    runner = clean_evidence({})
    for url in ("https://xn--pythn-mua.org/x", "https://docs.xn--pythn-mua.org/x", "https://docs.pythön.org/x"):
        found = runner.check_sources([(url, Q_PYTHON)], anchors=["CWE-89"])[0]
        assert found.status == "not_official", url
    assert runner.http.requests == []


def test_two_hosts_of_the_same_organisation_count_once_even_as_separate_entries():
    allowed = evidence.Allowlist.of({"GitHub, Inc.": ["docs.github.com"]}, extra=[("GitHub, Inc.", "securitylab.github.com")])
    a, b = "https://docs.github.com/en/x", "https://securitylab.github.com/y"
    runner = clean_evidence({("GET", a): page(PAGE_PYTHON), ("GET", b): page(PAGE_PYTHON)})
    runner.allowlist = allowed
    results = runner.check_sources([(a, Q_PYTHON), (b, "Using shell=False is the recommended way to run a program & its args")], anchors=["CWE-89"])
    assert [r.org for r in results] == ["GitHub, Inc.", "GitHub, Inc."]
    enough, detail = evidence.assess_sources(results)
    assert enough is False and "1 distinct" in detail and "GitHub, Inc." in detail


def test_the_python_docs_and_peps_are_one_organisation_and_docker_is_another():
    runner = clean_evidence(sources_routes({("GET", PYTHON_PEPS): page(PAGE_PYTHON)}))
    found = runner.check_sources([(PYTHON, Q_PYTHON), (PYTHON_PEPS, Q_PYTHON + " yes"), (DOCKER, Q_DOCKER)], anchors=["CWE-89"])
    assert found[0].org == found[1].org != found[2].org


def test_an_unreadable_allowlist_file_fails_closed(tmp_path):
    bad = tmp_path / "fp-sources.toml"
    bad.write_text("this is = not [valid toml", encoding="utf-8")
    allowed = evidence.load_allowlist(bad)
    assert allowed.org_of("docs.python.org") is None and allowed.error
    assert evidence.load_allowlist(tmp_path / "missing.toml").org_of("docs.python.org") is None
    runner = clean_evidence(sources_routes())
    runner.allowlist = allowed
    found = runner.check_sources(GOOD, anchors=["CWE-89"])
    assert {f.status for f in found} == {"not_official"} and "could not be read" in found[0].detail


def test_sources_must_use_the_default_https_port():
    for url in ("https://docs.python.org:8443/x", "https://docs.python.org:80/x", "https://docs.python.org:0/x"):
        with pytest.raises(UsageError) as error:
            evidence.validate_sources([(url, Q_PYTHON)])
        assert "443" in str(error.value), url
    assert evidence.validate_sources([("https://docs.python.org:443/x", Q_PYTHON)])


# ----------------------------------------------------------------------------- B2: relevance (anchors of the finding)
def test_finding_anchors_are_its_cwe_cve_ghsa_rule_id_and_the_validated_topics():
    f = finding(1, "High", f"{CVE} log4j GHSA-jfh8-c2jp-5v3q", cwe=78, vuln_id_from_tool="python.lang.security.subprocess-shell-true",
                vulnerability_ids=[{"vulnerability_id": "CVE-2020-0001"}])
    anchors = evidence.finding_anchors(f, ["subprocess"])
    assert anchors[:1] == ["CWE-78"]
    for expected in ("CVE-2020-0001", CVE, "GHSA-jfh8-c2jp-5v3q", "python.lang.security.subprocess-shell-true", "subprocess"):
        assert expected in anchors
    assert evidence.finding_anchors(finding(2, "High", cwe=0), []) == []
    assert evidence.finding_anchors(finding(3, "High", cwe=None, vuln_id_from_tool="ab"), []) == []  # too short to anchor anything


def test_a_page_without_any_anchor_of_the_finding_does_not_count():
    off_topic = body(f"{Q_PYTHON} and nothing else of interest")
    found = verdict(off_topic)
    assert found.status == "no_anchor" and "CWE-89" in found.detail
    d = lab()
    result = mark(d, routes=sources_routes({("GET", PYTHON): page(off_topic)}))
    assert_rejected_and_still_blocking(d, result, PYTHON, "no_anchor")


@pytest.mark.parametrize("anchor, text", [("CWE-89", "see CWE-89 for details"), ("CWE-89", "SEE cwe-89."), ("CVE-2021-44228", "fixes (CVE-2021-44228)"),
                                         ("GHSA-jfh8-c2jp-5v3q", "advisory GHSA-jfh8-c2jp-5v3q"), ("subprocess", "the Subprocess module"),
                                         ("python.rule.id", "rule python.rule.id fired")])
def test_an_anchor_in_the_visible_text_makes_the_source_relevant_and_is_recorded(anchor, text):
    found = verdict(body(f"{text}. {Q_PYTHON}"), anchors=[anchor])
    assert found.status == "verified" and found.anchors == (anchor,)


@pytest.mark.parametrize("text", ["CWE-891 is another weakness", "XCWE-89", "subprocesses are great", "CWE 89"])
def test_an_anchor_inside_a_longer_word_or_number_does_not_count(text):
    assert verdict(body(f"{text}. {Q_PYTHON}"), anchors=["CWE-89", "subprocess"]).status == "no_anchor"


def test_an_anchor_that_only_hides_in_an_invisible_place_does_not_count():
    assert verdict(f"<p>{Q_PYTHON}</p><p hidden>CWE-89</p><!-- CWE-89 --><script>CWE-89</script>").status == "no_anchor"


def test_the_note_and_json_record_the_anchors_found_and_those_that_were_wanted():
    d = lab()
    result = mark(d)
    assert result["anchors"] == ["CWE-89"]
    assert [s["anchors"] for s in result["sources"]] == [["CWE-89"], ["CWE-89"]]
    note = d.notes_store[1][0]["entry"]
    assert "Anchors: CWE-89" in note and "anchor CWE-89" in note


def test_a_finding_without_any_anchor_cannot_be_settled_by_sources_and_the_note_says_how_to_fix_it():
    d = FakeDojo([finding(1, "High", cwe=None, vuln_id_from_tool=None)])
    result = mark(d)
    assert_rejected_and_still_blocking(d, result, "no_anchor", "--topic")
    assert result["anchors"] == []


def test_a_topic_makes_a_page_relevant_when_the_finding_itself_names_it():
    d = FakeDojo([finding(1, "High", "Use of subprocess with shell=True", cwe=None)])
    pages = sources_routes({("GET", PYTHON): page(body(f"The subprocess module. {Q_PYTHON}")), ("GET", DOCKER): page(body(f"subprocess too. {Q_DOCKER}"))})
    result = mark(d, routes=pages, topics=["Subprocess"])
    assert result["outcome"] == "accepted" and result["anchors"] == ["Subprocess"]
    assert [s["anchors"] for s in result["sources"]] == [["Subprocess"], ["Subprocess"]]


def test_a_topic_the_finding_does_not_mention_is_refused_and_nothing_changes():
    d = lab(cwe=None)
    runner = clean_evidence(sources_routes())
    with pytest.raises(UsageError) as error:
        mark(d, runner=runner, topics=["kubernetes"])
    assert "--topic" in str(error.value) and "title, description or rule id" in str(error.value) and "whole word" in str(error.value)
    assert d.writes() == [] and runner.http.requests == []


@pytest.mark.parametrize("topic", ["sql", "  ", "", "abc", "shell"])
def test_a_topic_needs_at_least_six_characters(topic):
    d = FakeDojo([finding(1, "High", "Use of shell and sql", cwe=None)])
    with pytest.raises(UsageError) as error:
        mark(d, topics=[topic])
    assert "--topic" in str(error.value) and "6" in str(error.value) and d.writes() == []


def test_a_topic_may_match_the_title_the_description_or_the_rule_id_in_any_case():
    f = finding(1, "High", "Title about Widgets", description="body mentions GADGETS", vuln_id_from_tool="rule.frobnicate-things", cwe=None)
    for topic in ("widgets", "gadgets", "FROBNICATE"):
        assert evidence.finding_anchors(f, evidence.validate_topics([topic], f)) == ["rule.frobnicate-things", topic]


def test_cli_topic_flag_is_passed_through_and_documented(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("LABSEC_HOME", str(tmp_path / "home"))
    d = FakeDojo([finding(1, "High", "Use of subprocess with shell=True", cwe=None)])
    monkeypatch.setattr(commands, "connect", lambda: d)
    pages = sources_routes({("GET", PYTHON): page(body(f"subprocess. {Q_PYTHON}")), ("GET", DOCKER): page(body(f"subprocess. {Q_DOCKER}"))})
    monkeypatch.setattr(commands, "make_evidence", lambda: clean_evidence(pages))
    code = cli.main(["mark-fp", "1", "--justification", "rule_misfire", "--reason", REASON, "--topic", "subprocess",
                     "--source", PYTHON, "--quote", Q_PYTHON, "--source", DOCKER, "--quote", Q_DOCKER, "--json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0 and data["outcome"] == "accepted" and data["anchors"] == ["subprocess"]
    with pytest.raises(SystemExit):
        cli.main(["mark-fp", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "--topic TERM" in text and "[--topic TERM]" in text and "OFFICIAL" in text and "config/fp-sources.toml" in text.replace(" ", "")


# ----------------------------------------------------------------------------- B2: a quote echoed by the URL, duplicate quotes
def test_a_quote_that_appears_in_the_source_url_does_not_count():
    echo = "https://docs.python.org/3/search.html?q=Using+shell%3DFalse+is+the+recommended+way+to+run+a+program"
    found = verdict(body(f"CWE-89 results for: {Q_PYTHON}"), url=echo)
    assert found.status == "quote_in_url" and "URL" in found.detail
    path = "https://docs.python.org/Using-shell-False-is-the-recommended-way-to-run-a-program/CWE-89"
    assert verdict(body(f"CWE-89 {Q_PYTHON}"), url=path).status == "quote_in_url"
    fragment = "https://docs.python.org/x#Using%20shell=False%20is%20the%20recommended%20way%20to%20run%20a%20program"
    assert verdict(body(f"CWE-89 {Q_PYTHON}"), url=fragment).status == "quote_in_url"


def test_a_url_that_merely_shares_a_word_with_the_quote_is_fine():
    assert verdict(body(f"CWE-89 {Q_PYTHON}"), url="https://docs.python.org/3/library/subprocess.html#shell").status == "verified"


def test_a_url_echo_is_never_fetched_and_the_claim_is_rejected():
    echo = "https://docs.python.org/3/search.html?q=" + Q_PYTHON.replace(" ", "+")
    d = lab()
    runner = clean_evidence(sources_routes({("GET", echo): page(body(f"CWE-89 {Q_PYTHON}"))}))
    result = mark(d, sources=[(echo, Q_PYTHON), (DOCKER, Q_DOCKER)], runner=runner)
    assert_rejected_and_still_blocking(d, result, "quote_in_url")
    assert echo not in runner.http.urls()


def test_the_same_quote_used_for_two_sources_counts_once():
    both = sources_routes({("GET", DOCKER): page(PAGE_PYTHON)})
    d = lab()
    result = mark(d, sources=[(PYTHON, Q_PYTHON), (DOCKER, Q_PYTHON)], routes=both)
    assert_rejected_and_still_blocking(d, result, "distinct")
    assert [s["status"] for s in result["sources"]] == ["verified", "duplicate_quote"]


def test_the_same_quote_differing_only_in_case_spacing_and_typography_is_the_same_quote():
    results = clean_evidence(sources_routes({("GET", DOCKER): page(PAGE_PYTHON)})).check_sources(
        [(PYTHON, Q_PYTHON), (DOCKER, "USING   shell=False is the\u00a0recommended way to run a program")], anchors=["CWE-89"])
    assert [r.status for r in results] == ["verified", "duplicate_quote"]


def test_a_duplicate_quote_does_not_block_when_two_other_sources_are_enough():
    third = "https://owasp.org/Top10/x"
    routes = sources_routes({("GET", third): page(body(f"CWE-89. {Q_PYTHON}"))})
    d = lab()
    result = mark(d, sources=[(PYTHON, Q_PYTHON), (third, Q_PYTHON), (DOCKER, Q_DOCKER)], routes=routes)
    assert result["outcome"] == "accepted"
    assert [s["status"] for s in result["sources"]] == ["verified", "duplicate_quote", "verified"]


# ----------------------------------------------------------------------------- A3: every redirect hop stays in the organisation
def abc_allowlist():
    return evidence.Allowlist.of({"Org A": ["a.example"], "Org B": ["b.example"]})


def test_a_redirect_out_of_the_organisation_and_back_is_refused_at_the_first_foreign_hop(monkeypatch):
    monkeypatch.setattr(evidence, "_assert_public", lambda host: None)
    client, session = http_with(FakeResponse(301, b"", {"Location": "https://b.example/x"}), FakeResponse(301, b"", {"Location": "https://a.example/y"}),
                                FakeResponse(200, body(f"CWE-89 {Q_PYTHON}").encode(), {"Content-Type": "text/html"}))
    runner = evidence.Evidence(http=client, cache=evidence.FeedCache(None), offline=False, allowlist=abc_allowlist())
    found = runner.check_sources([("https://a.example/p", Q_PYTHON)], anchors=["CWE-89"])[0]
    assert found.status == "redirected" and "b.example" in found.detail
    assert [c[1] for c in session.calls] == ["https://a.example/p"]  # nothing was sent to the foreign host


def test_redirects_inside_the_organisation_are_followed(monkeypatch):
    monkeypatch.setattr(evidence, "_assert_public", lambda host: None)
    allowed = evidence.Allowlist.of({"Org A": ["a.example", "www.a.example"]})
    client, session = http_with(FakeResponse(301, b"", {"Location": "https://www.a.example/x"}),
                                FakeResponse(200, body(f"CWE-89 {Q_PYTHON}").encode(), {"Content-Type": "text/html"}))
    runner = evidence.Evidence(http=client, cache=evidence.FeedCache(None), offline=False, allowlist=allowed)
    assert runner.check_sources([("https://a.example/p", Q_PYTHON)], anchors=["CWE-89"])[0].status == "verified"
    assert [c[1] for c in session.calls] == ["https://a.example/p", "https://www.a.example/x"]


@pytest.mark.parametrize("target", ["https://a.example:8443/x", "http://a.example/x"])
def test_a_redirect_to_another_port_or_to_http_is_refused(monkeypatch, target):
    monkeypatch.setattr(evidence, "_assert_public", lambda host: None)
    client, session = http_with(FakeResponse(302, b"", {"Location": target}), FakeResponse(200, b"x"))
    runner = evidence.Evidence(http=client, cache=evidence.FeedCache(None), offline=False, allowlist=abc_allowlist())
    assert runner.check_sources([("https://a.example/p", Q_PYTHON)], anchors=["CWE-89"])[0].status in ("redirected", "refused")
    assert len(session.calls) == 1


def test_the_final_answer_from_another_organisation_is_not_the_cited_source():
    runner = clean_evidence({("GET", PYTHON): Response(200, text=PAGE_PYTHON, url="https://docs.docker.com/x")})
    assert runner.check_sources([(PYTHON, Q_PYTHON)], anchors=["CWE-89"])[0].status == "redirected"


# ----------------------------------------------------------------------------- A5: hidden text and negation
HIDDEN = [
    ("hidden attribute", f"<p>CWE-89</p><div hidden>{Q_PYTHON}</div>"),
    ("hidden attribute with a value", f"<p>CWE-89</p><div hidden='until-found'>{Q_PYTHON}</div>"),
    ("aria-hidden", f"<p>CWE-89</p><span aria-hidden=\"true\">{Q_PYTHON}</span>"),
    ("aria-hidden uppercase", f"<p>CWE-89</p><span ARIA-HIDDEN='TRUE'>{Q_PYTHON}</span>"),
    ("display none", f"<p>CWE-89</p><div style=\"color:red; display: none\">{Q_PYTHON}</div>"),
    ("visibility hidden", f"<p>CWE-89</p><div style='VISIBILITY:hidden'>{Q_PYTHON}</div>"),
    ("font-size zero", f"<p>CWE-89</p><div style='font-size:0'>{Q_PYTHON}</div>"),
    ("font-size zero px", f"<p>CWE-89</p><div style='font-size: 0px;'>{Q_PYTHON}</div>"),
    ("nested in a hidden parent", f"<p>CWE-89</p><div hidden><section><p>{Q_PYTHON}</p></section></div>"),
    ("title", f"<html><head><title>{Q_PYTHON}</title></head><body><p>CWE-89</p></body></html>"),
    ("textarea", f"<p>CWE-89</p><textarea>{Q_PYTHON}</textarea>"),
    ("noscript", f"<p>CWE-89</p><noscript>{Q_PYTHON}</noscript>"),
    ("template", f"<p>CWE-89</p><template><p>{Q_PYTHON}</p></template>"),
    ("script", f"<p>CWE-89</p><script>var a = '{Q_PYTHON}';</script>"),
    ("style", f"<p>CWE-89</p><style>/* {Q_PYTHON} */</style>"),
    ("comment", f"<p>CWE-89</p><!-- {Q_PYTHON} -->"),
]


@pytest.mark.parametrize("name, markup", HIDDEN, ids=[n for n, _ in HIDDEN])
def test_text_a_reader_cannot_see_does_not_back_a_quote(name, markup):
    assert verdict(markup).status == "quote_missing", name


@pytest.mark.parametrize("markup", [f"<p>CWE-89</p><div style='display:block'>{Q_PYTHON}</div>", f"<p>CWE-89</p><div style='font-size:0.9em'>{Q_PYTHON}</div>",
                                    f"<p>CWE-89</p><div aria-hidden='false'>{Q_PYTHON}</div>", f"<p>CWE-89</p><div><div hidden>x</div>{Q_PYTHON}</div>",
                                    f"<p>CWE-89</p><div hidden>x</div><p>{Q_PYTHON}</p>", f"<p>CWE-89</p><p>{Q_PYTHON}<br>more</p>"])
def test_visible_text_next_to_hidden_text_still_counts(markup):
    assert verdict(markup).status == "verified"


def test_a_hidden_element_closed_by_an_unmatched_end_tag_does_not_leak_into_the_rest():
    assert verdict(f"<p>CWE-89</p><div hidden><b>x</b></i></div><p>{Q_PYTHON}</p>").status == "verified"


@pytest.mark.parametrize("lead", ["not", "never", "no longer", "isn't", "is not", "do not", "don't", "Do NOT", "You DON'T", "this is not", "it isn\u2019t"])
def test_a_quote_the_page_negates_does_not_count(lead):
    found = verdict(body(f"CWE-89. Warning: {lead} {Q_PYTHON}."))
    assert found.status == "negated", lead
    d = lab()
    result = mark(d, routes=sources_routes({("GET", PYTHON): page(body(f"CWE-89. {lead} {Q_PYTHON}"))}))
    assert_rejected_and_still_blocking(d, result, "negated")


def test_a_negation_in_an_earlier_or_later_sentence_does_not_matter():
    # A negation in the same sentence, before or after the quote, does negate it (see test_fp_source_round2.py).
    assert verdict(body(f"CWE-89. You do not need to worry. {Q_PYTHON}. Never mind.")).status == "verified"
    assert verdict(body(f"CWE-89. {Q_PYTHON}. Not the other way around.")).status == "verified"


def test_any_negated_occurrence_of_the_quote_blocks_it():
    assert verdict(body(f"CWE-89. {Q_PYTHON}. Later: do not {Q_PYTHON}.")).status == "negated"


def test_a_negation_across_a_tag_boundary_is_still_a_negation():
    assert verdict(f"<p>CWE-89 <b>do not</b> <code>{Q_PYTHON}</code></p>").status == "negated"


# ----------------------------------------------------------------------------- A4: a severity nobody knows needs sources
@pytest.mark.parametrize("severity", [None, "", "Unknown", "critical", "Severe", 5])
def test_a_missing_or_unknown_severity_is_treated_as_high(severity):
    checks = [evidence.Check("kev", "pass", "x")]
    assert evidence.needs_sources(severity) is True
    assert evidence.decide(severity, checks).outcome == "rejected"
    assert evidence.decide(severity, checks, []).outcome == "rejected"


@pytest.mark.parametrize("severity", ["Medium", "Low", "Info"])
def test_the_low_severities_need_one_verified_source_but_not_a_group_count(severity):
    assert evidence.needs_sources(severity) is False
    assert evidence.decide(severity, [evidence.Check("kev", "pass", "x")]).outcome == "rejected"
    official = evidence.SourceResult("https://docs.python.org/3/x", "docs.python.org", "q", "verified", 200, org="python")
    assert evidence.decide(severity, [evidence.Check("kev", "pass", "x")], [official]).outcome == "accepted"


@pytest.mark.parametrize("severity", [None, "Unknown"])
def test_mark_fp_of_a_finding_with_no_known_severity_is_rejected_without_sources_and_auto_accepted_with_them(severity):
    d = FakeDojo([finding(1, severity)])
    assert mark(d, sources=None)["outcome"] == "rejected"
    assert d.store[1]["false_p"] is False
    d = FakeDojo([finding(1, severity)])
    result = mark(d)
    assert result["outcome"] == "accepted" and result["auto_accepted"] is True
    assert "AUTO-ACCEPTED" in d.notes_store[1][0]["entry"]
    assert [i["id"] for i in triage.fp_review(d)["auto_accepted"]] == [1]


# ----------------------------------------------------------------------------- A2: the download is bounded in time
@pytest.fixture(autouse=True)
def no_reader_left_behind():
    """A reader the deadline gave up on ends by itself within a fraction of a second; wait for it so no thread outlives its test."""
    yield
    for thread in threading.enumerate():
        if thread is not threading.main_thread() and thread.daemon:
            thread.join(3)


class DripResponse(FakeResponse):
    """A body that arrives slowly: `pause` seconds before every chunk, `count` chunks."""

    def __init__(self, pause, count=10_000, headers=None):
        super().__init__(200, b"", headers or {"Content-Type": "text/html"})
        self.pause, self.count, self.chunk_sizes = pause, count, []

    def iter_content(self, chunk_size=1):
        self.chunk_sizes.append(chunk_size)
        for _ in range(self.count):
            time.sleep(self.pause)
            yield b"<p>x</p>"


def test_a_slow_drip_cannot_outlast_the_source_deadline(monkeypatch):
    monkeypatch.setattr(evidence, "SOURCE_DEADLINE", 0.3)
    slow = DripResponse(0.05)
    client, _ = http_with(slow)
    started = time.monotonic()
    with pytest.raises(HttpError) as error:
        client.request("GET", "https://docs.python.org/a", want_json=False, want_text=True)
    assert time.monotonic() - started < 1.5 and "too long" in str(error.value)


def test_one_read_that_never_returns_cannot_outlast_the_source_deadline(monkeypatch):
    monkeypatch.setattr(evidence, "SOURCE_DEADLINE", 0.3)
    stuck = DripResponse(0.6, count=1)
    client, _ = http_with(stuck)
    started = time.monotonic()
    with pytest.raises(HttpError):
        client.request("GET", "https://docs.python.org/a", want_json=False, want_text=True)
    assert time.monotonic() - started < 1.5


def test_the_page_is_read_in_small_chunks():
    ok_page = FakeResponse(200, b"<p>x</p>", {"Content-Type": "text/html"})
    sizes = []
    original = ok_page.iter_content
    ok_page.iter_content = lambda chunk_size=1: (sizes.append(chunk_size), original(chunk_size))[1]
    client, _ = http_with(ok_page)
    assert client.request("GET", "https://docs.python.org/a", want_json=False, want_text=True).text == "<p>x</p>"
    assert sizes == [8192]


def test_a_slow_source_is_unreachable_and_the_claim_is_rejected(monkeypatch):
    monkeypatch.setattr(evidence, "SOURCE_DEADLINE", 0.2)
    client, _ = http_with(FakeResponse(200, body(f"CWE-89 {Q_DOCKER}").encode(), {"Content-Type": "text/html"}), DripResponse(0.05))
    runner = evidence.Evidence(http=client, cache=evidence.FeedCache(None), offline=False)
    monkeypatch.setattr(evidence, "_assert_public", lambda host: None)
    results = runner.check_sources([(DOCKER, Q_DOCKER), (PYTHON, Q_PYTHON)], anchors=["CWE-89"])
    assert [r.status for r in results] == ["verified", "unreachable"]
    assert evidence.assess_sources(results)[0] is False


def test_the_total_time_across_all_sources_is_bounded(monkeypatch):
    monkeypatch.setattr(evidence, "TOTAL_DEADLINE", 0.25)

    class Sleepy(FakeHttp):
        def request(self, method, url, **kw):
            time.sleep(0.2)
            return super().request(method, url, **kw)

    third = "https://owasp.org/x"
    runner = evidence.Evidence(http=Sleepy(sources_routes({("GET", third): page(PAGE_PYTHON)})), cache=evidence.FeedCache(None), offline=False)
    results = runner.check_sources([(PYTHON, Q_PYTHON), (DOCKER, Q_DOCKER), (third, Q_PYTHON + " x")], anchors=["CWE-89"])
    assert [r.status for r in results] == ["verified", "verified", "unavailable"]
    assert "time budget" in results[-1].detail and len(runner.http.requests) == 2


def test_the_deadline_is_handed_to_the_http_client():
    runner = clean_evidence(sources_routes())
    runner.check_sources([(PYTHON, Q_PYTHON)], anchors=["CWE-89"])
    assert runner.http.options[0]["deadline"] > 0 and callable(runner.http.options[0]["hop_ok"])


# ----------------------------------------------------------------------------- A1: DNS rebinding
class FakeSock:
    def __init__(self, peer):
        self.peer, self.closed = peer, False

    def getpeername(self):
        return self.peer

    def close(self):
        self.closed = True


@pytest.mark.parametrize("peer", [("127.0.0.1", 443), ("10.0.0.5", 443), ("169.254.169.254", 443), ("192.168.1.1", 443), ("::1", 443, 0, 0),
                                  ("::ffff:127.0.0.1", 443, 0, 0), ("fe80::1", 443, 0, 0), ("100.64.0.1", 443)])
def test_a_connection_that_lands_on_a_non_public_address_is_refused_and_closed(peer):
    sock = FakeSock(peer)
    with pytest.raises(evidence.HttpRefused):
        evidence.check_peer_public(sock)
    assert sock.closed is True


@pytest.mark.parametrize("peer", [("93.184.216.34", 443), ("2606:2800:220:1:248:1893:25c8:1946", 443, 0, 0)])
def test_a_connection_to_a_public_address_is_kept(peer):
    sock = FakeSock(peer)
    evidence.check_peer_public(sock)
    assert sock.closed is False


def test_the_connection_class_checks_the_peer_right_after_the_tcp_connect(monkeypatch):
    from urllib3.connection import HTTPSConnection

    rebound = FakeSock(("127.0.0.1", 443))
    monkeypatch.setattr(HTTPSConnection, "_new_conn", lambda self: rebound)
    connection = evidence.PublicHTTPSConnection("docs.python.org", 443)
    with pytest.raises(evidence.HttpRefused):
        connection._new_conn()
    assert rebound.closed is True
    good = FakeSock(("93.184.216.34", 443))
    monkeypatch.setattr(HTTPSConnection, "_new_conn", lambda self: good)
    assert evidence.PublicHTTPSConnection("docs.python.org", 443)._new_conn() is good


def test_the_default_client_mounts_the_peer_checking_adapter_and_ignores_proxy_env():
    client = evidence.RequestsHttp()
    adapter = client.session.get_adapter("https://docs.python.org/")
    assert isinstance(adapter, evidence.PublicOnlyAdapter)
    assert adapter.poolmanager.pool_classes_by_scheme["https"].ConnectionCls is evidence.PublicHTTPSConnection


def test_a_rebinding_refusal_surfaces_as_a_refused_source(monkeypatch):
    monkeypatch.setattr(evidence, "_assert_public", lambda host: None)
    client, _ = http_with(evidence.HttpRefused("docs.python.org connected to a non-public address (127.0.0.1)"))
    runner = evidence.Evidence(http=client, cache=evidence.FeedCache(None), offline=False)
    found = runner.check_sources([(PYTHON, Q_PYTHON)], anchors=["CWE-89"])[0]
    assert found.status == "refused" and "127.0.0.1" in found.detail


def test_dns_answers_are_all_checked_and_a_mixed_answer_is_refused(monkeypatch):
    answers = [(2, 1, 6, "", ("93.184.216.34", 0)), (2, 1, 6, "", ("127.0.0.1", 0))]
    monkeypatch.setattr(evidence.socket, "getaddrinfo", lambda *a, **k: answers)
    with pytest.raises(evidence.HttpRefused):
        evidence._assert_public("docs.python.org")
