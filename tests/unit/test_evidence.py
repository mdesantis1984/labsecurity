"""Evidence checks for false positives (D3) and the public feeds behind them (D2): fakes only, no network."""

import json
import os
import stat
from datetime import datetime, timedelta, timezone

import pytest
from fake_dojo import FakeDojo, finding
from fake_http import FakeHttp, clean_evidence, epss_body, kev_feed, ok, osv_record

from labsec import evidence
from labsec.evidence import Evidence, FeedCache, HttpError, HttpRefused, Response
from labsec.project import UsageError

LABELS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
    "test_only",
    "generated_code",
    "rule_misfire",
}
CVE = "CVE-2021-44228"
GHSA = "GHSA-jfh8-c2jp-5v3q"
COMPONENT = "org.apache.logging.log4j:log4j-core"
KEV = ("GET", evidence.KEV_URL)
EPSS = ("GET", f"{evidence.EPSS_URL}?cve={CVE}")
OSV_CVE = ("GET", f"{evidence.OSV_URL}{CVE}")
OSV_GHSA = ("GET", f"{evidence.OSV_URL}{GHSA}")


def cve_finding(fid=1, severity="Medium", component="log4j-core", version="2.14.1", **kw):
    return finding(
        fid, severity, f"{CVE} {component}", file="pom.xml", line=0, cwe=502,
        vulnerability_ids=[{"vulnerability_id": CVE}], component_name=kw.pop("component_name", COMPONENT),
        component_version=version, **kw,
    )


class Clock:
    def __init__(self):
        self.value = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.value

    def advance(self, **delta):
        self.value += timedelta(**delta)


def by_name(checks):
    return {c.name: c for c in checks}


def run(finding_, label="rule_misfire", url=None, dojo=None, **routes):
    ev = clean_evidence(routes)
    dojo = dojo or FakeDojo([finding_])
    return ev, by_name(ev.check(dojo, finding_, label, url))


# ----------------------------------------------------------------------------- labels and evidence url
def test_the_justification_labels_are_the_closed_list_of_the_design():
    assert set(evidence.JUSTIFICATIONS) == LABELS
    assert all(text for text in evidence.JUSTIFICATIONS.values())
    assert evidence.EVIDENCE_REQUIRED == {"vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"}
    assert evidence.OPENVEX_URL.startswith("https://github.com/openvex/spec")


@pytest.mark.parametrize("label", [None, "", "  ", "because", "RULE_MISFIRE", "not_affected"])
def test_missing_or_unknown_label_lists_every_valid_label(label):
    with pytest.raises(UsageError) as error:
        evidence.validate_justification(label)
    for name in LABELS:
        assert name in str(error.value)
    assert "--justification" in str(error.value)


def test_every_label_is_accepted_as_is():
    for name in LABELS:
        assert evidence.validate_justification(name) == name


@pytest.mark.parametrize("label", sorted(evidence.EVIDENCE_REQUIRED))
def test_labels_that_claim_mitigations_need_an_evidence_url(label):
    with pytest.raises(UsageError) as error:
        evidence.validate_evidence_url(None, label)
    assert "--evidence-url" in str(error.value) and label in str(error.value)
    assert evidence.validate_evidence_url("https://example.org/design#mitigation", label) == "https://example.org/design#mitigation"


def test_other_labels_may_omit_the_evidence_url():
    assert evidence.validate_evidence_url(None, "rule_misfire") is None


@pytest.mark.parametrize(
    "url",
    ["http://example.org/x", "ftp://example.org/x", "example.org/x", "https://user:pass@example.org/x", "https:///x", "https://exa mple.org/x", "https://example.org/" + "a" * 600],
)
def test_evidence_url_must_be_a_plain_https_url(url):
    with pytest.raises(UsageError) as error:
        evidence.validate_evidence_url(url, "rule_misfire")
    assert "https" in str(error.value)


# ----------------------------------------------------------------------------- ids
def test_finding_ids_come_from_vulnerability_ids_rule_and_title_without_duplicates():
    f = finding(1, title=f"{CVE.lower()} in log4j (see {GHSA.upper()})", vuln_id_from_tool="CVE-2020-0001",
                vulnerability_ids=[{"vulnerability_id": CVE}, {"vulnerability_id": "cve-2020-0001"}])
    assert evidence.finding_ids(f) == [CVE, "CVE-2020-0001", "GHSA-jfh8-c2jp-5v3q"]
    assert evidence.finding_ids(finding(2, title="SQL built by concatenation")) == []


def test_finding_ids_also_come_from_the_description_after_the_structured_fields():
    f = finding(1, title="Vulnerable dependency", vulnerability_ids=[{"vulnerability_id": "CVE-2020-0001"}],
                description="Fixed in 2.15.0. References: cve-2021-44228, GHSA-JFH8-c2jp-5v3q and CVE-2020-0001 again.")
    assert evidence.finding_ids(f) == ["CVE-2020-0001", CVE, GHSA]
    assert evidence.finding_ids(finding(2, description="no identifiers here, only CVE-12-1 and GHSA-nope")) == []


def test_only_the_public_ids_of_the_description_leave_the_machine():
    secret = "internal host db-prod.corp.example password hunter2"
    f = cve_finding(description=f"{secret} see {GHSA}")
    ev = clean_evidence({KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(epss_body(CVE_2021_44228=0.01)),
                         OSV_CVE: ok(osv_record(CVE, COMPONENT, ["2.15.0"])), OSV_GHSA: ok(osv_record(GHSA, COMPONENT, ["2.15.0"]))})
    ev.check(FakeDojo([f]), f, "component_not_present", None)
    assert GHSA in " ".join(ev.http.urls())
    assert "hunter2" not in repr(ev.http.requests) and "db-prod" not in repr(ev.http.requests)


# ----------------------------------------------------------------------------- KEV
def test_kev_hit_needs_a_human_and_names_the_public_source():
    ev = clean_evidence({KEV: ok(kev_feed(CVE)), EPSS: ok(epss_body(CVE_2021_44228=0.01))})
    check = by_name(ev.check(FakeDojo([cve_finding()]), cve_finding(), "rule_misfire", None))["kev"]
    assert check.status == "needs_human" and CVE in check.detail and "CISA" in check.detail
    assert check.source.startswith("https://www.cisa.gov/")


def test_kev_miss_passes_and_no_cve_is_not_applicable():
    ev = clean_evidence({KEV: ok(kev_feed("CVE-2020-0001"))})
    f = cve_finding()
    assert by_name(ev.check(FakeDojo([f]), f, "rule_misfire", None))["kev"].status == "pass"
    ev2, checks = run(finding(2, title="SQL built by concatenation"))
    assert checks["kev"].status == "not_applicable" and checks["epss"].status == "not_applicable"
    assert ev2.http.requests == []


# ----------------------------------------------------------------------------- EPSS
@pytest.mark.parametrize("score, status", [(0.0999, "pass"), (0.1, "needs_human"), (0.97, "needs_human"), (0.004, "pass")])
def test_epss_threshold_is_inclusive_at_a_tenth(score, status):
    ev = clean_evidence({KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(epss_body(CVE_2021_44228=score))})
    f = cve_finding()
    check = by_name(ev.check(FakeDojo([f]), f, "rule_misfire", None))["epss"]
    assert check.status == status
    assert f"{score:.3f}".rstrip("0") in check.detail or f"{score:.4f}" in check.detail
    assert check.source.startswith("https://api.first.org/data/v1/epss?cve=")


def test_cve_without_an_epss_score_needs_a_human():
    ev = clean_evidence({KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(epss_body())})
    f = cve_finding()
    check = by_name(ev.check(FakeDojo([f]), f, "rule_misfire", None))["epss"]
    assert check.status == "needs_human" and "no EPSS score" in check.detail


# ----------------------------------------------------------------------------- OSV
def osv_routes(versions, **extra):
    return {KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(epss_body(CVE_2021_44228=0.01)),
            OSV_CVE: ok(osv_record(CVE, COMPONENT, versions)), **extra}


@pytest.mark.parametrize("label", ["component_not_present", "vulnerable_code_not_present"])
def test_osv_listing_the_exact_version_as_affected_contradicts_a_not_present_claim(label):
    ev = clean_evidence(osv_routes(["2.13.0", "2.14.1"]))
    f = cve_finding()
    check = by_name(ev.check(FakeDojo([f]), f, label, None))["osv"]
    assert check.status == "rejected"
    assert "2.14.1" in check.detail and CVE in check.detail
    assert check.source == f"https://osv.dev/vulnerability/{CVE}"


def test_osv_passes_when_the_version_is_not_listed_as_affected():
    ev = clean_evidence(osv_routes(["2.13.0", "2.15.0"]))
    f = cve_finding()
    assert by_name(ev.check(FakeDojo([f]), f, "component_not_present", None))["osv"].status == "pass"


def test_osv_is_only_consulted_for_labels_that_claim_absence():
    ev = clean_evidence(osv_routes(["2.14.1"]))
    f = cve_finding()
    check = by_name(ev.check(FakeDojo([f]), f, "test_only", None))["osv"]
    assert check.status == "not_applicable"
    assert not [u for u in ev.http.urls() if u.startswith(evidence.OSV_URL)]


def test_osv_follows_a_ghsa_alias_when_the_cve_record_names_no_package():
    cve_record = {"id": CVE, "aliases": [GHSA], "affected": [{"ranges": [{"type": "GIT", "repo": "https://github.com/apache/logging-log4j2", "events": []}], "versions": ["rel/2.14.1"]}]}
    routes = osv_routes(["x"], **{})
    routes[OSV_CVE] = ok(cve_record)
    routes[OSV_GHSA] = ok(osv_record(GHSA, COMPONENT, ["2.14.1"], aliases=[CVE]))
    ev = clean_evidence(routes)
    f = cve_finding()
    check = by_name(ev.check(FakeDojo([f]), f, "component_not_present", None))["osv"]
    assert check.status == "rejected" and GHSA in check.detail


def test_osv_without_a_package_entry_or_record_needs_a_human():
    f = cve_finding()
    ev = clean_evidence(osv_routes(["2.14.1"], **{}))
    ev.http.routes[OSV_CVE] = ok(osv_record(CVE, "some:other-package", ["2.14.1"]))
    assert by_name(ev.check(FakeDojo([f]), f, "component_not_present", None))["osv"].status == "needs_human"
    ev = clean_evidence(osv_routes(["2.14.1"], **{}))
    ev.http.routes[OSV_CVE] = Response(404, None)
    check = by_name(ev.check(FakeDojo([f]), f, "component_not_present", None))["osv"]
    assert check.status == "needs_human" and "no record" in check.detail
    g = cve_finding(component_name=None, version=None)
    ev = clean_evidence(osv_routes(["2.14.1"], **{}))
    assert by_name(ev.check(FakeDojo([g]), g, "component_not_present", None))["osv"].status == "needs_human"


# ----------------------------------------------------------------------------- TruffleHog
def secret_lab(secret_line=7, secret_severity="Critical"):
    target = finding(1, "Medium", "Hard-coded value", file="deploy/app.env", line=7, test=1)
    secret = finding(2, secret_severity, "Hard Coded AWS secret in: deploy/app.env", file="deploy/app.env", line=secret_line, test=3, cwe=798)
    other = finding(3, "Critical", "Hard Coded AWS secret in: other", file="deploy/app.env", line=7, test=3)
    other_product = finding(4, "Critical", "x", file="deploy/app.env", line=7, test=5)
    d = FakeDojo(
        [target, secret, other_product],
        tests={1: {"title": "opengrep", "engagement": 10}, 3: {"title": "trufflehog", "engagement": 10}, 5: {"title": "trufflehog", "engagement": 20}},
        engagements=[{"id": 10, "product": 1, "name": "main 1", "branch_tag": "main"}, {"id": 20, "product": 2, "name": "main 1", "branch_tag": "main"}],
    )
    del other
    return d, target


def test_a_verified_trufflehog_secret_at_the_same_file_and_line_rejects():
    d, target = secret_lab()
    ev = clean_evidence()
    check = by_name(ev.check(d, target, "rule_misfire", None))["trufflehog"]
    assert check.status == "rejected" and "#2" in check.detail and "deploy/app.env:7" in check.detail
    assert check.source == d.finding_url(2)
    assert ev.http.requests == []  # the question goes to DefectDojo, not to the internet


def test_trufflehog_check_ignores_other_lines_other_tools_and_other_products():
    d, target = secret_lab(secret_line=8)
    check = by_name(clean_evidence().check(d, target, "rule_misfire", None))["trufflehog"]
    assert check.status == "pass"
    d, target = secret_lab(secret_severity="Medium")  # unverified results are never imported: only Critical ones are verified
    assert by_name(clean_evidence().check(d, target, "rule_misfire", None))["trufflehog"].status == "pass"


# ----------------------------------------------------------------------------- evidence url
URL = "https://example.org/design#mitigation"


def url_check(routes):
    f = finding(1, "Medium")
    ev = clean_evidence(routes)
    return ev, by_name(ev.check(FakeDojo([f]), f, "inline_mitigations_already_exist", URL))["evidence_url"]


def test_evidence_url_that_answers_below_400_passes_with_a_head_request():
    ev, check = url_check({("HEAD", URL): ok(status=200)})
    assert check.status == "pass" and check.source == URL
    assert [m for m, _, _ in ev.http.requests] == ["HEAD"]


def test_evidence_url_falls_back_to_get_when_head_is_not_allowed():
    ev, check = url_check({("HEAD", URL): ok(status=405), ("GET", URL): ok(status=200)})
    assert check.status == "pass" and [m for m, _, _ in ev.http.requests] == ["HEAD", "GET"]


@pytest.mark.parametrize("status", [404, 410, 401, 500])
def test_evidence_url_that_answers_an_error_is_rejected(status):
    _, check = url_check({("HEAD", URL): ok(status=status)})
    assert check.status == "rejected" and str(status) in check.detail


def test_evidence_url_that_cannot_be_reached_is_unavailable_and_a_refused_one_is_rejected():
    assert url_check({("HEAD", URL): HttpError("timed out")})[1].status == "unavailable"
    _, refused = url_check({("HEAD", URL): HttpRefused("the host resolves to a private address")})
    assert refused.status == "rejected" and "private address" in refused.detail


def test_a_label_over_63_chars_is_refused_not_a_traceback():
    """getaddrinfo raises UnicodeError for a DNS label longer than 63 characters: that is a refusal, never a crash."""
    long_url = "https://" + "a" * 64 + ".example.org/design"
    client, session = http_with(FakeResponse(200))
    with pytest.raises(HttpRefused):
        client.request("HEAD", long_url, want_json=False, public_only=True)
    assert session.calls == []
    f = finding(1, "Medium")
    real = Evidence(http=client, cache=FeedCache(None), offline=False)
    verdict = by_name(real.check(FakeDojo([f]), f, "inline_mitigations_already_exist", long_url))["evidence_url"]
    assert verdict.status == "rejected" and "host name" in verdict.detail


def test_no_evidence_url_is_not_applicable():
    _, checks = run(finding(1, "Medium"))
    assert checks["evidence_url"].status == "not_applicable"


# ----------------------------------------------------------------------------- offline and failures: fail closed
NETWORK_CHECKS = ("kev", "epss", "osv", "evidence_url")


def test_offline_makes_every_network_check_unavailable_without_one_request():
    ev = clean_evidence(offline=True)
    f = cve_finding()
    checks = by_name(ev.check(FakeDojo([f]), f, "component_not_present", URL))
    for name in NETWORK_CHECKS:
        assert checks[name].status == "unavailable" and "offline" in checks[name].detail
    assert checks["trufflehog"].status == "pass"
    assert ev.http.requests == []
    decision = evidence.decide("Medium", list(checks.values()))
    assert decision.outcome == "rejected" and decision.transient is True and decision.reasons[0].startswith("evidence unavailable, retry later")


def test_offline_defaults_to_the_environment(monkeypatch):
    monkeypatch.setenv("LABSEC_OFFLINE", "1")
    assert evidence.Evidence(http=FakeHttp(), cache=FeedCache(None)).offline is True
    monkeypatch.setenv("LABSEC_OFFLINE", "0")
    assert evidence.Evidence(http=FakeHttp(), cache=FeedCache(None)).offline is False


@pytest.mark.parametrize("failure", [HttpError("connection refused"), Response(503, None), Response(200, "not json")])
def test_a_feed_that_fails_is_unavailable_never_pass(failure):
    routes = {KEV: failure, EPSS: failure, OSV_CVE: failure}
    ev = clean_evidence(routes)
    f = cve_finding()
    checks = by_name(ev.check(FakeDojo([f]), f, "component_not_present", None))
    for name in ("kev", "epss", "osv"):
        assert checks[name].status == "unavailable"
    decision = evidence.decide("Low", list(checks.values()))
    assert decision.outcome == "rejected" and decision.transient is True and decision.reasons[0].startswith("evidence unavailable, retry later")


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"vulnerabilities": []},
        kev_feed("CVE-2021-44228", count=5),
        {"count": 1, "vulnerabilities": [{"cveID": "not-a-cve"}], "catalogVersion": "x"},
        {"count": 1, "vulnerabilities": ["CVE-2021-44228"], "catalogVersion": "x"},
        [],
    ],
)
def test_a_kev_feed_with_a_bad_schema_is_unavailable(bad):
    ev = clean_evidence({KEV: ok(bad), EPSS: ok(epss_body(CVE_2021_44228=0.01))})
    f = cve_finding()
    assert by_name(ev.check(FakeDojo([f]), f, "rule_misfire", None))["kev"].status == "unavailable"


@pytest.mark.parametrize(
    "bad",
    [
        {"status": "ERROR", "status-code": 500, "data": []},
        {"status-code": 200, "data": "x"},
        {"status-code": 200, "data": [{"cve": CVE, "epss": "high"}]},
        {"status-code": 200, "data": [{"cve": CVE, "epss": "1.5"}]},
        {"status-code": 200, "data": [{"cve": "CVE-1999-0001", "epss": "0.5"}]},
    ],
)
def test_an_epss_response_with_a_bad_schema_is_unavailable(bad):
    ev = clean_evidence({KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(bad)})
    f = cve_finding()
    assert by_name(ev.check(FakeDojo([f]), f, "rule_misfire", None))["epss"].status == "unavailable"


@pytest.mark.parametrize("bad", [{"id": "CVE-1999-1"}, {"id": CVE, "affected": "x"}, {"id": CVE, "affected": [{"package": {"name": COMPONENT}, "versions": "2.14.1"}]}, []])
def test_an_osv_record_with_a_bad_schema_is_unavailable(bad):
    ev = clean_evidence(osv_routes(["2.14.1"], **{}))
    ev.http.routes[OSV_CVE] = ok(bad)
    f = cve_finding()
    assert by_name(ev.check(FakeDojo([f]), f, "component_not_present", None))["osv"].status == "unavailable"


# ----------------------------------------------------------------------------- cache: TTL, last-good, bad data
def cached(tmp_path, routes, clock):
    return Evidence(http=FakeHttp(routes), cache=FeedCache(tmp_path / "evidence"), offline=False, now=clock)


def kev_status(ev):
    f = cve_finding()
    return by_name(ev.check(FakeDojo([f]), f, "rule_misfire", None))["kev"]


def test_a_fresh_cache_is_used_without_any_request_and_files_are_private(tmp_path):
    clock = Clock()
    routes = {KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(epss_body(CVE_2021_44228=0.01))}
    first = cached(tmp_path, routes, clock)
    assert kev_status(first).status == "pass" and first.http.urls().count(evidence.KEV_URL) == 1
    clock.advance(hours=23)
    second = cached(tmp_path, routes, clock)
    assert kev_status(second).status == "pass" and second.http.requests == []
    cache_dir = tmp_path / "evidence"
    files = sorted(p.name for p in cache_dir.iterdir())
    assert "kev.json" in files and "epss.json" in files
    assert stat.S_IMODE(os.stat(cache_dir / "kev.json").st_mode) == 0o600
    assert stat.S_IMODE(os.stat(cache_dir).st_mode) == 0o700


def test_a_stale_cache_is_refreshed_after_the_ttl(tmp_path):
    clock = Clock()
    routes = {KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(epss_body(CVE_2021_44228=0.01))}
    cached(tmp_path, routes, clock).check(FakeDojo([cve_finding()]), cve_finding(), "rule_misfire", None)
    clock.advance(hours=25)
    routes2 = {KEV: ok(kev_feed(CVE)), EPSS: ok(epss_body(CVE_2021_44228=0.01))}
    again = cached(tmp_path, routes2, clock)
    check = kev_status(again)
    assert again.http.urls().count(evidence.KEV_URL) == 1 and check.status == "needs_human"


def test_when_the_refresh_fails_the_last_good_copy_is_used_and_labelled(tmp_path):
    clock = Clock()
    cached(tmp_path, {KEV: ok(kev_feed(CVE)), EPSS: ok(epss_body(CVE_2021_44228=0.01))}, clock).check(
        FakeDojo([cve_finding()]), cve_finding(), "rule_misfire", None)
    clock.advance(hours=30)
    down = cached(tmp_path, {KEV: HttpError("offline"), EPSS: HttpError("offline")}, clock)
    f = cve_finding()
    checks = by_name(down.check(FakeDojo([f]), f, "rule_misfire", None))
    assert checks["kev"].status == "needs_human" and "last good copy" in checks["kev"].detail
    assert checks["epss"].status == "pass" and "last good copy" in checks["epss"].detail


def test_a_last_good_copy_older_than_a_week_is_not_trusted(tmp_path):
    clock = Clock()
    cached(tmp_path, {KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(epss_body(CVE_2021_44228=0.01))}, clock).check(
        FakeDojo([cve_finding()]), cve_finding(), "rule_misfire", None)
    clock.advance(days=8)
    down = cached(tmp_path, {KEV: HttpError("offline"), EPSS: HttpError("offline")}, clock)
    assert kev_status(down).status == "unavailable"


def test_a_bad_refresh_never_replaces_the_last_good_cache(tmp_path):
    clock = Clock()
    cached(tmp_path, {KEV: ok(kev_feed(CVE)), EPSS: ok(epss_body(CVE_2021_44228=0.01))}, clock).check(
        FakeDojo([cve_finding()]), cve_finding(), "rule_misfire", None)
    before = (tmp_path / "evidence" / "kev.json").read_text()
    clock.advance(hours=30)
    broken = cached(tmp_path, {KEV: ok({"vulnerabilities": []}), EPSS: ok(epss_body(CVE_2021_44228=0.01))}, clock)
    assert kev_status(broken).status == "needs_human"  # served from the last good copy
    assert (tmp_path / "evidence" / "kev.json").read_text() == before


def test_a_future_dated_cache_entry_is_not_fresh(tmp_path):
    """fetched_at in the future (clock skew, a tampered file) made `now - fetched_at` negative, so the entry stayed
    'fresh' for ever. It is neither fresh nor a usable last-good copy."""
    cache_dir = tmp_path / "evidence"
    clock = Clock()
    future = (clock.value + timedelta(days=30)).isoformat()
    entries = {"kev": {"catalog_version": "old", "cves": [CVE]}}
    seed = Evidence(http=FakeHttp(), cache=FeedCache(cache_dir), offline=False, now=clock)
    seed.cache.put("kev", "feed", entries["kev"], clock.value)
    path = cache_dir / "kev.json"
    raw = json.loads(path.read_text())
    next(iter(raw["entries"].values()))["fetched_at"] = future
    path.write_text(json.dumps(raw))
    routes = {KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(epss_body(CVE_2021_44228=0.01))}
    fetching = Evidence(http=FakeHttp(routes), cache=FeedCache(cache_dir), offline=False, now=clock)
    assert kev_status(fetching).status == "pass" and fetching.http.urls().count(evidence.KEV_URL) == 1  # asked again
    next(iter(raw["entries"].values()))["fetched_at"] = future
    path.write_text(json.dumps(raw))
    down = Evidence(http=FakeHttp({KEV: HttpError("offline"), EPSS: HttpError("offline")}), cache=FeedCache(cache_dir), offline=False, now=clock)
    assert kev_status(down).status == "unavailable"  # a future-dated copy is not trusted as last good either


def test_a_future_dated_epss_entry_is_not_fresh(tmp_path):
    cache_dir = tmp_path / "evidence"
    clock = Clock()
    FeedCache(cache_dir).put("epss", CVE, {"scored": True, "epss": 0.9, "percentile": 0.9, "date": "2026-11-29"}, clock.value + timedelta(days=30))
    routes = {KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(epss_body(CVE_2021_44228=0.01))}
    ev = Evidence(http=FakeHttp(routes), cache=FeedCache(cache_dir), offline=False, now=clock)
    f = cve_finding()
    check = by_name(ev.check(FakeDojo([f]), f, "rule_misfire", None))["epss"]
    assert check.status == "pass" and EPSS[1] in ev.http.urls()


def test_a_corrupt_or_tampered_cache_file_is_ignored(tmp_path):
    cache_dir = tmp_path / "evidence"
    cache_dir.mkdir()
    (cache_dir / "kev.json").write_text("{not json")
    (cache_dir / "epss.json").write_text(json.dumps({"version": 1, "entries": {CVE: {"fetched_at": "2026-11-29T12:00:00+00:00", "data": {"epss": "boom"}}}}))
    clock = Clock()
    ev = Evidence(http=FakeHttp({KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(epss_body(CVE_2021_44228=0.01))}), cache=FeedCache(cache_dir), offline=False, now=clock)
    f = cve_finding()
    checks = by_name(ev.check(FakeDojo([f]), f, "rule_misfire", None))
    assert checks["kev"].status == "pass" and checks["epss"].status == "pass"


def test_osv_records_are_cached_per_id_for_a_day(tmp_path):
    clock = Clock()
    routes = osv_routes(["2.14.1"], **{})
    first = cached(tmp_path, routes, clock)
    f = cve_finding()
    assert by_name(first.check(FakeDojo([f]), f, "component_not_present", None))["osv"].status == "rejected"
    clock.advance(hours=1)
    second = cached(tmp_path, {KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(epss_body(CVE_2021_44228=0.01))}, clock)
    assert by_name(second.check(FakeDojo([f]), f, "component_not_present", None))["osv"].status == "rejected"
    assert not [u for u in second.http.urls() if u.startswith(evidence.OSV_URL)]


# ----------------------------------------------------------------------------- decision
def checks_with(**statuses):
    return [evidence.Check(name, status, "d", None) for name, status in statuses.items()]


def test_a_rejected_check_rejects_whatever_the_severity():
    for sev in ("Critical", "Medium"):
        assert evidence.decide(sev, checks_with(kev="pass", osv="rejected", epss="needs_human")).outcome == "rejected"


@pytest.mark.parametrize("sev", ["Critical", "High"])
def test_critical_and_high_are_rejected_without_sources_even_when_every_check_passes(sev):
    decision = evidence.decide(sev, checks_with(kev="pass", epss="pass", trufflehog="pass"))
    assert decision.outcome == "rejected" and sev in " ".join(decision.reasons) and "not enough groups" in " ".join(decision.reasons)


@pytest.mark.parametrize("status", ["needs_human", "unavailable"])
@pytest.mark.parametrize("sev", ["Medium", "Low", "Info"])
def test_a_check_that_needs_a_human_or_is_unavailable_rejects(sev, status):
    decision = evidence.decide(sev, checks_with(kev="pass", epss=status))
    assert decision.outcome == "rejected" and decision.transient is (status == "unavailable")
    assert evidence.check_decision(checks_with(kev="pass", epss="pass")) is None


@pytest.mark.parametrize("sev", ["Medium", "Low"])
def test_medium_and_low_with_every_check_passing_are_accepted(sev):
    official = evidence.SourceResult("https://docs.python.org/3/x", "docs.python.org", "q", "verified", 200, org="python")
    decision = evidence.decide(sev, checks_with(kev="pass", epss="not_applicable", osv="pass"), [official])
    assert decision.outcome == "accepted" and decision.reasons == ()
    # D9: nothing is closed with zero internet evidence
    none = evidence.decide(sev, checks_with(kev="pass", epss="not_applicable", osv="pass"))
    assert none.outcome == "rejected" and f"severity {sev}: at least one official --source/--quote is required" in none.reasons[0]


# ----------------------------------------------------------------------------- http client
class FakeResponse:
    def __init__(self, status=200, body=b"{}", headers=None):
        self.status_code, self.headers, self._body, self.closed = status, headers or {}, body, False

    def iter_content(self, chunk_size=1):
        yield self._body

    def close(self):
        self.closed = True


class FakeSession:
    def __init__(self, *responses):
        self.responses, self.calls, self.trust_env, self.headers = list(responses), [], True, {}

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def http_with(*responses, **kwargs):
    import requests  # noqa: F401  (the client wraps requests exceptions)

    session = FakeSession(*responses)
    return evidence.RequestsHttp(session=session, sleep=lambda s: None, **kwargs), session


def test_client_ignores_proxy_environment_and_sends_a_generic_agent(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    client, session = http_with(FakeResponse(200, b'{"a": 1}'))
    assert session.trust_env is False
    assert client.request("GET", "https://api.osv.dev/v1/vulns/CVE-2021-44228").payload == {"a": 1}
    method, url, kwargs = session.calls[0]
    assert kwargs["timeout"] and kwargs["allow_redirects"] is False and not kwargs.get("proxies")
    assert "@" not in session.headers.get("User-Agent", "") and session.headers["User-Agent"].startswith("LabSecurity/")


def test_client_uses_a_proxy_only_when_labsec_evidence_proxy_is_set(monkeypatch):
    monkeypatch.setenv("LABSEC_EVIDENCE_PROXY", "http://proxy.invalid:3128")
    client, session = http_with(FakeResponse(200, b"{}"))
    client.request("GET", "https://api.osv.dev/v1/vulns/CVE-2021-44228")
    assert session.calls[0][2]["proxies"] == {"https": "http://proxy.invalid:3128"}


def test_client_retries_transient_failures_a_few_times_then_gives_up():
    import requests

    client, session = http_with(requests.ConnectionError("reset"), FakeResponse(503), FakeResponse(200, b'{"ok": true}'))
    assert client.request("GET", "https://api.osv.dev/x").payload == {"ok": True} and len(session.calls) == 3
    client, session = http_with(requests.Timeout("slow"), requests.Timeout("slow"), requests.Timeout("slow"), requests.Timeout("slow"))
    with pytest.raises(HttpError):
        client.request("GET", "https://api.osv.dev/x")
    assert len(session.calls) == 3  # one try plus two retries


def test_client_does_not_retry_a_404_and_returns_it():
    client, session = http_with(FakeResponse(404, b'{"code": 5}'))
    assert client.request("GET", "https://api.osv.dev/v1/vulns/CVE-1900-0000").status == 404 and len(session.calls) == 1


def test_client_refuses_a_response_larger_than_the_cap():
    client, _ = http_with(FakeResponse(200, b"x" * (evidence.MAX_BYTES + 1)))
    with pytest.raises(HttpError):
        client.request("GET", "https://api.osv.dev/x")


def test_client_follows_https_redirects_only_and_never_reads_a_probe_body():
    client, session = http_with(FakeResponse(301, b"", {"Location": "https://example.org/b"}), FakeResponse(200, b"BODY"))
    response = client.request("HEAD", "https://example.org/a", want_json=False, public_only=False)
    assert response.status == 200 and response.payload is None and session.calls[1][1] == "https://example.org/b"
    client, _ = http_with(FakeResponse(302, b"", {"Location": "http://example.org/b"}))
    with pytest.raises(HttpRefused):
        client.request("HEAD", "https://example.org/a", want_json=False)


def test_client_refuses_non_public_hosts_for_evidence_urls():
    client, session = http_with(FakeResponse(200))
    for host in ("127.0.0.1", "10.1.2.3", "169.254.169.254", "[::1]", "localhost"):
        with pytest.raises(HttpRefused):
            client.request("HEAD", f"https://{host}/x", want_json=False, public_only=True)
    assert session.calls == []


# ----------------------------------------------------------------------------- privacy
def test_only_public_identifiers_and_the_evidence_url_leave_the_machine():
    secret_path, project_name, code = "src/Secret/PaymentsController.cs", "acme-payments", "var key = db.Query(userInput)"
    f = finding(1, "Medium", f"{CVE} in log4j-core", file=secret_path, line=42, vulnerability_ids=[{"vulnerability_id": CVE}],
                component_name=COMPONENT, component_version="2.14.1", description=code)
    d = FakeDojo([f], product=project_name)
    routes = {KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(epss_body(CVE_2021_44228=0.01)), OSV_CVE: ok(osv_record(CVE, COMPONENT, ["2.13.0"])),
              ("HEAD", URL): ok(status=200)}
    ev = clean_evidence(routes)
    ev.check(d, f, "component_not_present", URL)
    assert ev.http.requests, "the scenario must have made requests"
    allowed = (evidence.KEV_URL, evidence.EPSS_URL, evidence.OSV_URL, URL)
    for method, url, body in ev.http.requests:
        assert url.startswith(allowed), url
        blob = json.dumps([method, url, body])
        for private in (secret_path, "PaymentsController", project_name, code, "userInput", "2.14.1", COMPONENT, "log4j-core"):
            assert private not in blob
        assert body is None
