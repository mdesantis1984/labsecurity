"""D7 hardening, round 3: the residual holes the final review found (topic punctuation, abbreviation and negator dodges,
the RFC mirror pair, user-content paths left on official hosts, path-normalization tricks). Offline."""

from pathlib import Path

import pytest

from labsec import evidence
from labsec.project import UsageError

ROOT = Path(__file__).resolve().parents[2]
ALLOWED = evidence.load_allowlist(ROOT / "config/fp-sources.toml")
FINDING = {"title": "Command built from metacharacters", "description": "The argument reaches injection.", "vuln_id_from_tool": "x"}
QUOTE = "the arguments are passed to the program without a shell"


@pytest.mark.parametrize("topic", ["injection.", "injection-", "metacharacters.", "dangerous"])
def test_a_topic_with_punctuation_or_a_generic_word_is_refused(topic):
    finding = dict(FINDING, description="dangerous injection. metacharacters.")
    with pytest.raises(UsageError):
        evidence.validate_topics([topic], finding)


def test_a_plain_specific_topic_is_still_accepted():
    assert evidence.validate_topics(["metacharacters"], FINDING) == ["metacharacters"]


@pytest.mark.parametrize(
    "page",
    [
        f"It is not safe, e.g. {QUOTE} here.",
        f"This is not true, i.e. {QUOTE} today.",
        f"Never assume this etc. {QUOTE} today.",
        f"There is no guarantee that {QUOTE} today.",
        f"Without a sandbox {QUOTE} would be unsafe.",
        f"Avoid relying on the claim that {QUOTE} here.",
        f"Neither the docs nor the code say {QUOTE} here.",
    ],
)
def test_a_negation_is_not_dodged_by_abbreviations_or_other_negators(page):
    assert evidence.quote_status(QUOTE, [evidence._fold(page)]) == "negated"


def test_an_affirmative_sentence_after_an_abbreviation_is_still_verified():
    assert evidence.quote_status(QUOTE, [evidence._fold(f"On Linux, e.g. with exec, {QUOTE} by default.")]) == "verified"


def test_the_two_rfc_hosts_are_one_group():
    a = ALLOWED.lookup("www.rfc-editor.org", "/rfc/rfc9110")
    b = ALLOWED.lookup("datatracker.ietf.org", "/doc/html/rfc9110")
    assert a is not None and b is not None and a.group == b.group


@pytest.mark.parametrize(
    ("host", "path"),
    [
        ("datatracker.ietf.org", "/doc/draft-someone-anything/"),
        ("datatracker.ietf.org", "/doc/html/draft-someone-anything-00"),
        ("openssf.org", "/blog/2026/01/01/x/"),
        ("developer.mozilla.org", "/en-US/play"),
        ("developer.mozilla.org", "/en-US/profiles/someone"),
        ("owasp.org", "/www-chapter-london/"),
        ("owasp.org", "/www-project-anything/"),
    ],
)
def test_user_content_areas_of_official_hosts_are_not_sources(host, path):
    assert ALLOWED.org_of(host, path) is None


@pytest.mark.parametrize(
    "path",
    [
        "/en-us/answers\\questions/1",
        "/en-us/answers%5cquestions/1",
        "/en-us/answers./questions/1",
        "/en-us/answers%2e/questions/1",
        "/en-us/ａｎｓｗｅｒｓ/questions/1",
        "/en-us/docs%00/x",
    ],
)
def test_path_tricks_cannot_slip_past_the_denylist(path):
    assert ALLOWED.org_of("learn.microsoft.com", path) is None


def test_official_documentation_paths_still_count():
    assert ALLOWED.org_of("learn.microsoft.com", "/en-us/dotnet/api/system.io") == "Microsoft"
    assert ALLOWED.org_of("datatracker.ietf.org", "/doc/html/rfc9110") is not None
    assert ALLOWED.org_of("owasp.org", "/Top10/") is not None
