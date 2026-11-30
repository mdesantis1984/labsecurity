"""Evidence checks for false positives (D3) over public feeds (D2).

`labsec mark-fp` does not take the agent's word: the claim is checked against CISA KEV, FIRST EPSS, OSV, the verified
TruffleHog findings of the same product and the evidence URL. Every check answers one of:

  pass | not_applicable        nothing against the claim
  needs_human | unavailable    cannot be settled by the mechanism (unavailable = fail closed: bad or missing data is never a pass)
  rejected                     the public data contradicts the claim

Only public identifiers (CVE and GHSA ids) and the evidence URL the caller typed leave the machine: never code, file
paths, project names or secrets. Feeds are cached under the data root (24 h, with a last-good copy for up to 7 days)
and `LABSEC_OFFLINE=1` makes every network check `unavailable`. The HTTP client is injectable, so tests use fakes.
"""

from __future__ import annotations

import html
import ipaddress
import json
import os
import re
import socket
import tempfile
import threading
import time
import tomllib
import unicodedata
from collections import Counter
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from collections.abc import Sequence
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, unquote_plus, urljoin, urlsplit

from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPSConnection
from urllib3.connectionpool import HTTPSConnectionPool

from labsec import __version__
from labsec.config import Paths, private_dir
from labsec.dojo import DojoError
from labsec.project import UsageError

# ----------------------------------------------------------------------------- labels (OpenVEX status justifications)
OPENVEX_URL = "https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md#status-justifications"
JUSTIFICATIONS = {
    "component_not_present": "the vulnerable component is not part of the product (OpenVEX)",
    "vulnerable_code_not_present": "the component is there, but the vulnerable code is not (OpenVEX)",
    "vulnerable_code_not_in_execute_path": "the vulnerable code can never be executed (OpenVEX)",
    "vulnerable_code_cannot_be_controlled_by_adversary": "no attacker can reach or influence the vulnerable code (OpenVEX)",
    "inline_mitigations_already_exist": "the product already has a mitigation that stops the exploit (OpenVEX)",
    "test_only": "the code only runs in tests or fixtures",
    "generated_code": "generated code that is never edited or deployed by hand",
    "rule_misfire": "the rule matched something that is not the pattern it describes",
}
# Labels that claim a mitigation or an adversary that cannot reach the code: the claim needs a public document.
EVIDENCE_REQUIRED = frozenset({"vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"})
# Labels that claim the vulnerable component or code is not there: OSV can contradict them.
NOT_PRESENT_LABELS = frozenset({"component_not_present", "vulnerable_code_not_present"})

# ----------------------------------------------------------------------------- public sources
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
EPSS_URL = "https://api.first.org/data/v1/epss"
OSV_URL = "https://api.osv.dev/v1/vulns/"
OSV_PAGE = "https://osv.dev/vulnerability/"

EPSS_THRESHOLD = 0.1
TTL = {"kev": timedelta(hours=24), "epss": timedelta(hours=24), "osv": timedelta(hours=24)}
MAX_STALE = timedelta(days=7)
REVIEW_DAYS = 90
MAX_IDS = 20
MAX_ALIASES = 3
MAX_BYTES = 16 * 1024 * 1024
MAX_REDIRECTS = 3
MAX_URL = 500
# D7: Critical/High auto-acceptance sources
MAX_SOURCES = 5
MIN_DOMAINS = 2  # independence groups the strong path needs
MIN_TOPIC_GROUPS = 3  # independence groups the topic path needs (the finding's CWE/CVE/GHSA is named by no counted source)
MIN_QUOTE = 20
MAX_QUOTE = 400
MAX_SOURCE_BYTES = 4 * 1024 * 1024
SOURCE_DEADLINE = 30.0  # seconds for one source (connect, redirects and download), whatever the per-read timeout says
TOTAL_DEADLINE = 90.0  # seconds for every source of one claim together
READ_CHUNK = 8 * 1024  # a page is read in small chunks so the deadline is checked often
PARSE_BUDGET = 5.0  # seconds to turn one page into text; a page that needs more is unreadable, never guessed
PARSE_CHUNK = 8 * 1024
MAX_DEPTH = 10_000  # open elements; a page nested deeper than this is not a document
MIN_TOPIC = 6  # a --topic is a whole word of at least this many characters
MIN_RULE = 4  # a tool rule id (S5443, DS-0002, an opengrep rule path) shorter than this anchors nothing
ANCHOR_WINDOW = 500  # characters either side of the quoted text in which an anchor must appear
MAX_TOPICS = 5
MAX_QUOTE_HITS = 50  # occurrences of a quote inspected for a negation or an anchor
SENTENCE_WINDOW = 300  # characters either side of a quote searched for the end of its sentence
# Words too common in findings and pages to show that a page is about THIS finding: never a --topic.
TOPIC_STOPLIST = frozenset(
    "dangerous danger harmful malicious sensitive untrusted trusted unsafely safely "
    "security secure vulnerability vulnerabilities vulnerable injection docker python container containers attack attacker attacks exploit "
    "exploits exploitable insecure unsafe warning warnings error errors finding findings issue issues code file files risk risks root user "
    "users shell command commands application applications software library libraries package packages dependency dependencies version "
    "versions update updates upgrade default defaults configuration config secret secrets password passwords token tokens access "
    "permission permissions input inputs output outputs string strings function functions method methods module modules network server "
    "servers client clients request requests response responses important critical severity potential detected detection usage using "
    "python3 javascript typescript golang nodejs linux windows github gitlab scanner scanning scanned weakness weaknesses "
    "attribute attributes variable variables control controls"
    .split()
)
FP_SOURCES_FILE = "config/fp-sources.toml"
TEXT_TYPES = ("text/", "application/xhtml+xml", "application/xml", "application/json")

CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
_ID_IN_TEXT = re.compile(r"(?<![\w-])(CVE-\d{4}-\d{4,}|GHSA(?:-[2-9cfghjmpqrvwx]{4}){3})(?![\w-])", re.IGNORECASE)


# ----------------------------------------------------------------------------- input validation
def validate_justification(label: str | None) -> str:
    value = (label or "").strip()
    if value in JUSTIFICATIONS:
        return value
    listing = ", ".join(JUSTIFICATIONS)
    if not value:
        raise UsageError(f"--justification is required: one of {listing} (OpenVEX: {OPENVEX_URL})")
    raise UsageError(f"unknown --justification {label!r}: use one of {listing} (OpenVEX: {OPENVEX_URL})")


def _plain_https(text: str, option: str) -> str:
    """The URL when it is a plain https URL (a host, no credentials, no whitespace, up to 500 characters); else a usage error."""
    try:
        parts = urlsplit(text)
        host = parts.hostname
        username = parts.username
    except ValueError:
        host, username, parts = None, None, None
    if parts is None or parts.scheme != "https" or not host or username is not None or parts.password or re.search(r"\s", text) or len(text) > MAX_URL:
        raise UsageError(f"{option} must be a plain https URL (https://host/path, no credentials, up to 500 characters)")
    return text


def validate_evidence_url(url: str | None, label: str, has_sources: bool = False) -> str | None:
    text = (url or "").strip()
    if not text:
        if label in EVIDENCE_REQUIRED and not has_sources:
            raise UsageError(
                f"--justification {label} claims a mitigation or adversary control: --evidence-url https://... "
                "or a --source/--quote pair is required"
            )
        return None
    return _plain_https(text, "--evidence-url")


# ----------------------------------------------------------------------------- D7 sources: domains, pairs, quotes
# Public suffixes with more than one label under a country code. Without a full public-suffix list the registrable
# domain is the last two labels (always the same or coarser than the real one, so two sources are never counted as
# independent by mistake); these are the common exceptions where two labels would lump every site of a country together.
MULTI_LABEL_SUFFIXES = frozenset(
    "co.uk org.uk ac.uk gov.uk ltd.uk plc.uk me.uk net.uk sch.uk com.au net.au org.au edu.au gov.au co.nz org.nz net.nz ac.nz govt.nz "
    "co.jp ne.jp or.jp ac.jp go.jp co.kr or.kr go.kr co.in net.in org.in ac.in gov.in edu.in com.br net.br org.br gov.br edu.br "
    "com.ar org.ar net.ar gob.ar edu.ar com.mx org.mx gob.mx edu.mx com.cn net.cn org.cn gov.cn edu.cn com.hk org.hk com.tw org.tw "
    "com.sg org.sg edu.sg gov.sg com.tr org.tr gov.tr edu.tr co.za org.za gov.za ac.za com.co org.co com.pe com.ve com.uy co.il org.il ac.il gov.il".split()
)
# Platforms where anyone can publish a page: a page there proves nothing about who wrote it. Never an official source.
USER_CONTENT_HOSTS = frozenset(
    "github.io gitlab.io pages.dev workers.dev netlify.app vercel.app herokuapp.com blogspot.com wordpress.com medium.com notion.site "
    "web.app firebaseapp.com readthedocs.io githubusercontent.com gist.github.com pastebin.com hashnode.dev dev.to substack.com "
    "wixsite.com weebly.com glitch.me repl.co".split()
)
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def registrable_domain(host: str | None) -> str | None:
    """The domain a site is registered under (python.org for docs.python.org), or None when `host` is not a public host name.

    Conservative on purpose: the last two labels, or three under a known multi-label suffix (bbc.co.uk). Two hosts of the
    same registrable domain count as one source. Where this errs it lumps unrelated sites together (a.github.io and
    b.github.io are both github.io), which can only make a claim be rejected, never accept one by mistake.
    """
    text = (host or "").strip().lower().rstrip(".")
    if not text:
        return None
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = text.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels) or labels[-1].isdigit():
        return None
    if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def user_content_host(host: str | None) -> bool:
    """True for a hosting platform where anyone can publish (github.io, pages.dev, medium.com, ...)."""
    text = (host or "").strip().lower().rstrip(".")
    return any(text == suffix or text.endswith("." + suffix) for suffix in USER_CONTENT_HOSTS)


def pair_sources(urls: Sequence[str] | None, quotes: Sequence[str] | None) -> list[tuple[str, str]]:
    """`--source` and `--quote` come in pairs: the i-th quote is the text expected at the i-th source."""
    urls, quotes = list(urls or []), list(quotes or [])
    if len(urls) != len(quotes):
        raise UsageError(
            f"--source and --quote come in pairs (the i-th --quote is the text expected at the i-th --source): got {len(urls)} --source and {len(quotes)} --quote"
        )
    return list(zip(urls, quotes))


# ----------------------------------------------------------------------------- the allowlist of official sources
def _plain_host(host) -> str | None:
    """The lower-case ASCII host name, or None for anything that is not a plain public-style name (IDN, port, IP, empty)."""
    text = str(host or "").strip().lower().rstrip(".")
    if not text or not text.isascii() or ":" in text or any(label.startswith("xn--") for label in text.split(".")):
        return None
    labels = text.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels) or labels[-1].isdigit():
        return None
    return text


@dataclass(frozen=True)
class Entry:
    """One listed host: its organisation, the group that counts it as one source, whether subdomains are covered, its denied paths."""

    host: str
    org: str
    group: str
    subdomains: bool = False
    deny: tuple[str, ...] = ()


def _segments(path) -> list[str]:
    """The path segments of a URL as the denylist reads them: percent-decoded twice, lower-case, without `;params`, empty and `.` segments."""
    text = unicodedata.normalize("NFKC", unquote(unquote(str(path or "")))).replace("\\", "/")
    found = []
    for raw in text.split("/"):
        segment = raw.split(";", 1)[0].strip().casefold()
        segment = segment.rstrip(".") or segment  # "answers." is "answers"; "." and ".." stay what they are
        if segment not in ("", "."):
            found.append(segment)
    return found


def _path_denied(segments: list[str], rule: str) -> bool:
    """A rule ending in `/` matches whole segments (`/r/`); one without it matches any segment starting with it (`/forum`)."""
    parts = rule.strip("/").casefold().split("/")
    whole = rule.endswith("/")
    for i in range(len(segments) - len(parts) + 1):
        window = segments[i : i + len(parts)]
        if window[:-1] == parts[:-1] and (window[-1] == parts[-1] if whole else window[-1].startswith(parts[-1])):
            return True
    return False


@dataclass(frozen=True)
class Allowlist:
    """Official sources. A host matches on its EXACT name (a subdomain only when its entry sets `subdomains`); a path with a
    denied segment (the global list or the entry's own) is never official."""

    entries: tuple[Entry, ...] = ()
    deny_paths: tuple[str, ...] = ()
    error: str = ""

    @classmethod
    def of(cls, mapping: dict, extra: Sequence[tuple[str, str]] = (), *, subdomains: Sequence[str] = (), groups: dict | None = None,
           deny: dict | None = None, deny_paths: Sequence[str] = ()) -> "Allowlist":
        """`mapping` is {org: [hosts]}; `extra` more (org, host) pairs; `subdomains` the hosts that also cover their subdomains;
        `groups` {org: group}; `deny` {org: [path rules]}; `deny_paths` the global path rules."""
        groups, deny = groups or {}, deny or {}
        pairs = [(org, host) for org, hosts in mapping.items() for host in hosts] + list(extra)
        entries = tuple(Entry(host, org, groups.get(org, org), host in subdomains, tuple(deny.get(org, ()))) for org, host in pairs)
        return cls(entries, tuple(deny_paths))

    def lookup(self, host, path: str | None = None) -> Entry | None:
        """The entry covering `host` (and `path`, when given), or None."""
        text = _plain_host(host)
        if text is None:
            return None
        for entry in self.entries:
            if text == entry.host or (entry.subdomains and text.endswith("." + entry.host)):
                if path is not None and self.denied_by(entry, path):
                    return None
                return entry
        return None

    def denied_by(self, entry: Entry, path) -> str | None:
        """The path rule that makes `path` user content on this entry's host, or None. A path with a control character
        (`%00` and friends) is refused outright: no official page needs one, and servers read it differently."""
        decoded = unquote(unquote(str(path or "")))
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in decoded):
            return "control character"
        segments = _segments(path)
        return next((rule for rule in (*self.deny_paths, *entry.deny) if _path_denied(segments, rule)), None)

    def org_of(self, host, path: str | None = None) -> str | None:
        entry = self.lookup(host, path)
        return entry.org if entry else None

    def group_of(self, host, path: str | None = None) -> str | None:
        entry = self.lookup(host, path)
        return entry.group if entry else None

    def org_of_url(self, url) -> str | None:
        try:
            parts = urlsplit(str(url))
            return self.org_of(parts.hostname, parts.path)
        except ValueError:
            return None


def _strings(value, what: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item.startswith("/") and item.strip("/") for item in value):
        raise ValueError(f"bad {what}")
    return value


def load_allowlist(path=None) -> Allowlist:
    """`config/fp-sources.toml` as an Allowlist. A missing, unreadable or malformed file is an EMPTY list with the reason:
    no source is official then, so every claim is rejected (fail closed)."""
    where = Path(path) if path else Paths.from_env().root / FP_SOURCES_FILE
    try:
        raw = tomllib.loads(where.read_text(encoding="utf-8"))
        global_deny = _strings(raw.get("deny_paths", []), "deny_paths")
        entries = []
        for item in raw["source"]:
            org = item["org"]
            hosts = item["hosts"]
            group = item.get("group", org)
            wide = item.get("subdomains", False)
            if (not isinstance(org, str) or not org.strip() or not isinstance(hosts, list) or not hosts or not isinstance(group, str)
                    or not group.strip() or not isinstance(wide, bool)):
                raise ValueError("bad entry")
            deny = _strings(item.get("deny_paths", []), "deny_paths")
            for host in hosts:
                clean = _plain_host(host) if isinstance(host, str) else None
                if clean is None or clean != host:
                    raise ValueError(f"bad host {host!r}")
                entries.append(Entry(clean, org.strip(), group.strip(), wide, tuple(deny)))
    except (OSError, ValueError, KeyError, TypeError) as exc:  # TOMLDecodeError is a ValueError
        return Allowlist((), (), f"{FP_SOURCES_FILE} could not be read ({type(exc).__name__}): no source is official until it is fixed")
    return Allowlist(tuple(entries), tuple(global_deny))


def validate_sources(sources) -> list[tuple[str, str]]:
    """Check every (url, quote) pair before anything is fetched or written; returns the cleaned pairs."""
    pairs = list(sources or [])
    if len(pairs) > MAX_SOURCES:
        raise UsageError(f"give at most {MAX_SOURCES} --source/--quote pairs (two sources on different domains are enough)")
    cleaned = []
    for url, quote in pairs:
        link = _plain_https((url or "").strip(), "--source")
        if registrable_domain(urlsplit(link).hostname) is None:
            raise UsageError("--source must use a public host name (a domain such as docs.python.org), not an IP address or a local name")
        try:
            port = urlsplit(link).port
        except ValueError:
            port = -1
        if port not in (None, 443):
            raise UsageError("--source must use the default https port 443")
        text = " ".join((quote or "").split())
        if len(text) < MIN_QUOTE:
            raise UsageError(f"--quote must be the exact sentence of the page, at least {MIN_QUOTE} characters (got {len(text)})")
        if len(text) > MAX_QUOTE:
            raise UsageError(f"--quote must be at most {MAX_QUOTE} characters (got {len(text)}): quote the one sentence that backs the claim")
        cleaned.append((link, text))
    return cleaned


# ----------------------------------------------------------------------------- the page as a reader sees it
_TYPOGRAPHY = str.maketrans({"\u2018": "'", "\u2019": "'", "\u201a": "'", "\u201c": '"', "\u201d": '"', "\u201e": '"', "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2212": "-"})
_INVISIBLE = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"))
# Elements whose content is never shown as page text, whatever their attributes say.
_NEVER_SHOWN = frozenset({"script", "style", "noscript", "template", "title", "textarea"})
_VOID = frozenset("area base br col embed hr img input link meta param source track wbr".split())
_ZERO_SIZE = re.compile(r"0+(?:\.0+)?[a-z%]*")
# The negations that turn a sentence around ("do not", "must not" and "should not" are all `not`), each kept apart so a quote that
# already contains one (a rule such as "do not use shell=True") is not read as negated by its own words.
_NEGATIONS = {
    "not": re.compile(r"\bnot\b"),
    "never": re.compile(r"\bnever\b"),
    "no longer": re.compile(r"\bno longer\b"),
    "n't": re.compile(r"n't\b"),
    "cannot": re.compile(r"\bcannot\b"),
    "no": re.compile(r"\bno\b"),
    "without": re.compile(r"\bwithout\b"),
    "avoid": re.compile(r"\bavoid(?:s|ed|ing)?\b"),
    "neither": re.compile(r"\bneither\b"),
    "nor": re.compile(r"\bnor\b"),
}
_SENTENCE_END = re.compile(r"[.!?]\s")
# Abbreviations whose dot does not end a sentence: masked before the sentence is cut, so "not safe, e.g. <quote>" stays one sentence.
_ABBREVIATIONS = re.compile(r"\b(?:e\.g|i\.e|etc|vs|cf|approx|incl|resp|ca)\.(?=\s)")


class PageTooComplex(RuntimeError):
    """A page could not be turned into text within the parse budget or the nesting limit."""


def _fold(text: str, unescape: bool = True) -> str:
    """Whitespace, HTML entities, case and typographic quotes/dashes normalized, so only the words have to match."""
    if unescape:
        text = html.unescape(text)
    text = unicodedata.normalize("NFKC", text).translate(_TYPOGRAPHY).translate(_INVISIBLE)
    return " ".join(text.casefold().split())


def _hidden_by_style(style: str) -> bool:
    """display:none, visibility:hidden or a zero font-size in an inline style (split by hand: no backtracking regex)."""
    for declaration in style[:4096].split(";"):
        name, _, value = declaration.partition(":")
        name, value = name.strip().lower(), value.replace("!important", "").strip().lower()
        if (name == "display" and value == "none") or (name == "visibility" and value == "hidden") or (name == "font-size" and _ZERO_SIZE.fullmatch(value)):
            return True
    return False


def _hidden(tag: str, attrs) -> bool:
    if tag in _NEVER_SHOWN:
        return True
    for name, value in attrs:
        name = name.lower()
        if name == "hidden" or (name == "aria-hidden" and (value or "").strip().lower() == "true") or (name == "style" and _hidden_by_style(value or "")):
            return True
    return False


class _VisibleText(HTMLParser):
    """Collects only the text a reader sees: nothing from hidden elements, scripts, styles, titles, comments or templates."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, bool]] = []
        self.open: Counter = Counter()
        self.hidden_depth = 0
        self.pieces: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in _VOID:
            return
        if len(self.stack) >= MAX_DEPTH:
            raise PageTooComplex("the page is nested too deeply to be a document")
        hidden = _hidden(tag, attrs)
        self.stack.append((tag, hidden))
        self.open[tag] += 1
        self.hidden_depth += hidden

    handle_startendtag = handle_starttag  # HTML ignores the slash of `<div/>`; void elements never open

    def handle_endtag(self, tag):
        if not self.open[tag]:
            return  # an end tag nobody opened closes nothing
        while True:
            name, hidden = self.stack.pop()
            self.open[name] -= 1
            self.hidden_depth -= hidden
            if name == tag:
                return

    def handle_data(self, data):
        if not self.hidden_depth:
            self.pieces.append(data)


def page_texts(markup: str) -> tuple[str, str]:
    """The visible text of a page, normalized, in two readings: tags replaced by a space and tags removed (`<a>x</a>,`).

    The parser runs in chunks under PARSE_BUDGET and is never closed: whatever is still open at the end (an unterminated
    tag, comment or script) is dropped, never guessed. Raises PageTooComplex when the budget or nesting limit is exceeded.
    """
    parser = _VisibleText()
    deadline = time.monotonic() + PARSE_BUDGET
    try:
        for start in range(0, len(markup), PARSE_CHUNK):
            if time.monotonic() >= deadline:
                raise PageTooComplex(f"the page needs more than the parse budget ({PARSE_BUDGET:g} s) to read")
            parser.feed(markup[start : start + PARSE_CHUNK])
    except (AssertionError, ValueError, RecursionError) as exc:
        raise PageTooComplex(f"the page cannot be parsed ({type(exc).__name__})") from exc
    return _fold(" ".join(parser.pieces), unescape=False), _fold("".join(parser.pieces), unescape=False)


def _negated(text: str, start: int, end: int, wanted: str) -> bool:
    """True when the sentence of the quote at text[start:end] holds a negation (not, never, no longer, n't, cannot) before OR after
    the quote, unless the quote itself already contains that negation word."""
    masked = _ABBREVIATIONS.sub(lambda m: m.group(0).replace(".", "_"), text)
    lead = _SENTENCE_END.split(masked[max(0, start - SENTENCE_WINDOW) : start])[-1]
    after = masked[end : end + SENTENCE_WINDOW]
    stop = _SENTENCE_END.search(after)
    tail = after[: stop.start() + 1] if stop else after
    # The lead and the tail lie outside the quote, so a negation there negates it even when the quote holds the same word.
    return any(rx.search(lead) or rx.search(tail) for rx in _NEGATIONS.values())


def _occurrences(text: str, wanted: str) -> list[int]:
    found = []
    start = text.find(wanted)
    while start >= 0 and len(found) < MAX_QUOTE_HITS:
        found.append(start)
        start = text.find(wanted, start + len(wanted))
    return found


def quote_status(quote: str, texts: Sequence[str]) -> str:
    """verified | negated | missing. Negated when any inspected occurrence of the quote has a negation in its sentence."""
    wanted = _fold(quote)
    if not wanted:
        return "missing"
    for text in texts:
        starts = _occurrences(text, wanted)
        if starts:
            return "negated" if any(_negated(text, at, at + len(wanted), wanted) for at in starts) else "verified"
    return "missing"


def quote_in_page(quote: str, markup: str) -> bool:
    return quote_status(quote, page_texts(markup)) == "verified"


def _alnum(text: str) -> str:
    return re.sub(r"[\W_]+", "", _fold(text))


def quote_echoed_by_url(url: str, quote: str) -> bool:
    """True when the quote can be read out of the URL itself (path, query or fragment, URL-decoded): a page that merely
    echoes what was asked for proves nothing."""
    parts = urlsplit(url)
    target = unquote_plus(unquote_plus(f"{parts.path} {parts.query} {parts.fragment}"))
    wanted = _alnum(quote)
    return len(wanted) >= 8 and wanted in _alnum(target)


def anchors_in(texts: Sequence[str], anchors: Sequence[str]) -> list[str]:
    """The anchors the page mentions as whole words (CWE-89 is not CWE-891), case-insensitively."""
    hits = []
    for anchor in anchors:
        needle = _fold(anchor)
        if needle and any(re.search(r"(?<!\w)" + re.escape(needle) + r"(?!\w)", text) for text in texts):
            hits.append(anchor)
    return hits


def anchors_near_quote(quote: str, texts: Sequence[str], anchors: Sequence[str]) -> list[str]:
    """The anchors found in the quote itself or within ANCHOR_WINDOW characters either side of any inspected occurrence of it in the
    visible text: a mention in a footer or a menu far from the quoted sentence says nothing about the sentence."""
    wanted = _fold(quote)
    for text in texts:
        starts = _occurrences(text, wanted) if wanted else []
        if starts:
            return anchors_in([text[max(0, at - ANCHOR_WINDOW) : at + len(wanted) + ANCHOR_WINDOW] for at in starts], anchors)
    return []


_STRONG_ID = re.compile(r"(?:CWE-\d+|CVE-\d{4}-\d{4,}|GHSA(?:-[2-9cfghjmpqrvwx]{4}){3})", re.IGNORECASE)


def strong_anchor(anchor: str) -> bool:
    """A CWE, CVE or GHSA id: public identifiers a page about the finding names. Rule ids and topics are weaker anchors."""
    return _STRONG_ID.fullmatch(str(anchor)) is not None


@dataclass(frozen=True)
class SourceResult:
    """What fetching one `--source` showed. `status` is verified | quote_missing | negated | no_anchor | not_official |
    quote_in_url | duplicate_quote | proxied | http_error | unreachable | refused | redirected | unreadable | unavailable (offline)."""

    url: str
    domain: str
    quote: str
    status: str
    http_status: int | None = None
    detail: str = ""
    org: str = ""
    anchors: tuple[str, ...] = ()
    group: str = ""  # the independence group of the organisation (defaults to the organisation)

    @property
    def verified(self) -> bool:
        return self.status == "verified"

    def as_dict(self) -> dict:
        return {"url": self.url, "domain": self.domain, "org": self.org, "quote": self.quote, "status": self.status,
                "http_status": self.http_status, "detail": self.detail, "anchors": list(self.anchors), "group": self.group}

    def line(self) -> str:
        http = f" (HTTP {self.http_status})" if self.http_status else ""
        extra = "" if self.verified else f": {self.detail}"
        found = f"; anchors: {', '.join(self.anchors)}" if self.anchors else ""
        return f"{self.url} ({self.domain}) {self.status}{http}{extra}{found}"


def _mark_duplicate_quotes(results: list[SourceResult]) -> list[SourceResult]:
    """The same quote used for two sources backs the claim once: later verified sources with a seen quote do not count."""
    seen: set[str] = set()
    out = []
    for result in results:
        key = _alnum(result.quote)
        if result.verified and key in seen:
            result = replace(result, status="duplicate_quote", detail="the same quote was already used for another source: it counts once")
        elif result.verified:
            seen.add(key)
        out.append(result)
    return out


def topic_path(results: Sequence[SourceResult], strong: Sequence[str]) -> bool:
    """True when the finding has a CWE/CVE/GHSA id but at least one counted source is anchored only by a topic: then the claim rests
    on the topic path and needs MIN_TOPIC_GROUPS groups. A finding with no such id never uses it (its anchors are a rule id or a topic)."""
    counted = [r for r in results if r.verified]
    return bool(strong) and any(not any(strong_anchor(a) for a in r.anchors) for r in counted)


def assess_sources(results: Sequence[SourceResult], strong: Sequence[str] = ()) -> tuple[bool, str]:
    """(enough, detail): every supplied source verified (a repeated quote aside) and at least MIN_DOMAINS distinct independence GROUPS
    among them (MIN_TOPIC_GROUPS on the topic path: the finding has `strong` ids but no counted source names one near its quote)."""
    if not results:
        return False, (f"not enough groups: needs at least {MIN_DOMAINS} --source/--quote pairs verified from different independence groups "
                       f"({MIN_TOPIC_GROUPS} on the topic path), none given")
    failing = [r for r in results if not r.verified and r.status != "duplicate_quote"]
    if failing:
        return False, "source check failed: " + "; ".join(f"{r.url} {r.status}: {r.detail}" for r in failing)
    counted = [r for r in results if r.verified]
    # Independence is counted by group: mirrors of one registry (NVD, cve.org, MITRE) or of one feed (OSV, OpenSSF) are one source.
    groups = sorted({r.group or r.org for r in counted})
    shown = "; ".join(f"{org} ({', '.join(sorted({r.domain for r in counted if (r.group or r.org) == org}))})" for org in groups)
    on_topic = topic_path(results, strong)
    needed = MIN_TOPIC_GROUPS if on_topic else MIN_DOMAINS
    if len(groups) < needed:
        why = f"topic path: no counted source names {', '.join(strong[:4])} near its quote, so " if on_topic else ""
        return False, f"not enough groups: only {len(groups)} distinct group(s) ({shown}); {why}it needs at least {needed} sources from different groups"
    path = f" on the topic path (no source names {', '.join(strong[:4])})" if on_topic else ""
    return True, f"{len(counted)} sources verified from {len(groups)} distinct groups{path} ({shown})"


def finding_ids(finding: dict) -> list[str]:
    """CVE and GHSA ids of a finding: `vulnerability_ids`, the rule id, the title and the description (public ids only)."""
    sources: list[str] = []
    for item in finding.get("vulnerability_ids") or []:
        sources.append(str(item.get("vulnerability_id", "") if isinstance(item, dict) else item))
    # The description comes last: ids named in the structured fields win when MAX_IDS cuts the list. Only the matched
    # ids are used, so nothing else of the text can leave the machine.
    sources += [str(finding.get("vuln_id_from_tool") or ""), str(finding.get("title") or ""), str(finding.get("description") or "")]
    found: list[str] = []
    for text in sources:
        for match in _ID_IN_TEXT.finditer(text):
            ident = match.group(1)
            ident = ident.upper() if ident[:3].upper() == "CVE" else "GHSA-" + ident[5:].lower()
            if ident not in found:
                found.append(ident)
    return found[:MAX_IDS]


def finding_anchors(finding: dict, topics: Sequence[str] = ()) -> list[str]:
    """What a page may mention to be about THIS finding: its CWE id, its CVE/GHSA ids, its rule id and the validated topics. When the
    finding has a CWE, CVE or GHSA id one of those must be found (a rule id or topic alone is not enough: see `Evidence._source`)."""
    found: list[str] = []
    try:
        cwe = int(finding.get("cwe") or 0)
    except (TypeError, ValueError):
        cwe = 0
    if cwe > 0:
        found.append(f"CWE-{cwe}")
    found += finding_ids(finding)
    rule = str(finding.get("vuln_id_from_tool") or "").strip()
    if len(rule) >= MIN_RULE:
        found.append(rule)
    found += list(topics)
    unique: list[str] = []
    for anchor in found:
        if anchor.casefold() not in {a.casefold() for a in unique}:
            unique.append(anchor)
    return unique


def has_strong_id(finding: dict) -> bool:
    """True when the finding carries a CWE, CVE or GHSA id."""
    try:
        cwe = int(finding.get("cwe") or 0)
    except (TypeError, ValueError):
        cwe = 0
    return cwe > 0 or bool(finding_ids(finding))


def validate_topics(topics, finding: dict) -> list[str]:
    """`--topic` terms: one word of at least MIN_TOPIC characters, not a generic word (TOPIC_STOPLIST), and a WHOLE word of the finding's
    title, description or rule id (case-insensitive), so a topic cannot be invented, or made of a fragment, to make an unrelated page look
    relevant. For a finding with a CWE, CVE or GHSA id a topic is the topic path: it counts only where no source names that id near its
    quote, and then three independence groups are required (see `topic_path`)."""
    cleaned: list[str] = []
    topics = list(topics or [])
    haystack = _fold(" ".join(str(finding.get(key) or "") for key in ("title", "description", "vuln_id_from_tool")))
    for raw in topics:
        term = " ".join(str(raw or "").split())
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?", term) or len(term) < MIN_TOPIC:
            raise UsageError(f"--topic must be ONE word of at least {MIN_TOPIC} characters that names what the finding is about (got {term!r})")
        if term.casefold() in TOPIC_STOPLIST:
            raise UsageError(f"--topic {term!r} is too generic to show that a page is about this finding: name something more specific")
        if not re.search(r"(?<!\w)" + re.escape(_fold(term)) + r"(?!\w)", haystack):
            raise UsageError(f"--topic {term!r} is not a whole word of the finding's title, description or rule id: name what the finding is about")
        if term.casefold() not in {c.casefold() for c in cleaned}:
            cleaned.append(term)
    if len(cleaned) > MAX_TOPICS:
        raise UsageError(f"give at most {MAX_TOPICS} --topic terms")
    return cleaned


# ----------------------------------------------------------------------------- results
@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str
    source: str | None = None

    def as_dict(self) -> dict:
        return {"name": self.name, "status": self.status, "detail": self.detail, "source": self.source}

    def line(self) -> str:
        if self.status == "not_applicable":
            return f"{self.name}=not_applicable"
        source = f" <{self.source}>" if self.source else ""
        return f"{self.name}={self.status} ({self.detail}){source}"


@dataclass(frozen=True)
class Decision:
    """D8: the mechanism always decides, so the outcome is `accepted` or `rejected`, never `proposed`. `transient` is True when the
    only obstacle is a source or feed that did not answer (nothing was contradicted: retry later)."""

    outcome: str  # accepted | rejected
    reasons: tuple[str, ...]
    transient: bool = False


LOW_SEVERITIES = ("Medium", "Low", "Info")
TRANSIENT = "evidence unavailable, retry later"


def needs_sources(severity) -> bool:
    """Everything that is not known to be Medium, Low or Info needs sources: a missing or unknown severity counts as High."""
    return severity not in LOW_SEVERITIES


def _with_source(check: "Check") -> str:
    return f"{check.name}: {check.detail}" + (f" <{check.source}>" if check.source else "")


def _transient_source(result: SourceResult) -> bool:
    """A source that did not answer (or answered 429/5xx) says nothing about the claim: retrying later may settle it."""
    return result.status in ("unreachable", "unavailable") or (result.status == "http_error" and bool(result.http_status) and (result.http_status >= 500 or result.http_status == 429))


def _rejection(definitive: Sequence[str], transient: Sequence[str]) -> Decision:
    reasons = list(definitive)
    if transient:
        reasons.append(f"{TRANSIENT}: " + "; ".join(transient))
    return Decision("rejected", tuple(reasons), transient=bool(transient) and not definitive)


def _check_problems(checks) -> tuple[list[str], list[str]]:
    """(definitive, transient) reasons of the automatic checks. A contradiction (`rejected`), a catalog hit or a score that cannot be
    settled (`needs_human`: KEV, high or missing EPSS, no OSV data to compare) is definitive; a check that could not answer
    (`unavailable`) is transient: it is never a pass."""
    return ([_with_source(c) for c in checks if c.status in ("rejected", "needs_human")],
            [_with_source(c) for c in checks if c.status == "unavailable"])


def check_decision(checks) -> Decision | None:
    """The rejection the automatic checks alone justify, or None when every one is clean."""
    definitive, transient = _check_problems(checks)
    return _rejection(definitive, transient) if definitive or transient else None


def _failing(sources) -> list[SourceResult]:
    return [r for r in sources if not r.verified and r.status != "duplicate_quote"]


def decide(severity: str | None, checks, sources: Sequence[SourceResult] | None = None, strong: Sequence[str] = ()) -> Decision:
    """accepted when every check is clean and the sources hold: for Critical/High (or an unknown severity) every supplied source verified,
    from at least two distinct independence groups (three on the topic path, see `topic_path`); for Medium, Low and Info at least ONE
    verified official source (D9: nothing is closed with zero internet evidence). Anything else is rejected with the exact rule that
    failed; there is no human queue."""
    definitive, transient = _check_problems(checks)
    if not definitive and not transient and needs_sources(severity):
        enough, detail = assess_sources(sources or [], strong)
        if not enough:
            failing = _failing(sources or [])
            if failing and all(_transient_source(r) for r in failing):
                transient.append(detail)
            else:
                definitive.append(f"severity {severity or 'unknown (treated as High)'}: {detail}")
    elif not definitive and not transient and not any(r.verified for r in sources or []):
        wanted = f"severity {severity}: at least one official --source/--quote is required"
        failing = _failing(sources or [])
        if not failing:
            definitive.append(wanted)
        elif all(_transient_source(r) for r in failing):
            transient.append(wanted + "; " + "; ".join(f"{r.url} {r.status}: {r.detail}" for r in failing))
        else:
            definitive.append(wanted + "; none verified: " + "; ".join(f"{r.url} {r.status}: {r.detail}" for r in failing))
    return _rejection(definitive, transient) if definitive or transient else Decision("accepted", ())


# What a judgment record may settle: only an insufficiency of otherwise sound sources (too few groups, no anchor). A source that is
# negated, missing its quote, not official, echoed by its URL, proxied, refused, redirected, unreadable or answering 4xx stays a rejection.
JUDGMENT_SETTLES = frozenset({"verified", "duplicate_quote", "no_anchor"})


def judgment_decision(base: Decision, sources: Sequence[SourceResult]) -> Decision:
    """The decision once a coordinator's judgment record accepted the claim and the automatic decision `base` rejected it (the checks
    were clean). Accepted only when every source result is verified, duplicate_quote or no_anchor and at least one is verified; a source
    that did not answer makes it a transient rejection; any other status keeps `base` (rejected with its rule)."""
    if base.outcome == "accepted" or not sources:
        return base
    hard = [r for r in sources if r.status not in JUDGMENT_SETTLES and not _transient_source(r)]
    if hard:
        return base
    pending = [r for r in sources if _transient_source(r)]
    if pending:
        return _rejection([], [f"{r.url} {r.status}: {r.detail}" for r in pending])
    if any(r.verified for r in sources):
        return Decision("accepted", ())
    return base


# ----------------------------------------------------------------------------- HTTP
class HttpError(RuntimeError):
    """The request could not be completed (network, timeout, server error, oversized or invalid answer)."""


class HttpRefused(HttpError):
    """The request was refused on purpose (not https, a non-public address, a redirect to http)."""


class HttpRedirected(HttpRefused):
    """A redirect led outside what the caller allows (another organisation, another port)."""


@dataclass(frozen=True)
class Response:
    status: int
    payload: object = None
    location: str | None = None
    text: str | None = None  # the decoded body of a page read with `want_text` (None: not read, not text or not a 2xx answer)
    url: str | None = None  # the address that finally answered, after redirects


def _is_public(address) -> bool:
    """A globally routable address; an IPv4-mapped IPv6 address is judged as the IPv4 address it wraps."""
    ip = ipaddress.ip_address(str(address).split("%", 1)[0])
    mapped = getattr(ip, "ipv4_mapped", None)
    return (mapped or ip).is_global


def check_peer_public(sock) -> None:
    """DNS rebinding: the address a socket actually connected to must be public, whatever the name resolved to a moment ago.
    Closes the socket and refuses otherwise."""
    try:
        peer = sock.getpeername()[0]
        public = _is_public(peer)
    except (OSError, ValueError, IndexError):
        sock.close()
        raise HttpRefused("the address the connection went to cannot be verified") from None
    if not public:
        sock.close()
        raise HttpRefused(f"the connection went to a non-public address ({peer})")


class PublicHTTPSConnection(HTTPSConnection):
    """Checks the peer right after the TCP connect, before any TLS byte or request leaves."""

    def _new_conn(self):
        sock = super()._new_conn()
        check_peer_public(sock)
        return sock


class _PublicPool(HTTPSConnectionPool):
    ConnectionCls = PublicHTTPSConnection


class PublicOnlyAdapter(HTTPAdapter):
    """A requests adapter whose https connections refuse a non-public peer (direct connections; a configured proxy is the operator's choice)."""

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {**self.poolmanager.pool_classes_by_scheme, "https": _PublicPool}


def _assert_public(host: str) -> None:
    lowered = host.lower().rstrip(".")
    if lowered == "localhost" or lowered.endswith((".localhost", ".local", ".internal")):
        raise HttpRefused(f"{host} is not a public address")
    try:
        ipaddress.ip_address(lowered)
        addresses = [lowered]
    except ValueError:
        try:
            addresses = [info[4][0] for info in socket.getaddrinfo(lowered, None)]
        except UnicodeError as exc:  # a DNS label over 63 characters, or an empty one: never a valid host name
            raise HttpRefused(f"{host[:80]} is not a valid host name") from exc
        except OSError as exc:
            raise HttpError(f"cannot resolve {host}") from exc
    if not addresses or any(not _is_public(address) for address in addresses):
        raise HttpRefused(f"{host} resolves to a non-public address")


CLIENT_HEADERS = {
    "User-Agent": f"LabSecurity/{__version__} (+https://github.com/mdesantis1984/labsecurity)",
    "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en",
}


class RequestsHttp:
    """`requests` with timeouts, a small retry and no proxy from the environment (only `LABSEC_EVIDENCE_PROXY`)."""

    def __init__(self, *, session=None, retries: int = 2, backoff: float = 0.5, sleep=time.sleep, timeout=(5, 20), proxy: str | None = None):
        import requests

        self._requests = requests
        if session is None:
            session = requests.Session()
            session.mount("https://", PublicOnlyAdapter())  # a connection that lands on a non-public address is refused (DNS rebinding)
        self.session = session
        self.session.trust_env = False
        # Ordinary honest headers: a generic client name with the project page (never an e-mail), the way a browser asks for a page
        # and its language. An unusual agent with `Accept: */*` was answered 403 by https://www.cisa.gov while curl got 200.
        self.session.headers.update(CLIENT_HEADERS)
        self.retries, self.backoff, self.sleep, self.timeout = retries, backoff, sleep, timeout
        chosen = proxy or os.environ.get("LABSEC_EVIDENCE_PROXY")
        self.proxies = {"https": chosen} if chosen else None

    @property
    def proxied(self) -> bool:
        """True when requests go through LABSEC_EVIDENCE_PROXY: the peer check (DNS rebinding) cannot be done on the proxy's far side."""
        return bool(self.proxies)

    def _call(self, method: str, url: str, options: dict, deadline: float | None):
        """`session.request`, bounded by `deadline` including the wait for the status line and headers: a server that drips its headers
        would otherwise hold the call for as long as each single read keeps getting a byte. Without a deadline it is a direct call."""
        if deadline is None:
            return self.session.request(method, url, **options)
        lock = threading.Lock()
        box: dict = {}
        state = {"abandoned": False}

        def run():
            try:
                outcome = self.session.request(method, url, **options)
            except BaseException as exc:  # noqa: BLE001 - handed to the caller's thread
                outcome = exc
            with lock:
                if not state["abandoned"]:
                    box["outcome"] = outcome
                    return
            if hasattr(outcome, "close"):  # answered after the caller gave up: nobody will read it
                try:
                    outcome.close()
                except Exception:  # noqa: BLE001
                    pass

        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        worker.join(max(0.0, deadline - time.monotonic()))
        with lock:
            if "outcome" not in box:
                state["abandoned"] = True
                raise HttpError("the source took too long to answer (the response headers did not arrive within the time budget)")
            outcome = box["outcome"]
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def _send(self, method: str, url: str, json_body, deadline: float | None = None):
        options = {"timeout": self.timeout, "allow_redirects": False, "stream": True}
        if json_body is not None:
            options["json"] = json_body
        if self.proxies:
            options["proxies"] = self.proxies
        reason = "unknown"
        for attempt in range(self.retries + 1):
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise HttpError("the source took too long to answer (time budget exhausted)")
                options["timeout"] = tuple(min(float(t), remaining) for t in self.timeout)
            try:
                response = self._call(method, url, options, deadline)
            except self._requests.RequestException as exc:
                reason = type(exc).__name__
            else:
                if response.status_code != 429 and response.status_code < 500:
                    return response
                reason = f"HTTP {response.status_code}"
                response.close()
            if attempt < self.retries:
                self.sleep(self.backoff * (2**attempt))
        raise HttpError(f"{urlsplit(url).hostname} unreachable ({reason})")

    @staticmethod
    def _read_json(response):
        body = b""
        for chunk in response.iter_content(65536):
            body += chunk
            if len(body) > MAX_BYTES:
                raise HttpError("the answer is larger than the allowed size")
        try:
            return json.loads(body.decode("utf-8")) if body else None
        except (ValueError, UnicodeDecodeError):
            return None

    @staticmethod
    def _read_text(response, deadline: float | None = None) -> str | None:
        """The body as text when it is a text page within the size cap and the deadline; None for any other content type.

        Read in READ_CHUNK pieces by a worker the caller waits for only until the deadline: a server that drips one byte at a
        time, or never answers a read, cannot hold the check past SOURCE_DEADLINE (the worker is told to stop and the response closed)."""
        kind = str(response.headers.get("Content-Type") or "text/plain").split(";", 1)[0].strip().lower()
        if not kind.startswith(TEXT_TYPES):
            return None
        charset = re.search(r"charset=([\w.-]+)", str(response.headers.get("Content-Type") or ""), re.IGNORECASE)
        limit = time.monotonic() + SOURCE_DEADLINE
        if deadline is not None:
            limit = min(limit, deadline)
        chunks: list[bytes] = []
        state = {"size": 0, "error": ""}
        stop = threading.Event()

        def pump():
            try:
                for chunk in response.iter_content(READ_CHUNK):
                    if stop.is_set():
                        return
                    chunks.append(chunk)
                    state["size"] += len(chunk)
                    if state["size"] > MAX_SOURCE_BYTES:
                        state["error"] = "the page is larger than the allowed size"
                        return
            except Exception as exc:  # noqa: BLE001 - any failure of the read ends the check, never the process
                state["error"] = f"the page could not be read ({type(exc).__name__})"

        worker = threading.Thread(target=pump, daemon=True)
        worker.start()
        worker.join(max(0.0, limit - time.monotonic()))
        if worker.is_alive():
            stop.set()
            try:
                response.close()
            except Exception:  # noqa: BLE001
                pass
            raise HttpError("the page took too long to download")
        if state["error"]:
            raise HttpError(state["error"])
        body = b"".join(chunks)
        try:
            return body.decode(charset.group(1) if charset else "utf-8", errors="replace")
        except LookupError:
            return body.decode("utf-8", errors="replace")

    def request(self, method, url, *, json_body=None, want_json=True, want_text=False, follow_redirects=True, public_only=False, hop_ok=None, deadline=None) -> Response:
        """`hop_ok(url)` is asked about EVERY address the request visits, redirects included, before anything is sent to it;
        `deadline` is an absolute `time.monotonic()` time for the whole request (connect, redirects, download)."""
        current = url
        if want_text and deadline is None:
            deadline = time.monotonic() + SOURCE_DEADLINE
        for _ in range(MAX_REDIRECTS + 1):
            parts = urlsplit(current)
            if parts.scheme != "https" or not parts.hostname:
                raise HttpRefused("only https addresses are queried")
            if hop_ok is not None and not hop_ok(current):
                raise HttpRedirected(f"redirected to {parts.hostname}, which is not the cited source (another organisation or port)")
            if public_only:
                _assert_public(parts.hostname)
            response = self._send(method, current, json_body, deadline)
            try:
                location = response.headers.get("Location")
                if response.status_code in (301, 302, 303, 307, 308) and follow_redirects and location:
                    current = urljoin(current, location)
                    continue
                payload = None
                if want_json and method != "HEAD" and not want_text:
                    payload = self._read_json(response)
                    if payload is None and response.status_code < 400:
                        raise HttpError("the answer is not valid JSON")
                text = self._read_text(response, deadline) if want_text and method != "HEAD" and 200 <= response.status_code < 300 else None
                return Response(response.status_code, payload, location, text, current)
            finally:
                response.close()
        raise HttpError("too many redirects")


# ----------------------------------------------------------------------------- cache
class FeedError(RuntimeError):
    """A feed could not be fetched or did not match its schema."""


class FeedUnavailable(RuntimeError):
    """No usable data (fresh or last good) for a feed."""


@dataclass(frozen=True)
class CacheEntry:
    fetched_at: datetime
    data: object


def _parse_time(value) -> datetime | None:
    try:
        stamp = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)


class FeedCache:
    """JSON files `<dir>/<source>.json` (mode 600): `{"version": 1, "entries": {key: {"fetched_at", "data"}}}`.

    Without a directory the cache lives only in memory. A damaged file is ignored; a failed write is never fatal.
    """

    def __init__(self, directory):
        self.directory = Path(directory) if directory else None
        self._memory: dict[str, dict] = {}

    def _load(self, source: str) -> dict:
        if self.directory is None:
            return self._memory.setdefault(source, {})
        try:
            raw = json.loads((self.directory / f"{source}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        entries = raw.get("entries") if isinstance(raw, dict) and raw.get("version") == 1 else None
        return entries if isinstance(entries, dict) else {}

    def get(self, source: str, key: str, validate) -> CacheEntry | None:
        entry = self._load(source).get(key)
        if not isinstance(entry, dict):
            return None
        stamp = _parse_time(entry.get("fetched_at"))
        if stamp is None or "data" not in entry:
            return None
        try:
            valid = validate(entry["data"])
        except (TypeError, ValueError, KeyError, AttributeError):
            valid = False
        return CacheEntry(stamp, entry["data"]) if valid else None

    def put(self, source: str, key: str, data, now: datetime) -> None:
        entries = {
            k: v
            for k, v in self._load(source).items()
            if isinstance(v, dict) and (_parse_time(v.get("fetched_at")) or now) >= now - MAX_STALE
        }
        entries[key] = {"fetched_at": now.isoformat(), "data": data}
        if self.directory is None:
            self._memory[source] = entries
            return
        try:
            private_dir(self.directory)
            fd, tmp = tempfile.mkstemp(prefix=f".{source}-", dir=self.directory)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump({"version": 1, "entries": entries}, handle)
                os.replace(tmp, self.directory / f"{source}.json")
            except BaseException:
                if os.path.exists(tmp):
                    os.unlink(tmp)
                raise
        except OSError:
            return


# ----------------------------------------------------------------------------- feed schemas (bad data = unavailable)
def parse_kev(raw) -> dict:
    if not isinstance(raw, dict):
        raise FeedError("the CISA KEV feed is not a JSON object")
    rows = raw.get("vulnerabilities")
    if not isinstance(rows, list) or not rows:
        raise FeedError("the CISA KEV feed has no vulnerabilities list")
    if raw.get("count") != len(rows):
        raise FeedError("the CISA KEV feed count does not match its entries (truncated?)")
    version = raw.get("catalogVersion")
    if not isinstance(version, str) or not version:
        raise FeedError("the CISA KEV feed has no catalogVersion")
    cves = []
    for row in rows:
        ident = row.get("cveID") if isinstance(row, dict) else None
        if not isinstance(ident, str) or not CVE_ID.match(ident):
            raise FeedError("the CISA KEV feed has an entry without a valid cveID")
        cves.append(ident)
    return {"cves": sorted(set(cves)), "catalog_version": version}


def _valid_kev(data) -> bool:
    return isinstance(data, dict) and isinstance(data.get("catalog_version"), str) and isinstance(data.get("cves"), list) and all(isinstance(c, str) for c in data["cves"])


def parse_epss(raw, requested: list[str]) -> dict[str, dict]:
    if not isinstance(raw, dict) or raw.get("status-code") != 200 or not isinstance(raw.get("data"), list):
        raise FeedError("the FIRST EPSS answer does not match its schema")
    scores: dict[str, dict] = {}
    for row in raw["data"]:
        try:
            ident, score = str(row["cve"]).upper(), float(row["epss"])
        except (KeyError, TypeError, ValueError) as exc:
            raise FeedError("the FIRST EPSS answer has an entry without cve/epss") from exc
        if ident not in requested or not 0.0 <= score <= 1.0:
            raise FeedError("the FIRST EPSS answer has an unexpected cve or a score outside 0..1")
        scores[ident] = {"scored": True, "epss": score, "date": str(row.get("date") or "")}
    return scores


def _valid_epss(data) -> bool:
    if not isinstance(data, dict) or not isinstance(data.get("scored"), bool):
        return False
    return not data["scored"] or (isinstance(data.get("epss"), float) and 0.0 <= data["epss"] <= 1.0)


def parse_osv(status: int, raw, ident: str) -> dict:
    if status == 404:
        return {"found": False}
    if status != 200 or not isinstance(raw, dict):
        raise FeedError(f"OSV answered HTTP {status} without a vulnerability record")
    rid = raw.get("id")
    aliases = raw.get("aliases", [])
    if not isinstance(rid, str) or not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
        raise FeedError("the OSV record does not match its schema")
    if ident.upper() not in {rid.upper(), *(a.upper() for a in aliases)}:
        raise FeedError("the OSV record is for a different id")
    affected = raw.get("affected", [])
    if not isinstance(affected, list):
        raise FeedError("the OSV record has a bad affected list")
    packages = []
    for item in affected:
        if not isinstance(item, dict):
            raise FeedError("the OSV record has a bad affected entry")
        versions = item.get("versions", [])
        if not isinstance(versions, list) or not all(isinstance(v, str) for v in versions):
            raise FeedError("the OSV record has a bad versions list")
        package = item.get("package")
        if isinstance(package, dict) and isinstance(package.get("name"), str) and package["name"]:
            packages.append({"name": package["name"], "versions": versions})
    return {"found": True, "id": rid, "aliases": [a for a in aliases if a.startswith("GHSA-")][:MAX_ALIASES], "affected": packages}


def _valid_osv(data) -> bool:
    if not isinstance(data, dict) or not isinstance(data.get("found"), bool):
        return False
    if not data["found"]:
        return True
    return (
        isinstance(data.get("id"), str)
        and isinstance(data.get("aliases"), list)
        and isinstance(data.get("affected"), list)
        and all(isinstance(p.get("name"), str) and isinstance(p.get("versions"), list) for p in data["affected"])
    )


def _package_key(name: str) -> str:
    return re.sub(r"[-_.]+", "-", str(name).strip().lower())


def _version_key(version: str) -> str:
    return str(version).strip().lower().removeprefix("v")


# ----------------------------------------------------------------------------- the checks
def offline_env() -> bool:
    return os.environ.get("LABSEC_OFFLINE", "").strip().lower() in ("1", "true", "yes")


class Evidence:
    """Runs the checks of one false-positive claim. Inject `http`, `cache`, `offline` and `now` in tests."""

    def __init__(self, http=None, cache: FeedCache | None = None, *, offline: bool | None = None, now=None, epss_threshold: float = EPSS_THRESHOLD,
                 allowlist: Allowlist | None = None):
        self._http = http
        self._allowlist = allowlist
        self.cache = cache if cache is not None else FeedCache(Paths.from_env().evidence_dir)
        self.offline = offline_env() if offline is None else offline
        self.now = now or (lambda: datetime.now(timezone.utc))
        self.epss_threshold = epss_threshold

    @property
    def http(self):
        if self._http is None:
            self._http = RequestsHttp()
        return self._http

    @property
    def allowlist(self) -> Allowlist:
        if self._allowlist is None:
            self._allowlist = load_allowlist()
        return self._allowlist

    @allowlist.setter
    def allowlist(self, value: Allowlist) -> None:
        self._allowlist = value

    # -- plumbing
    def _get(self, url: str, **kwargs) -> Response:
        try:
            return self.http.request("GET", url, **kwargs)
        except HttpError as exc:
            raise FeedError(str(exc)) from exc

    def _cached(self, source: str, key: str, fetch, validate):
        """(data, origin, fetched_at): the cache while fresh, else the network, else the last good copy, else unavailable."""
        now = self.now()
        entry = self._not_future(self.cache.get(source, key, validate), now)
        if entry and now - entry.fetched_at < TTL[source]:
            return entry.data, "cache", entry.fetched_at
        try:
            data = fetch()
        except FeedError as exc:
            if entry and now - entry.fetched_at <= MAX_STALE:
                return entry.data, "stale", entry.fetched_at
            raise FeedUnavailable(str(exc)) from exc
        self.cache.put(source, key, data, now)
        return data, "network", now

    @staticmethod
    def _not_future(entry: CacheEntry | None, now: datetime) -> CacheEntry | None:
        """An entry stamped after `now` (clock skew, a tampered file) has a negative age: it would count as fresh for ever.
        It is neither fresh nor a last-good copy."""
        return entry if entry is not None and entry.fetched_at <= now else None

    @staticmethod
    def _stale(origin: str, fetched_at: datetime) -> str:
        return f" [last good copy from {fetched_at:%Y-%m-%d}: the refresh failed]" if origin == "stale" else ""

    @staticmethod
    def _offline(name: str, source: str) -> Check:
        return Check(name, "unavailable", "offline (LABSEC_OFFLINE=1): the public source was not queried", source)

    # -- entry point
    def check(self, dojo, finding: dict, label: str, evidence_url: str | None) -> list[Check]:
        ids = finding_ids(finding)
        cves = [i for i in ids if i.startswith("CVE-")]
        return [
            self._kev(cves),
            self._epss(cves),
            self._osv(finding, ids, label),
            self._trufflehog(dojo, finding),
            self._evidence_url(evidence_url),
        ]

    # -- D7 sources: the pages the agent cites
    def check_sources(self, sources: Sequence[tuple[str, str]], anchors: Sequence[str] = (), topics: Sequence[str] = ()) -> list[SourceResult]:
        """Fetch each (url, quote) over https and say whether it is an official source, answers 2xx, contains the quote as a reader
        sees it (not negated) and mentions an anchor of the finding. Only the URL is sent. Bounded by TOTAL_DEADLINE altogether."""
        limit = time.monotonic() + TOTAL_DEADLINE
        results = [self._source(url, quote, list(anchors), limit, topics) for url, quote in sources]
        return _mark_duplicate_quotes(results)

    def _source(self, url: str, quote: str, anchors: list[str], limit: float, topics: Sequence[str] = ()) -> SourceResult:
        host = urlsplit(url).hostname
        domain = registrable_domain(host) or str(host)

        who = {"org": "", "group": ""}

        def result(status, detail="", http_status=None, org="", found=()):
            return SourceResult(url, domain, quote, status, http_status, detail, org or who["org"], tuple(found), who["group"])

        if user_content_host(host):
            return result("refused", f"{host} is a hosting platform where anyone can publish: not an official source")
        path = urlsplit(url).path
        entry = self.allowlist.lookup(host, path)
        if entry is None:
            if self.allowlist.error:
                return result("not_official", self.allowlist.error)
            if any(label.startswith("xn--") for label in str(host).split(".")) or not str(host).isascii():
                return result("not_official", "internationalized (xn--) host names are never official sources")
            listed = self.allowlist.lookup(host)
            if listed is not None:
                rule = self.allowlist.denied_by(listed, path)
                return result("not_official", f"{path or '/'} is a user-content path ({rule}) even on the official host {host}: not an official source")
            return result("not_official", f"{host} is not on the official-sources allowlist ({FP_SOURCES_FILE}; hosts match exactly); extending it is a reviewed pull request")
        org = who["org"] = entry.org
        who["group"] = entry.group
        if quote_echoed_by_url(url, quote):
            return result("quote_in_url", "the quote can be read out of the source URL itself: a page that echoes the request proves nothing", org=org)
        if self.offline:
            return result("unavailable", "offline (LABSEC_OFFLINE=1): the source was not fetched", org=org)
        if limit - time.monotonic() <= 0:
            return result("unavailable", "the time budget for all the sources of this claim is exhausted: the source was not fetched", org=org)

        def same_organisation(hop: str) -> bool:
            try:
                port = urlsplit(hop).port
            except ValueError:
                return False
            return port in (None, 443) and self.allowlist.org_of_url(hop) == org

        deadline = min(limit, time.monotonic() + SOURCE_DEADLINE)
        try:
            response = self.http.request("GET", url, want_json=False, want_text=True, public_only=True, hop_ok=same_organisation, deadline=deadline)
        except HttpRedirected as exc:
            return result("redirected", str(exc), org=org)
        except HttpRefused as exc:
            return result("refused", str(exc), org=org)
        except HttpError as exc:
            return result("unreachable", str(exc), org=org)
        if not 200 <= response.status < 300:
            return result("http_error", f"the source answers HTTP {response.status}", response.status, org)
        final = urlsplit(response.url).hostname if response.url else host
        if self.allowlist.org_of_url(response.url or url) != org:
            return result("redirected", f"redirected to {final}, which is not an official page of the cited source's organisation", response.status, org)
        if response.text is None:
            return result("unreadable", "the answer is not a text page within the size limit", response.status, org)
        try:
            texts = page_texts(response.text)
        except PageTooComplex as exc:
            return result("unreadable", str(exc), response.status, org)
        state = quote_status(quote, texts)
        if state == "missing":
            return result("quote_missing", "the page does not contain the quoted text as a reader sees it", response.status, org)
        if state == "negated":
            return result("negated", "the sentence of the quoted text holds a negation (not, never, no longer, n't, cannot): the page may say the opposite", response.status, org)
        found = anchors_near_quote(quote, texts, anchors)
        strong = [a for a in anchors if strong_anchor(a)]
        wanted_topics = {t.casefold() for t in topics}
        near = f"within {ANCHOR_WINDOW} characters of the quoted text"
        if not found:
            if not anchors:
                return result("no_anchor", "the finding has no CWE, CVE/GHSA or rule id to tie a source to it: add --topic <one word of the finding's title, description or rule id>", response.status, org)
            hint = f"; add --topic <one word of the finding's title, description or rule id> and give at least {MIN_TOPIC_GROUPS} sources from different groups" if strong and not wanted_topics else ""
            return result("no_anchor", f"the page mentions none of the finding's anchors ({', '.join(anchors[:6])}) {near}: it is not about this finding{hint}", response.status, org)
        if strong and not any(a in strong or a.casefold() in wanted_topics for a in found):
            return result("no_anchor", f"the finding has {', '.join(strong[:4])}: a source must mention one of them {near}, or a --topic of the finding (then {MIN_TOPIC_GROUPS} groups are required); a rule id alone is not enough", response.status, org)
        if getattr(self.http, "proxied", False):
            return result("proxied", "fetched through LABSEC_EVIDENCE_PROXY: the address the connection reached cannot be checked (peer check), so this source does not count for auto-accept: the claim needs a judgment record (--judgment) or a person (approve-fp)", response.status, org, found)
        return result("verified", "the quote is on the page", response.status, org, found)

    # -- CISA KEV
    def _kev(self, cves: list[str]) -> Check:
        if self.offline:
            return self._offline("kev", KEV_PAGE)
        if not cves:
            return Check("kev", "not_applicable", "the finding has no CVE id")
        try:
            data, origin, fetched = self._cached("kev", "feed", self._fetch_kev, _valid_kev)
        except FeedUnavailable as exc:
            return Check("kev", "unavailable", str(exc), KEV_PAGE)
        known = set(data["cves"])
        hits = [c for c in cves if c in known]
        note = self._stale(origin, fetched)
        if hits:
            return Check("kev", "needs_human", f"{', '.join(hits)} in the CISA Known Exploited Vulnerabilities catalog (exploited in the wild){note}", KEV_PAGE)
        return Check("kev", "pass", f"{', '.join(cves)} not in the CISA KEV catalog (version {data['catalog_version']}){note}", KEV_PAGE)

    def _fetch_kev(self) -> dict:
        response = self._get(KEV_URL)
        if response.status != 200:
            raise FeedError(f"CISA KEV answered HTTP {response.status}")
        return parse_kev(response.payload)

    # -- FIRST EPSS
    def _epss(self, cves: list[str]) -> Check:
        source = f"{EPSS_URL}?cve={','.join(cves)}" if cves else EPSS_URL
        if self.offline:
            return self._offline("epss", source)
        if not cves:
            return Check("epss", "not_applicable", "the finding has no CVE id")
        now = self.now()
        scores: dict[str, tuple[dict, str, datetime]] = {}
        missing = []
        for cve in cves:
            entry = self._not_future(self.cache.get("epss", cve, _valid_epss), now)
            if entry and now - entry.fetched_at < TTL["epss"]:
                scores[cve] = (entry.data, "cache", entry.fetched_at)
            else:
                missing.append(cve)
        if missing:
            try:
                response = self._get(f"{EPSS_URL}?cve={','.join(missing)}")
                if response.status != 200:
                    raise FeedError(f"FIRST EPSS answered HTTP {response.status}")
                fetched = parse_epss(response.payload, missing)
            except FeedError as exc:
                for cve in missing:
                    old = self._not_future(self.cache.get("epss", cve, _valid_epss), now)
                    if old is None or now - old.fetched_at > MAX_STALE:
                        return Check("epss", "unavailable", str(exc), source)
                    scores[cve] = (old.data, "stale", old.fetched_at)
            else:
                for cve in missing:
                    data = fetched.get(cve, {"scored": False})
                    self.cache.put("epss", cve, data, now)
                    scores[cve] = (data, "network", now)
        unscored = [c for c in cves if not scores[c][0]["scored"]]
        stale = next((self._stale(o, t) for _, o, t in scores.values() if o == "stale"), "")
        if unscored:
            return Check("epss", "needs_human", f"no EPSS score published for {', '.join(unscored)}{stale}", source)
        top = max(cves, key=lambda c: scores[c][0]["epss"])
        score = scores[top][0]["epss"]
        if score >= self.epss_threshold:
            return Check("epss", "needs_human", f"{top} has EPSS {score:.4f} (>= {self.epss_threshold}): exploitation is likely enough that the claim needs a judgment record (--judgment) or a person (approve-fp){stale}", source)
        return Check("epss", "pass", f"highest EPSS {score:.4f} ({top}) is below {self.epss_threshold}{stale}", source)

    # -- OSV
    def _osv_record(self, ident: str):
        def fetch():
            response = self._get(f"{OSV_URL}{ident}")
            return parse_osv(response.status, response.payload, ident)

        return self._cached("osv", ident, fetch, _valid_osv)

    def _osv(self, finding: dict, ids: list[str], label: str) -> Check:
        if self.offline:
            return self._offline("osv", OSV_PAGE)
        if label not in NOT_PRESENT_LABELS or not ids:
            return Check("osv", "not_applicable", "the label does not claim absence, or the finding has no CVE/GHSA id")
        name, version = finding.get("component_name"), finding.get("component_version")
        if not name or not version:
            return Check("osv", "needs_human", "the finding has no component name and version to compare with the advisory", OSV_PAGE + ids[0])
        want_name, want_version = _package_key(name), _version_key(version)
        seen: list[str] = []
        queue = list(ids)
        found_any, listed, unavailable = False, None, []
        while queue:
            ident = queue.pop(0)
            if ident in seen:
                continue
            seen.append(ident)
            try:
                record, origin, fetched = self._osv_record(ident)
            except FeedUnavailable as exc:
                unavailable.append(f"{ident}: {exc}")
                continue
            if not record["found"]:
                continue
            found_any = True
            same = [p for p in record["affected"] if _package_key(p["name"]) == want_name]
            for package in same:
                if want_version in {_version_key(v) for v in package["versions"]}:
                    return Check(
                        "osv", "rejected",
                        f"OSV lists {name} {version} as affected by {ident}: the component is present in an affected version{self._stale(origin, fetched)}",
                        OSV_PAGE + ident,
                    )
            if same:
                listed = listed or (ident, origin, fetched)
            else:
                queue += [a for a in record["aliases"] if a not in seen]
        if unavailable:
            return Check("osv", "unavailable", "; ".join(unavailable), OSV_PAGE + ids[0])
        if listed:
            ident, origin, fetched = listed
            return Check("osv", "pass", f"OSV does not list {name} {version} as affected by {ident}{self._stale(origin, fetched)}", OSV_PAGE + ident)
        if found_any:
            return Check("osv", "needs_human", f"OSV has no entry for the component {name}: the advisory cannot be compared", OSV_PAGE + ids[0])
        return Check("osv", "needs_human", f"OSV has no record of {', '.join(ids)}: nothing to compare", OSV_PAGE + ids[0])

    # -- TruffleHog (the question goes to DefectDojo, not to the internet)
    def _trufflehog(self, dojo, finding: dict) -> Check:
        path = finding.get("file_path")
        if not path:
            return Check("trufflehog", "not_applicable", "the finding has no file")
        line = finding.get("line") or 0
        try:
            product = dojo.product_of_finding(finding)
            rows = dojo.findings(test__engagement__product=product, active="true", duplicate="false", severity="Critical")
            for row in rows:
                if "trufflehog" in dojo.test_title(row.get("test")).lower() and row.get("file_path") == path and (row.get("line") or 0) == line:
                    where = f"{path}:{line}" if line else path
                    return Check(
                        "trufflehog", "rejected",
                        f"finding #{row['id']} (trufflehog) is a verified secret at {where}: a live credential is never a false positive; rotate it",
                        dojo.finding_url(row["id"]),
                    )
        except DojoError as exc:
            return Check("trufflehog", "unavailable", f"the DefectDojo query failed ({type(exc).__name__})")
        return Check("trufflehog", "pass", "no verified TruffleHog secret at the same file and line in this product")

    # -- evidence URL
    def _evidence_url(self, url: str | None) -> Check:
        if not url:
            return Check("evidence_url", "not_applicable", "no evidence URL given")
        if self.offline:
            return self._offline("evidence_url", url)
        try:
            limit = time.monotonic() + SOURCE_DEADLINE
            response = self.http.request("HEAD", url, want_json=False, public_only=True, deadline=limit)
            if response.status in (403, 405, 501):
                response = self.http.request("GET", url, want_json=False, public_only=True, deadline=limit)
        except HttpRefused as exc:
            return Check("evidence_url", "rejected", f"the evidence URL was refused: {exc}", url)
        except HttpError as exc:
            return Check("evidence_url", "unavailable", f"the evidence URL could not be checked: {exc}", url)
        if response.status < 400:
            return Check("evidence_url", "pass", f"the evidence URL answers HTTP {response.status}", url)
        return Check("evidence_url", "rejected", f"the evidence URL answers HTTP {response.status}", url)
