"""Evidence checks for false positives (D3) over public feeds (D2).

`labsec mark-fp` does not take the agent's word: the claim is checked against CISA KEV, FIRST EPSS, OSV, the verified
TruffleHog findings of the same product and the evidence URL. Every check answers one of:

  pass | not_applicable        nothing against the claim
  needs_human | unavailable    a person must decide (unavailable = fail closed: bad or missing data is never a pass)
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
import time
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urljoin, urlsplit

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
MIN_DOMAINS = 2
MIN_QUOTE = 20
MAX_QUOTE = 400
MAX_SOURCE_BYTES = 4 * 1024 * 1024
SOURCE_DEADLINE = 30.0  # seconds to read one page, whatever the per-chunk timeout says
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
    b.github.io are both github.io), which can only make a claim need a human, never accept one by mistake.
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
        text = " ".join((quote or "").split())
        if len(text) < MIN_QUOTE:
            raise UsageError(f"--quote must be the exact sentence of the page, at least {MIN_QUOTE} characters (got {len(text)})")
        if len(text) > MAX_QUOTE:
            raise UsageError(f"--quote must be at most {MAX_QUOTE} characters (got {len(text)}): quote the one sentence that backs the claim")
        cleaned.append((link, text))
    return cleaned


_DROP_BLOCKS = re.compile(r"<(script|style|noscript|template)\b.*?</\1\s*>", re.IGNORECASE | re.DOTALL)
_COMMENTS = re.compile(r"<!--.*?-->", re.DOTALL)
_TAGS = re.compile(r"<[^>]*>")
_TYPOGRAPHY = str.maketrans({"\u2018": "'", "\u2019": "'", "\u201a": "'", "\u201c": '"', "\u201d": '"', "\u201e": '"', "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2212": "-"})
_INVISIBLE = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"))


def _fold(text: str) -> str:
    """Whitespace, HTML entities, case and typographic quotes/dashes normalized, so only the words have to match."""
    text = unicodedata.normalize("NFKC", html.unescape(text)).translate(_TYPOGRAPHY).translate(_INVISIBLE)
    return " ".join(text.casefold().split())


def page_texts(markup: str) -> tuple[str, str]:
    """The visible text of a page, normalized, in two readings: tags replaced by a space and tags removed (`<a>x</a>,`)."""
    body = _DROP_BLOCKS.sub(" ", _COMMENTS.sub(" ", markup))
    return _fold(_TAGS.sub(" ", body)), _fold(_TAGS.sub("", body))


def quote_in_page(quote: str, markup: str) -> bool:
    wanted = _fold(quote)
    return bool(wanted) and any(wanted in text for text in page_texts(markup))


@dataclass(frozen=True)
class SourceResult:
    """What fetching one `--source` showed: `status` is verified | quote_missing | http_error | unreachable | refused | redirected |
    unreadable | unavailable (offline)."""

    url: str
    domain: str
    quote: str
    status: str
    http_status: int | None = None
    detail: str = ""

    @property
    def verified(self) -> bool:
        return self.status == "verified"

    def as_dict(self) -> dict:
        return {"url": self.url, "domain": self.domain, "quote": self.quote, "status": self.status, "http_status": self.http_status, "detail": self.detail}

    def line(self) -> str:
        http = f" (HTTP {self.http_status})" if self.http_status else ""
        extra = "" if self.verified else f": {self.detail}"
        return f"{self.url} ({self.domain}) {self.status}{http}{extra}"


def assess_sources(results: Sequence[SourceResult]) -> tuple[bool, str]:
    """(enough, detail): every supplied source verified and at least MIN_DOMAINS distinct registrable domains among them."""
    if not results:
        return False, f"needs at least {MIN_DOMAINS} --source/--quote pairs verified on different domains (none given)"
    failing = [r for r in results if not r.verified]
    if failing:
        return False, "source check failed: " + "; ".join(f"{r.url} {r.status}: {r.detail}" for r in failing)
    domains = sorted({r.domain for r in results})
    if len(domains) < MIN_DOMAINS:
        return False, f"only {len(domains)} distinct domain(s) ({', '.join(domains)}): needs at least {MIN_DOMAINS} sources on different domains"
    return True, f"{len(results)} sources verified on {len(domains)} distinct domains ({', '.join(domains)})"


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
    outcome: str  # accepted | proposed | rejected
    reasons: tuple[str, ...]


def decide(severity: str | None, checks, sources: Sequence[SourceResult] | None = None) -> Decision:
    """rejected when any check contradicts the claim. Otherwise accepted only when every check is clean and, for Critical/High,
    the sources hold: every supplied source verified, on at least two distinct registrable domains. Anything else is proposed."""
    rejected = [f"{c.name}: {c.detail}" for c in checks if c.status == "rejected"]
    if rejected:
        return Decision("rejected", tuple(rejected))
    reasons = []
    if severity in ("Critical", "High"):
        enough, detail = assess_sources(sources or [])
        if not enough:
            reasons.append(f"severity {severity}: {detail}; or a human approves it")
    reasons += [f"{c.name}={c.status}" for c in checks if c.status in ("needs_human", "unavailable")]
    return Decision("proposed" if reasons else "accepted", tuple(reasons))


# ----------------------------------------------------------------------------- HTTP
class HttpError(RuntimeError):
    """The request could not be completed (network, timeout, server error, oversized or invalid answer)."""


class HttpRefused(HttpError):
    """The request was refused on purpose (not https, a non-public address, a redirect to http)."""


@dataclass(frozen=True)
class Response:
    status: int
    payload: object = None
    location: str | None = None
    text: str | None = None  # the decoded body of a page read with `want_text` (None: not read, not text or not a 2xx answer)
    url: str | None = None  # the address that finally answered, after redirects


def _assert_public(host: str) -> None:
    lowered = host.lower().rstrip(".")
    if lowered == "localhost" or lowered.endswith((".localhost", ".local", ".internal")):
        raise HttpRefused(f"{host} is not a public address")
    try:
        addresses = [ipaddress.ip_address(lowered)]
    except ValueError:
        try:
            addresses = [ipaddress.ip_address(info[4][0]) for info in socket.getaddrinfo(lowered, None)]
        except UnicodeError as exc:  # a DNS label over 63 characters, or an empty one: never a valid host name
            raise HttpRefused(f"{host[:80]} is not a valid host name") from exc
        except OSError as exc:
            raise HttpError(f"cannot resolve {host}") from exc
    if not addresses or any(not address.is_global for address in addresses):
        raise HttpRefused(f"{host} resolves to a non-public address")


class RequestsHttp:
    """`requests` with timeouts, a small retry and no proxy from the environment (only `LABSEC_EVIDENCE_PROXY`)."""

    def __init__(self, *, session=None, retries: int = 2, backoff: float = 0.5, sleep=time.sleep, timeout=(5, 20), proxy: str | None = None):
        import requests

        self._requests = requests
        self.session = session or requests.Session()
        self.session.trust_env = False
        self.session.headers["User-Agent"] = f"labsecurity-evidence/{__version__}"
        self.retries, self.backoff, self.sleep, self.timeout = retries, backoff, sleep, timeout
        chosen = proxy or os.environ.get("LABSEC_EVIDENCE_PROXY")
        self.proxies = {"https": chosen} if chosen else None

    def _send(self, method: str, url: str, json_body):
        options = {"timeout": self.timeout, "allow_redirects": False, "stream": True}
        if json_body is not None:
            options["json"] = json_body
        if self.proxies:
            options["proxies"] = self.proxies
        reason = "unknown"
        for attempt in range(self.retries + 1):
            try:
                response = self.session.request(method, url, **options)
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
    def _read_text(response) -> str | None:
        """The body as text when it is a text page within the size cap and the deadline; None for any other content type."""
        kind = str(response.headers.get("Content-Type") or "text/plain").split(";", 1)[0].strip().lower()
        if not kind.startswith(TEXT_TYPES):
            return None
        charset = re.search(r"charset=([\w.-]+)", str(response.headers.get("Content-Type") or ""), re.IGNORECASE)
        deadline = time.monotonic() + SOURCE_DEADLINE
        body = b""
        for chunk in response.iter_content(65536):
            body += chunk
            if len(body) > MAX_SOURCE_BYTES:
                raise HttpError("the page is larger than the allowed size")
            if time.monotonic() > deadline:
                raise HttpError("the page took too long to download")
        try:
            return body.decode(charset.group(1) if charset else "utf-8", errors="replace")
        except LookupError:
            return body.decode("utf-8", errors="replace")

    def request(self, method, url, *, json_body=None, want_json=True, want_text=False, follow_redirects=True, public_only=False) -> Response:
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            parts = urlsplit(current)
            if parts.scheme != "https" or not parts.hostname:
                raise HttpRefused("only https addresses are queried")
            if public_only:
                _assert_public(parts.hostname)
            response = self._send(method, current, json_body)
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
                text = self._read_text(response) if want_text and method != "HEAD" and 200 <= response.status_code < 300 else None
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

    def __init__(self, http=None, cache: FeedCache | None = None, *, offline: bool | None = None, now=None, epss_threshold: float = EPSS_THRESHOLD):
        self._http = http
        self.cache = cache if cache is not None else FeedCache(Paths.from_env().evidence_dir)
        self.offline = offline_env() if offline is None else offline
        self.now = now or (lambda: datetime.now(timezone.utc))
        self.epss_threshold = epss_threshold

    @property
    def http(self):
        if self._http is None:
            self._http = RequestsHttp()
        return self._http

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
    def check_sources(self, sources: Sequence[tuple[str, str]]) -> list[SourceResult]:
        """Fetch each (url, quote) over https and say whether the page answers 2xx and contains the quote. Only the URL is sent."""
        return [self._source(url, quote) for url, quote in sources]

    def _source(self, url: str, quote: str) -> SourceResult:
        host = urlsplit(url).hostname
        domain = registrable_domain(host) or str(host)
        if user_content_host(host):
            return SourceResult(url, domain, quote, "refused", None, f"{host} is a hosting platform where anyone can publish: not an official source")
        if self.offline:
            return SourceResult(url, domain, quote, "unavailable", None, "offline (LABSEC_OFFLINE=1): the source was not fetched")
        try:
            response = self.http.request("GET", url, want_json=False, want_text=True, public_only=True)
        except HttpRefused as exc:
            return SourceResult(url, domain, quote, "refused", None, str(exc))
        except HttpError as exc:
            return SourceResult(url, domain, quote, "unreachable", None, str(exc))
        if not 200 <= response.status < 300:
            return SourceResult(url, domain, quote, "http_error", response.status, f"the source answers HTTP {response.status}")
        final = registrable_domain(urlsplit(response.url).hostname) if response.url else domain
        if final != domain:
            return SourceResult(url, domain, quote, "redirected", response.status, f"redirected to another domain ({final}): that is not the cited source")
        if response.text is None:
            return SourceResult(url, domain, quote, "unreadable", response.status, "the answer is not a text page within the size limit")
        if not quote_in_page(quote, response.text):
            return SourceResult(url, domain, quote, "quote_missing", response.status, "the page does not contain the quoted text")
        return SourceResult(url, domain, quote, "verified", response.status, "the quote is on the page")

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
            return Check("epss", "needs_human", f"{top} has EPSS {score:.4f} (>= {self.epss_threshold}): exploitation is likely enough that a human must decide{stale}", source)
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
            response = self.http.request("HEAD", url, want_json=False, public_only=True)
            if response.status in (403, 405, 501):
                response = self.http.request("GET", url, want_json=False, public_only=True)
        except HttpRefused as exc:
            return Check("evidence_url", "rejected", f"the evidence URL was refused: {exc}", url)
        except HttpError as exc:
            return Check("evidence_url", "unavailable", f"the evidence URL could not be checked: {exc}", url)
        if response.status < 400:
            return Check("evidence_url", "pass", f"the evidence URL answers HTTP {response.status}", url)
        return Check("evidence_url", "rejected", f"the evidence URL answers HTTP {response.status}", url)
