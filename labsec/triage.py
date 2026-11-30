"""Triage over the DefectDojo API: list findings compactly, classify, mark false positives (with a reason).

Rules: the agent can mark a false positive only with a closed justification label, a verifiable file:line reason and
evidence checks against public data (see `labsec.evidence`). The mechanism always decides (D8): a claim is ACCEPTED (closed)
when every automatic check is clean and, for Critical/High, enough fetched official sources hold it, and otherwise REJECTED
(nothing written, the finding stays open and must be fixed). No new claim waits for a human: `approve-fp` / `reject-fp` only
act on proposals that older versions left behind, as an optional manual override. The agent can revert its own marks and
NEVER accepts a risk. Nothing here reads raw reports or prints descriptions/payloads.
"""

from __future__ import annotations

import getpass
import os
import pwd
import re
from datetime import timedelta
from datetime import datetime, timezone

from labsec import evidence as ev
from labsec.dojo import SEVERITY_BLOCKING, DojoClient, DojoNotFound
from labsec.knowledge import explanation  # noqa: F401  (re-exported for callers)
from labsec.project import UsageError
from labsec.redact import redact

TAG_FP = "labsec-fp"
TAG_TP = "labsec-triaged-tp"
TAG_CONFIRM = "labsec-to-confirm"
TAG_FP_PROPOSED = "labsec-fp-proposed"
LABSEC_TAGS = (TAG_FP, TAG_TP, TAG_CONFIRM, TAG_FP_PROPOSED)

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
_SEV_RANK = {name: index for index, name in enumerate(SEVERITIES)}
VIEWS = ("open", "new", "blocking")
STATES = ("untriaged", "true-positive", "to-confirm", "false-positive", "risk-accepted")

FINDINGS_SCHEMA = "labsec.findings/v1"
MARK_SCHEMA = "labsec.mark/v1"
FP_REVIEW_SCHEMA = "labsec.fp-review/v1"

# `path/to/file.ext:42` (or `File.cs:42-50`): the verifiable location a false-positive reason must carry.
FILE_LINE = re.compile(r"(?<![\w./\\-])(?P<path>[\w./\\-]*[A-Za-z][\w./\\-]*):(?P<line>\d+)(?:-\d+)?(?!\d)")
MIN_EXPLANATION = 10
MAX_REASON = 500


def normalize_severity(value: str) -> str:
    for name in SEVERITIES:
        if name.lower() == value.strip().lower():
            return name
    raise UsageError(f"unknown severity {value!r} (use: {', '.join(s.lower() for s in SEVERITIES)})")


def parse_severities(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [normalize_severity(part) for part in raw.split(",") if part.strip()]


# ----------------------------------------------------------------------------- classification
def triage_state(finding: dict) -> str:
    tags = set(finding.get("tags") or [])
    if finding.get("risk_accepted"):
        return "risk-accepted"
    if finding.get("false_p"):
        return "false-positive"
    if TAG_TP in tags:
        return "true-positive"
    # A human cleared the false-positive flag of an agent mark: that is a disagreement, not a new finding.
    if TAG_CONFIRM in tags or TAG_FP in tags or TAG_FP_PROPOSED in tags:
        return "to-confirm"
    return "untriaged"


def is_classified(finding: dict) -> bool:
    return triage_state(finding) != "untriaged"


def is_blocking(finding: dict) -> bool:
    return (
        bool(finding.get("active"))
        and not finding.get("duplicate")
        and finding.get("severity") in SEVERITY_BLOCKING
        and not finding.get("false_p")
        and not finding.get("risk_accepted")
    )


_TRAILING_UUID = re.compile(r"_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


def view_of(dojo, finding: dict) -> dict:
    """Whitelisted, redacted projection of a finding. Descriptions and references never leave the API client."""
    flags = {
        "active": bool(finding.get("active")),
        "false_p": bool(finding.get("false_p")),
        "risk_accepted": bool(finding.get("risk_accepted")),
        "mitigated": bool(finding.get("is_mitigated")),
        "duplicate": bool(finding.get("duplicate")),
    }
    rule = finding.get("vuln_id_from_tool") or None
    return {
        "id": finding["id"],
        "severity": finding.get("severity"),
        "title": redact(_TRAILING_UUID.sub("", str(finding.get("title") or "")))[:200],
        "file": finding.get("file_path"),
        "line": finding.get("line"),
        "cwe": finding.get("cwe") or None,
        "rule": redact(str(rule))[:120] if rule else None,
        "tool": dojo.test_title(finding.get("test")),
        "status": flags,
        "triage": triage_state(finding),
        "url": dojo.finding_url(finding["id"]),
    }


def where(view: dict) -> str:
    location = view.get("file") or "?"
    if view.get("line"):
        location += f":{view['line']}"
    return location


def sort_key(item: dict):
    return (_SEV_RANK.get(item.get("severity"), 99), item.get("id", 0))


# ----------------------------------------------------------------------------- listing
class ProductNotFound(UsageError):
    pass


def product_of(dojo: DojoClient, slug: str) -> dict:
    product = dojo.find_product(slug)
    if product is None:
        raise ProductNotFound(f"no DefectDojo product named {slug!r}: run `bin/scan <project>` first")
    return product


def engagement_run_id(engagement: dict) -> str:
    return str(engagement.get("name", "")).rsplit(" ", 1)[-1]


def select_engagement(dojo: DojoClient, product_id: int, run: str = "latest") -> dict:
    engagements = dojo.engagements(product_id)
    if not engagements:
        raise UsageError("this product has no engagement yet: run `bin/scan <project>` first")
    if run == "latest":
        return max(engagements, key=lambda e: e["id"])
    for engagement in engagements:
        if str(engagement["id"]) == run or engagement_run_id(engagement) == run:
            return engagement
    raise UsageError(f"no engagement matches run {run!r}")


def fetch(dojo: DojoClient, product_id: int, view: str, engagement_id: int | None = None) -> list[dict]:
    """Raw findings for one view: `open` (active, non-duplicate), `new` (the latest run's) or `blocking`."""
    if view not in VIEWS:
        raise UsageError(f"unknown view {view!r}")
    filters = {"active": "true", "duplicate": "false"}
    if view == "new":
        if engagement_id is None:
            raise UsageError("the `new` view needs an engagement")
        filters["test__engagement"] = engagement_id
    else:
        filters["test__engagement__product"] = product_id
    found = dojo.findings(**filters)
    if view == "blocking":
        found = [f for f in found if is_blocking(f)]
    return found


def list_findings(
    dojo: DojoClient,
    slug: str,
    *,
    view: str = "open",
    severities=(),
    untriaged: bool = False,
    limit: int | None = None,
    run: str = "latest",
) -> dict:
    product = product_of(dojo, slug)
    engagement_id = select_engagement(dojo, product["id"], run)["id"] if view == "new" else None
    raw = fetch(dojo, product["id"], view, engagement_id)
    wanted = set(severities)
    if wanted:
        raw = [f for f in raw if f.get("severity") in wanted]
    if untriaged:
        raw = [f for f in raw if not is_classified(f)]
    raw.sort(key=sort_key)
    total = len(raw)
    if limit is not None:
        raw = raw[: max(limit, 0)]
    items = [view_of(dojo, f) for f in raw]
    return {
        "schema": FINDINGS_SCHEMA,
        "project": slug,
        "filter": {"view": view, "severity": [s.lower() for s in severities], "untriaged": untriaged, "limit": limit},
        "total": total,
        "returned": len(items),
        "findings": items,
    }


def render_findings_text(data: dict) -> str:
    f = data["filter"]
    head = f"{data['project']}: {data['total']} {f['view']} finding(s)"
    extras = []
    if f["severity"]:
        extras.append("severity " + ",".join(f["severity"]))
    if f["untriaged"]:
        extras.append("untriaged only")
    if extras:
        head += " (" + "; ".join(extras) + ")"
    lines = [head]
    for item in data["findings"]:
        meta = [item["tool"]]
        if item["cwe"]:
            meta.append(f"CWE-{item['cwe']}")
        if item["rule"] and item["rule"] != item["title"]:
            meta.append(item["rule"])
        flags = [name for name, on in item["status"].items() if on and name in ("false_p", "risk_accepted", "mitigated")]
        flags += [] if item["status"]["active"] else ["inactive"]
        lines.append(
            f"#{item['id']} {item['severity']} {where(item)} {item['title']} [{', '.join(meta)}] "
            f"triage={item['triage']}" + (f" flags={','.join(flags)}" if flags else "")
        )
    if data["returned"] < data["total"]:
        lines.append(f"... {data['total'] - data['returned']} more (raise --limit or narrow the filter)")
    return "\n".join(lines)


# ----------------------------------------------------------------------------- marking
def validate_reason(reason: str | None) -> str:
    """A false-positive reason must name a file:line and say why it is not exploitable. Returns the cleaned text."""
    text = " ".join((reason or "").split())
    if not text:
        raise UsageError("a reason is required: --reason \"<file:line - why it is not exploitable>\"")
    match = FILE_LINE.search(text)
    if not match:
        raise UsageError("the reason must contain a file:line reference (e.g. Api/Program.cs:42 - value is a constant)")
    rest = (text[: match.start()] + " " + text[match.end():]).strip(" -:;,.()[]")
    if len(rest) < MIN_EXPLANATION:
        raise UsageError("the reason must also explain why the finding is not exploitable, not just point at file:line")
    if len(text) > MAX_REASON:
        raise UsageError(f"the reason is too long ({len(text)} > {MAX_REASON} characters)")
    return redact(text)


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _tags_after(finding: dict, add=(), remove=()) -> list[str]:
    tags = [t for t in (finding.get("tags") or []) if t not in remove]
    for tag in add:
        if tag not in tags:
            tags.append(tag)
    return tags


def _load(dojo: DojoClient, finding_id: int) -> dict:
    try:
        return dojo.get_finding(finding_id)
    except DojoNotFound as exc:
        raise UsageError(f"finding {finding_id} does not exist in DefectDojo") from exc


def _result(dojo, finding: dict, action: str, changed: bool, **extra) -> dict:
    out = {"schema": MARK_SCHEMA, "action": action, "changed": changed, **extra}
    out["finding"] = view_of(dojo, finding)
    return out


def _refuse_if_risk_accepted(finding: dict) -> None:
    if finding.get("risk_accepted"):
        raise UsageError(f"finding {finding['id']} is risk-accepted by a human reviewer: LabSecurity does not touch it")


def actor() -> str:
    """Who marks: `LABSEC_ACTOR` or "agent"."""
    return " ".join((os.environ.get("LABSEC_ACTOR") or "agent").split())[:60]


def approver() -> str:
    """Who approves: `LABSEC_ACTOR` or the OS user."""
    name = os.environ.get("LABSEC_ACTOR") or getpass.getuser()
    return " ".join(name.split())[:60]


def os_user() -> str:
    """The operating-system account that ran the command; recorded next to the self-declared `LABSEC_ACTOR`.

    Read from the passwd entry of the real uid, not `getpass.getuser()`, which trusts LOGNAME/USER first.
    """
    try:
        name = pwd.getpwuid(os.getuid()).pw_name
    except Exception:  # noqa: BLE001 - no passwd entry: say so instead of failing the approval
        name = "unknown"
    return " ".join(name.split())[:60]


def review_date(today: str | None = None) -> str:
    base = datetime.strptime(today or _today(), "%Y-%m-%d")
    return (base + timedelta(days=ev.REVIEW_DAYS)).strftime("%Y-%m-%d")


def _checks_text(checks) -> str:
    return "; ".join(c.line() for c in checks if c.status != "not_applicable") or "none applicable"


def _sources_text(results, anchors=()) -> str:
    if not results:
        return ""
    rows = [
        f"[{i}] {r.url} ({r.domain}) {r.status}{f' HTTP {r.http_status}' if r.http_status else ''}"
        + (f": {r.detail}" if not r.verified else "")
        + f' quote: "{r.quote}"'
        + (f" anchor {', '.join(r.anchors)}" if r.anchors else "")
        for i, r in enumerate(results, 1)
    ]
    orgs = sorted({r.org for r in results if r.org})
    tail = f" Domains: {', '.join(sorted({r.domain for r in results}))}."
    if orgs:
        tail += f" Organisations: {'; '.join(orgs)}."
    if anchors:
        tail += f" Anchors: {', '.join(anchors)}."
    return " Evidence sources: " + " ".join(rows) + tail


def _plain(text: str) -> str:
    """Judgment text goes into a note that `_from_notes` parses: no brackets (they could fake a source row) and no double quotes."""
    return " ".join(str(text).replace("[", "(").replace("]", ")").replace('"', "'").split())


def _judgment_text(record) -> str:
    """The whole judgment record as text for the DefectDojo note: both judges, whether they agree, the coordinator, the code evidence."""
    judges = " ".join(
        f'Judge {i} "{_plain(j.name)}" verdict {j.verdict}; checked {", ".join(map(_plain, j.checked))}; rationale: "{_plain(j.rationale)}".'
        for i, j in enumerate(record.judges, 1)
    )
    return (f" Judgment record ({record.agreement}): {judges} Coordinator decision {record.decision}; rationale: \"{_plain(record.rationale)}\"."
            f" Code evidence: {', '.join(map(_plain, record.code_evidence))}.")


def _fp_note(finding_id: int, *, justification, evidence_url, checks, review_by, clean, sources=(), auto=False, anchors=(), strong=(), judgment=None, judged=False, shortfall="") -> str:
    """`judged`: the coordinator's record settled a claim the automatic rules left short (the note starts with JUDGMENT-ACCEPTED); a
    `judgment` with `judged` False was only recorded next to an automatic acceptance."""
    who = actor()
    head = f"LabSecurity {_today()}: marked FALSE POSITIVE by the agent."
    if judged:
        head = (f"JUDGMENT-ACCEPTED ({judgment.agreement}) {head} The coordinator decided with two judgment records, not a person: the automatic "
                f"rules fell short ({shortfall}).")
    elif auto:
        head += f" AUTO-ACCEPTED without a human (Critical/High): {ev.assess_sources(sources, strong)[1]}."
    parts = [head, f"Actor: {who}.", f"OS user: {os_user()}.", f"Justification: {justification}."]
    if evidence_url:
        parts.append(f"Evidence URL: {evidence_url}.")
    parts.append(f"Checks: {_checks_text(checks)}.")
    parts.append(f"Review by: {review_by}.")
    parts.append(f"Reason: {clean}" + _sources_text(sources, anchors))
    parts.append(f"Revert with: labsec unmark-fp {finding_id}")
    text = " ".join(parts)
    if judgment is not None:
        text += _judgment_text(judgment)
    return redact(text)


def mark_false_positive(
    dojo: DojoClient,
    finding_id: int,
    reason: str | None,
    *,
    justification: str | None = None,
    evidence_url: str | None = None,
    sources=None,
    topics=None,
    judgment=None,
    runner=None,
) -> dict:
    """Check the claim against public data and decide it: ACCEPTED (the finding is closed as a false positive) or REJECTED (nothing is
    written; the finding stays open and must be fixed). Never proposed: no outcome waits for a human (D8). A finding that an older
    version left as a proposal is simply decided again.

    `sources` are (url, quote) pairs. A claim whose severity is not known to be Medium or lower is accepted only when every check is
    clean and at least two independence groups of the official-sources allowlist were fetched over https, show their quote as a reader
    sees it, and mention an anchor of the finding near the quote: its CWE/CVE/GHSA id (strong path), or, when no source names it, a
    validated `topics` term with at least three groups (topic path); a finding with no such id anchors by rule id or topic with two
    groups. Medium, Low and Info are accepted on clean checks and at least ONE verified official source (nothing is closed with zero
    internet evidence). A check that cannot answer (offline, feed down) is not evidence: rejected with the reason "evidence unavailable,
    retry later".

    `judgment` (D9, a `labsec.judgment.Judgment`): the coordinator's record after two blind judges. Its evidence pairs are fetched together
    with `sources`. A coordinator "reject" rejects at once. Otherwise the checks and sources decide as always; when that decision accepts, the
    record is only recorded in the note; when it rejects ONLY because the verified sources are insufficient (see `ev.judgment_decision`), the
    coordinator's accept stands (JUDGMENT-ACCEPTED). A check (KEV, EPSS, OSV, a verified secret, unavailable) is never overridden."""
    label = ev.validate_justification(justification)
    pairs = ev.validate_sources(sources)
    if judgment is not None and len(pairs) + len(judgment.evidence) > ev.MAX_SOURCES:
        raise UsageError(f"give at most {ev.MAX_SOURCES} sources in total: the --source/--quote pairs ({len(pairs)}) and the judgment record's evidence "
                         f"({len(judgment.evidence)}) are fetched together")
    url = ev.validate_evidence_url(evidence_url, label, bool(pairs) or judgment is not None)
    clean = validate_reason(reason)
    finding = _load(dojo, finding_id)
    _refuse_if_risk_accepted(finding)
    if judgment is not None:
        judgment.check_finding(finding)
    all_pairs = pairs + (list(judgment.evidence) if judgment is not None else [])
    topic_terms = ev.validate_topics(topics, finding)
    anchors = ev.finding_anchors(finding, topic_terms)
    strong = [a for a in anchors if ev.strong_anchor(a)]
    tags = finding.get("tags") or []
    extra = {"justification": label, "evidence_url": url, "reason": clean, "sources": [], "source_domains": [], "source_orgs": [], "source_groups": [], "anchors": anchors, "auto_accepted": False,
             "judgment_accepted": False, "judgment_recorded": False, "judges_agree": judgment.unanimous if judgment is not None else None}
    if judgment is not None:
        extra["judgment"] = judgment.as_summary()
    if finding.get("false_p"):
        # Already a false positive (by LabSecurity, a legacy mark or a person in the UI): nothing is written or queried.
        # A mark of ours without a recorded justification is legacy: it has no evidence behind it.
        legacy = TAG_FP in tags and _from_notes(_notes_of(dojo, finding_id))["justification"] is None
        return _result(dojo, finding, "mark-fp", False, outcome="already_false_positive", legacy=legacy, checks=[], review_by=None, **extra)
    runner = runner or ev.Evidence()
    check_rows: list[dict] = []
    if judgment is not None and judgment.decision == "reject":
        # The coordinator itself refuses the claim: nothing is fetched, nothing is written.
        reason = f"coordinator rejected: {redact(judgment.rationale)}"
        return _result(dojo, finding, "mark-fp", False, outcome="rejected", checks=[], review_by=None, reasons=[reason], transient=False, **extra)
    checks = runner.check(dojo, finding, label, url)
    check_rows = [c.as_dict() for c in checks]

    def rejected(decision, results=()):
        # Nothing is written: a claim the evidence cannot hold leaves the finding exactly as it was (an old proposal keeps its tags).
        shown = {**extra, "sources": [r.as_dict() for r in results], "source_domains": sorted({r.domain for r in results}),
                 "source_orgs": sorted({r.org for r in results if r.org}), "source_groups": sorted({r.group or r.org for r in results if r.org})}
        return _result(dojo, finding, "mark-fp", False, outcome="rejected", checks=check_rows, review_by=None, reasons=list(decision.reasons), transient=decision.transient, **shown)

    early = ev.check_decision(checks)
    if early:
        # A check already contradicts or cannot settle the claim: nothing is worth fetching and nothing is sent. A judgment never overrides it.
        return rejected(early)
    results = runner.check_sources(all_pairs, anchors=anchors, topics=topic_terms) if all_pairs else []
    decision = ev.decide(finding.get("severity"), checks, results, strong)
    judged, shortfall = False, ""
    if decision.outcome == "rejected" and judgment is not None:
        settled = ev.judgment_decision(decision, results)
        if settled.outcome == "accepted":
            judged, shortfall, decision = True, "; ".join(decision.reasons), settled
        else:
            decision = settled
    if decision.outcome == "rejected":
        return rejected(decision, results)
    review_by = review_date()
    extra["sources"] = [r.as_dict() for r in results]
    extra["source_domains"] = sorted({r.domain for r in results})
    extra["source_orgs"] = sorted({r.org for r in results if r.org})
    extra["source_groups"] = sorted({r.group or r.org for r in results if r.org})
    auto = ev.needs_sources(finding.get("severity")) and not judged
    extra["auto_accepted"] = auto
    extra["judgment_accepted"] = judged
    extra["judgment_recorded"] = judgment is not None
    # Note first: a false positive without its reason would break "verifiable reason".
    dojo.add_note(
        finding_id,
        _fp_note(finding_id, justification=label, evidence_url=url, checks=checks, review_by=review_by, clean=clean, sources=results, auto=auto, anchors=anchors,
                 strong=strong, judgment=judgment, judged=judged, shortfall=shortfall),
    )
    payload = {"false_p": True, "active": False, "tags": _tags_after(finding, add=[TAG_FP], remove=[TAG_TP, TAG_CONFIRM, TAG_FP_PROPOSED])}
    if finding.get("verified"):
        payload["verified"] = False  # DefectDojo rejects verified false positives
    dojo.update_finding(finding_id, payload)
    updated = {**finding, "false_p": True, "active": False, "tags": payload["tags"]}
    return _result(dojo, updated, "mark-fp", True, outcome="accepted", checks=check_rows, review_by=review_by, reasons=[], **extra)


def approve_false_positive(dojo: DojoClient, finding_id: int, who: str | None = None) -> dict:
    """Turn a proposal into a real false positive. Only `labsec approve-fp` after a human typed the id calls this."""
    finding = _load(dojo, finding_id)
    _refuse_if_risk_accepted(finding)
    if TAG_FP_PROPOSED not in (finding.get("tags") or []):
        raise UsageError(f"finding {finding_id} is not a proposed false positive (it has no {TAG_FP_PROPOSED} tag): nothing to approve")
    name = who or approver()
    review_by = review_date()
    dojo.add_note(
        finding_id,
        redact(
            f"LabSecurity {_today()}: false-positive proposal approved by {name} on {_today()}. OS user: {os_user()}. "
            f"Review by: {review_by}. Revert with: labsec unmark-fp {finding_id}"
        ),
    )
    payload = {"false_p": True, "active": False, "tags": _tags_after(finding, add=[TAG_FP], remove=[TAG_FP_PROPOSED, TAG_CONFIRM, TAG_TP])}
    if finding.get("verified"):
        payload["verified"] = False
    dojo.update_finding(finding_id, payload)
    updated = {**finding, "false_p": True, "active": False, "tags": payload["tags"]}
    return _result(dojo, updated, "approve-fp", True, approved_by=name, review_by=review_by)


def recheck_proposal(dojo: DojoClient, finding_id: int, runner=None) -> dict:
    """Run the evidence checks again for a proposal, with the label and evidence URL its note recorded, so the human sees
    today's answer before approving. `outcome` is `rejected` when a check now contradicts the claim."""
    data = proposal(dojo, finding_id)
    label = data["justification"]
    if not label:
        raise UsageError(f"finding {finding_id} has no recorded justification: run `labsec mark-fp {finding_id} --justification ...` again before approving")
    label = ev.validate_justification(label)
    finding = _load(dojo, finding_id)
    checks = (runner or ev.Evidence()).check(dojo, finding, label, data["evidence_url"])
    # Manual override: only a check that CONTRADICTS the claim refuses an approval; the person sees the other answers and decides.
    contradicted = [f"{c.name}: {c.detail}" for c in checks if c.status == "rejected"]
    return {
        "finding": data["finding"],
        "justification": label,
        "outcome": "rejected" if contradicted else "proposed",
        "checks": [c.as_dict() for c in checks],
        "reasons": contradicted,
    }


def recheck_result(recheck: dict) -> dict:
    """The `labsec.mark/v1` answer of an approval refused because a check now rejects the claim."""
    return {"schema": MARK_SCHEMA, "action": "approve-fp", "changed": False, "outcome": "rejected", **{k: recheck[k] for k in ("justification", "checks", "reasons", "finding")}}


def render_recheck_text(recheck: dict) -> str:
    shown = [ev.Check(**c).line() for c in recheck["checks"] if c["status"] != "not_applicable"]
    return "  checked again just now: " + ("; ".join(shown) if shown else "no check applies")


def render_recheck_refusal(recheck: dict) -> str:
    item = recheck["finding"]
    lines = [f"approval refused: #{item['id']} {item['severity']} {where(item)} {item['title']}", render_recheck_text(recheck)]
    for check in recheck["checks"]:
        if check["status"] == "rejected":
            source = f" <{check['source']}>" if check.get("source") else ""
            lines.append(f"  {check['name']}: {check['detail']}{source}")
    lines.append("nothing was changed in DefectDojo; run `labsec reject-fp <id> --note \"...\"` to withdraw the old proposal")
    return "\n".join(lines)


def reject_false_positive(dojo: DojoClient, finding_id: int, note: str | None) -> dict:
    """Withdraw a proposal: the finding stays open, blocking and to confirm. Needs no terminal (it only keeps it blocking)."""
    text = redact(" ".join((note or "").split()))[:MAX_REASON]
    if not text:
        raise UsageError("reject-fp needs --note \"<why the proposal is withdrawn>\"")
    finding = _load(dojo, finding_id)
    _refuse_if_risk_accepted(finding)
    if TAG_FP_PROPOSED not in (finding.get("tags") or []):
        raise UsageError(f"finding {finding_id} is not a proposed false positive (it has no {TAG_FP_PROPOSED} tag)")
    dojo.add_note(finding_id, f"LabSecurity {_today()}: false-positive proposal withdrawn. {text}")
    tags = _tags_after(finding, add=[TAG_CONFIRM], remove=[TAG_FP_PROPOSED])
    dojo.update_finding(finding_id, {"tags": tags})
    return _result(dojo, {**finding, "tags": tags}, "reject-fp", True, note=text)


def unmark_false_positive(dojo: DojoClient, finding_id: int) -> dict:
    finding = _load(dojo, finding_id)
    _refuse_if_risk_accepted(finding)
    if TAG_FP not in (finding.get("tags") or []):
        raise UsageError(
            f"finding {finding_id} was not marked by LabSecurity (no {TAG_FP} tag): change it in the DefectDojo UI"
        )
    if not finding.get("false_p"):
        return _result(dojo, finding, "unmark-fp", False)
    dojo.add_note(finding_id, f"LabSecurity {_today()}: false-positive mark reverted. The finding is open again.")
    # DefectDojo sets is_mitigated when a finding is deactivated as a false positive, so `is_mitigated` is not
    # evidence of a fix here: the next re-scan closes the finding again if the code was really fixed.
    payload = {"false_p": False, "active": True, "tags": _tags_after(finding, remove=[TAG_FP, TAG_FP_PROPOSED])}
    dojo.update_finding(finding_id, payload)
    updated = {**finding, "false_p": False, "active": True, "is_mitigated": False, "tags": payload["tags"]}
    return _result(dojo, updated, "unmark-fp", True)


def _guard_markable(finding: dict) -> None:
    _refuse_if_risk_accepted(finding)
    if finding.get("false_p"):
        raise UsageError(f"finding {finding['id']} is a false positive: run `labsec unmark-fp {finding['id']}` first")


def mark_true_positive(dojo: DojoClient, finding_id: int, note: str | None = None) -> dict:
    finding = _load(dojo, finding_id)
    _guard_markable(finding)
    if TAG_TP in (finding.get("tags") or []):
        return _result(dojo, finding, "mark-tp", False)
    text = f"LabSecurity {_today()}: confirmed TRUE POSITIVE against the real code."
    if note:
        text += f" {redact(' '.join(note.split()))[:MAX_REASON]}"
    dojo.add_note(finding_id, text)
    tags = _tags_after(finding, add=[TAG_TP], remove=[TAG_CONFIRM])
    dojo.update_finding(finding_id, {"tags": tags})
    return _result(dojo, {**finding, "tags": tags}, "mark-tp", True)


def mark_to_confirm(dojo: DojoClient, finding_id: int, note: str | None = None) -> dict:
    finding = _load(dojo, finding_id)
    _guard_markable(finding)
    if TAG_CONFIRM in (finding.get("tags") or []):
        return _result(dojo, finding, "mark-to-confirm", False)
    if note:
        dojo.add_note(finding_id, f"LabSecurity {_today()}: TO CONFIRM. {redact(' '.join(note.split()))[:MAX_REASON]}")
    tags = _tags_after(finding, add=[TAG_CONFIRM], remove=[TAG_TP])
    dojo.update_finding(finding_id, {"tags": tags})  # tag only: no status change
    return _result(dojo, {**finding, "tags": tags}, "mark-to-confirm", True)


def render_mark_text(result: dict) -> str:
    item = result["finding"]
    base = f"#{item['id']} {item['severity']} {where(item)} {item['title']}"
    action = result["action"]
    verbs = {
        "mark-fp": "marked FALSE POSITIVE",
        "unmark-fp": "false-positive mark REVERTED",
        "mark-tp": "marked TRUE POSITIVE",
        "mark-to-confirm": "marked TO CONFIRM",
        "approve-fp": "false positive APPROVED",
        "reject-fp": "false-positive proposal WITHDRAWN",
    }
    if action == "approve-fp":
        lines = [f"{verbs[action]} (approved by {result['approved_by']} on {_today()}): {base}", f"triage={item['triage']} | {item['url']}"]
        lines.append(f"review by: {result['review_by']}")
        lines.append(f"revert: labsec unmark-fp {item['id']}")
        return "\n".join(lines)
    if action == "reject-fp":
        return "\n".join([f"{verbs[action]}: {base}", f"triage={item['triage']} | {item['url']}", f"note: {result['note']}"])
    if action == "mark-fp" and result.get("outcome") == "already_false_positive":
        lines = [f"no change (already a false positive): {base}", f"triage={item['triage']} | {item['url']}"]
        if result.get("legacy"):
            lines.append(
                "this mark has no evidence recorded (legacy): to re-check it, run "
                f"`labsec unmark-fp {item['id']}` and then `labsec mark-fp {item['id']} --justification ...`"
            )
        else:
            lines.append(f"to re-check it, run `labsec unmark-fp {item['id']}` and then `labsec mark-fp {item['id']} --justification ...` again")
        return "\n".join(lines)
    verb = verbs[action] if result["changed"] else f"no change ({verbs[action]} already applied)"
    if result.get("auto_accepted"):
        verb += f" (auto-accepted from {len(result['sources'])} verified sources)"
    elif result.get("judgment_accepted"):
        names = ", ".join(j["name"] for j in result["judgment"]["judges"])
        verb += f" (judgment-accepted, {result['judgment']['agreement']}: {names})"
    lines = [f"{verb}: {base}", f"triage={item['triage']} | {item['url']}"]
    if result.get("reason") and result["changed"]:
        if result.get("justification"):
            lines.append(f"justification: {result['justification']}")
            if result.get("evidence_url"):
                lines.append(f"evidence: {result['evidence_url']}")
            shown = [ev.Check(**c).line() for c in result.get("checks", []) if c["status"] != "not_applicable"]
            if shown:
                lines.append("checks: " + "; ".join(shown))
            lines += [f"source: {_source_line(row)}" for row in result.get("sources", [])]
            lines.append(f"review by: {result['review_by']}")
        lines.append(f"reason: {result['reason']}")
        lines.append(f"revert: labsec unmark-fp {item['id']}")
    return "\n".join(lines)


def _source_line(row: dict) -> str:
    return ev.SourceResult(**row).line()


def proposal(dojo: DojoClient, finding_id: int) -> dict:
    """A proposed false positive as the human must see it before approving."""
    finding = _load(dojo, finding_id)
    _refuse_if_risk_accepted(finding)
    if TAG_FP_PROPOSED not in (finding.get("tags") or []):
        raise UsageError(f"finding {finding_id} is not a proposed false positive (it has no {TAG_FP_PROPOSED} tag): nothing to approve")
    record = _from_notes(_notes_of(dojo, finding_id))
    return {"finding": view_of(dojo, finding), **record}


def render_proposal_text(data: dict) -> str:
    item = data["finding"]
    lines = [
        f"Proposed false positive: #{item['id']} {item['severity']} {where(item)} {item['title']}",
        f"  {item['url']}",
        f"  justification: {data['justification'] or '?'}",
        f"  reason: {data['reason'] or 'no reason recorded'}",
        f"  needs a human because: {data['why'] or 'see the notes in DefectDojo'}",
    ]
    if data["evidence_url"]:
        lines.append(f"  evidence: {data['evidence_url']}")
    return "\n".join(lines)


def render_rejected_text(result: dict) -> str:
    """Why the claim was rejected, one line per failed rule, and what to do next. Nothing was written."""
    item = result["finding"]
    lines = [f"REJECTED false positive: #{item['id']} {item['severity']} {where(item)} {item['title']}"]
    lines += [f"  {reason}" for reason in result.get("reasons") or ["the evidence does not support the claim"]]
    if result.get("transient"):
        lines.append("nothing was changed in DefectDojo: no evidence contradicts the claim yet; retry `labsec mark-fp` when the public sources answer (the finding stays open and blocking until then)")
    else:
        lines.append("nothing was changed in DefectDojo: the finding stays open and blocking; fix the code, then re-run the scan "
                     "(or, if the claim is really a false positive, retry `labsec mark-fp` with official --source/--quote pairs that back it)")
    return "\n".join(lines)


_NOTE_END = (" Evidence sources:", " Revert with:", " Next:", " Judgment record (")


def _notes_of(dojo: DojoClient, finding_id: int) -> list[str]:
    try:
        # DefectDojo lists the newest note first; `_from_notes` wants them oldest first (it walks them backwards to find the newest).
        notes = sorted(dojo.notes(finding_id), key=lambda n: n.get("id") if isinstance(n.get("id"), int) else 0)
        return [str(n.get("entry", "")) for n in notes]
    except Exception:  # noqa: BLE001 - the report must still render without the notes
        return []


_NOTE_HEAD = re.compile(
    r"(?:JUDGMENT-ACCEPTED \((?P<judged>unanimous|split)\) )?LabSecurity [^:\s]+: marked FALSE POSITIVE by the agent\.(?P<auto> AUTO-ACCEPTED without a human \(Critical/High\):)?"
)


def _from_notes(entries: list[str]) -> dict:
    """Newest value of each field recorded by LabSecurity notes (justification, review date, reason, proposal reasons)."""
    record = {"reason": None, "justification": None, "review_by": None, "evidence_url": None, "why": None, "actor": None, "auto_accepted": False, "judgment": None, "sources": []}
    for entry in reversed(entries):
        if "FALSE POSITIVE" not in entry and "false-positive proposal approved" not in entry:
            continue
        if record["reason"] is None and "Reason: " in entry and ("marked FALSE POSITIVE" in entry or "PROPOSED FALSE POSITIVE" in entry):
            reason = entry.split("Reason: ", 1)[1]
            for end in _NOTE_END:
                reason = reason.split(end, 1)[0]
            record["reason"] = redact(reason)[:MAX_REASON]
            # The markers are read from the head LabSecurity writes (`_fp_note`), never from the free text after it.
            head = _NOTE_HEAD.match(entry)
            record["auto_accepted"] = bool(head and head.group("auto"))
            record["judgment"] = head.group("judged") if head else None
            record["sources"] = re.findall(r"\[\d+\] (https://\S+) \(", entry.split(" Evidence sources:", 1)[1]) if " Evidence sources:" in entry else []
        for key, pattern in (
            ("justification", r"Justification: (\w+)\."),
            ("review_by", r"Review by: (\d{4}-\d{2}-\d{2})"),
            ("evidence_url", r"Evidence URL: (\S+?)\. "),
            ("why", r"needs a human: (.*?)\)\. Actor:"),
            ("actor", r"Actor: (.*?)\. (?:OS user|Justification):"),
        ):
            if record[key] is None:
                match = re.search(pattern, entry)
                if match:
                    record[key] = match.group(1)
    # An approval note only carries the new review date: the justification comes from the proposal.
    for entry in reversed(entries):
        if "false-positive proposal approved" in entry:
            match = re.search(r"Review by: (\d{4}-\d{2}-\d{2})", entry)
            if match:
                record["review_by"] = match.group(1)
            break
    return record


def reason_of(dojo: DojoClient, finding_id: int) -> str | None:
    """The reason stored in the LabSecurity note of a false positive (read from DefectDojo notes)."""
    return _from_notes(_notes_of(dojo, finding_id))["reason"]


def fp_record(dojo: DojoClient, finding_id: int, finding: dict | None = None) -> dict:
    """What the notes say about a false positive; `legacy` = marked by LabSecurity before justifications existed."""
    finding = finding or _load(dojo, finding_id)
    record = _from_notes(_notes_of(dojo, finding_id))
    record["legacy"] = TAG_FP in (finding.get("tags") or []) and record["justification"] is None
    return record


def fp_review(dojo: DojoClient, slug: str | None = None) -> dict:
    """Read-only: false positives past their review date and legacy marks that carry no evidence."""
    filters = {"false_p": "true"}
    if slug:
        filters["test__engagement__product"] = product_of(dojo, slug)["id"]
    today = _today()
    due, legacy, auto, judged = [], [], [], []
    for finding in sorted(dojo.findings(**filters), key=sort_key):
        if TAG_FP not in (finding.get("tags") or []):
            continue  # set in the DefectDojo UI by a person: not LabSecurity's to review
        record = fp_record(dojo, finding["id"], finding)
        item = {
            **{k: v for k, v in view_of(dojo, finding).items() if k in ("id", "severity", "title", "file", "line", "url")},
            "reason": record["reason"],
            "justification": record["justification"],
            "review_by": record["review_by"],
        }
        if record["auto_accepted"] and ev.needs_sources(finding.get("severity")):
            auto.append({**item, "status": "auto-accepted", "actor": record["actor"], "sources": record["sources"]})
        if record["judgment"]:
            judged.append({**item, "status": "judgment-accepted", "judges": record["judgment"], "actor": record["actor"]})
        if record["legacy"]:
            legacy.append({**item, "status": "legacy, no evidence"})
        elif record["review_by"] and record["review_by"] <= today:
            due.append({**item, "status": "review-due"})
    return {"schema": FP_REVIEW_SCHEMA, "project": slug, "today": today, "review_due": due, "legacy": legacy, "auto_accepted": auto, "judgment_accepted": judged}


def render_fp_review_text(data: dict) -> str:
    scope = data["project"] or "every product"
    lines = [f"{scope}: {len(data['review_due'])} false positive(s) past their review date, {len(data['legacy'])} legacy mark(s) with no evidence"]
    auto = data.get("auto_accepted") or []
    if auto:
        lines[0] += f", {len(auto)} auto-accepted Critical/High"
    for item in data["review_due"]:
        lines.append(f"#{item['id']} {item['severity']} {where(item)} review due since {item['review_by']} ({item['justification']}): {item['reason']}")
    for item in data["legacy"]:
        lines.append(f"#{item['id']} {item['severity']} {where(item)} legacy, no evidence: {item['reason'] or 'no reason recorded'}")
    judged = data.get("judgment_accepted") or []
    if judged:
        lines[0] += f", {len(judged)} judgment-accepted"
    for item in judged:
        lines.append(
            f"#{item['id']} {item['severity']} {where(item)} judgment-accepted ({item['judges']}) by {item['actor'] or '?'} "
            f"({item['justification']}, review by {item['review_by']}): {item['reason']}"
        )
        lines.append(f"  the coordinator decided with two judgment records (see the note in DefectDojo) | audit it, revert with `labsec unmark-fp {item['id']}`")
    for item in auto:
        lines.append(
            f"#{item['id']} {item['severity']} {where(item)} auto-accepted by {item['actor'] or '?'} ({item['justification']}, review by {item['review_by']}): {item['reason']}"
        )
        lines.append(f"  sources: {', '.join(item['sources']) or 'none recorded'} | audit it, revert with `labsec unmark-fp {item['id']}`")
    if data["review_due"] or data["legacy"]:
        lines.append("re-check each one: `labsec unmark-fp <id>` first, then `labsec mark-fp <id> --justification ...` (mark-fp on a finding that is still a false positive changes nothing)")
    return "\n".join(lines)
