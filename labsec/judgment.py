"""D9: the judgment record a coordinator writes when the automatic evidence rules cannot settle a false-positive claim.

A harness (a coordinator and subagents) gathers evidence, runs two blind judgment agents on the code and the sources, and the
coordinator records its final decision with `labsec mark-fp <id> --judgment <file.json>`. This module only parses and validates
that file; `labsec.triage` applies it. labsec cannot prove the judges were separate agents: the record is an audited note in
DefectDojo, not a security boundary.

Schema (anything else is a `UsageError`)::

    {"finding_id": 123,
     "judges": [{"name": "judge-a", "verdict": "false_positive" | "true_positive", "rationale": "<40+ characters>",
                 "checked": ["path:line" | "path:a-b", ...]}, <exactly two, distinct names>],
     "coordinator": {"decision": "accept" | "reject", "rationale": "<40+ characters>"},
     "evidence": [{"url": "https://...", "quote": "<the exact sentence>"}, ...],
     "code_evidence": ["path:line", ...]}
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from labsec import evidence as ev
from labsec.project import UsageError

MAX_BYTES = 64 * 1024
MIN_RATIONALE = 40
MAX_RATIONALE = 2000
MAX_NAME = 64
MAX_LOCATIONS = 50
JUDGES = 2
VERDICTS = ("false_positive", "true_positive")
DECISIONS = ("accept", "reject")

_TOP = ("finding_id", "judges", "coordinator", "evidence", "code_evidence")
_JUDGE = ("name", "verdict", "rationale", "checked")
_COORDINATOR = ("decision", "rationale")
_LOCATION = re.compile(r"^(?P<path>[\w./@+-]*[A-Za-z][\w./@+-]*):(?P<first>[0-9]+)(?:-(?P<last>[0-9]+))?$")


@dataclass(frozen=True)
class Judge:
    name: str
    verdict: str
    rationale: str
    checked: tuple[str, ...]


@dataclass(frozen=True)
class Judgment:
    finding_id: int
    judges: tuple[Judge, Judge]
    decision: str
    rationale: str
    evidence: list[tuple[str, str]]
    code_evidence: tuple[str, ...]

    @property
    def unanimous(self) -> bool:
        return self.judges[0].verdict == self.judges[1].verdict

    @property
    def agreement(self) -> str:
        return "unanimous" if self.unanimous else "split"

    def as_summary(self) -> dict:
        """What the JSON of `mark-fp` shows: the names and verdicts, never the rationales."""
        return {"judges": [{"name": j.name, "verdict": j.verdict} for j in self.judges], "agreement": self.agreement, "coordinator": self.decision}

    def check_finding(self, finding: dict) -> None:
        """The record must be about THIS finding and must show that the code of its file was read."""
        if self.finding_id != finding.get("id"):
            raise UsageError(f"the judgment record is about finding_id {self.finding_id}, not finding {finding.get('id')}")
        path = _norm(finding.get("file_path"), finding=True)
        if not path:
            raise UsageError(f"finding {finding.get('id')} has no file path, so a judgment record cannot be tied to its code: a person decides it")
        for judge in self.judges:
            if not _names_file(judge.checked, path):
                raise UsageError(f"judge {judge.name}: checked must include the finding's own file ({path}:<line>)")
        if not _names_file(self.code_evidence, path):
            raise UsageError(f"code_evidence must include the finding's own file ({path}:<line>)")
        if self.decision == "accept" and all(j.verdict == "true_positive" for j in self.judges):
            raise UsageError("the record is inconsistent: both judges ruled true_positive but the coordinator decided accept (a false positive)")


def _norm(path, *, finding: bool = False) -> str:
    """A repository-relative path with `/` separators and no `.` segments. An entry that is absolute or climbs out with `..` has no
    repository-relative form: it normalises to "" and names no file. The finding's own path (`finding=True`) may carry a leading `/`."""
    text = str(path or "").replace("\\", "/").strip()
    if finding:
        text = text.lstrip("/")
    elif text.startswith("/"):
        return ""
    parts = [part for part in text.split("/") if part not in ("", ".")]
    return "" if ".." in parts else "/".join(parts)


def _names_file(locations, path: str) -> bool:
    """True when an entry names the finding's file by its exact repository-relative path (`Repo.cs` or `../Api/Repo.cs` is not `Api/Repo.cs`)."""
    for location in locations:
        found = _LOCATION.match(location)
        if found and _norm(found.group("path")) == path:
            return True
    return False


def _reject_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise UsageError(f"the judgment record repeats the key {key!r} (duplicate keys are ambiguous)")
        seen[key] = value
    return seen


def _no_constants(name):
    raise UsageError(f"the judgment record holds {name}, which is not valid JSON")


def load(path) -> Judgment:
    """Read a judgment file: a regular file of at most 64 KiB, UTF-8 JSON, then `parse`."""
    target = Path(str(path))
    try:
        if not target.is_file():
            raise UsageError(f"the judgment record {target} is not a file")
        with target.open("rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
    except OSError as exc:
        raise UsageError(f"the judgment record {target} cannot be read ({exc.strerror or exc})") from exc
    if len(raw) > MAX_BYTES:
        raise UsageError(f"the judgment record is larger than {MAX_BYTES // 1024} KiB: keep rationales short and quote only what matters")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UsageError("the judgment record must be UTF-8 JSON") from exc
    try:
        data = json.loads(text, object_pairs_hook=_reject_duplicates, parse_constant=_no_constants)
    except RecursionError as exc:
        raise UsageError("the judgment record is not valid JSON (nested too deeply)") from exc
    except ValueError as exc:
        raise UsageError(f"the judgment record is not valid JSON ({exc})") from exc
    return parse(data)


def _object(value, what: str, keys) -> dict:
    if not isinstance(value, dict):
        raise UsageError(f"{what} must be a JSON object")
    unknown = sorted(set(value) - set(keys))
    if unknown:
        raise UsageError(f"{what} has unknown key(s): {', '.join(map(str, unknown))} (allowed: {', '.join(keys)})")
    missing = [k for k in keys if k not in value]
    if missing:
        raise UsageError(f"{what} is missing: {', '.join(missing)}")
    return value


def _text(value, what: str, minimum: int = 1, maximum: int = MAX_RATIONALE) -> str:
    if not isinstance(value, str):
        raise UsageError(f"{what} must be a string")
    text = " ".join(value.split())
    if len(text) < minimum:
        raise UsageError(f"{what} must be at least {minimum} characters of explanation (got {len(text)})" if minimum > 1 else f"{what} must not be empty")
    if len(text) > maximum:
        raise UsageError(f"{what} is too long ({len(text)} > {maximum} characters)")
    return text


def _locations(value, what: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise UsageError(f"{what} must be a non-empty list of \"path:line\" or \"path:first-last\" strings")
    if len(value) > MAX_LOCATIONS:
        raise UsageError(f"{what} lists too many locations ({len(value)} > {MAX_LOCATIONS})")
    cleaned = []
    for item in value:
        text = item.strip() if isinstance(item, str) else ""
        found = _LOCATION.match(text)
        if not found or int(found.group("first")) < 1 or (found.group("last") and int(found.group("last")) < int(found.group("first"))):
            raise UsageError(f"{what}: {item!r} is not a path:line or path:first-last location (the line starts at 1)")
        cleaned.append(text)
    return tuple(cleaned)


def _judge(value, index: int) -> Judge:
    where = f"judges[{index}]"
    row = _object(value, where, _JUDGE)
    name = _text(row["name"], f"{where}.name", maximum=MAX_NAME)
    if not name.isprintable():
        raise UsageError(f"{where}.name must be printable text (no control or invisible characters)")
    if row["verdict"] not in VERDICTS:
        raise UsageError(f"{where}.verdict must be one of: {', '.join(VERDICTS)}")
    rationale = _text(row["rationale"], f"{where}.rationale", MIN_RATIONALE)
    return Judge(name, row["verdict"], rationale, _locations(row["checked"], f"{where}.checked"))


def parse(data) -> Judgment:
    """Validate an already decoded record; raises `UsageError` for anything outside the schema."""
    top = _object(data, "the judgment record", _TOP)
    finding_id = top["finding_id"]
    if isinstance(finding_id, bool) or not isinstance(finding_id, int) or finding_id < 1:
        raise UsageError("finding_id must be the DefectDojo finding id (a positive integer)")
    judges = top["judges"]
    if not isinstance(judges, list) or len(judges) != JUDGES:
        raise UsageError(f"judges must hold exactly {JUDGES} judges (two blind judgment agents)")
    parsed = tuple(_judge(item, i) for i, item in enumerate(judges))
    if parsed[0].name.casefold() == parsed[1].name.casefold():
        raise UsageError("the two judges must have distinct names")
    coordinator = _object(top["coordinator"], "coordinator", _COORDINATOR)
    if coordinator["decision"] not in DECISIONS:
        raise UsageError(f"coordinator.decision must be one of: {', '.join(DECISIONS)}")
    rationale = _text(coordinator["rationale"], "coordinator.rationale", MIN_RATIONALE)
    rows = top["evidence"]
    if not isinstance(rows, list) or not rows:
        raise UsageError("evidence must be a non-empty list of {\"url\": \"https://...\", \"quote\": \"...\"} objects")
    pairs = []
    for i, row in enumerate(rows):
        item = _object(row, f"evidence[{i}]", ("url", "quote"))
        for key in ("url", "quote"):
            if not isinstance(item[key], str):
                raise UsageError(f"evidence[{i}].{key} must be a string")
        pairs.append((item["url"], item["quote"]))
    return Judgment(finding_id, parsed, coordinator["decision"], rationale, ev.validate_sources(pairs), _locations(top["code_evidence"], "code_evidence"))
