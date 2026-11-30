"""Subcommands of `labsec`: findings, report, mark-fp, approve-fp, reject-fp, unmark-fp, fp-review, mark, tasks, verify-closed, gate.

All of them read and write DefectDojo through its API only (never raw reports), print compact text by default and a
versioned JSON document with `--json`. Exit codes: 0 ok | 1 usage or unknown object | 2 the answer is "no"
(blocked, not mitigated, a false positive rejected by the evidence checks) | 3 lab failure.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from labsec import __version__, evidence, judgment, report, tasks, triage
from labsec.config import Paths
from labsec.dojo import DojoError
from labsec.project import LabNotReady, UsageError, connect, resolve_project
from labsec.redact import redact

SUBCOMMANDS = ("findings", "report", "mark-fp", "approve-fp", "reject-fp", "unmark-fp", "fp-review", "mark", "tasks", "verify-closed", "gate")
ERROR_SCHEMA = "labsec.error/v1"

EXAMPLES = """\
examples:
  labsec findings my-app --blocking --json          what blocks the PR right now
  labsec findings my-app --new --untriaged          new findings that still need a verdict
  labsec report my-app                              markdown report for the conversation; also saved under the data root
  labsec report my-app --pr-body                    counts and links for a PR description
  labsec mark-fp 123 --justification rule_misfire --reason "Api/Repo.cs:42 - the value is a compile-time constant"
  labsec mark-fp 123 --justification rule_misfire --reason "..." --source https://docs.python.org/... --quote "exact text" --source https://docs.docker.com/... --quote "exact text"
  labsec mark-fp 123 --justification rule_misfire --reason "..." --judgment $TMPDIR/judgment.json   a coordinator's record after two blind judges
  labsec approve-fp 123                             optional manual override, in a terminal: only for a proposal an older version left behind
  labsec fp-review my-app                           past review date, legacy marks, auto-accepted Critical/High
  labsec mark 124 --true-positive                   confirmed against the real code
  labsec tasks my-app --out my-app/odd/tasks/security-findings.md
  labsec verify-closed my-app 124 125               after a re-run: which ones are mitigated?
  labsec gate my-app                                pre-PR gate: exit 0 PASS, 2 findings, 3 lab or tool failure
"""


def _print_json(data) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="labsec",
        description="LabSecurity triage, report, tasks and gate (DefectDojo API only; never raw reports).",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"labsec {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="<command>")

    def add(name, help_text, project=True):
        p = sub.add_parser(name, help=help_text, description=help_text)
        if project:
            p.add_argument("project", help="project directory or DefectDojo product slug")
        p.add_argument("--json", action="store_true", help="versioned JSON output")
        return p

    p = add("findings", "compact list of findings (labsec.findings/v1)")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--open", dest="view", action="store_const", const="open", help="active findings of the product (default)")
    group.add_argument("--new", dest="view", action="store_const", const="new", help="active findings first seen in the run")
    group.add_argument("--blocking", dest="view", action="store_const", const="blocking",
                       help="open Critical/High that are neither false positive nor risk accepted")
    p.add_argument("--severity", help="comma list: critical,high,medium,low,info")
    p.add_argument("--untriaged", action="store_true", help="only findings nobody classified yet")
    p.add_argument("--limit", type=int, default=50, help="maximum findings returned (default 50)")
    p.add_argument("--run", default="latest", help="run for --new: latest, an engagement id or a run id")

    p = add("report", "human report of a run: counts, new Critical/High, what blocks, false positives (labsec.report/v1)")
    p.add_argument("--run", default="latest", help="latest, an engagement id or a run id")
    p.add_argument("--pr-body", action="store_true", help="PR description variant: counts and links, no credential paths")
    p.add_argument("--out", metavar="DIR",
                   help="save the report files here instead of <data root>/reports/<repo>-<hash>/<UTC timestamp>/ "
                        "(never inside the scanned repository or LabSecurity's repository)")
    p.add_argument("--no-save", action="store_true", help="print only; write no report files")

    p = add("mark-fp", "claim a false positive: checked against public data and decided at once: accepted or rejected (exit 2, nothing written)", project=False)
    p.add_argument("id", type=int, help="DefectDojo finding id")
    p.add_argument("--justification", metavar="LABEL",
                   help="required: why it is a false positive, one of: " + ", ".join(evidence.JUSTIFICATIONS)
                   + f" (OpenVEX: {evidence.OPENVEX_URL})")
    p.add_argument("--reason", required=True, help='"<file:line> - why it is not exploitable"')
    p.add_argument("--evidence-url", metavar="URL",
                   help="https document backing the claim (must answer); required for "
                        + " and ".join(sorted(evidence.EVIDENCE_REQUIRED)) + " unless a --source/--quote pair is given")
    p.add_argument("--source", action="append", metavar="URL",
                   help="https page of an OFFICIAL source that backs the claim (only hosts of config/fp-sources.toml count: "
                        "docs.python.org, docs.docker.com, owasp.org, cwe.mitre.org, ...; exact hosts, never forums, Q&A, playgrounds "
                        "or mailing lists); repeat it, each followed by its --quote. "
                        "A Critical/High (or unknown-severity) false positive is accepted only with at least 2 "
                        "sources from different independence groups (docs.python.org and peps.python.org are one; NVD, cve.org and "
                        "MITRE are one; OSV and OpenSSF are one), each fetched with a 2xx answer (not through LABSEC_EVIDENCE_PROXY), "
                        "showing its quote as a reader sees it (not hidden, not negated anywhere in its sentence, not echoed by the "
                        "URL, not the same quote twice) and mentioning an anchor of the finding within 500 characters of the quote "
                        "(its CWE or CVE/GHSA id; or, when no source names it, a --topic and then at least 3 groups; a finding with "
                        "no such id: a rule id or a --topic and 2 groups), and clean automatic checks. Otherwise the claim is "
                        "rejected (exit 2, nothing written) with the rule that failed: fix the code. Evidence-based, not a security boundary")
    p.add_argument("--quote", action="append", metavar="TEXT",
                   help="the exact sentence (20 to 400 characters) the page of the matching --source contains; tags, "
                        "entities, case and spacing are ignored when it is looked up")
    p.add_argument("--topic", action="append", metavar="TERM",
                   help="the topic path: one word (6+ characters, not a generic one such as security, docker or command) that is a "
                        "whole word of the finding's title, description or rule id; every counted source page must contain it near "
                        "its quote. For a finding with a CWE, CVE or GHSA id that no source names near its quote this needs at least "
                        "3 groups; for a finding without one, 2; repeatable")

    p.add_argument("--judgment", metavar="FILE",
                   help="a JSON judgment record (at most 64 KiB, UTF-8) written by a coordinator after two blind judges (exactly two judgment agents): "
                        '{"finding_id": N, "judges": [{"name", "verdict": "false_positive"|"true_positive", "rationale" (40+ characters), '
                        '"checked": ["path:line", ...]} x2, distinct names], "coordinator": {"decision": "accept"|"reject", "rationale" (40+)}, '
                        '"evidence": [{"url": "https://...", "quote": "..."}, ...], "code_evidence": ["path:line", ...]}; every judge\'s '
                        "checked and code_evidence must include the finding's own file. A coordinator reject rejects the claim. When the automatic rules reject only "
                        "for lack of evidence (not enough groups, no anchor) and at least one official source is verified, the coordinator's accept "
                        "stands and everything is recorded in the DefectDojo note. A check (KEV, EPSS, OSV, a verified secret, unavailable) or a "
                        "bad source (negated, missing quote, not official...) is never overridden. labsec cannot prove the judges were separate "
                        "agents: the record is audited, not a security boundary. Without a harness a person decides (approve-fp)")

    p = add("approve-fp", "optional manual override: approve a proposal an older version left behind (a person, in an interactive terminal)", project=False)
    p.add_argument("id", type=int, help="DefectDojo finding id")

    p = add("reject-fp", "withdraw an old proposed false positive; the finding stays open and to confirm", project=False)
    p.add_argument("id", type=int, help="DefectDojo finding id")
    p.add_argument("--note", required=True, help="why the proposal is withdrawn")

    p = add("fp-review", "false positives past their review date, legacy marks with no evidence and the auto-accepted Critical/High ones to audit (labsec.fp-review/v1)", project=False)
    p.add_argument("project", nargs="?", help="project directory or product slug (default: every product)")

    p = add("unmark-fp", "revert a false-positive mark made by LabSecurity", project=False)
    p.add_argument("id", type=int, help="DefectDojo finding id")

    p = add("mark", "record the verdict of a triaged finding (tag + note; never closes or accepts anything)", project=False)
    p.add_argument("id", type=int, help="DefectDojo finding id")
    kind = p.add_mutually_exclusive_group(required=True)
    kind.add_argument("--true-positive", action="store_true", help="confirmed against the real code (tag + note)")
    kind.add_argument("--to-confirm", action="store_true", help="doubt: tag only, no status change")
    p.add_argument("--note", help="optional short note stored in DefectDojo")

    p = add("tasks", "generate or close ODD tasks for confirmed true positives (labsec.tasks/v1)")
    p.add_argument("--out", help="ODD task file to write (explicit opt-in; without it nothing is written)")
    p.add_argument("--feature-doc", help="ODD feature document to put the tasks in instead (also explicit opt-in)")
    p.add_argument("--dry-run", action="store_true", help="print the resulting file, write nothing (default without --out)")
    p.add_argument("--close", type=int, metavar="DD_ID", help="mark the task of this finding done (only if mitigated)")
    p.add_argument("--commit", help="fix commit recorded as evidence by --close")

    p = add("verify-closed", "after a re-run: which findings are mitigated now (labsec.verify/v1)")
    p.add_argument("ids", type=int, nargs="+", metavar="dd-id", help="DefectDojo finding ids")

    p = add("gate", "pre-PR gate: lab up, one full lap, PASS or BLOCKED (labsec.gate/v1)")
    p.add_argument("--branch", help="branch label and Gitleaks history (default: current branch)")
    return parser


def make_evidence() -> evidence.Evidence:
    return evidence.Evidence()


TTY_PATH = "/dev/tty"
MAX_ANSWER = 64


def _interactive() -> bool:
    """True only when a person is at a terminal: stdin and stdout are both TTYs."""
    return bool(sys.stdin.isatty() and sys.stdout.isatty())


def _tty_answer(prompt: str, path: str | None = None) -> str:
    """Ask on the controlling terminal and read the answer from it, never from stdin: a pty wired to stdin and stdout by
    another process is not the terminal of a person. Refuses when the device cannot be opened (no controlling terminal)."""
    path = path or TTY_PATH
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOCTTY)
    except OSError as exc:
        raise UsageError(
            f"approve-fp needs a controlling terminal: {path} cannot be opened ({exc.strerror or exc}); a person must run it, an agent cannot"
        ) from exc
    try:
        os.write(fd, prompt.encode("utf-8", "replace"))
        line = bytearray()
        while len(line) < MAX_ANSWER:
            byte = os.read(fd, 1)
            if not byte or byte == b"\n":
                break
            line += byte
        return line.decode("utf-8", "replace").strip()
    finally:
        os.close(fd)


def _approve(dojo, args, as_json: bool) -> int:
    """`approve-fp` is human-only: it needs a terminal, re-runs the evidence checks and takes the finding id typed back on
    /dev/tty. There is no bypass."""
    if not _interactive():
        raise UsageError("approve-fp needs an interactive terminal (stdin and stdout): a person must run it, an agent cannot")
    proposal = triage.proposal(dojo, args.id)
    recheck = triage.recheck_proposal(dojo, args.id, make_evidence())
    if recheck["outcome"] == "rejected":
        if as_json:
            _print_json(triage.recheck_result(recheck))
        else:
            print(f"labsec: {redact(triage.render_recheck_refusal(recheck))}", file=sys.stderr)
        return 2
    shown = sys.stderr if as_json else sys.stdout
    print(triage.render_proposal_text(proposal), file=shown)
    print(triage.render_recheck_text(recheck), file=shown)
    typed = _tty_answer(f"Type the finding id ({args.id}) to approve this false positive: ")
    if typed != str(args.id):
        raise UsageError(f"the id typed did not match {args.id}: nothing was approved")
    result = triage.approve_false_positive(dojo, args.id)
    print(json.dumps(result, indent=2, ensure_ascii=False) if as_json else triage.render_mark_text(result))
    return 0


def _error(message: str, as_json: bool, code: int) -> int:
    clean = redact(message)
    if as_json:
        _print_json({"schema": ERROR_SCHEMA, "error": clean, "exit_code": code})
    else:
        print(f"labsec: {clean}", file=sys.stderr)
    return code


GATE_NO_CATEGORIES = "the gate always runs the full lap: it has no --category or --list-categories option (use `scan --category` for a partial run)"


def _category_option(argv: list[str]) -> bool:
    """True when `argv` carries `--category`, `--list-categories` or an abbreviation of them (argparse accepts prefixes)."""
    for arg in argv:
        name = arg.split("=", 1)[0]
        if len(name) > 3 and name.startswith("--") and ("--category".startswith(name) or "--list-categories".startswith(name)):
            return True
    return False


def dispatch(argv: list[str]) -> int:
    if argv[:1] == ["gate"] and _category_option(argv):
        return _error(GATE_NO_CATEGORIES, "--json" in argv, 1)
    args = build_parser().parse_args(argv)
    as_json = args.json
    if args.command == "gate":
        from labsec.gate import run_gate

        return run_gate(args.project, as_json=as_json, branch=args.branch)
    try:
        return _run(args, as_json)
    except UsageError as exc:
        return _error(str(exc), as_json, 1)
    except tasks.TaskNotClosable as exc:
        if as_json:
            _print_json({"schema": ERROR_SCHEMA, "error": redact(str(exc)), "exit_code": 2, "state": exc.state})
        else:
            print(f"labsec: {redact(str(exc))}", file=sys.stderr)
        return 2
    except (LabNotReady, DojoError) as exc:
        return _error(f"lab failure: {exc}", as_json, 3)


def _run(args, as_json: bool) -> int:
    dojo = connect()
    command = args.command
    if command == "findings":
        project = resolve_project(args.project)
        data = triage.list_findings(
            dojo,
            project.slug,
            view=args.view or "open",
            severities=triage.parse_severities(args.severity),
            untriaged=args.untriaged,
            limit=args.limit,
            run=args.run,
        )
        print(json.dumps(data, indent=2, ensure_ascii=False) if as_json else triage.render_findings_text(data))
        return 0
    if command == "report":
        project = resolve_project(args.project)
        data = report.build_report(dojo, project.slug, args.run)
        if not args.no_save:
            paths = Paths.from_env()
            try:
                directory = report.target_dir(paths, project.slug, project.path, args.out)
            except ValueError as exc:
                raise UsageError(str(exc)) from exc
            report.save(directory, data)
            data["saved_to"] = str(directory)
            print(f"labsec: report saved to {directory}", file=sys.stderr)
        elif args.out:
            raise UsageError("--out and --no-save contradict each other")
        if as_json:
            data["markdown"] = report.render_pr_body(data) if args.pr_body else report.render_markdown(data)
            _print_json(data)
        else:
            print(report.render_pr_body(data) if args.pr_body else report.render_markdown(data))
        return 0
    if command == "approve-fp":
        return _approve(dojo, args, as_json)
    if command == "fp-review":
        slug = resolve_project(args.project).slug if args.project else None
        data = triage.fp_review(dojo, slug)
        print(json.dumps(data, indent=2, ensure_ascii=False) if as_json else triage.render_fp_review_text(data))
        return 0
    if command in ("mark-fp", "unmark-fp", "mark", "reject-fp"):
        if command == "mark-fp":
            record = judgment.load(args.judgment) if args.judgment else None
            result = triage.mark_false_positive(
                dojo, args.id, args.reason, justification=args.justification, evidence_url=args.evidence_url,
                sources=evidence.pair_sources(args.source, args.quote), topics=args.topic, judgment=record, runner=make_evidence(),
            )
            if result["outcome"] == "rejected":
                if as_json:
                    _print_json(result)
                else:
                    print(f"labsec: {redact(triage.render_rejected_text(result))}", file=sys.stderr)
                return 2
        elif command == "reject-fp":
            result = triage.reject_false_positive(dojo, args.id, args.note)
        elif command == "unmark-fp":
            result = triage.unmark_false_positive(dojo, args.id)
        elif args.true_positive:
            result = triage.mark_true_positive(dojo, args.id, args.note)
        else:
            result = triage.mark_to_confirm(dojo, args.id, args.note)
        print(json.dumps(result, indent=2, ensure_ascii=False) if as_json else triage.render_mark_text(result))
        return 0
    if command == "verify-closed":
        project = resolve_project(args.project)
        data = tasks.verify_closed(dojo, project.slug, args.ids)
        print(json.dumps(data, indent=2, ensure_ascii=False) if as_json else tasks.render_verify_text(data))
        return 0 if data["all_mitigated"] else 2
    if command == "tasks":
        return _tasks(args, dojo, as_json)
    raise UsageError(f"unknown command {command!r}")


def _tasks(args, dojo, as_json: bool) -> int:
    project = resolve_project(args.project)
    if args.close is not None:
        if not args.commit:
            raise UsageError("--close needs --commit <sha> (the fix commit is the evidence)")
        path, explicit = tasks.target_path(project.path, args.out, args.feature_doc)
        result = tasks.close_task(dojo, project.slug, args.close, args.commit, path, dry_run=args.dry_run, explicit=explicit)
        if as_json:
            _print_json(result)
        else:
            if result["already_closed"]:
                print(f"task SEC-{args.close} is already done in {result['target']}")
            else:
                verb = "task marked done" if result["mode"] == "written" else "dry run: task would be marked done"
                print(f"{verb}: SEC-{args.close} fix commit {result['commit']} ({result['target']})")
        return 0
    if args.commit:
        raise UsageError("--commit only makes sense together with --close")
    if project.path is None and not (args.out or args.feature_doc):
        raise UsageError("a product slug has no project directory: pass --out <task file> or give the project path")
    result = tasks.generate(
        dojo, project.slug, project.path, out=args.out, feature_doc=args.feature_doc, dry_run=args.dry_run
    )
    if as_json:
        _print_json(result)
    else:
        print(tasks.render_generate_text(result, with_content=result["mode"] == "dry-run"))
    return 0
