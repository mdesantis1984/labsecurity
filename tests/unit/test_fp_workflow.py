"""D3/D8 end to end over the fake DefectDojo: outcomes (accepted or rejected, never proposed), approve-fp and reject-fp as manual overrides of old proposals, fp-review, backward compatibility."""

import copy
import json
import sys

import pytest
from fake_dojo import FakeDojo, finding, seed_proposal
from fake_http import FakeHttp, clean_evidence, epss_body, kev_feed, ok, osv_record
from test_fp_sources import PAGE_PYTHON, PYTHON, Q_PYTHON

from labsec import cli, commands, evidence, report, triage
from labsec.evidence import HttpError, Response
from labsec.project import UsageError
from labsec.triage import TAG_CONFIRM, TAG_FP, TAG_FP_PROPOSED, TAG_TP

REASON = "Api/Repo.cs:10 - the value is a compile-time constant, never user input"
CVE = "CVE-2021-44228"
COMPONENT = "org.apache.logging.log4j:log4j-core"
KEV = ("GET", evidence.KEV_URL)
EPSS = ("GET", f"{evidence.EPSS_URL}?cve={CVE}")
OSV_CVE = ("GET", f"{evidence.OSV_URL}{CVE}")
URL = "https://example.org/design#mitigation"
TODAY = "2026-11-29"
REVIEW = "2027-02-27"  # +90 days


# D9: nothing is closed with zero internet evidence, so the claims below carry one verified official source (Medium needs one).
SRC = [(PYTHON, Q_PYTHON)]
SRC_ARGS = ("--source", PYTHON, "--quote", Q_PYTHON)


def clean(routes=None):
    return clean_evidence({("GET", PYTHON): Response(200, text=PAGE_PYTHON), **(routes or {})})


@pytest.fixture(autouse=True)
def fixed_today(monkeypatch):
    monkeypatch.setattr(triage, "_today", lambda: TODAY)
    monkeypatch.delenv("LABSEC_ACTOR", raising=False)
    monkeypatch.delenv("LABSEC_OFFLINE", raising=False)


def lab(*findings):
    return FakeDojo(findings or [finding(1, "Medium")])


def mark(d, fid=1, label="rule_misfire", runner=None, **kw):
    kw.setdefault("sources", SRC)
    return triage.mark_false_positive(d, fid, kw.pop("reason", REASON), justification=label, runner=runner or clean(), **kw)


def cve_finding(fid=1, severity="Medium", **kw):
    return finding(fid, severity, f"{CVE} log4j-core", file="pom.xml", line=0, vulnerability_ids=[{"vulnerability_id": CVE}],
                   component_name=COMPONENT, component_version="2.14.1", **kw)


def good_feeds(extra=None):
    return {KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(epss_body(CVE_2021_44228=0.01)),
            OSV_CVE: ok(osv_record(CVE, COMPONENT, ["2.15.0"])), **(extra or {})}


# ----------------------------------------------------------------------------- input validation
def test_mark_fp_without_a_valid_justification_changes_nothing():
    d = lab()
    for label in (None, "", "because", "RULE_MISFIRE"):
        with pytest.raises(UsageError) as error:
            triage.mark_false_positive(d, 1, REASON, justification=label, runner=clean())
        assert "component_not_present" in str(error.value) and "rule_misfire" in str(error.value)
    assert d.writes() == []


def test_mitigation_labels_need_an_evidence_url_before_anything_is_written():
    d = lab()
    for label in ("vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"):
        with pytest.raises(UsageError) as error:
            mark(d, label=label, sources=None)
        assert "--evidence-url" in str(error.value)
    with pytest.raises(UsageError):
        mark(d, label="rule_misfire", evidence_url="http://example.org/x")
    assert d.writes() == []


# ----------------------------------------------------------------------------- accepted
def test_a_medium_finding_with_every_check_passing_is_accepted_as_today():
    d = lab(finding(1, "Medium", verified=True, tags=["other"]))
    result = mark(d)
    stored = d.store[1]
    assert result["outcome"] == "accepted" and result["changed"] is True
    assert stored["false_p"] is True and stored["active"] is False and stored["verified"] is False
    assert stored["tags"] == ["other", TAG_FP]
    assert [(m, p) for m, p, _ in d.writes()] == [("POST", "/api/v2/findings/1/notes/"), ("PATCH", "/api/v2/findings/1/")]
    assert result["finding"]["triage"] == "false-positive"


def test_the_note_records_label_reason_checks_actor_date_and_review_date(monkeypatch):
    monkeypatch.setenv("LABSEC_ACTOR", "claude-writer")
    d = lab(cve_finding())
    mark(d, label="component_not_present", runner=clean(good_feeds({("HEAD", URL): ok(status=200)})), evidence_url=URL)
    note = d.notes_store[1][0]["entry"]
    for part in (f"LabSecurity {TODAY}", "marked FALSE POSITIVE by the agent", "Actor: claude-writer", "Justification: component_not_present",
                 f"Evidence URL: {URL}", "kev=pass", "epss=pass", "osv=pass", "trufflehog=pass", "evidence_url=pass",
                 "https://osv.dev/vulnerability/CVE-2021-44228", f"Review by: {REVIEW}", f"Reason: {REASON}", "Revert with: labsec unmark-fp 1"):
        assert part in note, part
    assert triage.reason_of(d, 1) == REASON


def test_actor_defaults_to_agent():
    d = lab()
    mark(d)
    assert "Actor: agent." in d.notes_store[1][0]["entry"]


def test_the_reason_is_redacted_in_the_note():
    d = lab()
    mark(d, reason="Api/Repo.cs:10 - password=hunter2 is only a placeholder in this test file")
    assert "hunter2" not in d.notes_store[1][0]["entry"]


def test_marking_an_already_marked_finding_says_already_false_positive_and_writes_nothing():
    d, runner = lab(), clean()
    mark(d, runner=runner)
    writes, requests = len(d.writes()), len(runner.http.requests)
    again = mark(d, runner=runner)
    assert again["changed"] is False and again["outcome"] == "already_false_positive" and again["legacy"] is False
    assert len(d.notes_store[1]) == 1 and len(d.writes()) == writes and len(runner.http.requests) == requests
    assert "no change" in triage.render_mark_text(again) and "already a false positive" in triage.render_mark_text(again)


def test_a_legacy_mark_tells_the_user_to_unmark_and_mark_again_to_get_evidence():
    d = legacy_lab()
    before = copy.deepcopy(d.store)
    again = mark(d, 7, label="rule_misfire")
    assert again["outcome"] == "already_false_positive" and again["changed"] is False and again["legacy"] is True
    assert d.store == before and d.writes() == []
    text = triage.render_mark_text(again)
    assert "labsec unmark-fp 7" in text and "labsec mark-fp 7" in text and "no evidence" in text
    assert text.index("unmark-fp 7") < text.index("mark-fp 7 --justification")


def test_a_false_positive_set_by_a_person_in_the_ui_is_never_overwritten_by_mark_fp():
    d = legacy_lab()
    before = copy.deepcopy(d.store)
    again = mark(d, 11)
    assert again["outcome"] == "already_false_positive" and again["changed"] is False and d.store == before and d.writes() == []


def test_cli_already_false_positive_exits_0_and_says_so_in_json(cli_lab, capsys):
    assert run(capsys, "mark-fp", *SRC_ARGS, "1", "--reason", REASON, "--justification", "rule_misfire")[0] == 0
    code, out, err = run(capsys, "mark-fp", *SRC_ARGS, "1", "--reason", REASON, "--justification", "rule_misfire", "--json")
    data = json.loads(out)
    assert code == 0 and data["outcome"] == "already_false_positive" and data["changed"] is False


# ----------------------------------------------------------------------------- rejected: no sources, a check that cannot settle it
def test_critical_and_high_without_sources_are_rejected_and_keep_blocking_untouched():
    d = lab(finding(1, "High", tags=[TAG_TP]))
    before = copy.deepcopy(d.store)
    result = mark(d, sources=None)
    assert result["outcome"] == "rejected" and result["changed"] is False
    assert d.store == before and d.writes() == [] and d.notes_store == {}
    assert "not enough groups" in " ".join(result["reasons"]) and "severity High" in " ".join(result["reasons"])
    assert result["finding"]["triage"] == "true-positive"
    assert triage.list_findings(d, "demo", view="blocking")["total"] == 1


def test_a_rejected_claim_is_rejected_again_and_never_writes():
    d = lab(finding(1, "Critical"))
    mark(d)
    again = mark(d)
    assert again["outcome"] == "rejected" and again["changed"] is False and d.writes() == [] and d.notes_store == {}


@pytest.mark.parametrize(
    "routes, expected, transient",
    [
        ({KEV: ok(kev_feed(CVE)), EPSS: ok(epss_body(CVE_2021_44228=0.01))}, "kev", False),
        ({KEV: ok(kev_feed("CVE-2020-0001")), EPSS: ok(epss_body(CVE_2021_44228=0.5))}, "epss", False),
        ({KEV: HttpError("down"), EPSS: ok(epss_body(CVE_2021_44228=0.01))}, "kev", True),
    ],
)
def test_a_medium_finding_is_rejected_when_one_check_cannot_settle_it(routes, expected, transient):
    d = lab(cve_finding())
    result = mark(d, runner=clean(routes))
    assert result["outcome"] == "rejected" and d.store[1]["false_p"] is False and d.writes() == []
    assert any(c["name"] == expected and c["status"] in ("needs_human", "unavailable") for c in result["checks"])
    assert expected in " ".join(result["reasons"]) and result["reasons"][0].startswith("evidence unavailable, retry later") is transient


def test_offline_rejects_even_a_medium_finding_without_any_request(monkeypatch):
    monkeypatch.setenv("LABSEC_OFFLINE", "1")
    d = lab()
    runner = evidence.Evidence(http=FakeHttp(), cache=evidence.FeedCache(None))
    result = mark(d, runner=runner)
    assert result["outcome"] == "rejected" and d.writes() == [] and runner.http.requests == []
    assert result["reasons"][0].startswith("evidence unavailable, retry later") and "offline" in " ".join(result["reasons"])


# ----------------------------------------------------------------------------- rejected
def test_a_rejected_mark_writes_nothing_to_defectdojo():
    d = lab(cve_finding())
    routes = good_feeds()
    routes[OSV_CVE] = ok(osv_record(CVE, COMPONENT, ["2.14.1"]))
    before = copy.deepcopy(d.store)
    result = mark(d, label="component_not_present", runner=clean(routes))
    assert result["outcome"] == "rejected" and result["changed"] is False
    assert d.writes() == [] and d.notes_store == {} and d.store == before
    assert [c["name"] for c in result["checks"] if c["status"] == "rejected"] == ["osv"]


# ----------------------------------------------------------------------------- the CLI
@pytest.fixture
def cli_lab(monkeypatch, tmp_path):
    monkeypatch.setenv("LABSEC_HOME", str(tmp_path / "labsec-home"))
    d = FakeDojo(
        [finding(1, "Medium"), finding(2, "High"), cve_finding(3), finding(4, "Medium", file="deploy/app.env", line=7, test=1),
         finding(5, "Critical", "Hard Coded AWS secret in: deploy/app.env", file="deploy/app.env", line=7, test=3)],
        tests={1: {"title": "opengrep", "engagement": 10}, 3: {"title": "trufflehog", "engagement": 10}},
    )
    monkeypatch.setattr(commands, "connect", lambda: d)
    holder = {"ev": clean(good_feeds())}
    monkeypatch.setattr(commands, "make_evidence", lambda: holder["ev"])
    d.holder = holder
    return d


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_cli_without_a_justification_exits_1_lists_the_labels_and_writes_nothing(cli_lab, capsys):
    code, out, err = run(capsys, "mark-fp", *SRC_ARGS, "1", "--reason", REASON)
    assert code == 1 and out == "" and cli_lab.writes() == []
    assert err.startswith("labsec: ") and "--justification" in err and "rule_misfire" in err and "component_not_present" in err
    code, out, err = run(capsys, "mark-fp", *SRC_ARGS, "1", "--reason", REASON, "--justification", "whatever")
    assert code == 1 and out == "" and "whatever" in err and "test_only" in err and cli_lab.writes() == []
    code, out, err = run(capsys, "mark-fp", "1", "--reason", REASON, "--justification", "inline_mitigations_already_exist")
    assert code == 1 and "--evidence-url" in err and cli_lab.writes() == []


def test_cli_accepted_prints_the_result_and_exits_0(cli_lab, capsys):
    code, out, err = run(capsys, "mark-fp", *SRC_ARGS, "1", "--reason", REASON, "--justification", "rule_misfire")
    lines = out.splitlines()
    assert code == 0 and err == ""
    assert lines[0] == "marked FALSE POSITIVE: #1 Medium Api/Repo.cs:10 SQL built by concatenation"
    assert lines[1] == "triage=false-positive | http://dd.test/finding/1"
    assert "justification: rule_misfire" in out and f"review by: {REVIEW}" in out and f"reason: {REASON}" in out and "revert: labsec unmark-fp 1" in out
    assert cli_lab.store[1]["false_p"] is True


def test_cli_a_critical_or_high_without_sources_is_rejected_with_exit_2(cli_lab, capsys):
    code, out, err = run(capsys, "mark-fp", "2", "--reason", REASON, "--justification", "rule_misfire")
    assert code == 2 and out == ""
    assert err.splitlines()[0] == "labsec: REJECTED false positive: #2 High Api/Repo.cs:10 SQL built by concatenation"
    assert "not enough groups" in err and "approve-fp" not in err and cli_lab.store[2]["false_p"] is False and cli_lab.writes() == []


def test_cli_rejected_exits_2_names_the_failed_check_and_its_source(cli_lab, capsys):
    cli_lab.holder["ev"] = clean({**good_feeds(), OSV_CVE: ok(osv_record(CVE, COMPONENT, ["2.14.1"]))})
    before = copy.deepcopy(cli_lab.store)
    code, out, err = run(capsys, "mark-fp", *SRC_ARGS, "3", "--reason", REASON, "--justification", "component_not_present")
    assert code == 2 and out == ""
    lines = err.splitlines()
    assert lines[0] == "labsec: REJECTED false positive: #3 Medium pom.xml CVE-2021-44228 log4j-core"
    assert any(line.startswith("  osv: ") and "2.14.1" in line and "https://osv.dev/vulnerability/CVE-2021-44228" in line for line in lines)
    assert lines[-1].startswith("nothing was changed in DefectDojo") and "fix the code" in lines[-1]
    assert cli_lab.writes() == [] and cli_lab.store == before


def test_cli_rejects_a_secret_that_trufflehog_verified_at_the_same_line(cli_lab, capsys):
    code, out, err = run(capsys, "mark-fp", *SRC_ARGS, "4", "--reason", "deploy/app.env:7 - this is only an example value", "--justification", "test_only")
    assert code == 2 and "trufflehog:" in err and "http://dd.test/finding/5" in err and cli_lab.writes() == []


def test_cli_json_has_the_additive_fields_and_rejection_exits_2_on_stdout(cli_lab, capsys):
    code, out, _ = run(capsys, "mark-fp", *SRC_ARGS, "1", "--reason", REASON, "--justification", "rule_misfire", "--json")
    data = json.loads(out)
    assert code == 0 and data["schema"] == "labsec.mark/v1" and data["action"] == "mark-fp" and data["changed"] is True
    assert data["reason"] == REASON and data["finding"]["triage"] == "false-positive"
    assert data["outcome"] == "accepted" and data["justification"] == "rule_misfire" and data["review_by"] == REVIEW
    assert {c["name"] for c in data["checks"]} == {"kev", "epss", "osv", "trufflehog", "evidence_url"}
    assert all(set(c) == {"name", "status", "detail", "source"} for c in data["checks"])
    code, out, err = run(capsys, "mark-fp", *SRC_ARGS, "4", "--reason", "deploy/app.env:7 - only an example value", "--justification", "test_only", "--json")
    data = json.loads(out)
    assert code == 2 and err == "" and data["outcome"] == "rejected" and data["changed"] is False


def test_cli_mark_fp_still_requires_a_reason(cli_lab, capsys):
    with pytest.raises(SystemExit) as error:
        cli.main(["mark-fp", "1", "--justification", "rule_misfire"])
    assert error.value.code == 2 and cli_lab.writes() == []


def test_cli_offline_env_is_rejected_as_evidence_unavailable(cli_lab, capsys, monkeypatch):
    monkeypatch.setenv("LABSEC_OFFLINE", "1")
    cli_lab.holder["ev"] = evidence.Evidence(http=FakeHttp(), cache=evidence.FeedCache(None))
    code, out, err = run(capsys, "mark-fp", *SRC_ARGS, "1", "--reason", REASON, "--justification", "rule_misfire")
    assert code == 2 and "evidence unavailable, retry later" in err and "offline" in err and cli_lab.store[1]["false_p"] is False


# ----------------------------------------------------------------------------- approve-fp (optional manual override of an old proposal)
@pytest.fixture
def proposed(cli_lab, capsys):
    seed_proposal(cli_lab, 2, reason=REASON, today=TODAY, review=REVIEW)
    return cli_lab


class Tty:
    def __init__(self, tty=True, text=""):
        self.tty, self.text = tty, text

    def isatty(self):
        return self.tty

    def readline(self):
        return self.text


def as_human(monkeypatch, answer, asked=None):
    """A person at a terminal: stdin and stdout are TTYs and the answer comes from the controlling terminal (/dev/tty)."""
    monkeypatch.setattr(commands, "_interactive", lambda: True)
    monkeypatch.setattr(commands, "_tty_answer", lambda prompt, path=None: (asked.append(prompt) if asked is not None else None) or answer)


def test_approve_fp_refuses_without_a_terminal_and_changes_nothing(proposed, capsys, monkeypatch):
    monkeypatch.setattr(sys, "stdin", Tty(False, "2\n"))  # an agent piping the answer
    before = copy.deepcopy(proposed.store)
    writes = len(proposed.writes())
    code, out, err = run(capsys, "approve-fp", "2")
    assert code == 1 and "interactive terminal" in err and proposed.store == before and len(proposed.writes()) == writes


@pytest.mark.parametrize("stdin_tty, stdout_tty", [(True, False), (False, True)])
def test_approve_fp_needs_both_stdin_and_stdout_to_be_terminals(proposed, capsys, monkeypatch, stdin_tty, stdout_tty):
    monkeypatch.setattr(sys, "stdin", Tty(stdin_tty, "2\n"))
    monkeypatch.setattr(sys, "stdout", Tty(stdout_tty))
    assert commands._interactive() is False


def test_the_terminal_test_is_isatty_on_stdin_and_stdout(monkeypatch):
    monkeypatch.setattr(sys, "stdin", Tty(True))
    monkeypatch.setattr(sys, "stdout", Tty(True))
    assert commands._interactive() is True


def test_approve_fp_with_the_wrong_id_typed_changes_nothing(proposed, capsys, monkeypatch):
    as_human(monkeypatch, "3")
    before = copy.deepcopy(proposed.store)
    code, out, err = run(capsys, "approve-fp", "2")
    assert code == 1 and "did not match" in err and proposed.store == before
    as_human(monkeypatch, "")
    assert run(capsys, "approve-fp", "2")[0] == 1 and proposed.store == before


def test_approve_fp_applies_the_false_positive_after_the_human_types_the_id(proposed, capsys, monkeypatch):
    monkeypatch.setenv("LABSEC_ACTOR", "reviewer")
    as_human(monkeypatch, "2")
    code, out, err = run(capsys, "approve-fp", "2")
    stored = proposed.store[2]
    assert code == 0 and err == ""
    assert stored["false_p"] is True and stored["active"] is False
    assert TAG_FP in stored["tags"] and TAG_FP_PROPOSED not in stored["tags"] and TAG_CONFIRM not in stored["tags"]
    note = proposed.notes_store[2][-1]["entry"]
    assert f"approved by reviewer on {TODAY}" in note and f"Review by: {REVIEW}" in note
    assert "approved by reviewer" in out and "#2" in out
    assert triage.reason_of(proposed, 2) == REASON
    assert [f["id"] for f in triage.list_findings(proposed, "demo", view="blocking")["findings"]] == [5]


def test_approve_fp_shows_the_proposal_to_the_human_before_asking(proposed, capsys, monkeypatch):
    asked = []
    as_human(monkeypatch, "2", asked)
    code, out, _ = run(capsys, "approve-fp", "2")
    assert code == 0 and "rule_misfire" in out and REASON in out and "severity High" in out
    assert asked and "2" in asked[0]


def test_approve_fp_uses_the_os_user_when_no_actor_is_set(proposed, capsys, monkeypatch):
    monkeypatch.setattr("getpass.getuser", lambda: "osuser")
    monkeypatch.setattr(triage, "os_user", lambda: "osuser")
    as_human(monkeypatch, "2")
    run(capsys, "approve-fp", "2")
    assert f"approved by osuser on {TODAY}" in proposed.notes_store[2][-1]["entry"]


def test_approve_fp_reads_the_typed_id_from_the_controlling_terminal_not_stdin(proposed, capsys, monkeypatch):
    """A pty on stdin and stdout is not enough: the confirmation is read from /dev/tty, and refused if it cannot be opened."""
    monkeypatch.setattr(commands, "_interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "2")  # what an agent driving a pty could feed
    monkeypatch.setattr(sys, "stdin", Tty(True, "2\n"))
    monkeypatch.setattr(commands, "TTY_PATH", "/nonexistent/labsec-tty")
    before = copy.deepcopy(proposed.store)
    code, out, err = run(capsys, "approve-fp", "2")
    assert code == 1 and "/nonexistent/labsec-tty" in err and "cannot be opened" in err
    assert proposed.store == before


def test_the_terminal_answer_is_read_from_the_device_and_the_prompt_is_written_to_it():
    import os
    import pty

    master, slave = pty.openpty()
    try:
        os.write(master, b"  2 \n")
        answer = commands._tty_answer("Type the id: ", path=os.ttyname(slave))
        assert answer == "2"
        assert b"Type the id: " in os.read(master, 4096)
    finally:
        os.close(master)
        os.close(slave)


def test_the_terminal_answer_refuses_when_the_device_cannot_be_opened(tmp_path):
    with pytest.raises(UsageError) as error:
        commands._tty_answer("x", path=str(tmp_path / "no-such-tty"))
    assert "cannot be opened" in str(error.value)


def test_the_approval_note_records_the_os_user_besides_the_actor(proposed, capsys, monkeypatch):
    monkeypatch.setattr("getpass.getuser", lambda: "osuser")
    monkeypatch.setattr(triage, "os_user", lambda: "osuser")
    monkeypatch.setenv("LABSEC_ACTOR", "reviewer")
    as_human(monkeypatch, "2")
    assert run(capsys, "approve-fp", "2")[0] == 0
    note = proposed.notes_store[2][-1]["entry"]
    assert f"approved by reviewer on {TODAY}" in note and "OS user: osuser" in note
    # without LABSEC_ACTOR the OS user is the approver and is still spelled out as such
    other = proposed
    other.store[2].update(false_p=False, active=True, tags=[TAG_CONFIRM, TAG_FP_PROPOSED])
    monkeypatch.delenv("LABSEC_ACTOR")
    assert run(capsys, "approve-fp", "2")[0] == 0
    assert f"approved by osuser on {TODAY}" in other.notes_store[2][-1]["entry"] and "OS user: osuser" in other.notes_store[2][-1]["entry"]


def test_approve_fp_reruns_the_checks_and_prints_them_before_asking(proposed, capsys, monkeypatch):
    asked = []
    as_human(monkeypatch, "2", asked)
    code, out, err = run(capsys, "approve-fp", "2")
    assert code == 0 and "checked again just now" in out
    assert "trufflehog=pass" in out  # every check that applies to this finding, as at marking time
    assert out.index("checked again just now") < out.index("false positive APPROVED") and len(asked) == 1


def test_approve_fp_refuses_with_exit_2_when_a_check_now_rejects_the_claim(proposed, capsys, monkeypatch):
    class Rejecting:
        def check(self, dojo, finding, label, url):
            return [evidence.Check("osv", "rejected", "the advisory lists the component version as affected", "https://osv.dev/vulnerability/X")]

    monkeypatch.setitem(proposed.holder, "ev", Rejecting())
    asked = []
    as_human(monkeypatch, "2", asked)
    before = copy.deepcopy(proposed.store)
    writes = len(proposed.writes())
    code, out, err = run(capsys, "approve-fp", "2")
    assert code == 2 and asked == [] and proposed.store == before and len(proposed.writes()) == writes
    assert "approval refused" in err and "osv:" in err and "https://osv.dev/vulnerability/X" in err
    code, out, err = run(capsys, "approve-fp", "2", "--json")
    data = json.loads(out)
    assert code == 2 and data["outcome"] == "rejected" and data["changed"] is False and data["action"] == "approve-fp"


def test_approve_fp_only_works_on_proposals(cli_lab, capsys, monkeypatch):
    as_human(monkeypatch, "1")
    code, _, err = run(capsys, "approve-fp", "1")
    assert code == 1 and "labsec-fp-proposed" in err and cli_lab.writes() == []
    code, _, err = run(capsys, "approve-fp", "999")
    assert code == 1 and "does not exist" in err


def test_approve_fp_never_touches_a_risk_accepted_finding(cli_lab, capsys, monkeypatch):
    cli_lab.store[2].update(tags=[TAG_FP_PROPOSED, TAG_CONFIRM], risk_accepted=True, active=False)
    as_human(monkeypatch, "2")
    code, _, err = run(capsys, "approve-fp", "2")
    assert code == 1 and "risk-accepted" in err and cli_lab.writes() == []


def test_there_is_no_way_to_approve_without_a_human(proposed, capsys, monkeypatch):
    parser = commands.build_parser()
    sub = next(a for a in parser._actions if getattr(a, "choices", None) and "approve-fp" in a.choices).choices["approve-fp"]
    options = {o for a in sub._actions for o in a.option_strings}
    assert options <= {"-h", "--help", "--json"}
    for flag in ("--yes", "-y", "--force", "--non-interactive", "--confirm", "--assume-yes"):
        with pytest.raises(SystemExit):
            cli.main(["approve-fp", "2", flag])
    for name in ("LABSEC_ASSUME_YES", "LABSEC_YES", "LABSEC_NON_INTERACTIVE", "CI", "YES"):
        monkeypatch.setenv(name, "1")
    monkeypatch.setattr(sys, "stdin", Tty(False, "2\n"))
    before = copy.deepcopy(proposed.store)
    assert run(capsys, "approve-fp", "2")[0] == 1 and proposed.store == before


def test_the_approval_function_is_only_reachable_after_the_terminal_check():
    import ast
    import inspect

    source = inspect.getsource(commands)
    tree = ast.parse(source)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "approve_false_positive"]
    assert len(calls) == 1
    function = next(f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and any(c in ast.walk(f) for c in calls))
    text = ast.get_source_segment(source, function)
    assert text.index("_interactive()") < text.index("_tty_answer(") < text.index("approve_false_positive")
    names = {n.id for n in ast.walk(function) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(function) if isinstance(n, ast.Attribute)}
    assert not names & {"input", "environ", "getenv", "stdin"}  # the answer comes from _tty_answer only, nothing from the environment


# ----------------------------------------------------------------------------- reject-fp
def test_reject_fp_withdraws_a_proposal_and_keeps_it_to_confirm_and_blocking(proposed, capsys):
    code, out, err = run(capsys, "reject-fp", "2", "--note", "the reviewer found the code is reachable")
    stored = proposed.store[2]
    assert code == 0 and err == ""
    assert TAG_FP_PROPOSED not in stored["tags"] and TAG_CONFIRM in stored["tags"] and stored["false_p"] is False and stored["active"] is True
    assert "withdrawn" in proposed.notes_store[2][-1]["entry"] and "the reviewer found the code is reachable" in proposed.notes_store[2][-1]["entry"]
    assert out.splitlines()[0].startswith("false-positive proposal WITHDRAWN: #2")
    assert triage.triage_state(stored) == "to-confirm"
    assert run(capsys, "reject-fp", "2", "--note", "again")[0] == 1


def test_reject_fp_needs_a_note_and_a_proposal(cli_lab, capsys):
    with pytest.raises(SystemExit):
        cli.main(["reject-fp", "2"])
    code, _, err = run(capsys, "reject-fp", "1", "--note", "nope")
    assert code == 1 and "labsec-fp-proposed" in err and cli_lab.writes() == []


# ----------------------------------------------------------------------------- legacy marks and fp-review
LEGACY_NOTE = "LabSecurity 2026-10-01: marked FALSE POSITIVE by the agent. Reason: Api/Old.cs:3 - constant only, safe Revert with: labsec unmark-fp 7"


def legacy_lab():
    d = FakeDojo([
        finding(7, "High", file="Api/Old.cs", line=3, false_p=True, active=False, tags=[TAG_FP]),
        finding(8, "Medium", file="Api/New.cs", line=1),
        finding(9, "Medium", file="Api/Due.cs", line=1),
        finding(10, "Medium", file="Api/Later.cs", line=1),
        finding(11, "High", file="Api/Human.cs", line=1, false_p=True, active=False),  # set in the DefectDojo UI, not by LabSecurity
    ])
    d.notes_store[7] = [{"id": 1, "entry": LEGACY_NOTE}]
    return d


def test_legacy_marks_keep_working_untouched_and_unmark_still_reopens():
    d = legacy_lab()
    before = copy.deepcopy(d.store)
    assert triage.fp_record(d, 7)["legacy"] is True and triage.fp_record(d, 7)["reason"] == "Api/Old.cs:3 - constant only, safe"
    assert d.store == before and d.writes() == []
    result = triage.unmark_false_positive(d, 7)
    assert result["changed"] and d.store[7]["false_p"] is False and d.store[7]["active"] is True


def test_fp_review_lists_overdue_reviews_and_legacy_marks_read_only(monkeypatch):
    d = legacy_lab()
    mark(d, 9)
    mark(d, 10)
    d.notes_store[9][0]["entry"] = d.notes_store[9][0]["entry"].replace(f"Review by: {REVIEW}", "Review by: 2026-11-28")
    d.notes_store[10][0]["entry"] = d.notes_store[10][0]["entry"].replace(f"Review by: {REVIEW}", f"Review by: {TODAY}")
    d.notes_store[10].append({"id": 2, "entry": "LabSecurity: other note"})
    writes = len(d.writes())
    data = triage.fp_review(d, "demo")
    assert data["schema"] == "labsec.fp-review/v1" and data["project"] == "demo" and data["today"] == TODAY
    assert [(i["id"], i["status"]) for i in data["review_due"]] == [(9, "review-due"), (10, "review-due")]
    assert [(i["id"], i["status"]) for i in data["legacy"]] == [(7, "legacy, no evidence")]
    assert data["review_due"][0]["review_by"] == "2026-11-28" and data["review_due"][0]["justification"] == "rule_misfire"
    assert data["legacy"][0]["reason"] == "Api/Old.cs:3 - constant only, safe" and data["legacy"][0]["file"] == "Api/Old.cs"
    assert 11 not in {i["id"] for i in data["review_due"] + data["legacy"]}
    assert len(d.writes()) == writes
    text = triage.render_fp_review_text(data)
    assert "legacy, no evidence" in text and "#9" in text and "review due" in text.lower()


def test_fp_review_a_review_date_in_the_future_is_not_due():
    d = legacy_lab()
    mark(d, 9)
    assert [i["id"] for i in triage.fp_review(d, "demo")["review_due"]] == []


def test_fp_review_command_text_json_and_exit_code(monkeypatch, capsys, tmp_path):
    d = legacy_lab()
    monkeypatch.setattr(commands, "connect", lambda: d)
    code, out, err = run(capsys, "fp-review", "demo")
    assert code == 0 and err == "" and "#7" in out and "legacy, no evidence" in out
    code, out, _ = run(capsys, "fp-review", "demo", "--json")
    assert code == 0 and json.loads(out)["legacy"][0]["id"] == 7
    code, out, _ = run(capsys, "fp-review", "--json")  # no project: every product
    assert code == 0 and json.loads(out)["project"] is None
    code, _, err = run(capsys, "fp-review", "ghost")
    assert code == 1 and "no DefectDojo product named 'ghost'" in err


# ----------------------------------------------------------------------------- report and gate semantics
def test_a_proposed_false_positive_keeps_blocking_the_report_and_is_listed_to_confirm(proposed):
    data = report.build_report(proposed, "demo")
    assert 2 in [f["id"] for f in data["blocking"]] and data["blocked"] is True
    item = next(f for f in data["to_confirm"] if f["id"] == 2)
    assert item["proposed_fp"] is True
    text = report.render_markdown(data)
    assert "labsec approve-fp 2" in text and "old FP proposal" in text and "labsec mark-fp 2" in text


def test_the_report_shows_justification_review_date_and_legacy_marks():
    d = legacy_lab()
    mark(d, 9)
    data = report.build_report(d, "demo")
    items = {f["id"]: f for f in data["false_positives"]}
    assert items[7]["legacy"] is True and items[7]["justification"] is None and items[7]["review_by"] is None
    assert items[9]["legacy"] is False and items[9]["justification"] == "rule_misfire" and items[9]["review_by"] == REVIEW
    assert data["counts"]["false_positives"] == 3 and data["counts"]["legacy_false_positives"] == 1
    text = report.render_markdown(data)
    assert "legacy, no evidence" in text and "rule_misfire" in text and f"review by {REVIEW}" in text
    assert "1 legacy" in report.render_pr_body(data)


def test_legacy_marks_still_are_not_blocking_and_are_not_reopened_by_reading():
    d = legacy_lab()
    before = copy.deepcopy(d.store)
    assert triage.list_findings(d, "demo", view="blocking")["total"] == 0
    report.build_report(d, "demo")
    triage.fp_review(d, "demo")
    assert d.store == before and d.writes() == []


def test_the_labsec_tag_set_still_includes_the_proposal_tag_of_old_proposals():
    assert TAG_FP_PROPOSED == "labsec-fp-proposed" and TAG_FP_PROPOSED in triage.LABSEC_TAGS


def test_the_help_and_examples_describe_the_new_options(capsys):
    help_text = commands.build_parser().format_help()
    for word in ("approve-fp", "reject-fp", "fp-review", "--justification"):
        assert word in help_text
    with pytest.raises(SystemExit):
        cli.main(["mark-fp", "--help"])
    text = capsys.readouterr().out
    assert "--justification" in text and "--evidence-url" in text and "rule_misfire" in text


def test_os_user_reads_the_account_not_spoofable_environment_variables(monkeypatch):
    import os
    import pwd

    monkeypatch.setattr("getpass.getuser", lambda: "spoof")
    for var in ("LOGNAME", "USER", "LNAME", "USERNAME"):
        monkeypatch.setenv(var, "spoof")
    assert triage.os_user() == pwd.getpwuid(os.getuid()).pw_name
