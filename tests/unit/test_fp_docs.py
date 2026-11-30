"""T17c: the agent docs describe the decision flow of today (mechanism, then a judgment record or a person), not the old proposal queue."""

from pathlib import Path

DOCS = Path(__file__).resolve().parents[2] / "docs"


def read(name):
    return (DOCS / name).read_text(encoding="utf-8")


def test_agent_integration_and_architecture_have_no_proposal_queue_wording():
    for name in ("AGENT-INTEGRATION.md", "architecture.md"):
        text = read(name)
        assert "stays `proposed`" not in text, name
        assert "tell the human to run" not in text, name
        assert "only `proposed`" not in text, name


def test_agent_integration_describes_the_judgment_flow():
    text = read("AGENT-INTEGRATION.md")
    assert "--judgment" in text and "two" in text and "coordinator" in text and "not a security boundary" in text


def test_triage_documents_the_judgment_record():
    text = read("TRIAGE.md")
    for part in ("--judgment", "JUDGMENT-ACCEPTED", "judgment_accepted", '"coordinator"', '"code_evidence"', "64 KiB", "never overrides a check"):
        assert part in text, part
