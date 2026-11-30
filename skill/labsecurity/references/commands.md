# LabSecurity command reference (for agents)

Paths below are relative to the LabSecurity clone (see "Locate the lab" in `SKILL.md`). Every command accepts `--json` and prints a versioned schema.
Errors are `{"schema": "labsec.error/v1", "error": "...", "exit_code": N}` with `--json`, plain text on stderr otherwise.

| Command | Purpose | Schema | Exit |
| --- | --- | --- | --- |
| `bin/scan <path> [--json] [--branch X]` | full lap (12 tools) | `labsec.summary/v1` | 0 ok, 1 usage, 2 blocking, 3 lab/tool failure |
| `bin/scan <path> --category a,b [--json]` | PARTIAL lap (`partial: true`): its 0 is **not** a pass | `labsec.summary/v1` | same; 1 for an unknown category |
| `bin/scan --list-categories [--json]` | names, tools, what each covers | `labsec.categories/v1` | 0 |
| `bin/labsec gate <project> [--branch X] [--json]` | pre-PR gate | `labsec.gate/v1` | 0 PASS, 1 cannot start, 2 findings, 3 lab/tool failure |
| `bin/labsec findings <project> [--new\|--open\|--blocking] [--severity critical,high] [--untriaged] [--limit N]` | query DefectDojo | `labsec.findings/v1` | 0 |
| `bin/labsec report <project> [--run latest] [--pr-body] [--out DIR] [--no-save]` | markdown report, saved as `report.json`, `report.md`, `pr-body.md` under `<data root>/reports/<repo>-<hash>/<UTC timestamp>/` (path printed on stderr, `saved_to` in JSON) | `labsec.report/v1` (`markdown` field) | 0 |
| `bin/labsec mark-fp <id> --justification <label> --reason "<file:line> - why" [--evidence-url https://...] [--source https://... --quote "<exact text>"]... [--topic TERM]... [--judgment FILE.json]` | claim a false positive; checked, then decides at once: `accepted` (closed, tag `labsec-fp`; a Critical/High only with two fetched official sources of different independence groups that show their quotes and mention the finding's CWE/CVE/GHSA near the quote, or three groups with `--topic` when no source names it) or `rejected` (nothing written, still blocking, the reasons name the failed rule); Medium/Low/Info need at least one verified source; `--judgment` lets a coordinator's record settle a shortfall of evidence | `labsec.mark/v1` (`outcome`, `checks[]`, `sources[]` (with `org`, `group`, `anchors`), `judgment_accepted`, `judges_agree`, `source_domains[]`, `source_orgs[]`, `source_groups[]`, `anchors[]`, `auto_accepted`) | 0 accepted, 1 invalid or missing label, reason or source, 2 rejected |
| `bin/labsec approve-fp <id>` | manual override for a person (an old proposal, or a claim with no agent harness) (reads the typed id from `/dev/tty`, after re-running the evidence checks). Agents never run it | `labsec.mark/v1` | 0, 1 no terminal or wrong id, 2 a check now rejects the claim |
| `bin/labsec reject-fp <id> --note "why"` | withdraw an old proposal; the finding stays open and to confirm | `labsec.mark/v1` | 0, 1 |
| `bin/labsec fp-review [<project>]` | false positives past the review date, legacy marks and the auto-accepted Critical/High and `judgment_accepted[]` to audit | `labsec.fp-review/v1` | 0 |
| `bin/labsec unmark-fp <id>` | revert a LabSecurity false-positive mark | `labsec.mark/v1` | 0 |
| `bin/labsec mark <id> --true-positive [--note T]` | tag `labsec-triaged-tp` + note | `labsec.mark/v1` | 0 |
| `bin/labsec mark <id> --to-confirm` | tag `labsec-to-confirm`, no status change | `labsec.mark/v1` | 0 |
| `bin/labsec tasks <project> [--out F] [--feature-doc F] [--dry-run]` | ODD tasks (dry run unless `--out`/`--feature-doc`) | `labsec.tasks/v1` | 0 |
| `bin/labsec tasks <project> --close <id> --commit <sha> --out F` | tick a task once mitigated | `labsec.tasks/v1` | 0, 2 not mitigated |
| `bin/labsec verify-closed <project> <id...>` | are these findings mitigated? | `labsec.verify/v1` | 0 all mitigated, 2 otherwise |
| `bin/scan --doctor [--json]` | lab health | `labsec.doctor/v1` | 0, 3 |

Labels for `--justification`: `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`*, `inline_mitigations_already_exist`*, `test_only`, `generated_code`, `rule_misfire` (*needs `--evidence-url`). Critical and High are always only `proposed`.
Environment: `LABSEC_OFFLINE=1` skips TruffleHog and OSV-Scanner and makes every false-positive claim `rejected` ("evidence unavailable, retry later"). It does not cover Trivy (it downloads its database at runtime).

Triage state in `findings`: `untriaged`, `false-positive`, `true-positive` (tag `labsec-triaged-tp`), `to-confirm` (tag `labsec-to-confirm`, also `labsec-fp-proposed`), `risk-accepted` (set by a human reviewer, read only).
"Already classified" = false positive, risk accepted, or carrying one of the two LabSecurity tags. `--untriaged` hides those.
Exit codes: 1 usage/invalid input (including unknown product), 2 gate-style negative answer, 3 lab or DefectDojo failure.

## False positive with a judgment record (agent coordinator)

Use it only when `mark-fp` rejected the claim **only for lack of evidence** (not enough source groups or no anchor, with at least one source verified) and you can run subagents. Without subagents stop and report the rejection: a person decides with `approve-fp`/`reject-fp`. A judgment never overrides a check (KEV, EPSS, OSV, verified secret, "evidence unavailable") or a bad source.

1. Gather the evidence: the code around `file:line`, and official pages (hosts of `config/fp-sources.toml`) with the exact quote.
2. Launch **two judgment agents blind to each other**: each gets the finding, the code and the pages, never the other's answer, and returns a verdict (`false_positive` or `true_positive`), a rationale of 40+ characters and the `path:line` locations it read (including the finding's own file).
3. Decide as coordinator (`accept` or `reject`, with a rationale of 40+ characters). Split judges are allowed but must be explained; if both say `true_positive`, do not accept.
4. Write the record as UTF-8 JSON (at most 64 KiB) under `$TMPDIR`:
   `{"finding_id": N, "judges": [{"name", "verdict", "rationale", "checked": ["path:line"]}, {...}], "coordinator": {"decision", "rationale"}, "evidence": [{"url": "https://...", "quote": "..."}], "code_evidence": ["path:line"]}`
   (full schema in `docs/TRIAGE.md`).
5. Run `labsec mark-fp <id> --justification <label> --reason "<file:line> - why" --judgment "$TMPDIR/judgment.json"` (add the `--source` pairs you already have). Read `outcome`, `judgment_accepted` and `judges_agree`; exit 2 is final: fix the code.
6. Never fake a terminal, never run `approve-fp`, never reuse a record for another finding. The record is an audited note, not a security boundary: say in your report that it was judgment-accepted.
