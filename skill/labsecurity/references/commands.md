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
| `bin/labsec mark-fp <id> --justification <label> --reason "<file:line> - why" [--evidence-url https://...] [--source https://... --quote "<exact text>"]... [--topic TERM]...` | claim a false positive; checked, then decides at once: `accepted` (closed, tag `labsec-fp`; a Critical/High only with two fetched official sources of different independence groups that show their quotes and mention the finding's CWE/CVE/GHSA near the quote, or three groups with `--topic` when no source names it) or `rejected` (nothing written, still blocking, the reasons name the failed rule) | `labsec.mark/v1` (`outcome`, `checks[]`, `sources[]` (with `org`, `group`, `anchors`), `source_domains[]`, `source_orgs[]`, `source_groups[]`, `anchors[]`, `auto_accepted`) | 0 accepted, 1 invalid or missing label, reason or source, 2 rejected |
| `bin/labsec approve-fp <id>` | optional manual override of an OLD proposal, for a person (reads the typed id from `/dev/tty`, after re-running the evidence checks). Agents never run it | `labsec.mark/v1` | 0, 1 no terminal or wrong id, 2 a check now rejects the claim |
| `bin/labsec reject-fp <id> --note "why"` | withdraw an old proposal; the finding stays open and to confirm | `labsec.mark/v1` | 0, 1 |
| `bin/labsec fp-review [<project>]` | false positives past the review date, legacy marks and the auto-accepted Critical/High to audit | `labsec.fp-review/v1` | 0 |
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
