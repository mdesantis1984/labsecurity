# Triage, reports and ODD tasks

All commands read the **DefectDojo API only** (never the raw reports under `<data root>/runs/` (`~/.local/share/labsecurity/runs/` on Linux)), print compact text
or `--json` with a versioned schema, and never output exploit details, finding descriptions or credential values. Titles
are passed through the redaction filter and cut to 200 characters. Use them through `bin/labsec` (a symlink to `bin/scan`).

`<project>` is a project directory or its DefectDojo slug (the directory name, or `name:` from `.appsec.yml`).

## What counts as classified

A finding is *classified* when it is a false positive, is risk-accepted, or carries a LabSecurity tag. `--untriaged` hides them.

| State (`triage` field) | Source |
| --- | --- |
| `risk-accepted` | `risk_accepted` in DefectDojo; **human decision, read only** |
| `false-positive` | `false_p` (set by `mark-fp` for an accepted claim, by `approve-fp`, or by a person in the UI) |
| `true-positive` | tag `labsec-triaged-tp` (set by `mark --true-positive`) |
| `to-confirm` | tag `labsec-to-confirm` (set by `mark --to-confirm`) or `labsec-fp-proposed` (a false positive waiting for a human) |
| `untriaged` | none of the above |

Blocking (assumption A1): every open (active, not duplicate) Critical/High finding in the product that is not a false positive and not risk-accepted.

## Commands

```bash
labsec findings <project> [--new|--open|--blocking] [--severity critical,high] [--limit N] [--untriaged] [--run latest] [--json]
labsec report   <project> [--run latest] [--pr-body] [--out DIR] [--no-save] [--json]
labsec mark-fp  <dd-id> --justification <label> --reason "<file:line> - why" [--evidence-url https://...] [--json]
labsec approve-fp <dd-id> [--json]           # HUMAN ONLY: needs an interactive terminal
labsec reject-fp  <dd-id> --note "why" [--json]
labsec fp-review [<project>] [--json]
labsec unmark-fp <dd-id> [--json]
labsec mark     <dd-id> (--true-positive [--note T] | --to-confirm) [--json]
labsec tasks    <project> [--out FILE | --feature-doc FILE] [--dry-run] [--json]
labsec tasks    <project> --close <dd-id> --commit <sha> --out FILE [--dry-run]
labsec verify-closed <project> <dd-id...> [--json]
```

- `findings`: `--open` (default) is every active finding of the product; `--new` is the findings first seen in the chosen run; `--blocking` is the gate set. Default `--limit` 50; the output says how many more exist.
- `report`: markdown with counts by severity, new Critical/High (`file:line`, one-line explanation, DD link), what blocks, items to confirm, false positives with their reasons, and the DefectDojo engagement link. `--pr-body` is the PR description variant: it omits the path of credential findings (it only counts them). Every `report` run also saves `report.json`, `report.md` and `pr-body.md` under `<data root>/reports/<repo>-<hash>/<UTC timestamp>/` and prints that path (see [PLATFORMS.md](PLATFORMS.md)); `--out DIR` changes the folder, `--no-save` disables saving.
- `mark-fp`: a claim, not a verdict. It needs a closed `--justification` label, a reason with a `file:line` and an explanation (10 to 500 characters in total), and passes public evidence checks (see "False positives: evidence, outcomes and approval"). `unmark-fp` reverts only marks made by LabSecurity (tag `labsec-fp`) and re-activates the finding.
- `mark --true-positive` adds the tag and a note; `--to-confirm` adds only the tag (status unchanged, so the finding keeps blocking).
- **No command sets `risk_accepted` or calls a risk-acceptance endpoint.** `DojoClient` refuses any write whose path contains `risk_accept` or whose payload has a `risk_accept*` key, and `update_finding` only accepts `false_p`, `active`, `verified` and `tags`. `tests/unit/test_no_risk_acceptance.py` asserts the runtime guard and, with an AST scan, that the sources never write those fields.

DefectDojo behaviour observed on the live lab: deactivating a finding as a false positive also flags it `is_mitigated`, and `PATCH active=true` clears the flag. So `verify-closed` reports `false-positive` before looking at `is_mitigated`, and `unmark-fp` always re-activates.

## Triage workflow for agents

1. True positive: `mark --true-positive`, then `tasks`.
2. False positive: `mark-fp --justification <label> --reason "<file:line> - why"`. If the answer is "PROPOSED", stop: tell the human to run `labsec approve-fp <id>` in a terminal. The agent never runs `approve-fp` and never retries with another label after a rejection; to withdraw its own proposal it uses `reject-fp --note`. A verified secret or a CVE in the CISA KEV catalog is never settled by the agent. The report lists every false positive with its reason, justification and review date.
3. Doubt: `mark --to-confirm`; report it as "a confirmar"; do not mark it as FP.

## False positives: evidence, outcomes and approval

`mark-fp` does not take the agent's word. Every claim carries one **justification** (OpenVEX-style labels, see the
[status justifications](https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md#status-justifications)) and is checked against public data first.
A missing or unknown label exits 1, lists the valid ones and changes nothing.

| Label | Claim | Needs `--evidence-url` |
| --- | --- | --- |
| `component_not_present` | the vulnerable component is not part of the product | no |
| `vulnerable_code_not_present` | the component is there, the vulnerable code is not | no |
| `vulnerable_code_not_in_execute_path` | the vulnerable code can never run | no |
| `vulnerable_code_cannot_be_controlled_by_adversary` | no attacker can reach or influence it | **yes** |
| `inline_mitigations_already_exist` | a mitigation already stops the exploit | **yes** |
| `test_only` | code that only runs in tests or fixtures | no |
| `generated_code` | generated code, never edited or deployed by hand | no |
| `rule_misfire` | the rule matched something that is not the pattern it describes | no |

### Checks (all read-only; `labsec/evidence.py`)

| Check | Source | Result |
| --- | --- | --- |
| `kev` | CISA Known Exploited Vulnerabilities catalog, `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | a CVE of the finding is in the catalog: needs a human |
| `epss` | FIRST EPSS, `https://api.first.org/data/v1/epss?cve=...` (public, free, 1000 requests/minute) | score >= 0.1, or no score published: needs a human |
| `osv` | OSV, `https://api.osv.dev/v1/vulns/<CVE or GHSA id>`; only for `component_not_present` and `vulnerable_code_not_present` | OSV lists the finding's exact component version as affected: **rejected** |
| `trufflehog` | DefectDojo only: a verified TruffleHog finding of the same product at the same `file:line` | found: **rejected** (a live credential is never a false positive; rotate it) |
| `evidence_url` | the URL itself: `https` only, `HEAD` (then `GET`) must answer below 400; no body is stored; private and loopback hosts are refused | 4xx/5xx or refused: **rejected**; unreachable: unavailable |

CVE ids come from the finding's `vulnerability_ids`, its rule id and its title. A check that cannot answer (network down,
bad HTTP status, data that does not match the expected schema) is `unavailable`: **never a pass**.

### Outcomes

| Outcome | When | Effect in DefectDojo | Exit |
| --- | --- | --- | --- |
| **rejected** | any check contradicts the claim | nothing is written; the output names the failing check and its public source URL | 2 |
| **proposed** | Critical or High (always), or any check is `needs_human` or `unavailable` | a note and the tags `labsec-to-confirm` + `labsec-fp-proposed`; `false_p` is **not** set: the finding stays active and keeps blocking the gate | 0 |
| **accepted** | Medium/Low/Info and every check passes | as before: note, `false_p=true`, `active=false`, tag `labsec-fp` | 0 |
| **already_false_positive** | the finding is already a false positive (`false_p`) | nothing is written or queried; `changed` is `false`. A mark of LabSecurity with no recorded justification is *legacy* (`legacy: true`): run `labsec unmark-fp <id>` and then `mark-fp` again to give it evidence | 0 |

Exit 0 of `mark-fp` does **not** mean "marked": read `outcome`. Only `accepted` closes the finding; `proposed` keeps it open and blocking.

The note records the label, the reason, the evidence URL, each check with its result and source, the actor
(`LABSEC_ACTOR`, default `agent`), the UTC date and a **review date** (+90 days).

### `approve-fp`, `reject-fp`, `fp-review`

- `labsec approve-fp <id>` is **human only**. It works only on findings tagged `labsec-fp-proposed`, needs stdin **and** stdout to be a terminal and also a controlling terminal: the typed finding id is read from `/dev/tty`, never from stdin, and the command refuses if `/dev/tty` cannot be opened. It shows the proposal, **runs the evidence checks again** and prints them, and only then asks to type the finding id. If a check now rejects the claim it exits 2, asks nothing and changes nothing. Without a terminal, or with a different id, it exits 1 and changes nothing. There is no `--yes`, no environment variable and no other bypass (`tests/unit/test_fp_workflow.py` pins it). On success it sets `false_p`, tag `labsec-fp`, removes `labsec-fp-proposed` and `labsec-to-confirm`, and adds the note "approved by <LABSEC_ACTOR or OS user> on <date>. OS user: <account>" with a new review date; `LABSEC_ACTOR` is only a declared name, the OS user is recorded next to it.
- `labsec reject-fp <id> --note "..."` withdraws a proposal (no terminal needed: it only keeps the finding blocking). The finding keeps `labsec-to-confirm`.
- `labsec fp-review [<project>]` is read-only: it lists false positives marked by LabSecurity whose review date has passed, and **legacy** ones (tag `labsec-fp` but no justification in the notes, shown as "legacy, no evidence"). Legacy marks keep working untouched. To re-check one, run `labsec unmark-fp <id>` first and then `labsec mark-fp <id> --justification ...`: `mark-fp` on a finding that is still a false positive changes nothing (`outcome: already_false_positive`).

### Offline, cache and privacy

- `LABSEC_OFFLINE=1`: no network check is made and every one is `unavailable`, so every claim is only proposed. It also skips TruffleHog and OSV-Scanner in a lap, and does **not** cover Trivy's database download.
- KEV, EPSS and OSV answers are cached under `<data root>/evidence/` (files mode 600) for 24 h. If a refresh fails, the last good copy (up to 7 days old) is used and the note says so; an invalid answer never replaces a good cache.
- The HTTP client ignores proxy environment variables (set `LABSEC_EVIDENCE_PROXY` to use one), has timeouts, retries twice and caps the size of answers. The User-Agent is generic (`labsecurity-evidence/<version>`).
- **Only public identifiers leave the machine**: CVE/GHSA ids found in the finding's ids, rule, title and description (to CISA, FIRST and OSV; only the matched ids are used, never the rest of the text) and the evidence URL the caller typed. Never code, file paths, project names, component names or versions (`tests/unit/test_evidence.py::test_only_public_identifiers_and_the_evidence_url_leave_the_machine`).
- TruffleHog only reports **verified** findings in LabSecurity (`--results=verified`), and verification means the detector tries the credential against the provider (for example a call to AWS). That is a known property of the scanner, not of `mark-fp`; the `trufflehog` check itself only asks DefectDojo.

## ODD tasks

`tasks <project>` prints the task document (dry run). It writes only with an explicit `--out FILE` or `--feature-doc FILE`, and never with `--dry-run`.
The path read for the dry run is `<project>/odd/tasks/security-findings.md` when `<project>` is a directory.

Each confirmed true positive (active, not duplicate, tagged `labsec-triaged-tp`) becomes one block:

```markdown
<!-- labsec:task id=193 sev=High -->
- [ ] SEC-193 - High - sql raw built text - SQL injection - `Api/Program.cs:13`
  - DefectDojo finding: #193 <http://127.0.0.1:19080/finding/193>
  - Severity: High (blocks the PR)
  - Location: `Api/Program.cs:13` (opengrep)
  - Rule / CWE: rule `...`, CWE-89 (SQL injection)
  - Proposed fix: ...
  - Test-first: first write a test that fails and reproduces the problem, then apply the fix ...
  - Authorization: check project rules before fixing (e.g. backend changes may need maintainer approval).
  - Close the cycle: ...
<!-- /labsec:task id=193 -->
```

- Ordered Critical, High, Medium, Low (then by id).
- Idempotent, keyed by DD id: re-running adds only the missing tasks. Existing blocks and everything outside the `labsec:tasks:begin/end` markers are untouched (a ticked task stays ticked). In an ODD feature document the block is inserted before `## Log`.
- Proposed fixes come from a per-category table in `labsec/knowledge.py` (CWE, rule id, tool and title pick the category): SQL injection, XSS, leaked credentials (rotate and purge), dependency CVEs (upgrade to the Trivy fixed version), misconfiguration, eval/code injection, with a generic fallback.

## Closing the cycle

1. Fix, then re-run `bin/scan <project>`.
2. `verify-closed <project> <id...>` exits 0 only when every finding is `mitigated` (states: `mitigated`, `open`, `false-positive`, `risk-accepted`, `not-found`).
3. `tasks <project> --close <id> --commit <sha> --out FILE` ticks the task (`- [x]` plus a `Done: fix commit ...` line). It refuses with exit 2 unless DefectDojo shows the finding mitigated.

## Schemas

| Schema | Command | Key fields |
| --- | --- | --- |
| `labsec.findings/v1` | `findings` | `project`, `filter{view,severity,untriaged,limit}`, `total`, `returned`, `findings[]{id,severity,title,file,line,cwe,rule,tool,status{active,false_p,risk_accepted,mitigated,duplicate},triage,url}` |
| `labsec.report/v1` | `report` | `project`, `branch`, `run{engagement_id,run_id,url}`, `tools`, `blocked`, `counts`, `blocking[]`, `new_critical_high[]`, `to_confirm[]`, `false_positives[]` (with `reason`, `justification`, `review_by`, `legacy`), `markdown`; `counts` also has `legacy_false_positives`, `to_confirm[]` items have `proposed_fp` |
| `labsec.mark/v1` | `mark-fp`, `approve-fp`, `reject-fp`, `unmark-fp`, `mark` | `action`, `changed`, `finding`, `reason` (mark-fp); mark-fp also `outcome` (`accepted`/`proposed`/`rejected`/`already_false_positive`, with `legacy`), `justification`, `evidence_url`, `checks[]{name,status,detail,source}`, `reasons[]`, `review_by`; approve-fp `approved_by`, `review_by`; reject-fp `note` |
| `labsec.fp-review/v1` | `fp-review` | `project`, `today`, `review_due[]`, `legacy[]` (each `id,severity,title,file,line,url,reason,justification,review_by,status`) |
| `labsec.tasks/v1` | `tasks` | `target`, `mode` (`dry-run`/`written`), `added[]`, `kept[]`, `true_positives`, `changed`, `content`; with `--close`: `closed`, `already_closed`, `commit` |
| `labsec.verify/v1` | `verify-closed` | `project`, `all_mitigated`, `results[]{id,state,file,line,severity}` |
| `labsec.error/v1` | any failure with `--json` | `error`, `exit_code` |

Exit codes of every subcommand: 0 ok, 1 usage or invalid input (unknown product or finding, bad reason, missing or unknown `--justification`, `approve-fp` without a terminal or with the wrong id, missing `--commit`), 2 negative answer (`verify-closed` not all mitigated, `--close` refused, `mark-fp` rejected by the evidence checks), 3 lab or DefectDojo failure.
