---
name: labsecurity
description: Install, upgrade, run and triage the LabSecurity AppSec lab (Opengrep, Gitleaks, TruffleHog, Trivy, OSV-Scanner, zizmor, Hadolint, Syft, ESLint, SonarQube, DefectDojo, .NET analyzers, ZAP). Use before opening any pull request (pre-PR security gate), when asked to scan a repository (all categories or only some), run a security review, check vulnerabilities, leaked credentials, secrets, SAST, SCA, SBOM, CVEs, workflows or Dockerfiles, triage or claim a false positive, report security findings, turn confirmed findings into tasks, or install or upgrade LabSecurity. Triggers - labsecurity, security gate, pre-PR gate, appsec, scan repository, scan by category, trufflehog, osv-scanner, zizmor, hadolint, syft, DefectDojo, SonarQube, false positive, approve-fp, vulnerability report, security findings.
---

# LabSecurity

A self-hosted AppSec lab that runs in Docker on this machine. One command scans a repository with twelve open-source
tools (`bin/scan --list-categories` shows them by category), files the results in DefectDojo and answers with a short summary, a JSON document and an exit code.

## Locate the lab

Commands below are written `labsec ...`. Resolve it once per session, in this order:

1. `command -v labsec` (the user put `bin/labsec` on the `PATH`);
2. `$LABSECURITY_DIR/bin/labsec` if that variable is set;
3. if this skill was installed as a symlink, the lab is two folders above the real path of this skill:
   `readlink -f <this skill folder>` ends in `<lab>/skill/labsecurity`, so the command is `<lab>/bin/labsec`;
4. otherwise ask the user where LabSecurity is cloned. If it is not installed, follow "Install the lab".

`bin/scan` and `bin/labsec` are the same program: `scan <path>` runs one lap; `labsec <subcommand>` queries, triages,
reports and gates. `<project>` is a repository directory (query commands also accept its DefectDojo slug, the directory name).

## Install the lab

Requirements: Docker with the compose plugin (Docker Desktop, OrbStack, Colima or Docker Engine), `git`, `rsync`,
[`uv`](https://docs.astral.sh/uv/). Windows is supported through WSL2 only: run everything inside the WSL distribution
and keep repositories in the WSL filesystem.

```bash
git clone <LabSecurity repository URL> && cd LabSecurity
scripts/init.sh              # credentials and .env; mode 600; prints no values
docker compose up -d --wait  # SonarQube and DefectDojo, bound to 127.0.0.1 only
bin/scan --bootstrap         # API tokens; safe to repeat
bin/scan --doctor            # every check must be ok
```

To upgrade an existing install without losing data, follow `docs/UPGRADING.md` of the clone (back up first).

The first start downloads images and takes a few minutes. DefectDojo is at `http://127.0.0.1:19080`, SonarQube at
`http://127.0.0.1:19000`; the admin passwords are in the config folder (see "Where files go"). Never print them.

## Hard rules

1. **Never accept risk.** No command does it; do not use the DefectDojo UI or API to set `risk_accepted`. Accepting a risk is
   a human decision.
2. **You decide through `mark-fp`, nothing else.** It answers `accepted` or `rejected` at once. If it rejects only for lack of evidence
   and you are an agent harness with subagents, record the final decision with `--judgment` (see "False positive with a judgment record" in
   `references/commands.md`). `labsec approve-fp` is for a person at a terminal: never run it, never fake a terminal, never retry a rejected
   claim with another label. Otherwise a rejected claim means fix the code. A judgment never overrides a check (KEV, EPSS, OSV, verified secret).
3. A false positive needs a `--justification` label **and** a reason with `file:line`. No label, no reason, no claim.
   For a Critical or High you decide only through `mark-fp`, with **at least two sources you fetched yourself** (three on the topic path) from the
   official documentation, from different independence groups (only hosts of `config/fp-sources.toml` count; `docs.python.org` and
   `peps.python.org` are one), each with the exact sentence that backs the claim
   (`--source <https url> --quote "<exact text>"`; LabSecurity fetches them again and checks the quote). Each page must
   mention the finding's CWE or CVE/GHSA id within 500 characters of the quote (strong path, two groups). If no source names it, or
   the finding has none, add `--topic <one specific word of its title, description or rule id>` (6+
   characters, a whole word, not a generic one such as `security`, `docker` or `command`): a finding with a CWE/CVE/GHSA that no source names then needs **three** groups; one without any keeps two.
   Hosts match exactly, forums, Q&A, playgrounds and mailing-list pages never count, and NVD/cve.org/MITRE (or OSV/OpenSSF) are
   one source, not two. A Medium, Low or Info claim needs at least one verified official source. If LABSEC_EVIDENCE_PROXY is set, Critical/High claims are rejected.
   Never invent a quote, never cite a page you did not read (a quote hidden in the page, negated, or echoed by the URL does not count),
   never use a blog or a free hosting platform, never ask to add a host to the allowlist from here (it is a reviewed pull request), and never fake a terminal or
   look for another way to approve or accept: if the command answers `rejected`, that is the answer (a reason starting "evidence unavailable, retry later" is not a verdict: retry later).
4. Doubt is not a false positive: use `mark --to-confirm`, report it as "to confirm", and let it keep blocking.
5. Never claim as a false positive a secret TruffleHog verified (it is live: report it, ask to rotate it) or a CVE in the
   CISA KEV catalog. Never claim one just to unblock a PR.
6. Never put exploit payloads, credential values or full descriptions in chat, PRs, task files or commits. Refer to
   findings by DefectDojo id + `file:line`.
7. Never read raw reports (`<data root>/runs/**`) and never print or open the config folder: DefectDojo, through
   `labsec`, is the only source of truth.
8. Never stop, recreate, prune or reconfigure the lab's containers. If the lab is down, follow "Lab down". The only
   exception: the user asks you to upgrade the install, and then only the commands written in `docs/UPGRADING.md`. Stop
   and ask the user before any `docker compose stop` (the guide uses it only in the rollback and for a catalog REINDEX).
9. Never scan a target you are not allowed to test. ZAP only runs against loopback URLs declared in `.appsec.yml`
   (`127.0.0.1`, `localhost`, `::1`); `.appsec.yml` is added to a repository only with the user's approval.

## Workflow A: pre-PR gate (before every PR)

```bash
labsec gate <project> --json
```

It starts the lab if needed, runs the full lap (every required tool must be `ok`) and prints PASS or BLOCKED plus a
PR-body summary (`pr_body`). The gate **always** runs the full lap: do not ask about categories and never pass `--category`.

| Exit | Meaning | What to do |
| --- | --- | --- |
| 0 | PASS: no open Critical/High that is not a false positive or an accepted risk | paste `pr_body` in the PR description |
| 2 | BLOCKED by findings | triage (Workflow C), fix, run the gate again |
| 3 | BLOCKED by a lab or tool failure (never a pass) | see "Lab down"; report the `problems` list |
| 1 | cannot start (bad path, invalid `.appsec.yml`) | fix the input |

Blocking = every open Critical/High finding of the product that is not a false positive and not an accepted risk,
including findings from earlier runs. A PR with exit 2 or 3 is **BLOCKED**: say so explicitly; never present it as
clean. Medium and Low are reported and turned into tasks but do not block. Only one heavy analysis runs at a time: if the
lap says another analysis is running, wait a minute and retry; never delete the lock.

## Workflow B: a lap without the gate

**Ask first, once:** "Full lap or by category?" and list `scan --list-categories`: `secrets` (Gitleaks, TruffleHog), `sast`
(Opengrep, ESLint, .NET analyzers), `quality` (SonarQube), `sca` (Trivy, OSV-Scanner), `iac` (zizmor, Hadolint),
`container`, `dast` (ZAP), `sbom` (Syft). Default: full lap. Skip the question only if the user already said which.

```bash
scan <project> --json                         # full lap: exit 0 ok, 1 usage, 2 blocking findings, 3 lab or tool failure
scan <project> --category secrets,sast --json # PARTIAL: part of the lap
labsec findings <project> --new --untriaged --json
labsec report <project>
```

A `--category` run is **partial**: its exit 0 is not a pass (`partial: true`, `categories.not_evaluated` lists what did
not run). Say "PARTIAL, not a pass" in your report. Only `labsec gate` answers PASS. Unknown category: exit 1, nothing runs.

A tool with nothing to look at is `skipped` with a reason (not a failure). TruffleHog and OSV-Scanner need the network;
`LABSEC_OFFLINE=1` skips them (it does **not** cover Trivy, which downloads its database) and makes every false-positive claim `rejected` ("evidence unavailable, retry later"): use it only if the user asks. TruffleHog
verification means trying the found credential against its provider, which is why it needs the network.
`scan --doctor` checks the lab (exit 0 healthy, 3 failing checks).

## Workflow C: triage

For each untriaged Critical/High (`labsec findings <project> --blocking --untriaged --json`), read the code at
`file:line` and decide:

| Verdict | Action |
| --- | --- |
| True positive | `labsec mark <id> --true-positive [--note "..."]`, then a task (Workflow D) |
| False positive | `labsec mark-fp <id> --justification <label> --reason "<file:line> - why it is not exploitable" [--evidence-url https://...] [--source https://... --quote "<exact text>"]... [--topic TERM]... [--judgment FILE.json]` |
| Doubt | `labsec mark <id> --to-confirm`, report it as "to confirm", do not claim a false positive |

Labels: `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`,
`vulnerable_code_cannot_be_controlled_by_adversary` (needs `--evidence-url`), `inline_mitigations_already_exist` (needs
`--evidence-url` or a `--source`/`--quote` pair), `test_only`, `generated_code`, `rule_misfire`. Pick the one that is true; an unknown or missing label
exits 1.

`mark-fp` checks the claim against public data (CISA KEV, FIRST EPSS, OSV, verified TruffleHog findings, the evidence URL) and
decides at once, with one of two outcomes (plus `already_false_positive`):

| Outcome | Meaning | You do |
| --- | --- | --- |
| `accepted` | every check passed and, for Critical/High, `auto_accepted: true` (two official sources of different organisations fetched, showing their quotes and mentioning the finding); Medium/Low/Info need the checks and one verified source; with `--judgment` the result says `judgment_accepted: true`. The finding is closed as a false positive | list it in your report with its sources (`labsec unmark-fp <id>` reverts; `labsec fp-review` lists the auto-accepted ones for audit) |
| `rejected` (exit 2) | the evidence does not hold the claim: too few groups, no anchor, a quote missing or negated, KEV, high EPSS, OSV, a verified secret, or "evidence unavailable, retry later"; nothing is written and the finding keeps **blocking** | read `reasons[]` (each names the exact rule): fix a source or its quote and run `mark-fp` again once if the claim is really true; otherwise fix the code, or mark it "to confirm". Never retry with another label. If the reason starts "evidence unavailable, retry later", retry later |

`labsec fp-review [<project>]` lists marks past their 90-day review date, the `judgment_accepted` ones to audit and **legacy** marks made before evidence checks
existed; they stay valid until a person re-checks them. A finding tagged `labsec-fp-proposed` is an old proposal: run `mark-fp` on it again to decide it.

Judge against the real code, not the tool title: reachability, input source, sanitization and framework protections
decide. Findings already classified in DefectDojo are not reviewed again.

## Workflow D: tasks for confirmed true positives

```bash
labsec tasks <project>                                    # dry run: prints the document, writes nothing
labsec tasks <project> --out <project>/odd/tasks/security-findings.md   # explicit opt-in to write (any markdown file works)
labsec tasks <project> --feature-doc <feature doc> --out <file>          # put the tasks in a feature document instead
```

One task per confirmed true positive: DefectDojo id, severity, `file:line`, rule or CWE, proposed fix, a test-first proof
and an Authorization line (check the project's own rules before fixing, for example whether backend changes need approval).
Order: Critical, High, Medium, Low. Re-running is idempotent (keyed by DefectDojo id) and keeps human edits outside the
markers. Write the failing test first, then fix.

## Workflow E: close the cycle

1. After the fix, run `scan <project>` (or the gate) again.
2. `labsec verify-closed <project> <id...>`: every finding must be `mitigated` (exit 0).
3. `labsec tasks <project> --close <id> --commit <sha> --out <task file>` ticks the task; it refuses unless DefectDojo
   shows the finding mitigated.

## Report format

`labsec report <project> [--pr-body]` returns markdown: counts by severity, new Critical/High with `file:line` and a
one-line explanation, what blocks, items to confirm, false positives (with justification, reason and review date) and the DefectDojo link. Use `--pr-body`
for PR descriptions (it omits the paths of credential findings). Your final message always states: verdict (PASS or
BLOCKED, or PARTIAL for a category run), blocking count, false positives accepted and rejected (with reasons), items "to confirm", tasks created and the report link.

## Where files go

Reports are saved automatically outside every repository:

| OS | Data root |
| --- | --- |
| Linux, WSL2 | `${XDG_DATA_HOME:-~/.local/share}/labsecurity` |
| macOS | `~/Library/Application Support/LabSecurity` |
| any | `$LABSEC_HOME` when set |

`labsec report` writes `reports/<repo>-<hash>/<UTC timestamp>/report.json`, `report.md` and `pr-body.md` under the data
root and prints the folder (`--json` adds `saved_to`; `--out DIR` changes it; `--no-save` prints only). Raw tool output
is in `runs/`, backups in `backups/`, credentials in the config folder (Linux `~/.config/labsecurity`, macOS
`<data root>/config`). Never copy any of these into a repository.

## Lab down

Symptoms: exit 3, "lab is not configured", DefectDojo or SonarQube unreachable.

```bash
cd <lab> && docker compose up -d --wait
scan --doctor
```

Only these two commands. If the lab still does not come up, the PR is **BLOCKED**: report the failing check names from
`--doctor`. Do not try to repair containers, volumes or data.

More: `references/commands.md` (every subcommand, schemas, exit codes) and, in the repository, `docs/GATE.md`,
`docs/TRIAGE.md`, `docs/UPGRADING.md`, `docs/PLATFORMS.md`, `docs/AGENT-INTEGRATION.md`.
