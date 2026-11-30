# Agent integration

Two steps make any coding agent (Claude Code, Codex, Gemini CLI, Cursor, Aider, ...) use LabSecurity the same way:

1. install the **skill** so the agent knows the commands (see "Try it in minutes" in the [README](../README.en.md#try-it-in-minutes));
2. paste the **snippet** below into the instructions file the agent reads on every session (`AGENTS.md`, `CLAUDE.md`,
   `GEMINI.md`, `.cursor/rules`, ...), either user-wide or per repository.

Replace `<LABSECURITY_DIR>` with the folder where you cloned LabSecurity, or put `bin/labsec` on your `PATH`
(`ln -s <LABSECURITY_DIR>/bin/labsec /usr/local/bin/labsec`, any folder on your `PATH` works) and write `labsec`.

## Snippet to paste

```markdown
## Security gate before every pull request (LabSecurity)

Before opening or updating a pull request, run the local LabSecurity gate on the project. It reads the project and
writes nothing to it.

- Command: `<LABSECURITY_DIR>/bin/labsec gate <project-path> --json`. If the lab is down it starts it
  (`docker compose up -d --wait`) and runs the **full lap**, always: Opengrep, Gitleaks and TruffleHog over the branch
  history, Trivy, OSV-Scanner, zizmor, Hadolint, Syft, SonarQube, ESLint and the .NET analyzers when the project has that
  code, ZAP only when `.appsec.yml` declares a loopback URL, and the import into DefectDojo. The gate has no
  categories: never ask which ones to run and never pass `--category` to it. A partial scan is never a pass.
- Blocking rule: every open Critical or High finding in DefectDojo blocks, unless it is a false positive or an accepted
  risk. Exit codes: 0 PASS, 2 BLOCKED by findings, 3 BLOCKED by a lab or tool failure, 1 could not start. Never treat 2
  or 3 as a pass: the PR stays BLOCKED and you say so.
- With findings: check each one against the real code. True positive: `labsec mark <id> --true-positive` and a task with
  `labsec tasks <project> --out <task file>`. Doubt: `labsec mark <id> --to-confirm`, report it as "to confirm" and do not
  mark it as a false positive. After the fix, run the gate again, check with `labsec verify-closed`, and close the task
  with `labsec tasks --close <id> --commit <sha>`.
- False positive: it is a claim that LabSecurity checks. Run `labsec mark-fp <id> --justification <label> --reason
  "<file:line> - why it is not exploitable"` with one label of component_not_present, vulnerable_code_not_present,
  vulnerable_code_not_in_execute_path, vulnerable_code_cannot_be_controlled_by_adversary,
  inline_mitigations_already_exist, test_only, generated_code or rule_misfire. The labels
  vulnerable_code_cannot_be_controlled_by_adversary and inline_mitigations_already_exist also need `--evidence-url https://...`
  (or a `--source` pair). The answer is `accepted` (done) or `rejected` (exit 2, nothing written; read which check failed
  and do not argue with it). The mechanism decides: a Critical or High claim is accepted with at least two
  `--source <https url> --quote "<exact text>"` pairs from official documentation (hosts of `config/fp-sources.toml`) of
  different organisations, which you fetched and read first, each page mentioning the finding's CWE/CVE/GHSA id next to the
  quote (a rule id counts only if there is no CWE/CVE/GHSA, and `--topic <one specific word of the finding>` is for a
  finding whose id no source names, or one with none); a Medium, Low or Info claim needs at least one verified official
  source. LabSecurity fetches them again and checks the quote. You decide only through this command and never fake a terminal.
  When the mechanism rejects **only for lack of evidence** (not enough source groups, no anchor, with at least one verified
  source), an agent harness records the final decision with `--judgment <file.json>`: a coordinator gathers the evidence, two
  blind judgment agents each read the code and the sources, and the coordinator writes the record (the steps are in the
  `labsecurity` skill, `references/commands.md`). Without a harness (a plain script, no subagents) a person decides with
  `labsec approve-fp` / `labsec reject-fp`; do not look for a way around it and never retry with another label to get past a
  rejection. labsec cannot prove that the judges were separate agents: the record is an audited note in DefectDojo
  (`labsec fp-review` lists it), not a security boundary. A judgment never overrides a check (KEV, EPSS, OSV, a verified
  secret, evidence unavailable) or a bad source (negated, quote missing, not official).
- Never claim as a false positive a secret that TruffleHog verified (it is live: report it and ask to rotate it) or a
  finding whose CVE is in the CISA KEV catalog (known to be exploited; no judgment record overrides it). Never claim one just to
  unblock a PR.
- Never accept a risk (that is a human decision), never mark a false positive without `file:line`, and never read raw
  reports: query only `labsec findings --json` and `labsec report`.
- Outside the gate, before an ordinary scan (`bin/scan <project>`), ask the user once: "full lap or by category?" and show
  the names from `<LABSECURITY_DIR>/bin/scan --list-categories` (secrets, sast, quality, sca, iac, container, dast, sbom).
  Full lap is the default. `--category secrets,sast` is a partial run: say "PARTIAL, not a pass" in your report.
- `LABSEC_OFFLINE=1` skips TruffleHog and OSV-Scanner and makes every false-positive claim `rejected` with "evidence unavailable, retry later". Use it only if
  the user asks, and say so in the report. It does not cover Trivy, which still downloads its vulnerability database.
- If the lab does not start, the PR is BLOCKED: report the failing checks of `<LABSECURITY_DIR>/bin/scan --doctor`. Do
  not stop, recreate or clean the lab's containers.
- Put the gate's `pr_body` summary (or `labsec report <project> --pr-body`) in the PR description, and in your final
  report: verdict, number of blocking findings, false positives marked (and rejected claims) with their reasons, findings "to
  confirm" and tasks created. Never include exploit details or credential values.
- Read the `labsecurity` skill once per session before using it.
```

After upgrading LabSecurity, replace this snippet in your instructions file with the one above and reinstall or relink
the skill; the old snippet (a `mark-fp` without `--justification`) now fails with exit 1.

Reports from `labsec report` are saved outside the repositories, see [PLATFORMS.md](PLATFORMS.md).
