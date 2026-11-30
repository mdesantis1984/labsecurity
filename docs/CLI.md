# CLI reference

```text
bin/scan <project-path> [--json] [--branch NAME] [--category LIST]
bin/scan --list-categories [--json]
bin/scan --doctor [--json]
bin/scan --bootstrap
bin/labsec <subcommand> ...      # same program (symlink): gate, findings, report, mark-fp, approve-fp, reject-fp, unmark-fp,
                                 #   fp-review, mark, tasks, verify-closed
```

## Subcommands

```text
bin/labsec gate <project> [--branch X] [--json]                      pre-PR gate        labsec.gate/v1     (docs/GATE.md)
bin/labsec findings <project> [--new|--open|--blocking] [--severity critical,high]
                              [--limit N] [--untriaged] [--run latest] [--json]          labsec.findings/v1 (docs/TRIAGE.md)
bin/labsec report <project> [--run latest] [--pr-body] [--out DIR] [--no-save] [--json]  labsec.report/v1
bin/labsec mark-fp <dd-id> --justification <label> --reason "<file:line> - why"
                           [--evidence-url https://...] [--source https://... --quote "<exact text>"]... [--topic TERM]...
                           [--judgment FILE.json] [--json]                                                      labsec.mark/v1 (docs/TRIAGE.md)
bin/labsec approve-fp <dd-id> [--json]      # optional manual override of an OLD proposal, reads /dev/tty  labsec.mark/v1
bin/labsec reject-fp <dd-id> --note "why" [--json]                                       labsec.mark/v1
bin/labsec fp-review [<project>] [--json]          # past review, legacy, auto-accepted C/H, judgment-accepted   labsec.fp-review/v1
bin/labsec unmark-fp <dd-id> [--json]                                                    labsec.mark/v1
bin/labsec mark <dd-id> (--true-positive [--note T] | --to-confirm) [--json]             labsec.mark/v1
bin/labsec tasks <project> [--out F | --feature-doc F] [--dry-run] [--json]              labsec.tasks/v1
bin/labsec tasks <project> --close <dd-id> --commit <sha> --out F                        labsec.tasks/v1
bin/labsec verify-closed <project> <dd-id...> [--json]                                   labsec.verify/v1
```

Query and triage commands read the DefectDojo API only. Failures with `--json` print `{"schema": "labsec.error/v1", "error": "...", "exit_code": N}`.
Exit codes: `gate` as below (0 PASS, 1 cannot start, 2 findings, 3 lab/tool failure); `findings`, `report`, `mark*`, `approve-fp`, `reject-fp`, `fp-review`, `tasks`: 0 ok,
1 usage or invalid input (for `mark-fp`, also a missing or unknown `--justification`), 3 lab or DefectDojo failure; `verify-closed` and `tasks --close`: 2 when a finding is not mitigated; `mark-fp`: 2 when the claim is rejected (the evidence or the sources do not hold it, or are unavailable).
`mark-fp --source URL --quote TEXT` (repeatable, in pairs): `mark-fp` always decides, `accepted` or `rejected` (exit 2, nothing written, the reasons name the rule that failed; a feed or source that does not answer says "evidence unavailable, retry later"). A Critical/High (or unknown-severity) false positive is accepted
only with at least two sources from different independence groups (docs.python.org and peps.python.org are one;
NVD, cve.org and MITRE are one; OSV and OpenSSF are one) of the official allowlist `config/fp-sources.toml` (exact hosts, no
forums, Q&A, playgrounds or mailing lists), each fetched over https (port 443, not through `LABSEC_EVIDENCE_PROXY`) with a 2xx
answer, showing its quote as a reader sees it (not hidden, not negated anywhere in its sentence, not echoed by the URL, not
the same quote twice) and mentioning an anchor of the finding within 500 characters of the quote: its CWE or CVE/GHSA id (one
of them is the strong path; when no source names the finding's CWE/CVE/GHSA, `--topic TERM` (one whole word of the finding's title, description or rule id, 6+ characters, not a generic word such as
`security` or `docker`) is the topic path and needs at least 3 groups; a finding with none of those ids keeps 2 groups), and clean automatic checks (Medium, Low and Info need at least one verified source); otherwise it is `rejected`. `--judgment FILE.json` (a coordinator's record after two blind judgment agents, at most 64 KiB, schema in [TRIAGE.md](TRIAGE.md#judgment-record)) lets the coordinator's `accept` stand when the rules reject only for lack of evidence; it never overrides a check, and without a harness a person uses `approve-fp`/`reject-fp`, which only act on proposals left by older versions. Evidence-based, not a security boundary. `--evidence-url` keeps working. See
[TRIAGE.md](TRIAGE.md#criticalhigh-accepted-from-official-sources).
Nothing in LabSecurity sets `risk_accepted`: accepting a risk is a human decision.

## Exit codes

| Code | `scan` | `--doctor` | `--bootstrap` |
| --- | --- | --- | --- |
| 0 | completed, no blocking findings | all checks OK | done |
| 1 | usage error or invalid `.appsec.yml` | - | - |
| 2 | completed with blocking findings | - | - |
| 3 | lab or tool failure (treat as BLOCKED) | a check failed | failed |

A partial run (`--category`, see [Scans by category](#scans-by-category)) uses the same codes, and its **0 is not a pass**: it
only says that the selected tools found nothing blocking. `partial: true` in the JSON and the `PARTIAL RUN - not a pass`
line in the text say so; only `bin/labsec gate` answers PASS. An unknown category exits 1 before anything runs.

A finding is **blocking** when it is open (active, not a duplicate) anywhere in the project's DefectDojo product, has
severity Critical or High, and is neither a false positive nor risk-accepted. The gate looks at everything still open, not
only at what the current run introduced, so a second run over unchanged code keeps exiting with 2.

## `labsec.summary/v1` (`scan --json`)

```json
{
  "schema": "labsec.summary/v1",
  "project": "my-project",
  "branch": "main",
  "run_id": "20261117T153324Z",
  "engagement_url": "http://127.0.0.1:19080/engagement/11",
  "tools": [
    {"name": "opengrep", "status": "ok", "findings": 2},
    {"name": "zap", "status": "skipped", "findings": 0, "reason": "no zap target declared in .appsec.yml"}
  ],
  "counts": {
    "new": 12,
    "open": 12,
    "closed": 0,
    "blocking": {"critical": 0, "high": 8, "medium": 0, "low": 0, "info": 0}
  },
  "blocking_findings": [
    {"id": 110, "severity": "High", "title": "...", "file": "web/src/app/app.component.ts", "line": 8, "cwe": 79, "tool": "opengrep"}
  ],
  "errors": []
}
```

| Field | Type | Notes |
| --- | --- | --- |
| `schema` | string | always `labsec.summary/v1`; breaking changes bump the version |
| `project`, `branch` | string | project slug and branch label |
| `run_id` | string | UTC timestamp `YYYYMMDDTHHMMSSZ`; names the run folder |
| `engagement_url` | string or null | null when nothing was imported |
| `tools[].name` | string | `opengrep`, `gitleaks`, `trufflehog`, `trivy`, `osv-scanner`, `zizmor`, `hadolint`, `syft`, `eslint`, `sonarqube`, `dotnet-analyzers`, `zap` (see "Tools") |
| `tools[].status` | string | `ok`, `failed` or `skipped` |
| `tools[].findings` | integer | findings in the imported report |
| `tools[].reason` | string, optional | present for `failed` and `skipped` |
| `tools[].artifact` | string, optional | path of a file kept in the run folder and never imported: the Syft SBOM (CycloneDX JSON) |
| `counts.new` | integer | active, non-duplicate findings first seen in this run's engagement |
| `counts.open` | integer | open findings in the whole product |
| `counts.closed` | integer | findings closed (mitigated) by this run because they are gone |
| `counts.blocking` | object | open blocking findings by severity |
| `blocking_findings[]` | array | `id`, `severity`, `title`, `file`, `line` (nullable), `cwe` (nullable), `tool` |
| `errors` | array of strings | lab or tool failures; any entry or a `failed` tool makes the exit code 3 |
| `partial` | boolean | additive. `true` when some category was not evaluated (a `--category` run); `false` on the full lap. Absent in the summary of a run that stopped before the lap (usage error, lab not ready) |
| `categories` | object | additive. `selected` and `not_evaluated`: category names (see [Scans by category](#scans-by-category)). A partial run never reports "no findings" for what it did not run |
| `blocking_split` | object, partial runs only | additive. `from_tools_run` and `from_tools_not_run`: how many of `blocking_findings` come from tools of this run and how many are older findings of tools that did not run |

No credential value ever appears in the output: Gitleaks runs with `--redact`, and tokens are passed to the tools by
environment variable only.

## Tools

One table in `labsec/tools.py` (`TOOLS`) lists every tool with its runner, category and DefectDojo scan type.

| Tool | Category | Runs when | DefectDojo scan type |
| --- | --- | --- | --- |
| `opengrep` | sast | a language with rules is detected | Semgrep JSON Report |
| `eslint` | sast | TypeScript or JavaScript is detected | ESLint Scan |
| `dotnet-analyzers` | sast | C# is detected (comes out of the SonarQube step) | SARIF |
| `gitleaks` | secrets | always (history of the branch) | Gitleaks Scan |
| `trufflehog` | secrets | online; same scope as Gitleaks; only results the provider **verified** | Trufflehog Scan (verified is Critical) |
| `trivy` | sca (also iac, container) | always | Trivy Scan |
| `osv-scanner` | sca | online and the scope has a lockfile or manifest | OSV Scan |
| `zizmor` | iac | the scope has `.github/workflows/*.yml`; offline audits only, no GitHub token | SARIF (its own DefectDojo test type, `zizmor Scan (SARIF)`, from the SARIF driver name) |
| `hadolint` | iac | the scope has a `Dockerfile`, `*.Dockerfile` or `Containerfile` | Hadolint Dockerfile check (only the security rules `DL3002`, `DL3020`, `DL3026`, `DL3064` keep a blocking level; the rest import as Info, see [RULES.md](RULES.md#hadolint-which-rules-block)) |
| `syft` | sbom | always; writes `syft-sbom.cdx.json` in the run's `raw/` folder, nothing is imported | none |
| `sonarqube` | quality | always | SonarQube Scan |
| `zap` | dast | `.appsec.yml` declares a target | ZAP Scan |

A tool with nothing to look at is `skipped` with a reason (for example `no .github/workflows in scope`), never `failed`.
`LABSEC_OFFLINE=1` skips TruffleHog (`offline: verification needs the provider`) and OSV-Scanner (`offline: OSV-Scanner
queries api.osv.dev`) and turns off the network checks of `mark-fp`. It does **not** cover Trivy: Trivy downloads its
vulnerability database at runtime (its command has no `--skip-db-update`; the copy is cached in
`<cache dir>/tool-cache/trivy`), so Trivy still uses the network, whatever the switch says. Opengrep, ESLint, Gitleaks,
zizmor, Hadolint and Syft run with `network_mode: none` in `compose.yaml`. The gate requires TruffleHog and Syft when online,
OSV-Scanner when online and the scope has a lockfile, Hadolint when the scope has a Dockerfile and zizmor when it has
workflows; a skip for one of these reasons never fails the gate. Each tool imports into its own DefectDojo test, and
DefectDojo closes old findings per test type, so one tool's import never closes another tool's findings. Existing
products only gain new tests, and `labsec.summary/v1` only gains the optional `tools[].artifact` field.

TruffleHog results are written to `raw/trufflehog.jsonl` without the credential value: `Raw` and `RawV2` are replaced by
their SHA-256 and `StructuredData`, `SecretParts` and `ExtraData` are emptied before anything is imported or summarized.

## Scans by category

```bash
bin/scan <project> --category secrets,sast        # a comma list; the option can also be repeated
bin/scan --list-categories [--json]               # labsec.categories/v1: name, description, tools, also
```

Without `--category` every category runs: today's full lap, unchanged. A tool runs when **any** of its categories is
selected, in the usual order (ESLint before SonarQube). The names are case-insensitive; an unknown or empty name exits 1
with the valid list and nothing runs or imports.

| Category | Tools | What it covers |
| --- | --- | --- |
| `secrets` | `gitleaks`, `trufflehog` | credentials in the code and the history; verified ones are Critical |
| `sast` | `opengrep`, `eslint`, `dotnet-analyzers` | static analysis of the source |
| `quality` | `sonarqube` | code quality and maintainability |
| `sca` | `trivy`, `osv-scanner` | known vulnerabilities in dependencies |
| `iac` | `zizmor`, `hadolint`, `trivy` (config) | Dockerfiles, GitHub Actions workflows, configuration |
| `container` | `trivy` (config) | container configuration findings |
| `dast` | `zap` | dynamic scan of a loopback target declared in `.appsec.yml` |
| `sbom` | `syft` | CycloneDX SBOM saved in the run folder |

- **Trivy always runs whole** (`vuln,misconfig`) when any of `sca`, `iac` or `container` is selected, and its tool row says
  so. Its scanners share one DefectDojo test, so a run limited to one scanner would close the other scanner's findings
  on import.
- **`--category quality` also runs ESLint** on a TypeScript or JavaScript project, because SonarQube reads ESLint's report
  as external issues and would otherwise close them on import. ESLint is then not imported and its summary row is `skipped` ("category not selected"); if it
  fails, the run lists it as `failed` (reason starts with "ran only to feed SonarQube external issues", exit 3) and SonarQube
  does not receive the external issues.
- **SonarQube** is required only when the run uses it: `quality`, or `sast` on a C# project (the .NET step feeds it). On
  a project without C#, a `sast` or `secrets` run works with SonarQube down. DefectDojo is always required.
  ESLint's report feeds SonarQube only when ESLint ran in the same lap; without it SonarQube simply gets no external issues.
- **Tools that were not selected** appear in `tools` with status `skipped` and reason `category not selected`, so the table
  stays complete. `dotnet-analyzers` still appears only on C# projects.
- **DefectDojo**: only the selected tools import. DefectDojo closes old findings per test type, so findings of tools that
  did not run stay exactly as they were.
- **Blocking**: `counts.blocking` and `blocking_findings` stay product-wide, as on the full lap, so a partial run can exit 2
  because of an older finding of a tool it did not run; `blocking_split` separates the two, and the text line says
  `product-wide: N from tools run, M from tools not run`.
- **Exit code**: unchanged (0, 2, 3). A clean partial run exits 0 on purpose: a new code would break every script that
  already reads 0/1/2/3, and 3 means "lab or tool failure". The signal that it is not a pass is `partial: true`, the
  `PARTIAL RUN - not a pass. Not evaluated: ...` line and the fact that the gate refuses partial results
  ([GATE.md](GATE.md)). Never treat the exit code 0 of a `--category` run as a pass.
- `.appsec.yml` has no `categories` key (the file schema is unchanged; an unknown key is rejected): the choice belongs to
  the person running the scan.

## `labsec.doctor/v1` (`scan --doctor --json`)

```json
{"schema": "labsec.doctor/v1", "ok": true, "checks": [{"name": "sonarqube:status", "status": "ok", "detail": "/api/system/status is UP"}]}
```

`status` is `ok`, `warn` (for example a scanner image that will be built on first use) or `fail`. The checks cover container
state and health, `dd-initializer` exit code 0, SonarQube status UP, DefectDojo API access with the stored token, SonarQube
token validity, config-file modes (700/600) and that published ports are bound to 127.0.0.1 only.

## Environment and data locations

One data root per user; the defaults per OS, the folder layout and `LABSEC_HOME` are in [PLATFORMS.md](PLATFORMS.md).
`LABSEC_HOME` moves everything (config, data, cache, state) under one folder; `LABSEC_CONFIG_DIR`, `LABSEC_DATA_DIR`,
`LABSEC_CACHE_DIR` and `LABSEC_STATE_DIR` relocate one part each and win over `LABSEC_HOME`.

`labsec report` prints the report as before **and** saves `report.json`, `report.md` and `pr-body.md` (mode 600) under
`<data root>/reports/<repo>-<hash>/<UTC timestamp>/`, printing `labsec: report saved to <dir>` on stderr (`--json` adds
`saved_to`). `--out DIR` saves there instead and is refused (exit 1) inside the scanned repository or LabSecurity's own
repository; `--no-save` prints only.

## `.appsec.yml` (optional, in the scanned repository)

```yaml
name: my-project                 # display name; the slug (directory name) stays the key
exclude: ["**/generated/**", "!.agents/**"]   # extra globs on top of the defaults; "!<default>" scans a default again
rules: [security/rules]          # extra Opengrep rule files or folders, relative to the project
zap:                             # only loopback targets (127.0.0.1, localhost, ::1) are allowed
  target_url: http://127.0.0.1:5000
  test_user: qa-user             # never write a password here
```

Without the file the defaults apply (see "What gets scanned"): every static tool, no ZAP. Unknown keys, password-like keys, non-loopback ZAP targets
and rule paths outside the project are rejected (exit 1). Add this file to a repository only with the approval of its
maintainers.

## What gets scanned

Every tool analyzes a disposable work copy, never the project. The copy holds exactly the files git would consider part of
the project:

- **In a git repository**: tracked files plus untracked files that are not ignored (`git ls-files -co --exclude-standard`).
  What the repository's own `.gitignore` hides is never copied: linked worktrees under `.worktrees/`, local SDKs such as
  `.toolchain/`, package caches, build output. Untracked nested repositories and submodule checkouts are skipped too.
- **Outside git**: every file except the built-in directories (`.git`, `node_modules`, `bin`, `obj`, `dist`, `.angular`).
- **Gitleaks** is unchanged: it scans the history of the branch (`git` mode) or, outside git, the work copy. **TruffleHog**
  uses the same scope. For a **linked worktree** (`git worktree add`), whose `.git` is a file pointing into the main
  repository, both tools also get the main repository's `.git` mounted read-only at its own path, so the history can be read.

On top of that, files are left out in three layers; each one is counted under its own reason in the run summary:

| Reason | What it covers |
| --- | --- |
| `gitignore` | paths ignored by the repository's `.gitignore` (an ignored directory counts once) |
| `nested-repo` | untracked nested git repositories and submodule checkouts (each counts once) |
| `builtin-dir` | `.git`, `node_modules`, `bin`, `obj`, `dist`, `.angular` |
| `default-exclude` | `.agents/**` (vendored agent skills), `**/*.min.js`, `**/*.min.mjs`, `**/node_modules/**` |
| `appsec-exclude` | the globs of `.appsec.yml` `exclude:` |
| `long-line` | source files with a line longer than 5000 bytes (minified or vendored bundles, for example a bundled `.mjs`) |

`exclude:` extends the defaults. To scan a default again, list it with a leading `!` (`exclude: ["!.agents/**"]`); a `!`
entry that is not one of the defaults is rejected (exit 1). Tests and fixtures stay in scope for every tool: they are not
a default exclude, and Gitleaks does not allowlist them as a whole. A deliberately fake value in a fixture is allowlisted
by file or by regex in LabSecurity's own `config/gitleaks.toml`, which a scanned project cannot change. The long-line
check only looks at source files (the extensions LabSecurity detects); data files such as lockfiles are never skipped.

Trivy also skips any `.cache` and `.toolchain` directory (`--skip-dirs`), so the `*.deps.json` files of a NuGet cache or a
local SDK never produce dependency findings even when such a directory is tracked.

The summary (`--json`: key `scope`; text: the `scope:` line) says how many files were scanned, how many were excluded per
reason and which files the long-line check skipped (at most 20 listed):

```json
"scope": {"files": 1204, "excluded": {"default-exclude": 31, "gitignore": 9, "long-line": 1}, "long_line_files": ["public/bundle.mjs"]}
```

Counts are files, except for directories that are pruned without being opened (ignored directories, nested repositories and,
outside git, the built-in directories), which count once.

## Report JSON: overlapping lists

`report.json` lists a finding once per list. `blocking` is every open Critical/High finding that is neither a false
positive nor an accepted risk; `new_critical_high` is the Critical/High findings new in the selected run. On a first lap
both lists hold the same findings: that is the same data seen two ways, not a duplicate. The markdown report and the PR body
print each finding once.
