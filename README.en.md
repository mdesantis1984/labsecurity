# LabSecurity

> **Analyze. Centralize. Fix. Verify again.**

A free, self-hosted application security lab: one command scans any repository with open-source tools, centralizes the findings in DefectDojo, and lets a coding agent turn them into verifiable tasks.

[Documentation](docs/README.md) · [Try it in minutes](#try-it-in-minutes) · [Upgrade](#upgrade-an-existing-install) · [Architecture](docs/architecture.md) · [Español](README.md)

[![CI](https://github.com/mdesantis1984/labsecurity/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mdesantis1984/labsecurity/actions/workflows/ci.yml) [![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE) ![Docker Compose](https://img.shields.io/badge/docker-compose-2496ED?logo=docker&logoColor=white) ![Ports](https://img.shields.io/badge/ports-127.0.0.1%20only-2e7d32)

![labsec 1.0.0](https://img.shields.io/badge/labsec-1.0.0-455a64) ![Opengrep 2.1.0](https://img.shields.io/badge/Opengrep-2.1.0-455a64) ![SonarQube 26.11 Community](https://img.shields.io/badge/SonarQube-26.11%20Community-455a64) ![DefectDojo 3.5.300](https://img.shields.io/badge/DefectDojo-3.5.300-455a64) ![12 tools](https://img.shields.io/badge/tools-12-6a1b9a) ![33 own gated rules](https://img.shields.io/badge/own%20rules-33%20gated-6a1b9a) ![ES/EN](https://img.shields.io/badge/languages-ES%20%7C%20EN-6a1b9a)

## A local lab, not another cloud service

LabSecurity brings open analyzers, a central findings database, and triage rules together in a single `docker compose`. Projects are scanned on your machine and the scanned repository is never modified. With the default configuration, **during a lap and when you mark a false positive, this data leaves your machine**:

- **TruffleHog** sends each candidate credential only to the provider that issued it, to test whether it is still live.
- **OSV-Scanner** sends package names and versions to `api.osv.dev`.
- **Trivy** downloads its vulnerability database on every run.
- **`labsec mark-fp`** sends only public CVE/GHSA ids to CISA KEV, FIRST EPSS and OSV, plus the evidence URL and the `--source` pages you cite (fetched to check the quote); never code, paths or project names.

`LABSEC_OFFLINE=1` turns off the traffic of TruffleHog, OSV-Scanner and the `mark-fp` checks (every claim is then rejected with "evidence unavailable, retry later"). It does **not** cover Trivy: it still downloads its database. Opengrep, ESLint, Gitleaks, zizmor, Hadolint and Syft have no network.

| What it provides | Why it matters |
| --- | --- |
| One full lap per project | Twelve tools run from one command (see below) and answer with a short summary, stable JSON, and an exit code. Run all of them, or only the categories you pick. |
| Centralized findings | DefectDojo keeps one product per repository, deduplicates, and closes what was fixed; what is already triaged is never reviewed twice. |
| False positives that need evidence | An agent's claim is checked against public data and, for Critical and High, always waits for a person. |
| Built for agents | The skill and the pre-PR gate give an agent commands, exit codes, and triage rules it can follow without reading raw reports. |
| Local boundary | Ports are published only on `127.0.0.1` and secrets live outside the repository with mode 600. |

## The twelve tools and the categories

| Category | Tools |
| --- | --- |
| `secrets` | Gitleaks, TruffleHog (only credentials the provider verified) |
| `sast` | Opengrep, ESLint, .NET analyzers |
| `quality` | SonarQube |
| `sca` | Trivy, OSV-Scanner |
| `iac` | zizmor (GitHub Actions), Hadolint (Dockerfiles); Trivy also reports configuration |
| `container` | Trivy configuration findings |
| `dast` | ZAP, only against a loopback URL declared in `.appsec.yml` |
| `sbom` | Syft (a CycloneDX SBOM saved in the run folder) |

A tool with nothing to look at is `skipped` with a reason, never `failed`. Pinned versions are in [docs/VERSIONS.md](docs/VERSIONS.md).

```bash
bin/scan ~/code/my-project                           # all categories: the full lap
bin/scan ~/code/my-project --category secrets,sast   # only those categories
bin/scan --list-categories                           # names, tools and what each covers
```

A run with `--category` is **partial**: its exit code 0 is not a pass, the output says `partial: true`, and only the
full lap through `labsec gate` answers PASS before a pull request.

## False positives that carry evidence

Marking a false positive is a claim, not a verdict. `labsec mark-fp` needs one of eight OpenVEX-style justification labels
and a `file:line` reason, then checks the claim against public data (CISA KEV, FIRST EPSS, OSV, and DefectDojo itself). The
result is *accepted* (Medium, Low and Info with clean checks; Critical and High with clean checks **and** at least two
`--source`/`--quote` pairs from different source groups of the reviewed official-sources allowlist `config/fp-sources.toml`, for example the Python and Docker documentation, which LabSecurity
fetches and searches for the quoted text, visible, not negated and within 500 characters of the quote, with an anchor of the finding: its CWE or CVE/GHSA id, or a `--topic` (with three groups when the finding has a CWE/CVE/GHSA that no source names); exact hosts, no forums or mailing lists; mirrors of one registry count as one source), or *rejected* (exit 2, nothing written, with the exact reason: too few source groups, the source does not name the finding, KEV, a high EPSS, OSV contradicts it; "evidence unavailable, retry later" when a source or feed does not answer). `mark-fp` always decides: there is no proposal queue (Medium, Low and Info also need at least one verified official source). If the finding has a CWE/CVE/GHSA that no source names, `--topic` may be used, but then three source groups are required. An
auto-accepted Critical or High is recorded in DefectDojo with its sources, quotes and actor, listed by `labsec fp-review`
and reverted with `labsec unmark-fp`. A rejected claim leaves the finding open: fix the code. When the mechanism rejects **only for lack of evidence** (too few source groups, no anchor, with at least one verified source), an agent harness (a coordinator and two blind judgment agents) records the final decision with `mark-fp --judgment <file.json>`: it is kept in the DefectDojo note, `fp-review` lists it as `judgment_accepted`, and it never overrides a check (KEV, EPSS, OSV, a verified secret). LabSecurity cannot prove the judges were separate agents: it is an audited record, not a security boundary. Without a harness a person decides (`approve-fp`/`reject-fp`). `labsec approve-fp <id>` remains as a manual override for a person. It is a guardrail against accidental or scripted approval, not a security boundary: a program that
opens its own terminal can pass it, which is why the approval note records the operating-system account. From `mark-fp` only public identifiers leave the machine (see the list of what leaves it, above). Details in
[docs/TRIAGE.md](docs/TRIAGE.md); the sources behind the design are quoted in
[docs/research/expert-sources.md](docs/research/expert-sources.md).

## Try it in minutes

Requirements: Docker with the compose plugin (Docker Engine, Docker Desktop, OrbStack, or Colima), `git`, `rsync`, and [`uv`](https://docs.astral.sh/uv/). SonarQube and DefectDojo together need several GB of RAM.

```bash
git clone https://github.com/mdesantis1984/labsecurity.git && cd labsecurity
scripts/init.sh              # creates the credentials (mode 600) without printing them
docker compose up -d --wait  # SonarQube on 127.0.0.1:19000, DefectDojo on 127.0.0.1:19080
bin/scan --bootstrap         # API tokens and first-run setup; safe to repeat
bin/scan --doctor            # every check must be ok
```

The first start pulls images and takes a few minutes. To scan a repository:

```bash
bin/scan ~/code/my-project                  # one full lap: summary and exit code (see categories above)
bin/labsec report my-project                # markdown report, also saved under the data folder
bin/labsec gate ~/code/my-project --json    # pre-PR gate
```

Exit codes: `0` no blocking findings, `1` usage error, `2` open Critical or High findings, `3` lab failure (counts as BLOCKED, never as a pass).

Reports are saved outside the scanned repository and outside LabSecurity, under `reports/<repo>-<hash>/<UTC timestamp>/`:

| System | Data folder |
| --- | --- |
| Linux | `${XDG_DATA_HOME:-~/.local/share}/labsecurity` |
| macOS | `~/Library/Application Support/LabSecurity` |
| Windows (WSL2) | The Linux path inside the distribution; from Windows, `\\wsl$\<distro>\home\<user>\.local\share\labsecurity` |
| Any | `$LABSEC_HOME`, when you set it |

To use it from an agent, install the skill in `skill/labsecurity/` where your agent reads skills and paste one of the prompts below.

```bash
mkdir -p ~/.claude/skills && ln -s "$PWD/skill/labsecurity" ~/.claude/skills/labsecurity   # Claude Code
mkdir -p ~/.codex/skills  && ln -s "$PWD/skill/labsecurity" ~/.codex/skills/labsecurity    # Codex CLI
mkdir -p ~/.agents/skills && ln -s "$PWD/skill/labsecurity" ~/.agents/skills/labsecurity   # tools that read ~/.agents/skills
```

With Gemini CLI or another agent, copy `skill/labsecurity/SKILL.md` and `references/` into whatever instructions or skills folder it uses. To run the gate before every PR, also paste the snippet from [docs/AGENT-INTEGRATION.md](docs/AGENT-INTEGRATION.md) into the agent's instructions file.

**Prompt 1: install LabSecurity on this machine**

```text
Install LabSecurity on this machine. Clone https://github.com/mdesantis1984/labsecurity.git into a folder I choose
(ask me where), check that Docker with the compose plugin, git, rsync and uv are installed, then run scripts/init.sh,
`docker compose up -d --wait`, `bin/scan --bootstrap` and `bin/scan --doctor` from the clone. Install the skill from
skill/labsecurity into your own skills folder. Do not print credentials, do not change anything outside the clone, your
skills folder and the LabSecurity data folder. Report the result of `bin/scan --doctor`.
```

**Prompt 2: scan this repository and turn the findings into tasks**

```text
Scan this repository with LabSecurity and turn findings into tasks. Use the labsecurity skill: run `labsec gate` on this
repository, triage every blocking finding against the real code (true positive; false positive with a --justification label
and a file:line reason, deciding through `mark-fp` with official sources (a rejection means fix the code); or "to confirm" when in doubt), never accept a risk, then write the tasks for confirmed true positives with
`labsec tasks` to a markdown file I name. Report the verdict, the number of blocking findings, the false positives with
their reasons, the items to confirm, the tasks created and where the report was saved.
```

## Upgrade an existing install

Already running LabSecurity with findings you care about? Follow [docs/UPGRADING.md](docs/UPGRADING.md). It keeps your
DefectDojo and SonarQube data, your false-positive marks, your config folder and your reports, and adds the new tools,
categories and evidence checks. It starts with a backup. Or paste this prompt into your agent:

**Prompt 3: upgrade this LabSecurity install without losing anything**

```text
Upgrade my existing LabSecurity install to the latest release without losing anything. Find the clone (ask me if you
cannot). Before running git pull, read the guide of the new release with `git fetch origin && git show
origin/main:docs/UPGRADING.md` (or at https://github.com/mdesantis1984/labsecurity/blob/main/docs/UPGRADING.md) and follow
that guide step by step, not the old copy in the clone. First check free disk, write down the current commit, list every
DefectDojo product and write down, for each one, the open, blocking and new untriaged finding counts, using only the
commands your current install already has (or the DefectDojo UI). Run scripts/backup.sh and confirm that it printed the
`ok: <folder>` line and that the folder exists. Only then run git pull, `docker compose --profile tools pull --ignore-buildable`,
`docker compose --profile tools build`, `docker compose up -d --wait`, the PostgreSQL REINDEX commands from that guide
and `bin/scan --doctor`. Afterwards run `labsec fp-review` and compare the counts with the ones you wrote down. Update your copy of the skill and
the gate instructions from docs/AGENT-INTEGRATION.md. Do not print credentials, do not touch the config folder or .env,
and never stop the lab, delete volumes, discard local changes or push. If a step fails or the backup was skipped, stop
and tell me. Report the doctor result, the before and after counts, and any difference.
```

## What is available today

| Surface | Actual status |
| --- | --- |
| Linux with Docker Engine | Tested end to end: full lab, laps, gate, triage, and backups. |
| macOS (Docker Desktop, OrbStack, Colima) | Designed and documented; not run yet. Images are native arm64 except the Sonar scanner client (amd64, emulated). |
| Windows with WSL2 | Designed and documented; not run yet. There is no native Windows code. |
| Static analysis | Opengrep (1347 community rules and 33 own), ESLint, and .NET analyzers, with SonarQube for quality. |
| Secrets, dependencies, and configuration | Gitleaks and TruffleHog (verified secrets), Trivy and OSV-Scanner, zizmor and Hadolint, and a Syft SBOM. TruffleHog, OSV-Scanner and Trivy use the network; `LABSEC_OFFLINE=1` skips the first two and does not cover Trivy. |
| ZAP (DAST) | Only against a loopback URL declared in `.appsec.yml`; authenticated scans are not implemented. |
| SonarQube Community | Analyzes the main branch only and has no taint analysis; Opengrep provides its own taint rules to compensate. |
| Published images | None: everything is built on your machine, because the Opengrep image includes rule packs with restrictive licenses. |

## Designed for trust

- Every published port binds to `127.0.0.1` only, and ZAP scans loopback addresses only.
- A work copy is scanned: the original repository is never modified and reports are stored outside it.
- Credentials are generated locally with mode 600 and are never printed, logged, or included in reports.
- Images, binaries, and rule packs are pinned by digest, commit, or checksum; no third-party code is versioned here.
- An agent never accepts a risk. A false positive needs a justification label, a verifiable `file:line` reason and passing evidence checks; Critical and High need official sources and are accepted or rejected at once.
- A scan by category is never a pass; the gate always runs the full lap.
- If the lab fails, the gate is BLOCKED; it is never skipped silently.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "ui-sans-serif, system-ui, sans-serif", "lineColor": "#6e7781", "textColor": "#1f2328", "edgeLabelBackground": "#ffffff"}}}%%
flowchart LR
  A[Analyze] --> B[Centralize in DefectDojo]
  B --> C[Report]
  C --> D[Agent tasks]
  D --> E[Fix]
  E --> F[Re-scan]
  F -.->|closes what was fixed| B

  classDef scan fill:#9ec5fe,stroke:#2f6fcb,color:#0b1f3a
  classDef store fill:#cbb8f5,stroke:#6f42c1,color:#24103f
  classDef report fill:#8fd6c4,stroke:#1a7f64,color:#06261f
  classDef task fill:#ffd88a,stroke:#b7791f,color:#3a2600
  classDef fix fill:#f4a99f,stroke:#c23b2b,color:#3a0d07
  class A,F scan
  class B store
  class C report
  class D task
  class E fix
```

## Explore the repository

| Path | Responsibility |
| --- | --- |
| `labsec/` | Python CLI package: full lap, gate, triage, reports, and tasks. |
| `bin/` | `scan` and `labsec` launchers. |
| `compose.yaml` | The whole lab: SonarQube, DefectDojo, their databases, and the scanners by profile. |
| `docker/` | Build recipes for the Opengrep, ESLint, .NET analyzers, and ZAP images. |
| `rules/` | Own Opengrep rules: gated and opt-in (`rules/optin/`). |
| `config/` | Own Gitleaks rules, `hadolint.yaml` (Hadolint configuration) and `osv-scanner.toml` (OSV-Scanner configuration). |
| `skill/labsecurity/` | Portable agent skill. |
| `scripts/` | Initialization, backups, and pull request policy validation. |
| `systemd/` | Optional backup timer. |
| `tests/` | Unit tests, rule fixtures, and integration tests against a running lab. |
| `docs/` | CLI reference, upgrade guide, rules, platforms, backups, and architecture. |
| `.github/` | Issues, CI, and repository governance. |

The [documentation guide](docs/README.md) shows where each topic lives. Before contributing, read [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md), and the [architecture](docs/architecture.md).

## Acknowledgements

LabSecurity builds on open work that deserves explicit credit:

- [SonarQube Community Build](https://docs.sonarsource.com/sonarqube-community-build/) and [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) provide quality analysis and the central findings store.
- [Opengrep](https://github.com/opengrep/opengrep) runs the taint-aware SAST; its community rules come from [opengrep-rules](https://github.com/opengrep/opengrep-rules), [GitLab sast-rules](https://gitlab.com/gitlab-org/security-products/sast-rules), and [Trail of Bits semgrep-rules](https://github.com/trailofbits/semgrep-rules).
- [Gitleaks](https://github.com/gitleaks/gitleaks), [TruffleHog](https://github.com/trufflesecurity/trufflehog), [Trivy](https://github.com/aquasecurity/trivy), [OSV-Scanner](https://github.com/google/osv-scanner), [zizmor](https://github.com/zizmorcore/zizmor), [Hadolint](https://github.com/hadolint/hadolint), [Syft](https://github.com/anchore/syft), and [OWASP ZAP](https://www.zaproxy.org) cover secrets, dependencies, configuration, the SBOM, and dynamic analysis.
- [Security Code Scan](https://github.com/security-code-scan/security-code-scan), [Meziantou.Analyzer](https://github.com/meziantou/Meziantou.Analyzer), and [Roslynator](https://github.com/dotnet/roslynator) strengthen C# analysis; [eslint-plugin-security](https://github.com/eslint-community/eslint-plugin-security), [eslint-plugin-no-unsanitized](https://github.com/mozilla/eslint-plugin-no-unsanitized), [typescript-eslint](https://typescript-eslint.io), and [angular-eslint](https://github.com/angular-eslint/angular-eslint) do the same for TypeScript and Angular.
- [OWASP](https://owasp.org) (Top 10, ASVS, and Cheat Sheets) and [CWE](https://cwe.mitre.org) underpin the own rules, together with public Microsoft and Cloudflare documentation.
- Docker, Python, uv, PostgreSQL, Valkey, and GitHub Actions make the development and delivery chain possible.

LabSecurity is not affiliated with or endorsed by any of these projects, and their trademarks belong to their owners. Applicable licenses are listed in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md); these acknowledgements do not replace their legal texts.

## Contribute

Contributions are welcome when they preserve self-hosted operation (only the public identifiers listed above leave the machine), the safety of the scanned repository, and executable evidence. Start with an [issue](https://github.com/mdesantis1984/labsecurity/issues) and follow [`CONTRIBUTING.md`](CONTRIBUTING.md). LabSecurity is distributed under the [Apache 2.0](LICENSE) license.
