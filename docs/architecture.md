# LabSecurity repository boundary

LabSecurity is a local AppSec lab: it orchestrates open-source scanners, stores their findings in DefectDojo, and answers with a summary, a JSON document, and an exit code. The scanned repositories and the upstream tools are separate systems; LabSecurity never modifies the former and never forks the latter.

## Ownership

| Area | LabSecurity owns | Upstream tools and scanned projects own |
| --- | --- | --- |
| Orchestration | The `labsec` CLI, the lap pipeline, the gate, triage, reports, and task generation | Nothing: scanned projects are read-only inputs |
| Rules | Own Opengrep and Gitleaks rules, Python checks, and the severity mapping | Third-party rule packs, downloaded at build time and never vendored |
| Findings | Product and engagement naming, deduplication settings, triage state transitions | The scanners' detection logic and the DefectDojo data model |
| Deployment | `compose.yaml`, image recipes, pinned digests, backups | The images and binaries themselves, each under its own license |
| Agent contract | The skill, the exit codes, and the policy that an agent never accepts a risk or approves its own false-positive proposal | The agent's own configuration and the project's task format |

## Components

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "ui-sans-serif, system-ui, sans-serif", "lineColor": "#6e7781", "textColor": "#1f2328", "edgeLabelBackground": "#ffffff", "clusterBkg": "#f6f8fa", "clusterBorder": "#8c959f", "titleColor": "#1f2328"}}}%%
flowchart TB
  A["Agent or person"] --> B["labsec CLI"]
  R["Scanned repository"] -.->|read-only copy| B
  B --> S
  S -->|reports| V
  B --> O["Reports and run data"]
  subgraph S["Scanner containers (profile tools)"]
    direction LR
    C["Opengrep"]
    D["Gitleaks, TruffleHog"]
    E["Trivy, OSV-Scanner, Syft"]
    F["ESLint"]
    Q["zizmor, Hadolint"]
    G[".NET analyzers"]
    H["ZAP, loopback only"]
    P["sonar-scanner"]
  end
  subgraph V["Always-on services (127.0.0.1)"]
    direction LR
    L["DefectDojo"] --> M[("PostgreSQL and Valkey")]
    J["SonarQube"] --> K[("PostgreSQL")]
  end

  classDef actor fill:#d0d7de,stroke:#57606a,color:#1f2328
  classDef cli fill:#9ec5fe,stroke:#2f6fcb,color:#0b1f3a
  classDef scanner fill:#ffd88a,stroke:#b7791f,color:#3a2600
  classDef service fill:#cbb8f5,stroke:#6f42c1,color:#24103f
  classDef data fill:#8fd6c4,stroke:#1a7f64,color:#06261f
  class A,R actor
  class B cli
  class C,D,E,F,G,H,P,Q scanner
  class J,L service
  class K,M,O data
```

## Tools

The scanners are one-shot containers of the `tools` profile. A single table in `labsec/tools.py` (`TOOLS`: name, runner,
category, DefectDojo scan type) drives the lap. Categories: `sast` (Opengrep, ESLint, .NET analyzers), `secrets` (Gitleaks,
TruffleHog), `sca` (Trivy, OSV-Scanner), `iac` (zizmor, Hadolint), `sbom` (Syft), `quality` (SonarQube) and `dast` (ZAP);
Trivy also reports `iac` and `container` findings. Syft only writes a CycloneDX SBOM into the run folder. TruffleHog (sends
each candidate credential to its provider), OSV-Scanner (package names and versions to `api.osv.dev`) and Trivy (downloads its
vulnerability database at runtime) keep the Docker network; `LABSEC_OFFLINE=1` skips the first two and does **not** cover Trivy;
the others run with `network_mode: none` (`compose.yaml`). `bin/scan --category` runs a subset and is never a pass; TruffleHog and Hadolint are copyleft and
run only as unmodified upstream images. The tools and their conditions are listed in [CLI.md](CLI.md#tools).

## Dependency direction

```text
Scanned repository (read-only) -> LabSecurity work copy -> scanners -> DefectDojo -> summary, report, tasks
```

LabSecurity must never write into a scanned repository, and reports are refused inside it. Upstream images are consumed by digest; nothing from them is copied into this repository.

## One lap

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "ui-sans-serif, system-ui, sans-serif", "lineColor": "#6e7781", "textColor": "#1f2328", "edgeLabelBackground": "#ffffff"}}}%%
flowchart LR
  A["Detect languages"] --> B["Lock and copy"]
  B --> C["Run scanners"]
  C --> D["Import to DefectDojo"]
  D --> E["Summarize"]
  E --> F["Save report"]

  classDef prep fill:#9ec5fe,stroke:#2f6fcb,color:#0b1f3a
  classDef run fill:#ffd88a,stroke:#b7791f,color:#3a2600
  classDef store fill:#cbb8f5,stroke:#6f42c1,color:#24103f
  classDef out fill:#8fd6c4,stroke:#1a7f64,color:#06261f
  class A,B prep
  class C run
  class D store
  class E,F out
```

The lap reads `.appsec.yml`, takes the heavy-analysis lock so two heavy analyses never run at once (a second lap fails with exit code 3 instead of competing for memory), scans a work copy, waits for DefectDojo deduplication to settle, and saves the report outside the repositories. Each repository is one DefectDojo product; each run and branch is one engagement.

## Gate decision

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "ui-sans-serif, system-ui, sans-serif", "lineColor": "#6e7781", "textColor": "#1f2328", "edgeLabelBackground": "#ffffff"}}}%%
flowchart TD
  A["labsec gate"] --> B{"Valid project and .appsec.yml?"}
  B -->|no| X1["Exit 1: BLOCKED, could not start"]
  B -->|yes| C{"Lab healthy after doctor and compose up?"}
  C -->|no| X3["Exit 3: BLOCKED, lab or tool failure"]
  C -->|yes| D["Run one full lap"]
  D --> E{"Every required tool ok?"}
  E -->|no| X3
  E -->|yes| F{"Open Critical or High, not false positive?"}
  F -->|yes| X2["Exit 2: BLOCKED, findings"]
  F -->|no| X0["Exit 0: PASS"]

  classDef step fill:#9ec5fe,stroke:#2f6fcb,color:#0b1f3a
  classDef ask fill:#ffd88a,stroke:#b7791f,color:#3a2600
  classDef pass fill:#a8e0a0,stroke:#2e7d32,color:#0d2b0f
  classDef block fill:#f4a99f,stroke:#c23b2b,color:#3a0d07
  class A,D step
  class B,C,E,F ask
  class X0 pass
  class X1,X2,X3 block
```

A failure (3) always wins over findings (2): an incomplete analysis is never reported as a pass. Details and JSON schemas are in [GATE.md](GATE.md) and [CLI.md](CLI.md).

## Triage cycle

- `labsec findings` reads the DefectDojo API only; agents never read raw reports.
- A false positive is a claim: it needs a justification label, a verifiable `file:line` reason and passing checks against public data (CISA KEV, FIRST EPSS, OSV, verified TruffleHog findings). The mechanism decides, `accepted` or `rejected`: a Critical or High claim is accepted with two fetched official sources (allowlist `config/fp-sources.toml`) from different organisations that show their quotes and mention the finding, and clean checks; Medium, Low and Info need at least one verified official source. When it rejects only for lack of evidence, an agent harness (a coordinator and two blind judgment agents) records the final decision with `mark-fp --judgment`; without a harness a person uses `approve-fp` / `reject-fp`. labsec cannot prove that the judges were separate agents: the record is an audited note in DefectDojo, not a security boundary, and it never overrides a check (KEV, EPSS, OSV, a verified secret). Every accepted mark stays listed with a review date (`fp-review` also lists the auto-accepted and the judgment-accepted ones) so a person can audit and revert it.
- Accepting a risk is a human decision: no code path in LabSecurity sets `risk_accepted`, and a test enforces it.
- A task is closed only after a new lap shows the finding as mitigated in DefectDojo, with the fix commit as evidence.

## Delivery boundary

LabSecurity publishes no package and no image. The lab is built and run on the user's machine from `compose.yaml` and the Dockerfiles under `docker/`; the Opengrep image bundles third-party rule packs with restrictive licenses and must not be pushed to a registry (see [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)). Every published port binds to `127.0.0.1`, services restart automatically with Docker, and credentials never enter the repository, logs, or reports.
