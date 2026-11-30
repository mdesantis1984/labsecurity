# Expert sources behind LabSecurity's design

Research report for the version that added evidence-checked false positives, scans by category, five more tools and the
pinned-component upgrade. It lists the public sources each design choice rests on, with the exact sentence and whether
that sentence was found on the live page.

- **Checked on:** 2026-11-29. Every URL below was fetched again that day (HTTP status in each entry) and the quote was
  searched in the page text after normalizing whitespace and quotation marks. `VERIFIED` means the quote is on the page;
  `UNVERIFIED` means it was not, with the reason.
- **Result:** 36 source entries (S01 to S36) on 35 distinct URLs, all `VERIFIED`: S06 and S32 are two quotes from the same
  PostgreSQL page, and S16 appears under two topics. By topic: 11 for upgrades, 14 for false positives, 6 for additional
  tools and 6 for categories (37 listings, because S16 is listed twice). Two things are `UNVERIFIED` and are listed at
  the end, so nothing here rests on memory.
- **"Backs" lines are the project's reading.** The quote is what the publisher says. A `Backs:` line says what LabSecurity
  uses it for; where the quote does not itself state that, the line is marked **project inference**.
- **What a source does and does not prove.** A quote shows what the publisher says. It does not show that LabSecurity
  applies it correctly: that is what the tests in this repository are for.

## The project's own design decision

**A partial run never passes** is LabSecurity's own design, not a rule copied from an expert source. The research found no
standard or vendor document that allows or forbids a partial gate. The rule exists because a run that skipped a category
cannot say that category is clean: `bin/scan --category ...` reports `partial: true` and the categories it did not evaluate,
and only `labsec gate`, which always runs the full lap, can answer PASS. Likewise the choice to keep an agent's
false-positive claim as "proposed" until a person approves it at a terminal is a LabSecurity policy built on the evidence
below, not a quoted requirement.

## Topic 1: upgrades and live data

11 of 11 sources VERIFIED.

### S01 - typescript-eslint: Dependency Versions

- Publisher: typescript-eslint project
- URL: <https://typescript-eslint.io/users/dependency-versions/>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "The version range of TypeScript currently supported is >=4.8.4 <6.1.0"
- Backs: TypeScript stays on 6.0.x (hold).

### S02 - ZAP 2.17.1 release notes

- Publisher: ZAP project (zaproxy.org)
- URL: <https://www.zaproxy.org/docs/desktop/releases/2.17.1/>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "This is a security release."
- Backs: ZAP 2.17.1 is taken because it is a security release.

### S03 - Dependabot options reference

- Publisher: GitHub Docs
- URL: <https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "The cooldown option is only available for version updates, not security updates."
- Backs: cooldown applies to version updates only; security updates arrive at once.

### S04 - The .NET Support Policy

- Publisher: Microsoft
- URL: <https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "STS releases get free support and patches for two years."
- Backs: .NET SDK stays on 10.0.404 (LTS); .NET 11 is STS.

### S05 - PostgreSQL 18.7 release notes

- Publisher: PostgreSQL Global Development Group
- URL: <https://www.postgresql.org/docs/release/18.7/>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "Examine the changelog entries below that mention REINDEX, and reindex any indexes you have that might be affected."
- Backs: REINDEX advice after the PostgreSQL 18.7 update.

### S06 - PostgreSQL 18: REINDEX

- Publisher: PostgreSQL Global Development Group
- URL: <https://www.postgresql.org/docs/18/sql-reindex.html>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "REINDEX SYSTEM does not support CONCURRENTLY since system catalogs cannot be reindexed concurrently."
- Backs: `REINDEX SYSTEM` cannot run `CONCURRENTLY`.

### S07 - Upgrading to DefectDojo Version 3.5.300

- Publisher: DefectDojo
- URL: <https://docs.defectdojo.com/releases/os_upgrading/3.5.300/>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "PostgreSQL rewrites the alerts table, and any table that references it, while holding an exclusive lock on it, so creating or reading alerts waits until the migration finishes."
- Backs: DefectDojo 3.5.300 migration lock.

### S08 - Detecting, investigating, and defending against the Trivy supply chain compromise

- Publisher: Microsoft Security Blog (2026-03-24)
- URL: <https://www.microsoft.com/en-us/security/blog/2026/03/24/detecting-investigating-defending-against-trivy-supply-chain-compromise/>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "The attacker did exactly that, replacing the target commit behind 76 of 77 tags in trivy-action and all 7 in setup-trivy with commits containing malicious payloads."
- Backs: a mutable tag cannot be trusted, so every image is pinned by digest and every Action by commit.

### S09 - Trivy: Databases

- Publisher: Aqua Security (Trivy docs)
- URL: <https://trivy.dev/docs/latest/configuration/db/>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "These so called "databases" are automatically fetched and maintained by Trivy as needed, so normally you shouldn't notice or worry about them."
- Backs: Trivy vulnerability data refreshes at run time without a deploy.

### S10 - global.json overview

- Publisher: Microsoft Learn
- URL: <https://learn.microsoft.com/en-us/dotnet/core/tools/global-json>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "The global.json file allows you to define which .NET SDK version is used when you run .NET CLI commands."
- Backs: the SDK version is chosen explicitly, independent of the runtime a project targets.

### S32 - PostgreSQL 18: REINDEX (DATABASE scope)

- Publisher: PostgreSQL Global Development Group
- URL: <https://www.postgresql.org/docs/18/sql-reindex.html>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "DATABASE Recreate all indexes within the current database, except system catalogs."
- Backs: `REINDEX DATABASE` skips system catalogs.

## Topic 2: evidence-checked false positives

14 of 14 sources VERIFIED.

### S11 - OpenVEX Specification

- Publisher: OpenVEX project
- URL: <https://raw.githubusercontent.com/openvex/spec/main/OPENVEX-SPEC.md>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "For statements conveying a not_affected status, a VEX statement MUST include either a status justification or an impact_statement informing why the product is not affected by the vulnerability."
- Backs: a justification label is mandatory for a false-positive claim.

### S12 - Trivy: VEX

- Publisher: Aqua Security (Trivy docs)
- URL: <https://trivy.dev/docs/latest/supply-chain/vex/>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "By providing VEX during scanning, it is possible to filter vulnerabilities based on their status."
- Backs: a VEX status filters findings in a scanner.

### S13 - Tutorial: Find and fix vulnerable dependencies with govulncheck

- Publisher: The Go project
- URL: <https://go.dev/doc/tutorial/govulncheck>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "However, it is reported as "Informational" because our code never (directly or indirectly) calls any of its vulnerable functions."
- Backs: reachability changes how a dependency finding is rated.

### S14 - OSV API: POST /v1/query

- Publisher: OSV (Google)
- URL: <https://google.github.io/osv.dev/post-v1-query/>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "Lists vulnerabilities for given package and version."
- Backs: the OSV check asks whether the exact version is affected.

### S15 - Known Exploited Vulnerabilities Catalog

- Publisher: CISA
- URL: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "Organizations should use the KEV catalog as an input to their vulnerability management prioritization framework."
- Backs: a CVE in KEV is never auto-accepted as a false positive.

### S16 - How TruffleHog verifies secrets

- Publisher: Truffle Security
- URL: <https://trufflesecurity.com/blog/how-trufflehog-verifies-secrets>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "Secret verification is programmatically checking that a credential can be used to authenticate to the issuing service."
- Backs: a verified secret is live; it is never a false positive.

### S17 - Resolving code scanning alerts

- Publisher: GitHub Docs
- URL: <https://docs.github.com/en/code-security/how-tos/manage-security-alerts/manage-code-scanning-alerts/resolve-alerts>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "Dismissing an alert is a way of closing an alert that you don't think needs to be fixed."
- Backs: dismissing is a human triage act with a stated reason.

### S18 - Vulnerability details (GitLab application security)

- Publisher: GitLab Docs
- URL: <https://docs.gitlab.com/user/application_security/vulnerabilities/>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "If the scanner determined the vulnerability to be a false positive, an alert is shown above the Risk section."
- Backs: scanners themselves flag possible false positives; LabSecurity records and checks the claim.

### S19 - Semgrep Multimodal: analyze findings

- Publisher: Semgrep
- URL: <https://semgrep.dev/docs/semgrep-assistant/analyze>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "Multimodal automatically analyzes new findings from a full scan that have Critical or High severity AND High or Medium confidence."
- Backs: automatic analysis is limited to Critical/High findings with High or Medium confidence.

### S20 - ZeroFalse: Improving Precision in Static Analysis with LLMs (arXiv:2510.02534)

- Publisher: arXiv
- URL: <https://arxiv.org/abs/2510.02534>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "We present ZeroFalse, a framework that integrates static analysis with large language models (LLMs) to reduce false positives while preserving coverage."
- Backs (**project inference**; the quote only says static analysis is combined with LLMs to reduce false positives): an LLM review of a finding is paired with structured evidence.

### S21 - Can Open-Source LLM Agents Replace Static Application Security Testing Tools? (arXiv:2606.11672)

- Publisher: arXiv
- URL: <https://arxiv.org/abs/2606.11672>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "We assess each agent's performance using precision, recall, false positive count, and a calculated composite score based upon the interplay of the captured metrics, against the baseline performance of an existing, vetted Static Application Security Testing (SAST) tool, Bandit."
- Backs (**project inference**; the quote only describes how the agents were measured against a SAST baseline): an agent's claim is treated as a claim to check.

### S33 - Risk Acceptances (DefectDojo)

- Publisher: DefectDojo
- URL: <https://docs.defectdojo.com/triage_findings/findings_workflows/pro__risk_acceptance/>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "Risk Acceptances are used to formally document and operationalize the decision to acknowledge a vulnerable Finding without immediately remediating it."
- Backs: accepting a risk is a formal, human decision; LabSecurity never does it.

### S34 - Exploit Prediction Scoring System (EPSS)

- Publisher: FIRST
- URL: <https://www.first.org/epss/>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "EPSS publishes a 0-1 probability (with ranking percentiles) every day for every CVE and makes the data freely and openly accessible via CSV and API"
- Backs: EPSS is public, daily and free. **Project inference, not stated by the source:** the threshold of 0.1 above which a claim goes to a human is LabSecurity's own choice.

### S35 - Minimum Requirements for Vulnerability Exploitability eXchange (VEX)

- Publisher: CISA
- URL: <https://www.cisa.gov/resources-tools/resources/minimum-requirements-vulnerability-exploitability-exchange-vex>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "These elements are derived from, but may not fully conform to, existing VEX documentation and implementations."
- Backs (**project inference**; the quote only says the elements derive from existing VEX documentation): the justification labels of `mark-fp` are modeled on VEX status justifications, not required by this document.

## Topic 3: additional tools

6 of 6 sources VERIFIED.

### S16 - How TruffleHog verifies secrets

- Publisher: Truffle Security
- URL: <https://trufflesecurity.com/blog/how-trufflehog-verifies-secrets>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "Secret verification is programmatically checking that a credential can be used to authenticate to the issuing service."
- Backs: a verified secret is live; it is never a false positive.

### S22 - OSV-Scanner

- Publisher: Google (OSV)
- URL: <https://google.github.io/osv-scanner/>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "OSV-Scanner provides an officially supported frontend to the OSV database that connects a project's list of dependencies with the vulnerabilities that affect them."
- Backs: OSV-Scanner as a second SCA source.

### S23 - zizmor

- Publisher: zizmor project
- URL: <https://docs.zizmor.sh/>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "zizmor is a static analysis tool for your CI/CD"
- Backs: zizmor audits GitHub Actions workflows.

### S24 - Syft (README)

- Publisher: Anchore
- URL: <https://github.com/anchore/syft>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "Generates SBOMs for container images, filesystems, archives"
- Backs: Syft produces the SBOM.

### S25 - Hadolint (README)

- Publisher: Hadolint project
- URL: <https://github.com/hadolint/hadolint>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "The linter parses the Dockerfile into an AST and performs rules on top of the AST."
- Backs: Hadolint lints Dockerfiles.

### S26 - TruffleHog (README)

- Publisher: Truffle Security
- URL: <https://github.com/trufflesecurity/trufflehog>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "Scan a repo for only verified secrets"
- Backs: TruffleHog can report only verified secrets.

## Topic 4: scans by category

6 of 6 sources VERIFIED.

### S27 - Security Testing (OWASP SAMM)

- Publisher: OWASP
- URL: <https://owaspsamm.org/model/verification/security-testing/>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "The first stream focuses on establishing a common security baseline to automatically detect so-called "low-hanging fruit"."
- Backs: automated baseline first, deeper manual testing second.

### S28 - OWASP DevSecOps Guideline

- Publisher: OWASP
- URL: <https://owasp.org/projects/devsecops-guideline>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "The OWASP DevSecOps Guideline explains how we can implement a secure pipeline and use best practices and introduce tools that we can use in this matter."
- Backs: a DevSecOps pipeline introduces different tools for different checks.

### S29 - Application security (GitLab)

- Publisher: GitLab Docs
- URL: <https://docs.gitlab.com/user/application_security/>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "Application security testing scans your project's source code, dependencies, libraries, and container images."
- Backs: dependency, container and source scans are separate scan types.

### S30 - About code scanning

- Publisher: GitHub Docs
- URL: <https://docs.github.com/en/code-security/concepts/code-scanning/code-scanning>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "Code scanning is a feature that you use to analyze the code in a GitHub repository to find security vulnerabilities and coding errors."
- Backs: code scanning is one kind of analysis among several.

### S31 - GitHub security features

- Publisher: GitHub Docs
- URL: <https://docs.github.com/en/code-security/getting-started/github-security-features>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "secret scanning for detecting hardcoded credentials and push protection for blocking them before they reach your repository"
- Backs: secret scanning is its own feature next to code scanning.

### S36 - SP 800-218, Secure Software Development Framework (SSDF) Version 1.1

- Publisher: NIST
- URL: <https://csrc.nist.gov/pubs/sp/800/218/final>
- Status: **VERIFIED** (HTTP 200, re-opened 2026-11-29)
- Quote: "a core set of high-level secure software development practices that can be integrated into each SDLC implementation"
- Backs: SSDF as the general practice frame.
## Not verified

| Item | Status | Reason |
| --- | --- | --- |
| Semgrep Assistant sentence "Full scans: All new findings that have Critical or High severity AND High or Medium confidence are auto-analyzed." | UNVERIFIED as worded | Not on <https://semgrep.dev/docs/semgrep-assistant/analyze> (it redirects to `docs.semgrep.dev/semgrep-multimodal/analyze`) nor on the overview page. The product is now called Multimodal and the page says what S19 quotes. The rule it states (Critical or High severity AND High or Medium confidence, new findings of a full scan) is the same. |
| GitHub list of reasons for dismissing a code scanning alert | UNVERIFIED | The page quoted in S17 describes dismissing an alert but the list of reason names was not extracted as text, so no reason name is cited. |

## How to repeat the check

Open each URL, search the page for the quote and compare. The text of every quote is copied from the page; trailing
punctuation that the page renders as a separate element is omitted. Quotes were matched case-sensitively, after collapsing
whitespace and turning typographic quotation marks into plain ones. Pages change: a later `UNVERIFIED` result means the
page moved or was reworded, and the entry should be re-read before it is relied on.
