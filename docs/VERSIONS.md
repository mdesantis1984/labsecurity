# Pinned versions

Verification date: **2026-11-29**. Every tag and digest below was read from the registry API
(Docker Hub `v2/repositories/.../tags/<tag>`, MCR `v2/.../manifests/<tag>`) or the GitHub releases API
on that date. Images are referenced as `tag@digest` (the digest is the multi-platform index, not one platform's
manifest), so a re-pushed tag cannot change what runs. Rows changed on 2026-11-29 are marked **(new)**; the release
notes of each change are listed under "Release notes read" below.

| Component | Image / artifact | Tag | Digest / checksum | Upstream date | Source |
|---|---|---|---|---|---|
| SonarQube Community Build | `sonarqube` | `26.11.0.134175-community` | `sha256:7b229671…4ea1ba` **(re-pinned: the same tag was re-pushed on 2026-11-20; previous digest `65541acc…6996fa`)** | 2026-11-12 | https://hub.docker.com/_/sonarqube |
| PostgreSQL (SonarQube and DefectDojo, separate containers) | `postgres` | `18.7-alpine` **(new)** | `sha256:0115267a…247e71` | 2026-11-12 | https://www.postgresql.org/docs/release/18.7/ |
| DefectDojo django (uwsgi, celery, initializer) | `defectdojo/defectdojo-django` | `3.5.300` **(new)** | `sha256:42b6b4aa…eed9a` | 2026-11-24 | https://github.com/DefectDojo/django-DefectDojo/releases/tag/3.5.300 |
| DefectDojo nginx | `defectdojo/defectdojo-nginx` | `3.5.300` **(new)** | `sha256:7dfd4664…91e86a` | 2026-11-24 | same release |
| Valkey (DefectDojo broker/cache) | `valkey/valkey` | `9.2.1-alpine` **(new)** | `sha256:3ad5a213…3d2742` | 2026-11-25 | https://github.com/valkey-io/valkey/releases/tag/9.2.1 (newer than the DefectDojo upstream compose, which does not pin a Valkey version) |
| sonar-scanner CLI | `sonarsource/sonar-scanner-cli` | `12.5.0.4351_8.5.0` **(new)** | `sha256:8bb84373…e03c84` | 2026-11-23 | https://github.com/SonarSource/sonar-scanner-cli-docker/releases/tag/12.5.0.4351_8.5.0 |
| SonarScanner for .NET | NuGet `dotnet-sonarscanner` | `12.1.0` | NuGet signed package | - | https://www.nuget.org/packages/dotnet-sonarscanner |
| .NET SDK (CA analyzers) | `mcr.microsoft.com/dotnet/sdk` | `10.0.404` (held; 10.0.404 is still the latest 10.0.x SDK tag) | `sha256:8c6edfb2…23658d` **(re-pinned: the tag was re-pushed again on 2026-11-23; the 2026-11-17 digest `fe0fd4e9…3ff4fb` still resolves but is no longer what the tag points to; before it, `abba009a…790c` no longer resolves)** | - | https://mcr.microsoft.com/artifact/mar/dotnet/sdk |
| Opengrep | release binaries `opengrep_linux_x86` and `opengrep_linux_aarch64` (the image picks one by CPU) | `v2.1.0` **(new)** | x86 SHA-256 `d6a68a84…f28974` and aarch64 SHA-256 `3abfc87d…886092`; each equals the digest the GitHub release reports for the asset and the hash of a fresh download; the Sigstore signature of **both** binaries was verified with cosign v3.0.2 `verify-blob` (certificate identity `https://github.com/opengrep/opengrep/.github/workflows/<workflow>@refs/heads/main`, issuer `https://token.actions.githubusercontent.com`; the release is signed by the `rolling-release.yml` workflow on `main`, not by a tag-bound workflow) | 2026-11-25 | https://github.com/opengrep/opengrep/releases/tag/v2.1.0 |
| Opengrep base image | `alpine` | `3.24.4` | `sha256:f59abe65…c71bf` | - | https://hub.docker.com/_/alpine |
| ZAP | `zaproxy/zap-stable` (base of `labsecurity/zap:2.17.1-r1`) | `2.17.1` **(new, security release)** | `sha256:d0fa70b1…f9437c` | 2026-11-29 | https://www.zaproxy.org/docs/desktop/releases/2.17.1/ |
| Gitleaks | `zricethezav/gitleaks` | `v8.30.1` | `sha256:c00b6bd0…bb7f` | 2026-03-21 | https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1 |
| Trivy | `aquasec/trivy` | `0.76.2` | `sha256:8f6bb947…768fb` | 2026-11-05 | https://github.com/aquasecurity/trivy/releases/tag/v0.76.2 |
| TruffleHog | `trufflesecurity/trufflehog` | `3.100.1` **(new)** (the Docker Hub tag has no `v`; the GitHub release is `v3.100.1`) | `sha256:9c7a8325…386452` | 2026-11-23 | https://github.com/trufflesecurity/trufflehog/releases/tag/v3.100.1 |
| OSV-Scanner | `ghcr.io/google/osv-scanner` | `v2.7.1` **(new)** | `sha256:a70ffffc…3e4cde` | 2026-11-09 | https://github.com/google/osv-scanner/releases/tag/v2.7.1 |
| zizmor | `ghcr.io/zizmorcore/zizmor` | `1.33.1` **(new)** | `sha256:ecd3ffe6…a1c516` | 2026-11-22 | https://github.com/zizmorcore/zizmor/releases/tag/v1.33.1 |
| Hadolint | `hadolint/hadolint` | `v2.15.1` **(new)** | `sha256:32dac941…68a12d` | 2026-07-31 | https://github.com/hadolint/hadolint/releases/tag/v2.15.1 |
| Syft | `anchore/syft` | `v1.57.2` **(new)** | `sha256:e97e20b6…fc4b2a` | 2026-11-16 | https://github.com/anchore/syft/releases/tag/v1.57.2 |
| Node.js (ESLint image base) | `node` | `26-alpine` **(new; Node.js 26.13.1 LTS, npm 11.20.0, Alpine 3.24.4 when read)** | `sha256:6bd9ab43…10bffb5` | 2026-11-11 | https://hub.docker.com/_/node |
| ESLint toolchain | npm packages in `docker/eslint/package-lock.json`: `eslint` 10.16.0 **(new)**, `@eslint/js` 10.0.1, `typescript-eslint` 8.74.0 **(new)**, `typescript` 6.0.3 (held), `angular-eslint` 22.8.0 **(new)**, `eslint-plugin-security` 4.2.1, `eslint-plugin-no-unsanitized` 4.1.5, `globals` 17.14.0 | see lockfile | npm integrity hashes in the lockfile (regenerated with `npm install --package-lock-only` inside the pinned `node:26-alpine` image; the lockfile also moved transitive packages such as `@angular-devkit/*` 22.3.0, `chalk` 6.0.1, `ora` 10.0.0, `magic-string` 1.4.5, `@eslint/config-array` 0.23.7) | - | https://www.npmjs.com/ |
| Meziantou.Analyzer | NuGet | `3.0.343` **(new)** | SHA-256 `e0e09a25…5b5320` (the package SHA-512 equals the hash in the NuGet catalog) | 2026-11-29 | https://www.nuget.org/packages/Meziantou.Analyzer |
| Roslynator.Analyzers | NuGet | `5.0.1` | SHA-256 `c34f0658…edf580` | - | https://www.nuget.org/packages/Roslynator.Analyzers |
| SecurityCodeScan.VS2019 | NuGet | `5.6.7` | SHA-256 `2f81fefe…eb08d` | 2022 (unmaintained) | https://www.nuget.org/packages/SecurityCodeScan.VS2019 |
| opengrep-rules | git `opengrep/opengrep-rules` | commit `f1d2b562b414783763fd02a6ed2736eaed622efa` | git commit hash | - | https://github.com/opengrep/opengrep-rules |
| GitLab sast-rules | git `gitlab-org/security-products/sast-rules` | commit `83144bd2ec7d3200cda96347fa923f81c8ad8413` | git commit hash | - | https://gitlab.com/gitlab-org/security-products/sast-rules |
| Trail of Bits semgrep-rules | git `trailofbits/semgrep-rules` | commit `31390b3a99c04c81522d1b37c8d1900aa2dd4094` | git commit hash | - | https://github.com/trailofbits/semgrep-rules |
| ZAP pscanrulesBeta | `.zap` add-on | `v50` (still the latest release; requires ZAP >= 2.17.0) | SHA-256 `a979f7cd…e921b`, equal to the GitHub release asset digest and to the hash in `ZapVersions-2.17.xml` | 2026-04-14 | https://github.com/zaproxy/zap-extensions/releases/tag/pscanrulesBeta-v50 |
| ZAP ascanrulesBeta | `.zap` add-on | `v67` (still the latest release; requires ZAP >= 2.17.0) | SHA-256 `81e84d59…7db69`, equal to the GitHub release asset digest and to the hash in `ZapVersions-2.17.xml` | 2026-10-08 | https://github.com/zaproxy/zap-extensions/releases/tag/ascanrulesBeta-v67 |
| GitHub Actions (CI only) | `actions/checkout`, `actions/setup-node`, `astral-sh/setup-uv` | `v7.0.1`, `v7.1.0`, `v10.4.0` **(setup-uv new)** | pinned by commit: checkout `3d3c42e5…ba90b1`, setup-node `949feb24…0c15c1`, setup-uv `1db35dd8eee11c5894872e0b383ae6c406cf738d` (the tag `v10.4.0` points to that commit) | 2026-11-20 (setup-uv) | https://github.com/astral-sh/setup-uv/releases/tag/v10.4.0 |

## CPU architectures (Apple Silicon, Linux arm64)

Checked on **2026-11-29** with `docker manifest inspect <image>@<pinned digest>` (read-only; the pinned digests are the
multi-platform indexes, so the same digest works on both CPUs). "Multi-arch" means the pinned digest contains a
`linux/arm64` image.

| Image | Platforms in the pinned digest | On Apple Silicon / arm64 |
| --- | --- | --- |
| `sonarqube:26.11.0.134175-community` | amd64, arm64 | native |
| `postgres:18.7-alpine` | amd64, arm64 (+ 386, arm, ppc64le, riscv64, s390x) | native |
| `defectdojo/defectdojo-django:3.5.300` | amd64, arm64 | native |
| `defectdojo/defectdojo-nginx:3.5.300` | amd64, arm64 | native |
| `valkey/valkey:9.2.1-alpine` | amd64, arm64 (+ arm/v7, ppc64le) | native |
| `aquasec/trivy:0.76.2` | amd64, arm64 (+ ppc64le, s390x) | native |
| `zricethezav/gitleaks:v8.30.1` | amd64, arm64 | native |
| `zaproxy/zap-stable:2.17.1` (base of `labsecurity/zap`) | amd64, arm64 | native; the beta rule add-ons are `.zap` archives, architecture independent |
| `trufflesecurity/trufflehog:3.100.1` | amd64, arm64 (Docker manifest list; amd64 `1137fe45…`, arm64 `8ebe5f2f…`) | native |
| `google/osv-scanner:v2.7.1` | amd64, arm64 (+ 2 attestation manifests; amd64 `bc10cae8…`, arm64 `3653a92b…`) | native |
| `zizmorcore/zizmor:1.33.1` | amd64, arm64 (+ 2 attestation manifests; amd64 `e308cf58…`, arm64 `d2ad79dd…`) | native |
| `hadolint/hadolint:v2.15.1` | amd64, arm64 (+ 2 attestation manifests; amd64 `fdf19d02…`, arm64 `84179f01…`) | native |
| `anchore/syft:v1.57.2` | amd64, arm64 (+ ppc64le, riscv64, s390x; amd64 `9c2563b5…`, arm64 `b4f44300…`) | native |
| `mcr.microsoft.com/dotnet/sdk:10.0.404` (base of `labsecurity/dotnet-analyzers`) | amd64, arm64 (+ arm/v7) | native; the NuGet analyzers and `dotnet-sonarscanner` are architecture independent |
| `node:26-alpine` (base of `labsecurity/eslint`) | amd64, arm64 (no s390x any more; 24-alpine had it) | native; `package-lock.json` has no CPU-specific package |
| `alpine:3.24.4` (base of `labsecurity/opengrep` and the backup helper) | amd64, arm64 (+ 386, arm, ppc64le, riscv64, s390x) | native |
| `sonarsource/sonar-scanner-cli:12.5.0.4351_8.5.0` | **amd64 only** (single manifest; the upstream tag has no arm64 image either) | runs through emulation (Rosetta or QEMU); `compose.yaml` sets `platform: linux/amd64` on that service so Docker does not warn |
| `labsecurity/opengrep:2.1.0-r1` (built locally) | built for the host CPU: `docker/opengrep/select-asset.sh` picks `opengrep_linux_aarch64` on arm64 and `opengrep_linux_x86` on amd64, each with its pinned SHA-256 | native on arm64 (UNVERIFIED: no arm64 host or emulator was available; the amd64 build was run and prints `2.1.0`, and `file` reports the aarch64 asset as a statically linked ARM aarch64 ELF; its Sigstore signature and SHA-256 were verified on 2026-11-29, but it was never executed) |

Multi-arch images need no change. The only emulated service is the Sonar scanner client, which is a short-lived
container; the long-running services (SonarQube, DefectDojo, PostgreSQL, Valkey) are native. Docker Desktop on Apple
Silicon needs Rosetta enabled ("Use Rosetta for x86_64/amd64 emulation") for the one emulated image; OrbStack and Colima
(`--vm-type vz --vz-rosetta`) provide it too.

## Notes

- **Trivy supply-chain incident (CVE-2026-33634, Feb–Mar 2026).** Trivy release v0.69.4, container images
  pushed in that window, and the `trivy-action` / `setup-trivy` GitHub Action tags were compromised.
  `0.76.2` is later than the incident and is pinned by digest. Never use the GitHub Actions by tag.
  Sources: https://www.aquasec.com/blog/trivy-supply-chain-attack-what-you-need-to-know/ ,
  https://safedep.io/trivy-teampcp-supply-chain-compromise/
- **DefectDojo images** are pulled from Docker Hub (`docker.io`), not the upstream default
  `registry.defectdojo.com`, which logs each pull with the client IP.
- **SonarQube Community Build** officially supports PostgreSQL 15 to 18 (since Community Build 26.8):
  https://docs.sonarsource.com/sonarqube-community-build/server-installation/installing-the-database
- Full digests are in `compose.yaml` and the Dockerfiles under `docker/`.
- **Second-wave scanners (TruffleHog, OSV-Scanner, zizmor, Hadolint, Syft; read 2026-11-29).** Each image is pinned by the
  multi-platform index digest read live from its registry and pulled with `docker pull`; every one was then run directly on the
  test fixture. All five run unmodified, as upstream publishes them. GitHub tag commits at that date: trufflehog `v3.100.1` =
  `4ef51f69ca63…`, osv-scanner `v2.7.1` = `7f97ec2cfa6a…`, zizmor `v1.33.1` = `0af0be985a4c…`, hadolint `v2.15.1` =
  `2eece55955ce…`, syft `v1.57.2` = `a5c42f5af104…`.
  - **Signatures.** None of the five images carries a Sigstore signature in its registry: `cosign verify` (cosign v3.0.2,
    keyless, issuer `https://token.actions.githubusercontent.com`) found no signatures on any of them and `cosign tree` lists no
    signature or attestation artifacts, so the pin by digest is the only integrity check on the images. What each project
    publishes next to its release: **Syft** signs `syft_1.57.2_checksums.txt` and that signature **was verified** with
    `cosign verify-blob` (identity `https://github.com/anchore/syft/.github/workflows/release.yaml@refs/heads/main`; it covers the
    release archives, not the container image). **TruffleHog** publishes `checksums.txt` with a signature and a certificate:
    **not verified** (the check was not completed). **OSV-Scanner** publishes SLSA provenance (`multiple.intoto.jsonl`): **not
    verified**. **zizmor** and **Hadolint** publish no signature (Hadolint only a `checksums.sha256`).
  - **Network use.** TruffleHog (verification sends a candidate credential to its provider) and OSV-Scanner (sends package names
    and versions to `api.osv.dev`) keep the default Docker network; `LABSEC_OFFLINE=1` skips both (it does not cover Trivy, which downloads its
    vulnerability database at runtime). zizmor, Hadolint and Syft run with `network_mode: none`; zizmor audits offline and never receives a GitHub token.
  - **Licenses.** TruffleHog AGPL-3.0, Hadolint GPL-3.0, OSV-Scanner Apache-2.0, zizmor MIT, Syft Apache-2.0 (GitHub license
    API). See `THIRD_PARTY_NOTICES.md`.
- **Locally built images** (`docker compose --profile tools build`): `labsecurity/opengrep:2.1.0-r1`, `labsecurity/dotnet-analyzers:10.0.404-r3`
  (new digest of the SDK tag plus Meziantou.Analyzer 3.0.343), `labsecurity/eslint:10.16.0-r1` (`-r1`: the image declares `USER node`), `labsecurity/zap:2.17.1-r1`. Licenses and what is downloaded versus shipped: `docs/RULES.md`.
- **PostgreSQL 18.7 upgrade advisory.** Within 18.x no dump/restore is needed, but the release fixes several index-corruption
  bugs and advises REINDEX of affected indexes and a fresh full backup (older incremental backups should not be trusted):
  https://www.postgresql.org/docs/release/18.7/ . Run `scripts/backup.sh` before `docker compose up -d`.
- **DefectDojo 3.5.300 upgrade note.** Migration `0312_alerts_bigint_id` widens alert IDs to 64 bits and takes an exclusive lock on
  the alerts table (about 6 s per million alerts): https://docs.defectdojo.com/releases/os_upgrading/3.5.300/ .

## Data pins (not images)

- **`config/fp-sources.toml`** is the allowlist of official documentation hosts that `labsec mark-fp --source` accepts (each entry
  names its organisation and, for mirrors of one registry, a `group`; independence of sources is counted by group). Hosts match by
  exact name, and user-content paths are denied (`deny_paths`). It is reviewed data, not configuration: adding or removing a host
  is a pull request, and a host must be a documentation site the organisation itself publishes, never a place where anyone can
  post (no forums, Q&A, mailing lists or playgrounds). See [TRIAGE.md](TRIAGE.md#criticalhigh-accepted-from-two-independent-official-sources).

## Held back

Newer versions that exist but are deliberately not pinned (checked 2026-11-29):

- **TypeScript 7.x** (latest on npm: 7.0.2; the image stays on 6.0.3, the latest 6.0.x). `typescript-eslint` 8.74.0, the newest
  release, declares the peer range `typescript: ">=4.8.4 <6.1.0"`. Official reason: "The version range of TypeScript currently
  supported is >=4.8.4 <6.1.0. We mirror DefinitelyTyped's version support window - meaning we only support versions of TypeScript
  less than 2 years old." (https://typescript-eslint.io/users/dependency-versions). Take TypeScript 7 only when typescript-eslint
  widens that range.
- **.NET 11** (11.0.0 released 2026-11-10; the MCR SDK tag list has only `11.0.100`). The image stays on SDK `10.0.404`, the
  latest 10.0.x SDK tag. Official reason: .NET 11 is an STS release ("STS releases get free support and patches for two years")
  whose end of support is November 14, 2028, the same date as .NET 10 LTS, which is "LTS ... Active"
  (https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core). Also, the Roslyn analyzers pinned here
  (SecurityCodeScan.VS2019 5.6.7, Roslynator 5.0.1, Meziantou 3.0.343) have not been validated against SDK 11. Revisit when the
  analyzers are tested on it.

## Release notes read (2026-11-29)

- TruffleHog 3.100.1: https://github.com/trufflesecurity/trufflehog/releases/tag/v3.100.1 ; OSV-Scanner v2.7.1: https://github.com/google/osv-scanner/releases/tag/v2.7.1 ; zizmor 1.33.1: https://github.com/zizmorcore/zizmor/releases/tag/v1.33.1 ; Hadolint v2.15.1: https://github.com/hadolint/hadolint/releases/tag/v2.15.1 ; Syft v1.57.2: https://github.com/anchore/syft/releases/tag/v1.57.2 (new tools, nothing to compare against; the flags used are in `labsec/tools.py`)
- DefectDojo 3.5.300: https://github.com/DefectDojo/django-DefectDojo/releases/tag/3.5.300 and https://docs.defectdojo.com/releases/os_upgrading/3.5.300/ (no breaking change)
- sonar-scanner-cli 12.5.0.4351_8.5.0: https://github.com/SonarSource/sonar-scanner-cli-docker/releases/tag/12.5.0.4351_8.5.0 (JDK update, no breaking change; the `-D` properties used by `labsec/tools.py` are unchanged)
- Opengrep v2.1.0: https://github.com/opengrep/opengrep/releases/tag/v2.1.0 (no change in the findings or native test results on the repo rules; see the report of this change)
- ZAP 2.17.1: https://www.zaproxy.org/docs/desktop/releases/2.17.1/ (security release; the macOS JRE and signing changes do not affect the Linux image)
- Node.js 26: https://github.com/nodejs/node/blob/main/doc/changelogs/CHANGELOG_V26.md (26.13.x is LTS; the ESLint image only runs `eslint`, which supports `^20.19.0 || ^22.13.0 || >=24`)
- ESLint 10.16.0: https://github.com/eslint/eslint/releases/tag/v10.16.0 ; typescript-eslint 8.74.0: https://github.com/typescript-eslint/typescript-eslint/releases/tag/v8.74.0 ; angular-eslint 22.8.0: https://github.com/angular-eslint/angular-eslint/releases/tag/v22.8.0
- Valkey 9.2.1: https://github.com/valkey-io/valkey/releases/tag/9.2.1 ; PostgreSQL 18.7: https://www.postgresql.org/docs/release/18.7/

## Updating a version

1. Read the new tag's digest from the registry API and the upstream release notes (breaking changes, migrations).
2. Run `scripts/backup.sh` first; DefectDojo and SonarQube run database migrations on upgrade.
3. Change `tag@digest` in `compose.yaml` (or the Dockerfile), update this table and its verification date.
4. `docker compose up -d --wait`, then `bin/scan --doctor`.
