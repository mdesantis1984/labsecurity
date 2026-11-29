# Upgrading an existing install

For a lab that already runs and holds findings. Follow it top to bottom.
Everything new (five more tools, scans by category, evidence-checked false positives, newer pinned versions) arrives
without losing anything you have.

An agent can do the whole procedure: use the upgrade prompt in the [README](../README.en.md#upgrade-an-existing-install).

## What is kept

| Item | Where it lives | What the upgrade does to it |
| --- | --- | --- |
| Findings, history, triage, notes | DefectDojo database (volume `dd_db`) | Kept. The new DefectDojo version migrates the schema in place. |
| SonarQube projects and issues | SonarQube database (volume `sonar_db`) | Kept. |
| False positives you or an agent already marked | DefectDojo (`false_p` and tag `labsec-fp`) | Kept as they are and still excluded from blocking. `labsec fp-review` lists them as **legacy** ("no evidence") so you can re-check them later; nothing is re-opened. |
| Accepted risks | DefectDojo | Untouched. LabSecurity never sets `risk_accepted`: that stays a human decision. |
| Findings of the new tools | Their own DefectDojo tests | Added next to the old ones. DefectDojo closes old findings per test type, so a new tool never closes another tool's findings. |
| Config folder, `.env`, credentials | `${XDG_CONFIG_HOME:-~/.config}/labsecurity` (see [PLATFORMS.md](PLATFORMS.md)) | Untouched. `scripts/init.sh` is not needed again. |
| Reports and run folders | `<data root>/reports`, `<data root>/runs` | Untouched. |
| Backups | `<data root>/backups` | Untouched. |

New and safe to lose: `<data root>/evidence/` (cached public answers for the false-positive checks). It is rebuilt on
demand.

## 1. Before you start

1. **Free disk.** The new images take several GB. Check the Docker disk and your home disk:

   ```bash
   docker system df
   df -h "${XDG_DATA_HOME:-$HOME/.local/share}"
   ```

2. **Note where you are**, so you can come back (the repository has no release tags yet):

   ```bash
   git status --short            # must be clean; commit or set aside local edits first
   git rev-parse --short HEAD    # write this down: it is your rollback point
   bin/scan --doctor             # every check should be ok before you change anything
   ```

3. **Record the numbers you will compare** (replace `<project>` with each product name, as `labsec findings` accepts):

   ```bash
   bin/labsec findings <project> --open | head -1      # "<project>: N open finding(s)"
   bin/labsec findings <project> --blocking | head -1
   bin/labsec fp-review <project>                      # legacy false positives, if any
   ```

4. **Back up.** The lab must be running: with the lab stopped, `scripts/backup.sh` logs `skipped` and exits 0 without
   writing anything.

   ```bash
   scripts/backup.sh
   ls -1t "${XDG_DATA_HOME:-$HOME/.local/share}/labsecurity/backups" | head -1   # the new folder must exist
   ```

   Verify it and keep the restore steps at hand: [BACKUP.md](BACKUP.md#verify-a-backup).

## 2. Upgrade

```bash
git pull                                              # the release you track (main for production)
docker compose --profile tools pull --ignore-buildable  # new pinned images, scanners included
docker compose --profile tools build                  # rebuild the four local images
docker compose up -d --wait                           # recreate what changed; waits for healthy
bin/scan --doctor                                     # every check must be ok
```

- The local images (`labsecurity/opengrep`, `eslint`, `dotnet-analyzers`, `zap`) are built on your machine and never
  pulled: `docker compose pull` cannot refresh them, so the `build` step is required. Without it the doctor warns
  `not present locally; pulled or built on first scan`, and the first lap builds them.
- DefectDojo migrations run by themselves: the one-shot `dd-initializer` container is recreated with the new image,
  migrates the schema and exits 0. `--doctor` checks that exit code. The first start takes longer than usual.
- `bin/scan --bootstrap` is **not needed**: the tokens are kept, and the new tools create their DefectDojo tests on
  their first import. It is idempotent, so running it anyway is harmless.
- Pulling images changes nothing in the databases. If a step fails, stop here: nothing has been lost, and
  [Rollback](#rollback) restores the old state.

### Two notes from the upstream release notes

**DefectDojo 3.5.300 takes a lock during the migration.** Migration `0312_alerts_bigint_id` rewrites the alerts table
while holding an exclusive lock, so DefectDojo's alerts wait until it finishes. Upstream measured about six seconds per
million alerts. To know your number first (the DefectDojo upgrade note
[Upgrading to DefectDojo Version 3.5.300](https://docs.defectdojo.com/releases/os_upgrading/3.5.300/) has the details):

```bash
docker compose exec -T dd-db psql -U defectdojo -d defectdojo -c \
  "SELECT count(*) AS alerts, pg_size_pretty(pg_total_relation_size('dojo_alerts')) AS size FROM dojo_alerts;"
```

Run the upgrade when nobody is scanning.

**PostgreSQL 18.7 recommends a REINDEX.** No dump/restore is needed within 18.x, but the release fixes several bugs that
could corrupt indexes, and its notes say: "Examine the changelog entries below that mention REINDEX, and reindex any
indexes you have that might be affected."
([release notes](https://www.postgresql.org/docs/release/18.7/)). Reindexing every index is the simple, safe reading.
Both databases (`sonar-db` for SonarQube, `dd-db` for DefectDojo) run `postgres:18.7-alpine`. After `docker compose up -d
--wait`, once, per database:

```bash
docker compose exec -T sonar-db psql -U sonarqube -d sonarqube -c 'REINDEX DATABASE CONCURRENTLY sonarqube;'
docker compose exec -T dd-db     psql -U defectdojo -d defectdojo -c 'REINDEX DATABASE CONCURRENTLY defectdojo;'
```

- `CONCURRENTLY` lets the applications keep working; the price is a slower run and extra disk while it runs. Plain
  `REINDEX DATABASE <name>` is faster but locks writes: use it only with the applications stopped.
- `REINDEX DATABASE` skips the system catalogs, and `REINDEX SYSTEM` cannot be run `CONCURRENTLY`
  ([REINDEX](https://www.postgresql.org/docs/18/sql-reindex.html)); the 18.7 notes decide whether you need them. If they
  name a catalog index, stop the applications (`docker compose stop sonarqube dd-nginx dd-uwsgi dd-celeryworker dd-celerybeat`)
  and run `REINDEX SYSTEM <name>` the same way, then `docker compose up -d --wait`.
- A failed concurrent build leaves an `invalid` index. Look for them afterwards (the result must be `0`):

  ```bash
  docker compose exec -T dd-db psql -U defectdojo -d defectdojo -tAc \
    "SELECT count(*) FROM pg_index WHERE NOT indisvalid;"
  docker compose exec -T sonar-db psql -U sonarqube -d sonarqube -tAc \
    "SELECT count(*) FROM pg_index WHERE NOT indisvalid;"
  ```

- The notes also say existing incremental backups should not be trusted: take a **new full backup** now with
  `scripts/backup.sh` (LabSecurity's backups are full `pg_dump` files, so older ones stay valid, but a fresh one marks
  the upgraded state).

The syntax was run on a throw-away PostgreSQL 17 container (`REINDEX DATABASE CONCURRENTLY` worked, `REINDEX SYSTEM
CONCURRENTLY` was refused); it was not run against your data.

## 3. Check that nothing was lost

Repeat the commands from step 1 and compare:

```bash
bin/labsec findings <project> --open | head -1
bin/labsec findings <project> --blocking | head -1
bin/labsec fp-review <project>
```

- The open and blocking counts must match what you wrote down (a new lap later may change them, because new tools find
  new things; the upgrade alone must not).
- Your false positives are still false positives; `fp-review` shows the ones marked before as **legacy**.
- The DefectDojo product list at `http://127.0.0.1:19080` still shows every product, with its engagements.
- Run one lap (`bin/scan <project>`): the old tools' findings stay, and the new tools add theirs. A full lap is the
  default; see [Scans by category](CLI.md#scans-by-category) to run part of it.

## What changes for agents and scripts

| Change | Effect |
| --- | --- |
| `labsec mark-fp` needs `--justification <label>` | Without a known label it exits 1 and changes nothing. Update agent instructions and scripts: [TRIAGE.md](TRIAGE.md#false-positives-evidence-outcomes-and-approval). |
| A false-positive claim is checked against public data | The answer is **accepted**, **proposed** or **rejected**. Critical and High are always only proposed. A rejected claim exits 2 and writes nothing. |
| `labsec approve-fp <id>` | **Human only**: it needs an interactive terminal and the typed finding id. An agent cannot approve its own proposal. `labsec reject-fp <id> --note "..."` withdraws one. |
| Five more tools | TruffleHog, OSV-Scanner, zizmor, Hadolint and Syft (12 in all). A tool with nothing to look at is `skipped` with a reason, never `failed`. [CLI.md](CLI.md#tools) lists when each runs. |
| `bin/scan --category secrets,sast` | Runs part of the lap. It is **partial**: the exit code 0 is not a pass, the JSON says `partial: true`, and `labsec gate` rejects partial results. `bin/scan --list-categories` shows the names. |
| `labsec gate` | Unchanged in meaning, still always the full lap. It now also requires TruffleHog and Syft when online, and the other new tools when the project has what they read. |
| `LABSEC_OFFLINE=1` | Skips TruffleHog and OSV-Scanner (they need the network) and makes every false-positive check `unavailable`, so every claim is only proposed. |
| `summary` JSON | Only additive fields: `tools[].artifact`, `partial`, `categories`, `blocking_split`. Existing consumers keep working. |

**TruffleHog verification.** TruffleHog reports only credentials that its detectors **verified**, and verifying means
trying the candidate against the issuing service (for example an API call to the provider). That makes network calls
from your machine with a found secret, which is what makes its findings Critical. To avoid it, run offline
(`LABSEC_OFFLINE=1 bin/scan <project>`), which skips TruffleHog; Gitleaks still covers secrets. A verified secret is live:
rotate it, never mark it as a false positive.

**Privacy.** The false-positive checks send only public identifiers (CVE or GHSA ids and the evidence URL typed by the
caller). OSV-Scanner sends package names and versions to `api.osv.dev`. No code, path or project name leaves the machine
for either.

## Rollback

DefectDojo migrations are one way: going back to the old image against upgraded data is not supported. To return:

```bash
docker compose stop sonarqube dd-nginx dd-uwsgi dd-celeryworker dd-celerybeat
git switch --detach <the commit you wrote down>      # the old compose.yaml pins the old digests
docker compose --profile tools build
```

Then restore the databases and media from the backup you took in step 1 with the commands in
[BACKUP.md](BACKUP.md#restore), start the lab with `docker compose up -d --wait` and run `bin/scan --doctor`. The old
image digests are in the `compose.yaml` of that commit; [VERSIONS.md](VERSIONS.md) lists the pinned versions of the
current one. Your config folder needs no restore: the upgrade never touched it. Back on a branch afterwards:
`git switch <branch>`.

If you only want to stop using the new behavior, you do not need a rollback: leave the new tools out with
`--category`, and keep marking false positives with `--justification`.

## Sources

The upstream pages this guide relies on were re-read on 2026-11-29 and are quoted in
[expert-sources.md](research/expert-sources.md).
