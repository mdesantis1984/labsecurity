# Upgrading an existing install

For a lab that already runs and holds findings. Follow it top to bottom.
Everything new (five more tools, scans by category, evidence-checked false positives, newer pinned versions) arrives
without losing anything you have.

An agent can do the whole procedure: use the upgrade prompt in the [README](../README.en.md#upgrade-an-existing-install).

## Read this guide from the release, before you pull

The copy of this guide in your clone is the one you already have. The guide of the release is the one that applies, and
you must read it **before** `git pull`, because the pull changes the files. Once the release is on `main`:

```bash
git fetch origin && git show origin/main:docs/UPGRADING.md      # read it in the terminal
```

or open <https://github.com/mdesantis1984/labsecurity/blob/main/docs/UPGRADING.md>. Then read the first row of
[What changes for agents and scripts](#what-changes-for-agents-and-scripts): **what leaves your machine by default**.
It differs from older releases, and you should know it before the first lap.

## What is kept

| Item | Where it lives | What the upgrade does to it |
| --- | --- | --- |
| Findings, history, triage, notes | DefectDojo database (volume `dd_db`) | Kept. The new DefectDojo version migrates the schema in place. |
| SonarQube projects and issues | SonarQube database (volume `sonar_db`) | Kept. |
| False positives you or an agent already marked | DefectDojo (`false_p` and tag `labsec-fp`) | Kept as they are and still excluded from blocking. After the upgrade, `labsec fp-review` lists them as **legacy** ("no evidence") so you can re-check them later; nothing is re-opened. |
| Accepted risks | DefectDojo | Untouched. LabSecurity never sets `risk_accepted`: that stays a human decision. |
| Findings of the new tools | Their own DefectDojo tests | Added next to the old ones. DefectDojo closes old findings per test type, so a new tool never closes another tool's findings. |
| Findings of the old tools | Their existing DefectDojo tests | Kept, but see [step 3](#3-check-that-nothing-was-lost): newer tool versions can change rule ids, titles or locations, and then DefectDojo closes the old finding and opens a new one. |
| Config folder and credentials | `${XDG_CONFIG_HOME:-~/.config}/labsecurity` (see [PLATFORMS.md](PLATFORMS.md)) | Untouched. `scripts/init.sh` is not needed again. |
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

   If the only failing check is `sonarqube:profiles`, run `bin/scan --bootstrap` (it is idempotent) and run
   `bin/scan --doctor` again. Any other failing check: stop and fix it first.

3. **List every product and record the numbers you will compare.** Use only commands that your *current* install has
   (the new ones, such as `fp-review`, do not exist yet). The list of products is in DefectDojo, at
   `http://127.0.0.1:19080/product`. From a terminal (agents included), this read-only query prints every product with
   its total, active, false-positive, risk-accepted and mitigated findings; save its output and run it again after the
   upgrade, the two outputs must be identical:

   ```bash
   docker compose exec -T dd-db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -F"|"' > before.txt <<'SQL'
   SELECT p.name, count(f.id), count(f.id) FILTER (WHERE f.active), count(f.id) FILTER (WHERE f.false_p),
          count(f.id) FILTER (WHERE f.risk_accepted), count(f.id) FILTER (WHERE f.is_mitigated)
   FROM dojo_product p LEFT JOIN dojo_engagement e ON e.product_id = p.id LEFT JOIN dojo_test t ON t.engagement_id = e.id
   LEFT JOIN dojo_finding f ON f.test_id = t.id GROUP BY p.name ORDER BY p.name;
   SELECT 'notes', count(*) FROM dojo_notes;
   SQL
   ```

   Then, for each product (as `labsec findings` accepts it):

   ```bash
   bin/labsec findings <project> --open | head -1                  # "<project>: N open finding(s)"
   bin/labsec findings <project> --blocking | head -1
   bin/labsec findings <project> --new --untriaged | head -1       # what the last lap raised and nobody classified yet
   ```

4. **Know the migration cost, and pick a quiet moment.** DefectDojo 3.5.300 takes a lock during its migration
   (`0312_alerts_bigint_id` rewrites the alerts table while holding an exclusive lock, so DefectDojo's alerts wait until it
   finishes; upstream measured about six seconds per million alerts, see
   [Upgrading to DefectDojo Version 3.5.300](https://docs.defectdojo.com/releases/os_upgrading/3.5.300/)). To know your number:

   ```bash
   docker compose exec -T dd-db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"' <<'SQL'
   SELECT count(*) AS alerts, pg_size_pretty(pg_total_relation_size('dojo_alerts')) AS size FROM dojo_alerts;
   SQL
   ```

   Run the upgrade when nobody is scanning.

5. **Back up.** The lab must be running: with the lab stopped, `scripts/backup.sh` logs `skipped` and exits 0 without
   writing anything. A backup happened only if the script printed a line ending in `labsecurity-backup: ok: <dest> (<size>)`:

   ```bash
   scripts/backup.sh                                        # must end with: ... labsecurity-backup: ok: <dest> (<size>)
   ls -l "<dest>"                                           # <dest> is the path in that "ok:" line: three files and SHA256SUMS
   (cd "<dest>" && sha256sum -c SHA256SUMS)                 # every line must say OK
   ```

   If the script printed `skipped` or no `ok:` line, there is no backup: stop. Keep the restore steps at hand:
   [BACKUP.md](BACKUP.md#restore). `<dest>` lives under `<data root>/backups/`.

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
- If the doctor's only failing check is `sonarqube:profiles`, run `bin/scan --bootstrap` and then `bin/scan --doctor`
  again. Otherwise `bin/scan --bootstrap` is **not needed**: the tokens are kept, and the new tools create their DefectDojo
  tests on their first import. It is idempotent, so running it anyway is harmless.
- Pulling images changes nothing in the databases. If a step fails, stop here: nothing has been lost, and
  [Rollback](#rollback) restores the old state.

### PostgreSQL 18.7 recommends a REINDEX

No dump/restore is needed within 18.x, but the release fixes several bugs that could corrupt indexes, and its notes
say: "Examine the changelog entries below that mention REINDEX, and reindex any indexes you have that might be
affected." ([release notes](https://www.postgresql.org/docs/release/18.7/)). Reindexing every index is the simple, safe
reading. Both databases (`sonar-db` for SonarQube, `dd-db` for DefectDojo) run `postgres:18.7-alpine`. After
`docker compose up -d --wait`, once, per database (the user and database names come from each container's own
`POSTGRES_USER` and `POSTGRES_DB`):

```bash
docker compose exec -T sonar-db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "REINDEX DATABASE CONCURRENTLY $POSTGRES_DB;"'
docker compose exec -T dd-db     sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "REINDEX DATABASE CONCURRENTLY $POSTGRES_DB;"'
```

- `CONCURRENTLY` lets the applications keep working; the price is a slower run and extra disk while it runs. Plain
  `REINDEX DATABASE <name>` is faster but locks writes: use it only with the applications stopped.
- `REINDEX DATABASE` skips the system catalogs, and `REINDEX SYSTEM` cannot be run `CONCURRENTLY`
  ([REINDEX](https://www.postgresql.org/docs/18/sql-reindex.html)); the 18.7 notes decide whether you need them. If they
  name a catalog index, stop the applications (`docker compose stop sonarqube dd-nginx dd-uwsgi dd-celeryworker dd-celerybeat`;
  **ask the user first** if you are an agent) and run `REINDEX SYSTEM <name>` the same way, then `docker compose up -d --wait`.
- A failed concurrent build leaves an `invalid` index. Look for them afterwards, in each database (the result must be `0`):

  ```bash
  docker compose exec -T dd-db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SELECT count(*) FROM pg_index WHERE NOT indisvalid;"'
  docker compose exec -T sonar-db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SELECT count(*) FROM pg_index WHERE NOT indisvalid;"'
  ```

- **If it is not `0`**, list them (schema, index, table) in that database:

  ```bash
  docker compose exec -T dd-db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT n.nspname, c.relname AS index, t.relname AS tbl FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_class t ON t.oid = i.indrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE NOT i.indisvalid ORDER BY 1, 2;"'
  ```

  PostgreSQL's own advice ([REINDEX CONCURRENTLY](https://www.postgresql.org/docs/18/sql-reindex.html#SQL-REINDEX-CONCURRENTLY)):
  an invalid index suffixed `_ccnew` is the transient copy of the failed run, so drop it and run the reindex again; one
  suffixed `_ccold` is the original that could not be dropped after a successful rebuild, so just drop it. For each
  `<name>_ccnew` (same database, `<schema>` and `<name>` from the list):

  ```bash
  docker compose exec -T dd-db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "DROP INDEX CONCURRENTLY <schema>.<name>_ccnew;" -c "REINDEX INDEX CONCURRENTLY <schema>.<name>;"'
  ```

  Then run the count again until it is `0`, and take the new backup below. If an invalid index has any other name, or
  `DROP INDEX` is refused, stop and ask for help instead of guessing.
- The notes also say existing incremental backups should not be trusted: take a **new full backup** now with
  `scripts/backup.sh` (LabSecurity's backups are full `pg_dump` files, so older ones stay valid, but a fresh one marks
  the upgraded state). Check for the `ok: <dest>` line as in step 1.

The commands of this guide (the alerts count, `REINDEX DATABASE CONCURRENTLY`, the invalid-index count, `DROP INDEX
CONCURRENTLY` and the drop, recreate and `pg_restore --exit-on-error --single-transaction` sequence, all through
`sh -c` with `POSTGRES_USER` and `POSTGRES_DB`) were run on a throw-away PostgreSQL 17 container (`REINDEX SYSTEM
CONCURRENTLY` was refused there); none was run against your data. The `_ccnew` recovery follows the PostgreSQL manual and
was not exercised against a real failed reindex.

## 3. Check that nothing was lost

Run the product query from step 1 again into `after.txt`; `diff before.txt after.txt` must print nothing. Then repeat
the per-product commands and compare, now with the new `fp-review`:

```bash
bin/labsec findings <project> --open | head -1
bin/labsec findings <project> --blocking | head -1
bin/labsec findings <project> --new --untriaged | head -1
bin/labsec fp-review <project>
```

- The open and blocking counts must match what you wrote down (a new lap later may change them, because new tools find
  new things; the upgrade alone must not).
- Your false positives are still false positives; `fp-review` shows the ones marked before as **legacy**.
- The DefectDojo product list at `http://127.0.0.1:19080` still shows every product, with its engagements.
- Run one lap (`bin/scan <project>`): the old tools' findings stay, and the new tools add theirs. A full lap is the
  default; see [Scans by category](CLI.md#scans-by-category) to run part of it.

**The first lap after the upgrade can re-raise old findings.** The upgraded tools (Opengrep rules, Trivy, Gitleaks, the
.NET analyzers, SonarQube) can change a rule id, a title or a location. DefectDojo matches findings by those, so an old
finding, with its false-positive or true-positive tag and its notes, may be closed as mitigated while the same issue
comes back as a **new** finding with no triage. After that first lap, compare with step 1:

- `counts.closed` in the lap summary (`bin/scan <project> --json`): a large number the first time is this effect, not
  fixes. Mitigated findings keep their history in DefectDojo.
- `bin/labsec findings <project> --new --untriaged`: the count should be close to what you noted in step 1 plus what the
  new tools find. Anything that was triaged before and shows up here again was re-raised: triage it again (the old
  finding and its notes are still in DefectDojo).

## What changes for agents and scripts

| Change | Effect |
| --- | --- |
| **What leaves your machine by default** | By default a lap and `mark-fp` send this data out: **TruffleHog** sends each candidate credential only to the provider that issued it, to test it; **OSV-Scanner** sends package names and versions to `api.osv.dev`; **Trivy** downloads its vulnerability database; **`labsec mark-fp`** sends only public CVE/GHSA ids to CISA KEV, FIRST EPSS and OSV (plus the evidence URL and the `--source` URLs, fetched to check the quote). `LABSEC_OFFLINE=1` turns off the TruffleHog, OSV-Scanner and `mark-fp` traffic and does **not** cover Trivy. Read [the details below](#what-leaves-the-machine) before the first lap. |
| `labsec mark-fp` needs `--justification <label>` | Without a known label it exits 1 and changes nothing. Update agent instructions and scripts: [TRIAGE.md](TRIAGE.md#false-positives-evidence-and-outcomes). |
| **`mark-fp` exit 0 no longer means "marked"** | `mark-fp` always decides: `accepted` (marked and closed, exit 0), `rejected` (exit 2, nothing written, the finding stays open and keeps blocking; the reasons name the rule that failed) or `already_false_positive` (nothing written: it already was one; `changed` is `false`). It never answers `proposed` any more. A script that treated exit 0 as "done" is right; a script that ignored exit 2 will unblock nothing for Critical and High. |
| A false-positive claim is checked against public data | The answer is **accepted** or **rejected**, never a proposal. A Critical or High claim is accepted only with `--source`/`--quote` pairs: fetched sources from different independence groups of the reviewed official-sources allowlist (`config/fp-sources.toml`; two groups, or three on the topic path where no source names the finding's CWE/CVE/GHSA and `--topic` is used), each showing its quote visibly and mentioning the finding next to the quote, and clean checks; without them (or with a source that is not official, off-topic, hidden or negated, or a feed that cannot answer) it is rejected with the exact rule that failed. It is evidence-based, not a security boundary. A rejected claim exits 2 and writes nothing; "evidence unavailable, retry later" means retry. **Findings that an earlier version left as proposals keep working**: `labsec approve-fp` / `reject-fp` remain optional manual overrides, and a new `mark-fp` on one decides it again (accepted closes it; rejected removes nothing). `labsec fp-review` lists the auto-accepted Critical/High so they can be audited. |
| Medium, Low and Info need a source | They are accepted only with clean checks **and** at least one verified official `--source`/`--quote` pair; without one the reason is `severity Medium: at least one official --source/--quote is required`. Scripts that marked Medium claims with no source now get exit 2. |
| `mark-fp --judgment <file.json>` | When the rules reject only for lack of evidence, an agent harness (a coordinator and two blind judgment agents) records the final decision in a JSON file: the claim is accepted and closed with a `JUDGMENT-ACCEPTED` note, listed by `fp-review` as `judgment_accepted`. A check is never overridden; labsec cannot prove the judges were separate agents (audited record, not a security boundary). Schema: [TRIAGE.md](TRIAGE.md#judgment-record). |
| The evidence client sends `LabSecurity/<version>` headers | `User-Agent: LabSecurity/<version> (+https://github.com/mdesantis1984/labsecurity)` with an HTML `Accept` and `Accept-Language: en`; the CISA site answered 403 to the old generic agent. |
| `labsec approve-fp <id>` | **Optional manual override of an old proposal, for a person** (agents decide through `mark-fp`): it needs an interactive terminal, re-runs and shows the evidence checks, and reads the typed finding id from `/dev/tty`. It is a guardrail against accidental or scripted approval, not a security boundary: a program that opens its own terminal can pass it, so the approval note also records the operating-system account. `labsec reject-fp <id> --note "..."` withdraws one. |
| Five more tools | TruffleHog, OSV-Scanner, zizmor, Hadolint and Syft (12 in all). A tool with nothing to look at is `skipped` with a reason, never `failed`. [CLI.md](CLI.md#tools) lists when each runs. |
| **Dockerfile findings (Hadolint)** | DefectDojo 3.5.300 imports Hadolint `error` as Critical and `warning` as High (`dojo/tools/hadolint/parser.py:39-50`). LabSecurity keeps that only for the Dockerfile **security** rules (`DL3002`, `DL3020`, `DL3026`, `DL3064`: root user, `ADD`, untrusted registry, secrets in `ARG`/`ENV`). Every other Hadolint rule is imported as **Info** with the original level in its text (`hadolint level: warning, reported as Info: style rule`), so style findings never block. Existing projects with a Dockerfile can still start blocking if they break one of the four security rules: triage those like any other finding (`labsec findings <project> --blocking`). No severity is hidden: [RULES.md](RULES.md#hadolint-which-rules-block) lists the rules and why. `DL3004` (`sudo`) is style: no security source calls it a risk (see RULES.md). Trivy's own Dockerfile checks keep their severities. |
| `bin/scan --category secrets,sast` | Runs part of the lap. It is **partial**: the exit code 0 is not a pass, the JSON says `partial: true`, and `labsec gate` rejects partial results. `bin/scan --list-categories` shows the names. |
| `labsec gate` | Unchanged in meaning, still always the full lap. It now also requires TruffleHog and Syft when online, and the other new tools when the project has what they read. |
| `LABSEC_OFFLINE=1` | Skips TruffleHog and OSV-Scanner and makes every false-positive check `unavailable`, so every claim is rejected with "evidence unavailable, retry later" (nothing is written). It does **not** stop Trivy from downloading its vulnerability database. |
| `summary` JSON | Only additive fields: `tools[].artifact`, `partial`, `categories`, `blocking_split`. Existing consumers keep working. |

### What leaves the machine

- **TruffleHog** reports only credentials that its detectors **verified**, and verifying means trying the candidate
  against the issuing service (for example an API call to the provider). Each candidate credential goes only to the
  provider that issued it. That is on by default, and it is what makes its findings Critical. To avoid it, run offline
  (`LABSEC_OFFLINE=1 bin/scan <project>`), which skips TruffleHog; Gitleaks still covers secrets. A verified secret is
  live: rotate it, never mark it as a false positive.
- **OSV-Scanner** sends package names and versions to `api.osv.dev` (no code, path or project name).
- **Trivy** downloads its vulnerability database at runtime (its command has no `--skip-db-update`; the copy is cached in
  `<cache dir>/tool-cache/trivy`). `LABSEC_OFFLINE=1` does not change this. What Trivy does with no network and no cached
  copy was not tested.
- **`labsec mark-fp`** sends only public CVE/GHSA ids (found in the finding's ids, rule, title and description) to CISA KEV,
  FIRST EPSS and OSV, the evidence URL typed by the caller and the `--source` URLs it cites (fetched to check the quote; the quote itself is compared locally). Never code, paths, project names or component versions.
- Opengrep, ESLint, Gitleaks, zizmor, Hadolint and Syft run with `network_mode: none` (`compose.yaml`).

## Rollback

DefectDojo migrations are one way: going back to the old image against upgraded data is not supported. Rolling back means
returning to the old code **and** restoring the databases from the backup of step 1 into freshly recreated databases,
never over the upgraded ones. If you are an agent, stop and ask the user before the first `docker compose stop`.

```bash
docker compose stop sonarqube dd-nginx dd-uwsgi dd-celeryworker dd-celerybeat
git switch --detach <the commit you wrote down>      # the old compose.yaml pins the old digests
docker compose --profile tools build
docker compose up -d --wait sonar-db dd-db valkey     # only the databases and the broker, with the old pins
```

Then restore into **new, empty** databases. The user and database names come from each container's own
`POSTGRES_USER` and `POSTGRES_DB`; `<dest>` is the backup folder of step 1:

```bash
d="<dest>"
# 1. recreate the databases (this drops the upgraded copies)
docker compose exec -T dd-db     sh -c 'psql -U "$POSTGRES_USER" -d postgres -c "DROP DATABASE IF EXISTS $POSTGRES_DB WITH (FORCE);" -c "CREATE DATABASE $POSTGRES_DB OWNER $POSTGRES_USER;"'
docker compose exec -T sonar-db  sh -c 'psql -U "$POSTGRES_USER" -d postgres -c "DROP DATABASE IF EXISTS $POSTGRES_DB WITH (FORCE);" -c "CREATE DATABASE $POSTGRES_DB OWNER $POSTGRES_USER;"'
# 2. restore: all or nothing, and stop at the first error
docker compose exec -T dd-db     sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --exit-on-error --single-transaction --no-owner' < "$d/defectdojo.dump"; echo "defectdojo restore exit: $?"
docker compose exec -T sonar-db  sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --exit-on-error --single-transaction --no-owner' < "$d/sonarqube.dump"; echo "sonarqube restore exit: $?"
# 3. media
docker run --rm -i -v labsecurity_dd_media:/media alpine:3.24.4 tar -C /media -xzf - < "$d/defectdojo-media.tgz"
# 4. the broker: Valkey holds only the Celery queue and cache, it is not backed up, and stale tasks must not run against restored data
docker compose exec -T valkey valkey-cli FLUSHALL
```

**Both restore exit codes must be `0`.** Any other value means that database is empty or unusable: stop, keep the
backup, and do not start the applications. Then:

```bash
docker compose up -d --wait
bin/scan --doctor
```

and compare the counts of step 1 (`labsec findings <project> --open | head -1`, `--blocking`); they must match. The old image
digests are in the `compose.yaml` of that commit; [VERSIONS.md](VERSIONS.md) lists the pinned versions of the current one.
Your config folder needs no restore: the upgrade never touched it. Back on a branch afterwards: `git switch <branch>`.

If you only want to stop using the new behavior, you do not need a rollback: leave the new tools out with
`--category`, and keep marking false positives with `--justification`.

## Sources

The upstream pages this guide relies on were re-read on 2026-11-29 and are quoted in
[expert-sources.md](research/expert-sources.md).
