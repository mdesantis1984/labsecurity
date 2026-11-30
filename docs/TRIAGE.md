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
| `false-positive` | `false_p` (set by `mark-fp` for an accepted claim, by the optional manual `approve-fp` of an old proposal, or by a person in the UI) |
| `true-positive` | tag `labsec-triaged-tp` (set by `mark --true-positive`) |
| `to-confirm` | tag `labsec-to-confirm` (set by `mark --to-confirm`) or `labsec-fp-proposed` (an old proposal that an earlier version left behind; `mark-fp` never creates one now) |
| `untriaged` | none of the above |

Blocking (assumption A1): every open (active, not duplicate) Critical/High finding in the product that is not a false positive and not risk-accepted.

## Commands

```bash
labsec findings <project> [--new|--open|--blocking] [--severity critical,high] [--limit N] [--untriaged] [--run latest] [--json]
labsec report   <project> [--run latest] [--pr-body] [--out DIR] [--no-save] [--json]
labsec mark-fp  <dd-id> --justification <label> --reason "<file:line> - why" [--evidence-url https://...]
                [--source https://... --quote "<exact text>"]... [--topic TERM]... [--judgment FILE.json] [--json]
labsec approve-fp <dd-id> [--json]           # optional manual override of an OLD proposal; needs an interactive terminal
labsec reject-fp  <dd-id> --note "why" [--json]   # withdraws an OLD proposal
labsec fp-review [<project>] [--json]
labsec unmark-fp <dd-id> [--json]
labsec mark     <dd-id> (--true-positive [--note T] | --to-confirm) [--json]
labsec tasks    <project> [--out FILE | --feature-doc FILE] [--dry-run] [--json]
labsec tasks    <project> --close <dd-id> --commit <sha> --out FILE [--dry-run]
labsec verify-closed <project> <dd-id...> [--json]
```

- `findings`: `--open` (default) is every active finding of the product; `--new` is the findings first seen in the chosen run; `--blocking` is the gate set. Default `--limit` 50; the output says how many more exist.
- `report`: markdown with counts by severity, new Critical/High (`file:line`, one-line explanation, DD link), what blocks, items to confirm, false positives with their reasons, and the DefectDojo engagement link. `--pr-body` is the PR description variant: it omits the path of credential findings (it only counts them). Every `report` run also saves `report.json`, `report.md` and `pr-body.md` under `<data root>/reports/<repo>-<hash>/<UTC timestamp>/` and prints that path (see [PLATFORMS.md](PLATFORMS.md)); `--out DIR` changes the folder, `--no-save` disables saving.
- `mark-fp`: a claim, not a verdict. It needs a closed `--justification` label, a reason with a `file:line` and an explanation (10 to 500 characters in total), and passes public evidence checks (see "False positives: evidence, outcomes and approval"). `mark-fp` always decides: `accepted` (closed) or `rejected` (exit 2, nothing written, the reasons name the exact rule that failed). A Critical/High claim needs fetched official sources from different independence groups (`--source`/`--quote`/`--topic`, see "Critical/High: accepted from official sources"). `unmark-fp` reverts only marks made by LabSecurity (tag `labsec-fp`) and re-activates the finding.
- `mark --true-positive` adds the tag and a note; `--to-confirm` adds only the tag (status unchanged, so the finding keeps blocking).
- **No command sets `risk_accepted` or calls a risk-acceptance endpoint.** `DojoClient` refuses any write whose path contains `risk_accept` or whose payload has a `risk_accept*` key, and `update_finding` only accepts `false_p`, `active`, `verified` and `tags`. `tests/unit/test_no_risk_acceptance.py` asserts the runtime guard and, with an AST scan, that the sources never write those fields.

DefectDojo behaviour observed on the live lab: deactivating a finding as a false positive also flags it `is_mitigated`, and `PATCH active=true` clears the flag. So `verify-closed` reports `false-positive` before looking at `is_mitigated`, and `unmark-fp` always re-activates.

## Triage workflow for agents

1. True positive: `mark --true-positive`, then `tasks`.
2. False positive: `mark-fp --justification <label> --reason "<file:line> - why"`. For Critical/High, search the official documentation yourself and pass `--source <https url> --quote "<exact text>"` pairs from official sources of different independence groups (only hosts of `config/fp-sources.toml` count; each page must mention the finding's CWE/CVE/GHSA or rule id near the quote, or a `--topic`; LabSecurity fetches them and looks for the quote). **The agent decides through this command and nothing else**: `accepted` closes the finding; `rejected` (exit 2) means the evidence does not hold, so **fix the code** (or, if the claim is really true, retry with official sources that back it). A rejection that starts with "evidence unavailable, retry later" is a network or feed problem, not a verdict: retry later. Never fake a terminal, never retry with another label after a rejection, never use `approve-fp` (it is an optional manual override of old proposals for a person). A verified secret or a CVE in the CISA KEV catalog is never accepted. When the rejection is only a shortfall of evidence and your harness has subagents, follow "Judgment record" below. The report lists every false positive with its reason, justification and review date.
3. Doubt: `mark --to-confirm`; report it as "a confirmar"; do not mark it as FP.

## False positives: evidence and outcomes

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
| `kev` | CISA Known Exploited Vulnerabilities catalog, `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | a CVE of the finding is in the catalog: rejected |
| `epss` | FIRST EPSS, `https://api.first.org/data/v1/epss?cve=...` (public, free, 1000 requests/minute) | score >= 0.1, or no score published: rejected |
| `osv` | OSV, `https://api.osv.dev/v1/vulns/<CVE or GHSA id>`; only for `component_not_present` and `vulnerable_code_not_present` | OSV lists the finding's exact component version as affected: **rejected** |
| `trufflehog` | DefectDojo only: a verified TruffleHog finding of the same product at the same `file:line` | found: **rejected** (a live credential is never a false positive; rotate it) |
| `evidence_url` | the URL itself: `https` only, `HEAD` (then `GET`) must answer below 400; no body is stored; private and loopback hosts are refused | 4xx/5xx or refused: **rejected**; unreachable: unavailable |

CVE ids come from the finding's `vulnerability_ids`, its rule id and its title. A check that cannot answer (network down,
bad HTTP status, data that does not match the expected schema) is `unavailable`: **never a pass**.

### Critical/High: accepted from official sources

A Critical or High claim (and one whose severity is missing or unknown, which counts as High) is **accepted without a
human** only when all of this holds; otherwise it is `rejected` with the rule that failed (nothing is written, the finding stays open; there is no proposal queue; a harness may settle a shortfall of evidence with `--judgment`, see "Judgment record"):

1. **At least two official sources from different independence groups (three on the topic path, rule 2)**, each given as a pair
   `--source <https url> --quote "<exact text>"` (repeat the pair; the i-th `--quote` belongs to the i-th `--source`; at most
   5 pairs, a quote is 20 to 400 characters). "Official" means the host is in the reviewed allowlist
   [`config/fp-sources.toml`](../config/fp-sources.toml) (38 hosts in 26 entries: the Python, Docker, OWASP, MITRE, NIST, CISA,
   GitHub, Microsoft, Mozilla, Kubernetes... documentation; the organisation is a field of every entry). **A host matches by its
   exact name**: `docs.python.org` yes, `a.docs.python.org`, `evil-python.org` and `docs.python.org.evil.com` no, and
   `www.cisa.gov` is a separate line from `cisa.gov`. An entry covers its subdomains only if it sets `subdomains = true` with a
   comment saying why (only for an organisation where every subdomain is official documentation; no entry does today).
   Internationalized (`xn--`) hosts are never official. **User content is refused even on an official host**: a global
   `deny_paths` list (`/answers/`, `/questions/`, `/playground`, `/message-id/`, `/list/`, `/lists/`, `/forum`, `/forums/`,
   `/community`, `/discussions`, `/r/`, `/u/`, `/user/`, `/users/`) and a per-entry one (blogs that take guest posts and wikis
   anyone edits: `/blog/` on kubernetes.io, semgrep.dev, owasp.org and openssf.org, `/www-community/`, `/www-chapter*` and `/www-project*` on owasp.org, Internet-Drafts (`/doc/draft*`, `/doc/html/draft*`) on datatracker.ietf.org, `/play` and `/profiles/` on developer.mozilla.org, `/samples/` and
   `/collections/` on learn.microsoft.com, `/about/news/` on postgresql.org, the playground, registry and organisation pages of
   semgrep.dev) make a path `not_official` (matched on path segments, ignoring case, percent-encoding, Unicode compatibility forms, `\` as `/`, trailing dots and dot segments; a path with a control character such as `%00` is refused outright), so
   `learn.microsoft.com/en-us/answers/x`, `semgrep.dev/playground/s/x` and `www.postgresql.org/message-id/x` do not count.
   Forum, community and mailing-list hosts (`discuss.kubernetes.io`, `community.first.org`, `lists.postgresql.org`) are not on
   the list. A source not on the list is `not_official`: it is never fetched, it does not count and the claim is `rejected`.
   **Extending the list is a reviewed pull request** to that file (the same rule as the pinned images in
   [VERSIONS.md](VERSIONS.md)), never an option of the command.
   **Independence is counted by group, not by domain or by organisation**: `docs.python.org` and `peps.python.org` are the
   Python Software Foundation and count once; `docs.python.org` plus `docs.docker.com` are two. Mirrors of one registry share
   a `group` in the file and count once: NVD, cve.org and MITRE (CVE/CWE) are the "CVE registry", the RFC Editor and the IETF datatracker (the same RFCs) are one group, and OSV and OpenSSF are
   "OSV and OpenSSF" (they republish the same records). The group is recorded per source (`sources[].group`, `source_groups`).
2. **Each source is about this finding, next to the quote.** The anchor must be inside the quoted text or within 500
   characters either side of it in the visible text (a mention in a footer or a menu does not count). Anchors: the finding's
   CWE id (`CWE-89`), its CVE/GHSA ids, its rule id (4 or more characters; a tool-internal id such as an opengrep rule path,
   Sonar `S5443`, Trivy `DS-0002` or a zizmor audit name counts only if the page happens to contain it) and `--topic TERM`.
   **The anchor decides the path** (see the table below). A finding with a CWE, CVE or GHSA id uses the **strong path** when a counted
   source names one of those ids near its quote: two groups. When no counted source names one, `--topic` is allowed (the
   **topic path**) but then **three distinct official groups** are required, and the rejection says so. A finding with none of
   those ids anchors by rule id or `--topic` and keeps two groups. A `--topic` is one word of 6 or more
   characters that is a *whole word* of the finding's title, description or rule id (`ecur` is refused for `security`), is not
   a generic word (`security`, `vulnerability`, `injection`, `docker`, `python`, `container`, `shell`, `command`, `code`,
   `file`, `user`, `root`... the stoplist is `TOPIC_STOPLIST` in `labsec/evidence.py`), and appears as a whole word near the
   quote on each page; up to 5. The anchors found are recorded in the note and in the JSON (`anchors`, `sources[].anchors`);
   a page with no anchor near its quote is `no_anchor`, and the rejection says how to fix it (add `--topic` and a third group).
   In practice a finding with a CWE is easiest to settle with sources that name that CWE (OWASP and MITRE CWE pages do; a language manual usually does not).
3. **The quote is really on the page, as a reader sees it.** LabSecurity fetches every source itself (`GET`, https only, port
   443, public addresses only, 4 MiB cap, text pages only) and the source must answer **2xx**. The page is parsed
   linearly with the standard HTML parser under a time budget (a page built to make the parser slow is `unreadable`).
   Ignored as text: elements marked `hidden`, `aria-hidden="true"`, inline `display:none`, `visibility:hidden`,
   `font-size:0`, and `<title>`, `<textarea>`, `<noscript>`, `<template>`, `<script>`, `<style>` and comments. Whitespace,
   case, entities and typographic quotes and dashes are ignored. Known limit: text hidden by a CSS class or
   stylesheet, `opacity:0` or off-screen positioning is not detected (only inline `style`, `hidden` and `aria-hidden` are).
   A negation anywhere in the same sentence as the quote, before or after it ("It is not true that <quote>", "<quote> ... is
   not true", "not", "never", "no", "no longer", "cannot", "n't", "without", "avoid", "neither", "nor") says the opposite and
   is `negated`; a negation word inside the quote itself is part of what is quoted (a quote such as "do not use shell=True"
   still matches). The sentence ends at `.`, `!` or `?` followed by a space, except after an abbreviation (`e.g.`, `i.e.`,
   `etc.`, `vs.`, `cf.`), and at most 300 characters either side are read, so a negation in another sentence is ignored.
   This is a word heuristic: it errs towards `negated`, which rejects the claim. A quote
   that can be read out of the source URL itself (path or query, URL-decoded) is `quote_in_url`: a page that echoes the request proves
   nothing. The same quote cited for two sources counts once (`duplicate_quote`).
4. **Redirects stay inside the organisation.** Every hop (and the final URL) must be a host of the same allowlisted
   organisation on port 443, so `a.com` -> `b.com` -> `a.com` is `redirected`. The connection itself is checked too:
   the address the socket really connected to must be public (DNS rebinding), and every DNS answer of the host must be public.
5. **The fetch is bounded**: the whole request, status line and headers included, and the body (read in 8 KiB pieces) run
   under a 20 s deadline per source (a server that drips headers or bytes, or never answers a read, cannot hold it longer) and
   90 s for all the sources of one claim; later sources are `unavailable`. **With `LABSEC_EVIDENCE_PROXY` set the check of the
   address the connection reached (DNS rebinding) cannot be done, so a source fetched through the proxy is `proxied` and never
   counts toward auto-accept: a Critical/High claim is `rejected`.**
6. **Every supplied source verifies**, not just two of them: one source that is unreachable, answers 404, lacks its quote,
   is not official or is a hosting platform where anyone can publish makes the claim `rejected`.
7. **The automatic checks are clean**: not in CISA KEV, EPSS below 0.1, OSV does not contradict the label, no verified
   TruffleHog secret at that `file:line`, and the evidence URL (if any) answers. A check that cannot answer (including
   `LABSEC_OFFLINE=1`) is never clean.
8. The `--justification` label from the closed list and the `<file:line> - why` reason, as for every claim.

What is rejected, always with its reason: a CVE in KEV, a high EPSS, a source that is not official, off-topic, fails or is duplicated, too few
groups, or no OSV data to compare. A contradiction (OSV, a verified secret, a bad evidence URL) is rejected too. **Nothing is written in any case.** A public service that
does not answer (feed or source down, `LABSEC_OFFLINE=1`, deadline) is rejected with a reason that starts with **"evidence unavailable, retry
later"**: it is not a verdict, retry when it answers. The
`--evidence-url` still works, alone or next to sources, and the labels that require a document
(`inline_mitigations_already_exist`, `vulnerable_code_cannot_be_controlled_by_adversary`) accept a `--source` pair instead
of it. For Medium, Low and Info the rule is the same (`accepted` or `rejected`): the checks must be clean and a contradiction rejects, and **at least one verified official source is required** (nothing is closed with zero internet evidence; one source is enough, no group count, no `auto_accepted` flag). Without one the reason is `severity Medium: at least one official --source/--quote is required` (the severity is the finding's own); a source that did not answer is the usual "evidence unavailable, retry later".

### Decision table

| Path | Needs | Result |
| --- | --- | --- |
| Critical/High/unknown, strong path | a counted source names the finding's CWE/CVE/GHSA near its quote, >= 2 groups, clean checks | accepted |
| Critical/High/unknown, topic path | the finding has a CWE/CVE/GHSA that no counted source names, validated `--topic` near each quote, >= 3 groups, clean checks | accepted |
| Critical/High/unknown, no strong id | rule id or `--topic`, >= 2 groups, clean checks | accepted |
| Medium/Low/Info | clean checks and at least one verified official source | accepted |
| Medium/Low/Info, no verified source | none given, or none verified | rejected, `severity <S>: at least one official --source/--quote is required` |
| any, only a shortfall of evidence | too few groups or no anchor, every source verified/duplicate/no_anchor with at least one verified, clean checks, and a coordinator `accept` in `--judgment` | accepted (`judgment_accepted: true`) |
| any | too few groups, no anchor, quote missing/negated/in the URL, source not official, KEV, high EPSS, OSV contradiction or no OSV data, verified secret | rejected (exit 2), the reason names the rule |
| any | feed or source unreachable, offline, deadline | rejected, "evidence unavailable, retry later" (exit 2) |

**Two hosts of one owner are one organisation only if the allowlist says so** (`org` field; `group` for registry mirrors). The `domain` shown next to
each source (`labsec.evidence.registrable_domain`) is informational: the host is lower-cased and reduced to its last two labels
(three under a short list of country suffixes). If the allowlist cannot be read, every source is `not_official` and every
Critical/High claim is `rejected` (fail closed).

**What this is and is not**: the guard is evidence-based. It proves that official public pages from different
independence groups contain, visibly and not negated, the sentence the agent quoted and mention the finding's anchor; it does not prove that the sentence means what the
agent says, nor that the agent did not pick pages that say what it needs. It is not a security boundary: a person audits
the result. Every auto-accepted Critical/High is listed by `labsec fp-review` with its sources, and
`labsec unmark-fp <id>` reverts it.

### Outcomes

| Outcome | When | Effect in DefectDojo | Exit |
| --- | --- | --- | --- |
| **rejected** | a check contradicts or cannot settle the claim, or the sources do not hold it | nothing is written; the output names every failed rule (the check and its public source URL, or the source and its status); a transient failure starts with "evidence unavailable, retry later" | 2 |
| **accepted** | every check passes and, for Critical/High, enough verified official sources from different groups (`auto_accepted: true`); Medium/Low/Info need the checks and one verified source; with `--judgment`, a claim the rules left short is accepted by the coordinator's record (`judgment_accepted: true`) | note, `false_p=true`, `active=false`, tag `labsec-fp` | 0 |
| **already_false_positive** | the finding is already a false positive (`false_p`) | nothing is written or queried; `changed` is `false`. A mark of LabSecurity with no recorded justification is *legacy* (`legacy: true`): run `labsec unmark-fp <id>` and then `mark-fp` again to give it evidence | 0 |

`mark-fp` always decides: exit 0 is `accepted` (or `already_false_positive`), exit 2 is `rejected`. No new claim ends `proposed`. A finding that an old version left as a proposal is decided again by a new `mark-fp` (accepted closes it; rejected removes nothing and reports why).

The note records the label, the reason, the evidence URL, each check with its result and source, the actor
(`LABSEC_ACTOR`, default `agent`), the OS user, the UTC date and a **review date** (+90 days). With sources it also records, for each one, its URL,
the quoted text, the fetch status (`verified`, `not_official`, `quote_in_url`, `duplicate_quote`, `negated`, `no_anchor`, `quote_missing`, `proxied`, `http_error`, `unreachable`, `refused`, `redirected`, `unreadable` or `unavailable`), HTTP status and the anchor found, then the set of
domains, the organisations (and their independence groups) and the anchors; an auto-accepted claim says `AUTO-ACCEPTED without a human` and ends with the `labsec unmark-fp <id>` revert hint.

### Judgment record

The mechanism decides first. When it rejects **only because the evidence falls short** (not enough source groups, or no anchor) an agent harness records the final decision with `labsec mark-fp <id> --justification <label> --reason "<file:line> - why" --judgment <file.json>`. A coordinator gathers the evidence, two **blind** judgment agents (each reads the code and the sources without seeing the other's answer) give a verdict, and the coordinator writes the record under `$TMPDIR` and passes it. Without a harness a person uses `approve-fp` / `reject-fp`. **labsec cannot prove that the two judges were separate agents**: the record is an audited note in DefectDojo, not a security boundary. A person can audit it with `labsec fp-review` and revert it with `labsec unmark-fp <id>`.

Schema (UTF-8 JSON, at most 64 KiB; anything else is a usage error, exit 1, and nothing is written or fetched):

```json
{
  "finding_id": 123,
  "judges": [
    {"name": "judge-a", "verdict": "false_positive", "rationale": "At least 40 characters: what the judge read and why it decides so.",
     "checked": ["Api/Repo.cs:10", "Api/Repo.cs:12-14"]},
    {"name": "judge-b", "verdict": "false_positive", "rationale": "At least 40 characters, written without seeing judge-a's answer.",
     "checked": ["Api/Repo.cs:8-20"]}
  ],
  "coordinator": {"decision": "accept", "rationale": "At least 40 characters: how the verdicts and the evidence led to the decision."},
  "evidence": [{"url": "https://docs.python.org/3/library/subprocess.html", "quote": "the exact sentence on the page"}],
  "code_evidence": ["Api/Repo.cs:10"]
}
```

`judges` holds exactly two entries with distinct names (printable text, 1 to 64 characters, no control characters); `verdict` is `false_positive` or `true_positive`; `evidence` has at least one `url`/`quote` pair (fetched together with the `--source` pairs); `finding_id` must be a positive integer, the id on the command line; every judge's `checked` and `code_evidence` must include the finding's own file by its exact repository-relative path (`Repo.cs:10` or `../Api/Repo.cs:10` does not name `Api/Repo.cs`; entries for other files are allowed; the line is a positive integer or an `a-b` range with `a <= b`). The `--source` pairs and the record's `evidence` together are capped at 5 (exit 1 before any fetch). A record nested too deeply is invalid JSON (exit 1). The markers `AUTO-ACCEPTED` and `JUDGMENT-ACCEPTED` count only at the head of the note, never in the free text. A record where both judges ruled `true_positive` but the coordinator accepts is rejected as inconsistent.

| Situation | Result |
| --- | --- |
| coordinator `reject` | rejected, `coordinator rejected: <rationale>`; nothing is written or fetched |
| a check (KEV, EPSS, OSV, a verified secret, needs a person, unavailable) | as without a judgment: the judgment **never overrides a check** |
| the automatic decision accepts | accepted as today; the judgment is recorded too (`judgment_recorded: true`) |
| the automatic decision rejects, every source is `verified`, `duplicate_quote` or `no_anchor`, at least one `verified` | accepted: marked false positive and closed, `judgment_accepted: true`, `judges_agree: true` or `false` |
| a source did not answer | transient rejection ("evidence unavailable, retry later") |
| any other source status (`negated`, `quote_missing`, `not_official`, `quote_in_url`, `proxied`, `refused`, `redirected`, `unreadable`, a 4xx) | rejected with that rule |

The note starts with `JUDGMENT-ACCEPTED (unanimous|split)` and records both judges (name, verdict, rationale, what they checked), the coordinator's rationale, the code evidence, each source with its status, the actor, the OS user, the review date and the `labsec unmark-fp <id>` hint (redacted like every note). `labsec fp-review` lists these claims in `judgment_accepted[]` (id, severity, title, file, line, unanimous or split, actor).

### `approve-fp`, `reject-fp` (manual overrides of old proposals), `fp-review`

- `labsec approve-fp <id>` is an **optional manual override, for a person**; the agent decides through `mark-fp` and never needs it. It works only on findings tagged `labsec-fp-proposed` (proposals written by older versions), needs stdin **and** stdout to be a terminal and also a controlling terminal: the typed finding id is read from `/dev/tty`, never from stdin, and the command refuses if `/dev/tty` cannot be opened. It shows the proposal, **runs the evidence checks again** and prints them, and only then asks to type the finding id. If a check now contradicts the claim it exits 2, asks nothing and changes nothing. Without a terminal, or with a different id, it exits 1 and changes nothing. There is no `--yes`, no environment variable and no other bypass (`tests/unit/test_fp_workflow.py` pins it). On success it sets `false_p`, tag `labsec-fp`, removes `labsec-fp-proposed` and `labsec-to-confirm`, and adds the note "approved by <LABSEC_ACTOR or OS user> on <date>. OS user: <account>" with a new review date; `LABSEC_ACTOR` is only a declared name, the OS user is recorded next to it.
- `labsec reject-fp <id> --note "..."` withdraws an old proposal (no terminal needed: it only keeps the finding blocking). The finding keeps `labsec-to-confirm`.
- `labsec fp-review [<project>]` is read-only: it lists false positives marked by LabSecurity whose review date has passed, the Critical/High ones **auto-accepted** from sources (`auto_accepted[]`: actor, justification, review date and source URLs, so they can be audited) and **legacy** ones (tag `labsec-fp` but no justification in the notes, shown as "legacy, no evidence"). Legacy marks keep working untouched. To re-check one, run `labsec unmark-fp <id>` first and then `labsec mark-fp <id> --justification ...`: `mark-fp` on a finding that is still a false positive changes nothing (`outcome: already_false_positive`).

### Offline, cache and privacy

- `LABSEC_OFFLINE=1`: no network check is made and every one (and every source fetch) is `unavailable`, so every claim is rejected with "evidence unavailable, retry later" and nothing is written. It also skips TruffleHog and OSV-Scanner in a lap, and does **not** cover Trivy's database download.
- KEV, EPSS and OSV answers are cached under `<data root>/evidence/` (files mode 600) for 24 h. If a refresh fails, the last good copy (up to 7 days old) is used and the note says so; an invalid answer never replaces a good cache.
- The HTTP client ignores proxy environment variables (set `LABSEC_EVIDENCE_PROXY` to use one: then sources are `proxied` and cannot auto-accept a Critical/High, see above), has timeouts, retries twice and caps the size of answers. The client sends ordinary honest headers: `User-Agent: LabSecurity/<version> (+https://github.com/mdesantis1984/labsecurity)`, `Accept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.8` and `Accept-Language: en`, never an e-mail address (the CISA site answered 403 to the old `labsecurity-evidence/<version>` agent with `Accept: */*`, and 200 to these).
- **Only public identifiers leave the machine**: CVE/GHSA ids found in the finding's ids, rule, title and description (to CISA, FIRST and OSV; only the matched ids are used, never the rest of the text) the evidence URL the caller typed and the `--source` URLs being fetched, only if their host is in `config/fp-sources.toml` (the quote and the `--topic` terms are only compared locally). Never code, file paths, project names, component names or versions (`tests/unit/test_evidence.py::test_only_public_identifiers_and_the_evidence_url_leave_the_machine`).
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
| `labsec.mark/v1` | `mark-fp`, `approve-fp`, `reject-fp`, `unmark-fp`, `mark` | `action`, `changed`, `finding`, `reason` (mark-fp); mark-fp also `outcome` (`accepted`/`rejected`/`already_false_positive`, with `legacy`; `proposed` only appears for `approve-fp` re-checks of old proposals), `transient` (true when the rejection is only "evidence unavailable, retry later"), `justification`, `evidence_url`, `checks[]{name,status,detail,source}`, `reasons[]`, `review_by`, and additive `sources[]{url,domain,quote,status,http_status,detail}`, `source_domains[]`, `auto_accepted`, `judgment_accepted`, `judgment_recorded`, `judges_agree` and `judgment{judges[{name,verdict}],agreement,coordinator}` (with `--judgment`); approve-fp `approved_by`, `review_by`; reject-fp `note` |
| `labsec.fp-review/v1` | `fp-review` | `project`, `today`, `review_due[]`, `legacy[]` (each `id,severity,title,file,line,url,reason,justification,review_by,status`), `auto_accepted[]` (the same plus `actor`, `sources[]` URLs) |
| `labsec.tasks/v1` | `tasks` | `target`, `mode` (`dry-run`/`written`), `added[]`, `kept[]`, `true_positives`, `changed`, `content`; with `--close`: `closed`, `already_closed`, `commit` |
| `labsec.verify/v1` | `verify-closed` | `project`, `all_mitigated`, `results[]{id,state,file,line,severity}` |
| `labsec.error/v1` | any failure with `--json` | `error`, `exit_code` |

Exit codes of every subcommand: 0 ok, 1 usage or invalid input (unknown product or finding, bad reason, missing or unknown `--justification`, a `--source` that is not a plain https URL or unpaired with its `--quote`, `approve-fp` without a terminal or with the wrong id, missing `--commit`), 2 negative answer (`verify-closed` not all mitigated, `--close` refused, `mark-fp` rejected: the evidence checks or the sources do not hold the claim, or are unavailable), 3 lab or DefectDojo failure.
