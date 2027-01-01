# Auditex Product Manual

See [default Exchange and public DNS collection](setup-guide.md#default-exchange-and-public-dns-collection) for default collector selection, external requests, deselection and failure semantics.

Auditex is an audit-only evidence collection and reporting toolkit for Microsoft 365 and Google Workspace. It gathers read-only posture evidence, records what was attempted, normalizes the evidence into a stable bundle, and produces a customer review pack with finding-to-evidence references and recorded coverage gaps.

## What Auditex Does

- Runs Microsoft 365 audits as a reader app with a certificate, and offline sample audits.
- Runs Google Workspace domain-wide delegation, OAuth, and offline sample audits.
- Flags Google collaboration posture from metadata-only evidence, including public group visibility, public membership visibility, shared-drive external-member allowance, calendar ACL exposure, and Drive sharing exposure.
- Produces a local evidence bundle with manifest, summary, raw evidence, normalized records, findings, report pack, API inventory, proof table, evidence index, context for AI tools, and validation.
- Explains coverage gaps as structured blockers instead of pretending the audit is complete.
- Produces customer handoff packs with checksums and a verifier command.
- Provides CLI and MCP surfaces for the same bundle evidence.

## What Auditex Does Not Do

- It does not fix production tenants.
- It does not run production write actions in audit mode.
- It does not read Gmail bodies, Drive file content, Exchange mailbox bodies, SharePoint file content, or OneDrive file content.
- It does not place tenant credentials, service-account keys, OAuth caches, or bearer material into repo defaults or customer packs.
- It does not hide missing permissions, missing licenses, or blocked APIs.
- It does not certify anything. A report is evidence for a reviewer, not a certificate, an assurance opinion or legal advice, and a mapping to CIS, CISA SCuBA, Cyber Essentials or another framework is not an assessment against it.

## Install

Use Python 3.11, 3.12, 3.13, 3.14 or 3.15 on Linux, macOS or Windows Subsystem for Linux 2 (WSL2). Native Windows is not supported: Auditex needs no-follow, descriptor-relative file opens to read its inputs safely, and on native Windows it refuses with "Auditex needs Linux, macOS or WSL2; native Windows is not supported yet." Install and run it inside a WSL2 distribution instead.

Install Auditex from PyPI with pipx; the [install guide](install-guide.md) covers every step, from installing Python
and pipx to upgrading and removing it:

```bash
pipx install auditex
auditex doctor
```

Add the optional Google dependencies only when Google Workspace audits are needed, and the MCP dependencies only when
serving Auditex through MCP. Name every extra you want in one install (`--force` replaces an existing install):

```bash
pipx install --force "auditex[google,mcp]"
```

From a source checkout (to change Auditex or run its tests), install it editable in a virtual environment instead:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
python -m pip install -e '.[google]'
python -m pip install -e '.[mcp]'
```

`auditex setup` prepares a source checkout. In an installed package it changes nothing and prints the manual steps
for the optional packs instead, starting "auditex setup prepares a source checkout; this Auditex is an installed
package, so its Python is ready." Shipped configs, profiles and schemas come from the package; the environment
variable `AUDITEX_RESOURCE_ROOT` is the only way to point Auditex at another copy, and a checkout-like folder at or
above the current folder never replaces them. A relative `--sample` path names a shipped example when one matches;
otherwise it is read from the current folder.

## First Local Check

```bash
auditex doctor --json
auditex --help
auditex guided-run --help
auditex setup-guide m365 --collector-preset full --format md
auditex setup-guide google --collector-preset everything --format md
```

If `doctor` reports missing optional tools, install only the adapters needed for the audit scope.

## Microsoft 365 Audit Flow

The tenant administrator sets up the reader app once; every permission and setting is in [Reader app permissions](reader-app-permissions.md). The operator then needs the application (client) ID, the tenant ID, the certificate thumbprint and the private key file (mode `600`).

Generate the access plan before asking an admin to grant anything.

```bash
auditex setup-guide m365 \
  --auditor-profile global-reader \
  --collector-preset full \
  --tenant-id <tenant-id-or-domain>
```

Probe first:

```bash
auditex probe live \
  --tenant-name CLIENT \
  --tenant-id <tenant-id-or-domain> \
  --mode app \
  --collector-preset full \
  --client-id <app-id> \
  --certificate-path ~/audit-keys/auditex-reader.pem \
  --certificate-thumbprint <sha1-thumbprint> \
  --run-name probe
```

If the probe is usable or partial with acceptable blockers, run the audit. An encrypted key takes `--certificate-password-file` or `--certificate-password-env` (the variable's name, never the password); no option takes the password itself.

```bash
auditex run \
  --tenant-name CLIENT \
  --tenant-id <tenant-id-or-domain> \
  --client-id <app-id> \
  --certificate-path ~/audit-keys/auditex-reader.pem \
  --certificate-thumbprint <sha1-thumbprint> \
  --auditor-profile global-reader \
  --collector-preset full \
  --plane full \
  --out outputs/live
```

If the run is stopped, repeat the command with `--resume-from <run-folder>`. A resume works per collector: finished collectors are kept, and one that was still running starts again. The mailbox sweep (`mailbox_forwarding`) is the exception: it continues with the mailboxes it had not read in full.

`auditex guided-run --flow app-audit` asks for the same values step by step. It reads the selection of the `global-reader` profile; add `--collector-preset full` to read all that the plan for `full` grants. Before it asks, it checks the local tools the run
needs (PowerShell 7 and `ExchangeOnlineManagement` only when `exchange_policy` or `targeted_users_coverage` is
selected) and installs missing ones
only on request: at its prompt, or without that prompt with `--install-tools`, which may use `sudo` with the system package
manager and installs `ExchangeOnlineManagement` 3.11.1 from PSGallery when no version from 3.8.0 is present. PowerShell
asks before it installs from that gallery, so this step needs a terminal. In an installed package it installs nothing, also not
with `--install-tools`: it prints the manual steps and asks whether to run without the Exchange checks, which are then
recorded as coverage gaps. `--non-interactive` never prompts; missing tools then stop the run with exit status 2
unless `--install-tools` (install the missing tools, in a source checkout only) or `--skip-tool-check` is given. If the
audit was saved and only the report of `--report-format` could not be written, the closing block still gives the outcome
and the run folder, and the command exits with status 2. `--doh-endpoint URL` names the DNS-over-HTTPS resolver, as on `auditex run`.

## Google Workspace Audit Flow

Domain-wide delegation is the preferred full-domain path.

Generate the scope list and setup steps first.

```bash
auditex setup-guide google \
  --auth domain-delegation \
  --collector-preset everything \
  --domain example.com \
  --customer-id my_customer \
  --subject admin@example.com
```

```bash
auditex google doctor --json \
  --auth domain-delegation \
  --service-account-key /path/to/service-account.json \
  --subject admin@example.com \
  --domain example.com \
  --customer-id C123
```

Probe with small limits after every scope or admin change.

```bash
auditex google probe \
  --auth domain-delegation \
  --service-account-key /path/to/service-account.json \
  --subject admin@example.com \
  --domain example.com \
  --customer-id C123 \
  --collector-preset everything \
  --top 1 \
  --page-size 1
```

Run full collection after probe confirms the useful surfaces.

```bash
auditex google run \
  --auth domain-delegation \
  --service-account-key /path/to/service-account.json \
  --subject admin@example.com \
  --domain example.com \
  --customer-id C123 \
  --collector-preset everything \
  --tenant-name CLIENT-GOOGLE \
  --out outputs/google
```

OAuth is available when domain-wide delegation is not possible. Treat OAuth output as potentially partial because some domain-wide surfaces require service-account delegation.

### SCuBA answers for Google Workspace

After a Google run, `auditex assess <run-dir>` answers the 138 policies of the CISA SCuBA Google Workspace baselines
(ScubaGoggles v1.1.0) from the run's evidence, with value rules only and no network call:

```bash
auditex assess outputs/google/<run-folder>
```

Each policy is `met`, `not_met`, `not_applicable` (the service is off in every organisational unit) or
`not_assessed`. `not_assessed` always carries a reason and is never a pass: a read was missing, cut or unreadable, a
setting was absent with no documented default, no admin log event records the setting (logs older than about six
months are gone, so a long-stable setting often reads this way; check it in the Admin console), or the value was one
Auditex does not recognise. A policy is `not_met` only when a violating value was positively read, or when Google's documented default fails the baseline and nothing overrides it. The answers go into
the run's `model_assessment.json`; `auditex report render` shows them under "CISA SCuBA Google Workspace (ScubaGoggles
v1.1.0)", and `auditex explain` answers them in plain sentences.

ScubaGoggles v1.1.0 leaves seventeen policies to a manual check. Auditex has a rule for three of them, GEMINI 3.1, 3.2 and
4.1 (Gemini conversation history, retention and sharing). It has no rule for the other fourteen, so they always read `not_assessed` with "check it by hand in the Admin console":
CALENDAR 3.2; COMMONCONTROLS 8.3, 9.1, 9.2, 14.1, 14.2, 16.3, 16.4, 18.1 and 18.2; DRIVEDOCS 1.10, 1.11 and 5.2;
and MEET 6.3. Where Auditex reads the setting differently from ScubaGoggles (unknown never passes), the output contract
lists each difference under "SCuBA answers for Google Workspace".

The answers need the `google_policies`, `google_setting_events` and `google_sso_assignments` collectors (in the
`core-security`, `identity` and `everything` presets) and `google_dns_posture` for the Gmail DNS policies. The
`cloud-identity.inboundsso.readonly` scope is needed only for COMMONCONTROLS.6.1; without it that one policy reads
`not_assessed`.

```bash
auditex google run \
  --auth oauth \
  --oauth-client /path/to/oauth-client.json \
  --token-cache .secrets/google-token-example.com.json \
  --domain example.com \
  --tenant-name CLIENT-GOOGLE \
  --out outputs/google
```

Use one `--token-cache` file for each customer, so that a sign-in for one is never offered to a run for another.

A live Google run prints a line for each collector as it finishes, and at the end the outcome, the run folder and the
report command. Ctrl-C stops the collection and keeps what the finished collectors read: the run is written as
`partial`, and each collector that had not finished is recorded as failed with `interrupted`.

## Row Limits And Coverage Gaps

Without `--top`, Auditex reads every list to its last row except Microsoft 365 `identity.users`, which stops at 250,000 users; that ceiling also applies with `--top 0` and with a `--top` above 250,000. A remaining next-page link ends with an explicit `pagination_not_followed` gap because the safety ceiling was hit. Registration details, role assignments, Conditional Access policies, groups and applications, and Google Workspace users, groups, OAuth tokens and devices are paged to the end. `--top N` on `auditex run` and `auditex google run` caps each list at N rows for a very large tenant, and the mailbox rules and settings at N mailboxes; `--top 0` removes the operator limit (not the `identity.users` ceiling), and `--page-size` sets the request size for every list (without it Microsoft 365 lists of users ask for 500 rows in one page, except the registration details, and other lists for 100; at least 100 for the Microsoft 365 user inventory without an operator limit; a Google Workspace list asks for the most its API takes in one page, and never for more).

A list that `--top` cuts, a later page that cannot be read, or a next-page link outside Microsoft Graph that is refused is recorded as a coverage gap:

- The run is `partial` and exits with status 1. The collector that read the list is not complete.
- `run-manifest.json` and `summary.json` name each cut list, the rows collected and the reason under `coverage_gaps[].truncated_lists`, and `normalized/collection_gaps.json` has one record per list.
- Baseline rules that read the list report `not_assessed` with `collector_not_complete:<collector>` instead of `pass`, so a limited run never reads as clean.

Use `--top` for a quick look, not for evidence you report as complete. A few reads are bounded samples by default and are not gaps: the Microsoft 365 sign-in and directory audit logs and the Google Reports event logs and Drive file crawl keep the most recent 500 rows (narrow them with `--since` and `--until`), and capability probes read only a few rows. Per-object reads are different: they open one call per object and read only the first ten sites, Intune policies, teams or service principals (and 50 privileged groups), so when more exist the collector reports a `fanout_limit` gap and the rules that read it are `not_assessed`; they are never a clean run.

Large Microsoft 365 tenants are slow with the `full` preset. `mailbox_forwarding` asks for the inbox rules and settings of every mailbox, twenty in one request: the pauses that keep Auditex below Microsoft's limits alone add about four minutes for 10,000 mailboxes, and more when many rules move mail and `Mail.ReadBasic.All` is granted. `app_credentials` reads the owners of every application and service principal, about five minutes of pauses for 5,000 applications and 10,000 service principals. `directory_relationships` stops at 100 security groups and 100 applications and records the rest as a gap, so the run is partial in a tenant with more. To leave them out, add `--exclude mailbox_forwarding,app_credentials,directory_relationships`.

Large Google Workspace domains are slow because of those per-object calls: one directory call per user (OAuth grants), one per group, and eight Gmail settings calls per user. Two of them have limits of their own: the grants of 20,000 users (`--oauth-user-limit`, administrators and active users first) and the settings of 500 mailboxes (`--top 0` does not lift it; `--top` set above the number of active users reads them all). Users left out are a `fanout_limit` gap. When ten reads in a row fail alike, because an API is not enabled or the service is down, the rest are not tried and are recorded as one gap. For a large domain run with `--top` for a first pass and expect the run to be recorded as `partial`, or schedule the full run for off-hours with `--top` set above the number of active users: without it the Gmail settings of a domain with more than 500 active users stop at 500 mailboxes. `--top` caps every other list too, so choose a number above the longest one. [Output Contract](../reference/output-contract.md) lists the fields.

## Offline Smoke

Microsoft 365 sample:

```bash
auditex run --offline \
  --sample examples/sample_audit_bundle/sample_result.json \
  --tenant-name demo \
  --out outputs/offline
```

Google Workspace sample:

```bash
auditex google run --offline \
  --sample examples/google_workspace_sample.json \
  --domain example.com \
  --tenant-name demo-google \
  --out outputs/google
```

Both offline runs take `--as-of YYYY-MM-DD`. It judges the date-derived checks (operating-system end of support, credential and auto-update expiry, stale sync, stale sign-in, password age and the privilege graph in the report pack) at 12:00 UTC on that date instead of now, so a replay reads the same whichever day it runs; `make contract-smoke` passes one fixed date. Without it the run uses the current date. A malformed date and `--as-of` on a live run are both refused with exit status 2. Waiver expiry stays on the current date on purpose, so an old `--as-of` can never bring an expired waiver back into force.

```bash
auditex run --offline --as-of 2026-11-11 \
  --sample examples/sample_audit_bundle/endpoint_posture_result.json \
  --tenant-name demo \
  --out outputs/offline
```

## Read A Run

A completed run directory contains the contract artifacts. Start with:

1. `run-manifest.json`
2. `summary.json`
3. `validation.json`
4. `data-handling.json`
5. `audit-plan.json`
6. `live-readiness.json`
7. `api-inventory.json`
8. `reports/report-pack.json`

`validation.json` must be valid for customer handoff. Partial audits can still be useful, but the blocker reasons must be explicit.
The auditor score grade in the report pack and `auditex report analyze` is `blocked` when no collector completed, or
when coverage gaps bring the coverage component to 0 (six gaps on a partial run, seven on an ok run); such a run has
no score to read.
A run that is partial or has a coverage gap is graded `usable` at most. The score is about the evidence, not about
how secure the tenant is; findings that only record a failed read do not raise it.
Accepted-risk findings with expired waiver dates are stale for handoff and should be treated like a review blocker until re-approved.

### Attack paths

The report pack lists privilege-escalation paths from footholds to tier-0 control. Auditex builds a read-only graph from the run's normalized evidence: users, groups, service principals, applications, directory roles, PIM schedules, app and service principal owners, Microsoft Graph application permissions, delegated grants, MFA registration, and app credentials. It then looks for the shortest routes (at most five privilege hops, ten paths) from ordinary users, guests, users without MFA, third-party or multi-tenant apps, and apps with long-lived or expired secrets to tier-0 roles such as Global Administrator or to Graph permissions such as `RoleManagement.ReadWrite.Directory`.

Each path names every hop, its MITRE ATT&CK technique, and the normalized record that proves it, plus the breakpoints: the single changes that remove the route. Listed high and critical paths also appear as findings. The best path of each attack-path rule is always listed; when a rule has a route without a finding, because it is rated lower or did not fit in the list, the rule reads not assessed instead of pass. Open the explorer's Attack paths tab or read `attack_paths` and `attack_graph` in `reports/report-pack.json`.

The graph only sees what the run collected. Group membership is read for role-assignable groups and the groups nested in them, and app role assignments are read for Microsoft Graph and the other Microsoft services with risky permissions. A missing collector or permission means fewer edges, so treat "no path found" as "no path in the collected evidence".

### Detection coverage and public footprint

`reports/report-pack.json` answers "could this tenant see an attack?" in
`detection_coverage`: a list of signals (unified audit log, mailbox auditing,
audit bypass, alert policies, risk-based Conditional Access, Identity
Protection, sign-in and directory audit logs, Defender alert source, SIEM export),
each `on`, `off`, or `unknown`, with `evidence_ref` and `why_it_matters`. The Defender
signal is `on` only when a Defender service raised an alert or a Defender service plan is
licensed and the alerts API answers; an API that answers with nothing to show for Defender is
`unknown`. The
`score` counts only signals with evidence; `unknown` means not collected or
blocked and is never treated as `off`. `off` signals raise `detection.*`
findings. Exchange cmdlets need an Exchange Online PowerShell session, and
`Get-ProtectionAlert` needs Security & Compliance PowerShell. Enable the
`identity_protection` collector (`IdentityRiskyUser.Read.All`, Entra ID P2) to
assess risk detection.

`public_footprint` lists what anyone can learn about each verified domain
without credentials (tenant ID, region, federation). Discovery is read for the
first 25 domains; the others show `not_looked_up`. It is informational. A
federated domain raises the low-severity
`exposure.federated_domain_metadata_public` finding. MTA-STS and TLS-RPT gaps
raise `dns_posture.mta_sts_missing`, `dns_posture.mta_sts_testing_mode`,
`dns_posture.mta_sts_policy_invalid`, and `dns_posture.tls_rpt_missing`. See
`docs/reference/security-privacy.md` for the external lookups involved.

`reports/report-pack.json` also carries `baseline_alignment`. It shows the status of each CIS Microsoft 365 v7, CISA SCuBA, Microsoft Secure Score, Zero Trust, and Microsoft cloud security benchmark control that Auditex rules map to, and a Secure Score reconciliation table. To list rules by product area or framework, run `auditex rules packs --kind framework` or `auditex rules inventory`. [Framework Mappings](../reference/framework-mappings.md) describes the sources and limits.

`baseline_alignment` also has a Cyber Essentials section, following the NCSC Requirements for IT Infrastructure v3.3. It lists every requirement with its status and the rules and evidence counts behind it, and the Markdown report shows it as a table with each requirement's title, the reason a row has no verdict (including which collector did not complete), how far a failure can be trusted (`confidence`) and what the evidence cannot see (`evidence_limits`). Most Cyber Essentials requirements concern devices, networks and process, so they appear as `manual`, `ce_plus_assessor_test` or `provider_responsibility` with no verdict; only user access control, parts of secure configuration and, through Intune and Exchange Online, parts of update management (supported operating systems, update rings, devices that stopped syncing) and malware protection (Defender antivirus state, the default anti-malware policy) take a verdict from tenant evidence, and that verdict can only be a fail. A clean result there is recorded as not assessed (`partial_requirement_no_gap_found`) with the evidence counts, never as a pass. Auditex output is evidence for a Cyber Essentials assessor, not a certification or a CE+ result.

## Render Reports

```bash
auditex report render <run-dir> --format md
auditex report render <run-dir> --format html --output reports/operator-report.html
auditex report render <run-dir> --format json --output reports/operator-report.json
auditex report render <run-dir> --format csv --output reports/findings.csv
auditex report render <run-dir> --format sarif --output reports/findings.sarif.json
auditex report render <run-dir> --format oscal --output reports/oscal.json
```

`auditex report render` is the operator's local view: it keeps the original, unredacted values, and its default
sections include every normalised evidence section and the run manifest (user principal names, privileged users,
guest lists, the command line and local paths). Keep it with the run folder. For anything that leaves the operator,
use the shareable exporters, which apply the shareable redaction profile, or the [customer pack](#customer-pack):

```bash
auditex export list
auditex export run html <run-dir> --output reports/client-report.html
auditex export run json <run-dir> --output reports/client-report.json
```

Markdown and HTML start with the run result, scope, date and handling profile. If a read failed, check the
collector name and reason before rerunning the audit. Collectors outside the selection are listed separately.
An unavailable count stays unavailable. See [Reading the report](customer-handoff-guide.md#reading-the-report)
for the meaning of each result.

The HTML report works offline without JavaScript. Its four figures show findings, complete surfaces, unavailable
sources and risk score. A severity breakdown appears when the counts add up to the total. A report limited to the
action plan omits run figures. Up to three priorities follow the order in Next Actions, or Action Plan when there
are no next actions. Select a priority to read its full action. If the first priority has verified evidence,
select **Evidence for priority 1** to go to that record in the proof table.

Both formats list findings by severity, then title. Markdown gives each finding its own heading, followed by
severity, status, affected objects, impact, remediation and identifiers where recorded. In HTML, select an ID or
rule ID to copy it in full. A proof count links to the matching proof rows, which link back to the finding.
Evidence references give the source file, record key and collection time when available. On narrow screens
each table row stacks its values under their labels. Printing expands long tables.

For Attack Paths, Baseline Alignment, API Calls and Normalized Evidence, HTML points to the run files
(`reports/report-pack.json`, `api-inventory.json` and `normalized/`). Baseline Alignment also gives counts by
status and lists controls left unassessed with their reasons. Markdown points to the files for Normalized Evidence
and Manifest. Use JSON for the full records or the explorer to inspect attack paths and baselines.

`auditex export run` takes the same formats (`csv`, `html`, `json`, `md`, `oscal`, `sarif`) and the same
`--include-section` and `--exclude-section` options. Both commands refuse an unknown section name with exit status 2:
they print "Unknown report section(s): X. Valid sections: ..." and write nothing.

The SARIF export is SARIF 2.1.0 and the OSCAL export is OSCAL 1.1.2 Assessment Results; both are validated against the official JSON Schemas in the test suite. The OSCAL collection time is the run's `created_utc`, not the time of the export. See the [output contract](../reference/output-contract.md#sarif-and-oscal-exports).

A run made before 1.5.0, copied without `operator-inputs/` or sealed on storage without locking has no private pseudonym key, so shareable output masks names with a temporary key and says so; run `auditex report prepare-key <run-dir>` once (it prints `created` or `present`) to make the pseudonyms stable across sessions.

## Run Explorer

```bash
auditex report explorer <run-dir>
auditex report explorer <run-dir> --compare <previous-run-dir> --output explorer.html
```

The explorer is one self-contained HTML file (default `<run-dir>/reports/explorer.html`) for auditors, administrators and customer stakeholders. Under the header, one line on every page says what limits the run (an integrity problem, a partial or limited run, a replay) and what was checked: writes, content reads, proof, contract and collectors. Point at an entry for the full sentence. Explanations are folded behind links such as **About this page**; a print opens all of them. An integrity notice is never folded. It has seven views:

- **Overview** shows open findings by severity. Select a figure to list them. A higher Auditex risk score means
  more risk. A higher Microsoft Secure Score means a better result. The conclusion names gaps that determined
  the grade. **Priority findings** lists up to five open findings, ordered by severity and strength of evidence.
  **Evidence behind the figures** shows the grade scale, proof, coverage, detection and bundle contract.
  **Run details** gives the run metadata.
- **Findings**: search by title, object, rule or control id; filter by area, framework, status and severity; findings page in groups of 20. Column headings sort the list; the first press on **Proof** brings the weakest proof to the top. A row shows severity, title, object, area and proof: a tick when every reference resolves, a word for any other state. Select a row to see its details. They open below the row when the main panel is less than 980 pixels wide, including on tablets, and beside the list when there is more room. Use the arrow keys to move through the list and Esc to close the details. They hold the finding ID, what was found, how to fix it, the impact, affected objects, framework controls, and the evidence record (source file and record key) that proves it, with a copy button.
- **Attack paths**: each route from a foothold to tier-0 control, every hop with its relationship, ATT&CK technique and evidence record, and the single change that breaks the route.
- **Detection**: the detection signals with their status. Not verified signals are never counted as off; the score is withheld when most signals are not verified.
- **Baselines**: per-framework control status (fail, accepted risk, pass, not assessed) with links to the findings, and the Microsoft Secure Score reconciliation.
- **Access**: whether the run wrote to the tenant, read content, held write-capable scopes or captured secrets. Each answer is marked observed (the audit log in `api-inventory.json` bears it out) or declared (`data-handling.json` alone). The view also lists every collector with its status (verified, not verified with the reason, or not selected) and read permissions.
- **Before / after**: with `--compare`, the oldest run against the newest, naming both runs with their dates and bundle checks: grade change; resolved, not reassessed, new, newly assessed and severity- or status-changed findings (the same classification as `auditex compare`); evaluated routes and the detection share over known signals. Runs from different tenants or platforms are refused.

The header switches between embedded runs, toggles light and dark themes, and prints the whole selected run for your own use (all views in one flow, critical and high findings expanded). That print is not masked; to deliver to a customer, create a [customer pack](#customer-pack). The file makes no network requests and uses no web fonts; a Content-Security-Policy pins its one inline script by hash, and the same runs always produce the same bytes. It contains tenant evidence: share it the way you would share the run folder.

## Customer Pack

Create the pack in a fresh directory (a non-empty directory that holds no earlier pack, or an earlier pack with any file or folder its own manifest does not list, is refused before anything changes, exit status 2; so is a run whose `bundle-hashes.json` holds text that is masked for a customer, such as a file name with a person's name or an identifier in it, because its pack could never be verified), verify its integrity, and review its content before sharing. Generated packs may contain tenant identifiers and other sensitive metadata; verification is not a disclosure approval.

```bash
auditex report customer-pack <run-dir> --output-dir customer-pack
auditex report verify-pack customer-pack
```

If `verify-pack` returns `valid: false`, do not send the pack. Recreate it from the run directory or investigate missing or tampered files. `verify-pack` also checks the pack's copy of `bundle-hashes.json` (its digest against `integrity.manifest_sha256`, and the source hash recorded for every copied artifact against its row, whatever integrity status the pack's own manifest claims), reports files the pack does not list (`unexpected_file`) and prints `digests`; `--expect-manifest-sha256`, `--expect-checksums-sha256` and `--expect-pack-manifest-sha256` take values you received through a separate channel. The manifest digest identifies the run; the copies are redacted, so an edited copy shows only against one of the other two, and `notices` says when neither was given. The issue codes added are `source_artifact_bundle_hash_mismatch`, `source_artifact_not_in_bundle_hashes`, `source_integrity_status_inconsistent`, `bundle_hashes_digest_mismatch`, `missing_bundle_hashes`, `invalid_bundle_hashes`, `expected_manifest_sha256_mismatch`, `expected_checksums_sha256_mismatch`, `expected_pack_manifest_sha256_mismatch`, `file_not_in_checksums`, `manifest_source_mismatch` and `unexpected_file`. Packs use paths relative to the pack and carry no absolute path of the machine that wrote them, including in `source-artifacts/run-manifest.json`. A run with a symbolic link, or with a file the hash manifest does not list where the product reads, reads `bundle_integrity_mismatch` and is refused.
`stale_accepted_risk` means the bundle still marks a finding as accepted even though its waiver expiry date has passed. The date is compared with the day you run `verify-pack`, so a pack that was valid when it was written can report it later.

For targeted review, render single artifacts outside the verified pack. Changing pack files invalidates its recorded hashes:

```bash
auditex report handoff <run-dir> --format md --output review-notes/handoff.md
auditex report api-calls <run-dir> --format md --output review-notes/api-calls.md
auditex report permissions <run-dir> --format md --output review-notes/permissions.md
auditex report proof-table <run-dir> --format md --output review-notes/proof-table.md
auditex report ce-plus <run-dir> --format md --output review-notes/ce-plus.md
```

## Compare And Drift

Compare completed runs from the same tenant:

```bash
auditex compare --run-dir outputs/baseline/client --run-dir outputs/current/client
auditex compare --run-dir outputs/baseline/client --run-dir outputs/current/client --format md
```

JSON is the default. `--format md` prints a before/after summary of the first and last run: risk grade change, and new, resolved, not reassessed, and changed findings grouped by severity. A finding that is gone from the later run is resolved only if its collector, and every collector its rule reads, completed there, the inputs its rule needs were known there (Google Workspace rules included), and the run was judged with the same or a stricter window (`rule_parameters`); otherwise it is listed as not reassessed with the reason. When either run fails its hash manifest or recorded contract, no finding is called resolved and the header says `Run verification`.

Use drift gates in CI or scheduled checks:

```bash
auditex gate <run-dir> --fail-on high
auditex gate-drift --baseline <old-run> --current <new-run> --fail-on medium
```

Both gates print JSON on stdout, warnings and the blocking reason on stderr, and exit `0` only on a pass. A failed threshold and a blocked run both exit `2`; a blocked result has `status: "blocked"` and a `code`.

The hash manifest stops accidental and naive edits, not someone who rewrites a run together with its `bundle-hashes.json`, and the contract version that tells a current run from a legacy one is read from the run itself. When the run was written by a pipeline step you trust, record the SHA-256 of its manifest there and hand it to the gate, so that a rewritten run, or one stripped of its manifest and given an older version, is blocked:

```bash
shasum -a 256 <run>/bundle-hashes.json        # at the end of the trusted step; store it outside the run
auditex gate <run-dir> --fail-on high --expect-manifest-sha256 <digest>
auditex gate-drift --baseline <old-run> --current <new-run> --fail-on medium \
  --expect-manifest-sha256 <old-run>=<digest> --expect-manifest-sha256 <new-run>=<digest>
auditex compare --run-dir <old-run> --run-dir <new-run> \
  --expect-manifest-sha256 <old-run>=<digest> --expect-manifest-sha256 <new-run>=<digest>
```

`gate-drift` and `compare` take one `<run-dir>=<digest>` per run; a value that names no run, or is not a SHA-256, is a usage error rather than a skipped check. A run with another digest, or none, is blocked as `expected_manifest_sha256_mismatch` before anything else is read.

### Gates fail closed

A gate never reads missing evidence as "nothing found". Every run it reads must have a readable `run-manifest.json`, a contract that is valid as recorded and when recomputed now (`validation.json` alone is not trusted), artifacts that still match `bundle-hashes.json`, a readable findings list that agrees with the report pack on every finding's id, status, severity and rule, and at least one completed collector. A run with no findings has no `findings/findings.json`; that is a clean result, but an empty, unreadable or missing file when findings exist is not.

| `code` | Meaning |
| --- | --- |
| `run_dir_missing`, `missing_manifest`, `unreadable_manifest` | The directory or `run-manifest.json` is missing, empty or not a JSON object. |
| `unsafe_input` | A run argument cannot be admitted safely. The gate still returns blocked JSON and exit 2; its reason and stderr refusal contain no path or file content. |
| `contract_invalid` | `validation.json` or the manifest does not record a valid contract, or recomputing it fails. `contract.issue_codes` lists the errors. |
| `bundle_integrity_mismatch`, `bundle_integrity_invalid`, `bundle_integrity_absent` | An artifact no longer matches `bundle-hashes.json` (or a symbolic link, an unexpected file or a SQLite sidecar beside the evidence index sits in the run), the manifest cannot be read, or a bundle finalized under contract `2026-10-22` or later has none. `integrity` lists the paths. The manifest is unsigned: it stops accidental and naive edits, not someone who can re-hash (use `--expect-manifest-sha256`). |
| `expected_manifest_sha256_mismatch`, `expected_manifest_sha256_invalid` | `--expect-manifest-sha256` was given and the run's `bundle-hashes.json` has another digest or is missing, or the value is not a SHA-256. `integrity` shows both digests. |
| `unreadable_findings`, `missing_findings`, `findings_inconsistent` | The findings file is empty, unreadable or not a list; a declared file is missing; or the file, manifest and report pack disagree (in the set of findings, or in a finding's status, severity or rule). |
| `incomplete_coverage` | A collector did not complete, or `overall_status` is not `ok`. Pass `--allow-partial` to accept known gaps; they are listed under `coverage` and in `warnings`. Also: a run that would pass while an answer at or above the threshold is withheld for the Conditional Access policy plans (`withheld_answers`); `--allow-partial` does not accept it. |
| `no_completed_collectors` | No collector completed. `--allow-partial` does not override this. |
| `collector_parity_lost` | (`gate-drift`) The current run completed fewer collectors than the baseline. |
| `tenant_guard` | (`gate-drift`) The runs are not from the same tenant. |
| `run_order_invalid` | (`gate-drift`) The current run is not newer than the baseline (the two are swapped, or one run was given twice), or a run records no readable creation time. A resumed run counts from its last resume. |

A status counts only with a waiver behind it, and only while the waiver stands. The engine writes `accepted_risk` only together with the waiver that matched, so validation fails a run whose accepted finding has none (`contract_invalid`, `unwaived_accepted_status`), and a `closed` or `resolved` finding with no matching waiver stays open (`unbacked_status_count`, and a warning). A waiver past its `expires_on` date accepts nothing, whichever status value claims it (`accepted_risk`, `accepted`, `waived`, `closed` or `resolved`): the finding counts as open (`expired_waiver_status_count`, and a warning), and at or above the threshold it fails. `auditex gate` counts findings with the same accepted-status rule as the drift gate: `accepted_risk`, `accepted` and `waived` findings with their waiver do not fail the gate but are reported (`accepted_count`, `accepted_by_severity`, `accepted_risk_summary`) and never dropped from the counts. An accepted or closed finding whose waiver has expired fails the gate at or above the threshold (`stale_accepted_risk_count_at_or_above_threshold`; `reason` is `stale_accepted_risk` or `expired_waiver`). Accepted risks without an owner, reason or expiry appear under `warnings`.

`auditex gate-drift` reports a baseline finding that is absent from the current run as `resolved` only when that finding's collector and every other collector its rule reads (for example `identity` for the Global Administrator MFA rule) completed in the current run. Otherwise it is listed under `not_reassessed` with a `reason` (`collector_not_run`, `collector_blocked_permission`, `collector_unknown`, `rule_collector_blocked_permission:identity`, and so on): lost coverage is not remediation. `collector_parity` lists the collectors completed in each run and which were lost or gained. A finding is also not resolved when the later run used a larger rule window than the baseline (`rule_parameters_laxer:<name>`) or either run did not record it (`rule_parameters_unrecorded:<name>`); `rule_parameters` lists both runs' windows and the differences. The emergency-access list (`--break-glass-accounts`) is recorded the same way (`break_glass_accounts`): a Conditional Access finding that vanished while the later run listed other emergency-access principals than the baseline (a staff group, say) is `not_reassessed` with `rule_parameters_changed:break_glass_accounts`, not `resolved`. A new finding that is already accepted does not fail the drift gate; it is listed under `new_accepted`. A breach finding whose event only left the later run's window is `not_reassessed` with `breach_window_moved`. When the current run was resumed and its first session is not later than the baseline, part of its evidence can be older than the baseline: no finding is called resolved then (`run_evidence_overlaps`). A finding of a rule that the baseline's Auditex version did not have is listed under `newly_assessed` with a warning and does not fail the drift gate; use `auditex gate` to judge the current run on its own.

### Waivers

`auditex run --waiver-file waivers.json` (live runs; `--offline` does not apply waivers) turns matching findings into `accepted_risk`. The file is a JSON list, or an object with a `waivers` list:

```json
{
  "waivers": [
    {
      "rule_id": "dns_posture.bimi_logo_insecure",
      "collector": "dns_posture",
      "owner": "security@example.com",
      "reason": "Brand team migrating the logo host",
      "expires_on": "2026-12-31"
    }
  ]
}
```

- A waiver matches a finding only when every populated field of `finding_id`, `rule_id`, `collector` and `category` equals the finding's. It needs `finding_id` or `rule_id`; `collector` and `category` only narrow it, and a waiver with neither id is rejected.
- A waiver may hold `finding_id`, `rule_id`, `collector`, `category`, `owner`, `reason`, `expires_on`, their older names `comment` and `expires`, and `notes`. Any other field stops the run and is named in the message, so a misspelt field never widens a waiver.
- `owner`, `reason` (or `comment`) and `expires_on` (or `expires`, an ISO date) are expected. A waiver without them still applies but warns on stderr when the file loads and in the finding's `waiver.missing_fields`, the `accepted_risk_summary` and the gate output.
- An expired waiver (`expires_on` before today) does not match; a waiver that expires today still does. The applied waiver is recorded on the finding with `waiver.matched_fields`.
- A waiver file that is missing, unreadable, not valid JSON, the wrong shape, or has an invalid row or date stops the run before any tenant call. A configured file that cannot be trusted never means "no waivers".

## Notifications

```bash
auditex notify send <run-dir> --sink teams
auditex notify send <run-dir> --sink teams --execute
```

Without `--execute` the command only prints the redacted notification it would send. The sinks are `teams`, `slack`
(webhooks), `smtp`, `jira` and `github` (tickets, de-duplicated per run). Each is configured through environment
variables, and `--execute` sends the redacted run summary, coverage gaps and action plan out of the machine; a GitHub
issue in a public repository is public. Review the settings, the calls and the payload in
[Notifications](../reference/security-privacy.md#notifications) before the first `--execute`.

## MCP

Start the MCP server:

```bash
auditex-mcp
```

MCP tools never accept a bearer token, client secret or auth context: the Microsoft 365 tools take the reader app's client ID (else `AZURE_CLIENT_ID`), its certificate thumbprint and confined paths to the certificate key and its password file. Every path argument (run directories, output directories, credential files, assessment files) is confined to `AUDITEX_MCP_ROOT`, which defaults to the server's working directory; paths with `..` or outside it are refused.

By default the server lists only the offline read tools below. The tools that write local files or reach a service (`auditex_run_offline_validation`, `auditex_run_certificate_audit`, `auditex_run_google_workspace_audit`, `auditex_probe_live`, `auditex_google_probe`, `auditex_google_doctor`) are listed only when you start it with `auditex-mcp --enable-active-tools` or set `AUDITEX_MCP_ENABLE_ACTIVE_TOOLS=1`. Tool results mark tenant text (`tenant_text_paths`, and each tenant string fenced as `⟦tenant data: …⟧`) and are held to 48,000 bytes; a cut result says so in `result_truncated` and an offline read tool returns the rest with `result_page`; active tools reject paging arguments, including `page_size`, before they run (see [MCP contract surface](../reference/output-contract.md#mcp-contract-surface)). The read tools keep answering while an audit runs; a second audit or probe is refused until the first has finished, and cancelling its request stops it.

Use MCP tools for bundle-backed answers only. Every answer should cite bundle evidence or say evidence is missing. Key read-only review tools:

- `auditex_summarize_run`
- `auditex_setup_guide`
- `auditex_report_preview`
- `auditex_report_analyze`
- `auditex_api_inventory`
- `auditex_permissions_ledger`
- `auditex_proof_table`
- `auditex_enterprise_handoff`
- `auditex_verify_customer_pack`
- `auditex_compare_runs`
- `auditex_normalize_external_assessment`
- `auditex_compare_external_assessments`
- `auditex_rules_inventory`

External Microsoft assessment JSON can be imported and compared locally with
`auditex assessment import` and `auditex assessment compare`. These commands
and the corresponding MCP tools preserve original source hashes and reject
conflicting tenant identities. See [external assessment comparison](external-assessments.md)
for supported exports, synthetic rehearsal files and control-mapping limits.

## AI assessment

For an optional rule-only SCuBA assessment, `auditex assess <run-dir>` has
value rules for all 102 catalogue policies across Entra ID, Exchange Online, Power BI, Power Platform, Defender,
SharePoint and Teams, and on a Google Workspace run for all 138 ScubaGoggles v1.1.0 policies (see
[SCuBA answers for Google Workspace](#scuba-answers-for-google-workspace)). Rule availability does not guarantee a verdict: available evidence, the adapter and
permissions determine whether a policy can be assessed. A policy without a rule reports not assessed
(`rule_not_implemented`): "Not assessed: Auditex has no rule for this policy yet."
Assessment runs locally from the run bundle; no endpoint or model name is involved.
Assessments can attach deterministic template explanations to supported rule results. JSON, Markdown and HTML reports show them when present; findings are unchanged.
Each policy's status is in the run's `model_assessment.json`; see [AI assessment](ai-assessment.md#run-and-read-the-result) for coverage and output.
The deterministic rule pre-checks are described in [AI assessment](ai-assessment.md#rule-pre-checks).


### Reading Exchange results alongside mailbox aggregates

Microsoft starts to switch Basic authentication for SMTP AUTH off by default towards the end of January 2027, in a gradual
rollout across existing tenants. In tenants created after that it is unavailable by default. Microsoft plans to announce the
final removal date in the second half of 2027. OAuth is separate. A mailbox setting can override the organisation's SMTP AUTH
setting, but it does not exempt the mailbox from this change: only Microsoft's own diagnostic does, for up to 50 mailboxes and
until 31 March 2027. The settings that Auditex reads say whether SMTP AUTH is switched on, not whether Microsoft still accepts
Basic authentication there. See the [timeline](https://techcommunity.microsoft.com/blog/exchange/exchange-online-smtp-auth-basic-authentication-deprecation-timeline/4489835),
the [announcement of 16 December 2026](https://techcommunity.microsoft.com/blog/exchange/reminder-smtp-auth-basic-authentication-will-be-disabled-by-default-soon/4583078)
and [SMTP AUTH settings](https://learn.microsoft.com/en-us/exchange/clients-and-mobile-in-exchange-online/authenticated-client-smtp-submission).

Read the MS.EXO.5.1 SCuBA result in `model_assessment.json` alongside the separate SMTP posture finding and
`casMailboxSmtpAuth` count in `raw/exchange_policy.json`, when collected. The SCuBA rule checks the organisation flag;
the aggregate counts mailboxes explicitly enabling SMTP AUTH, without retaining addresses. A missing or failed read is
a coverage gap, not a zero count. See the [CISA rule](https://github.com/cisagov/ScubaGear/blob/v2.0.0/PowerShell/ScubaGear/Rego/EXOConfig.rego).
Likewise, MS.EXO.13.1 checks `AuditDisabled`, while `mailboxAuditBypass` is a separate aggregate of bypass-enabled
accounts. Read it alongside the result; it is not part of that verdict. Microsoft documents the organisation default
and bypass separately in [mailbox auditing](https://learn.microsoft.com/en-us/purview/audit-mailboxes).

For SPF, Microsoft recommends hard fail (`-all`) as deployment guidance. The SCuBA EXO 2.2v3 rule also accepts soft
fail (`~all`); the recommendation does not change the assessment. See [Microsoft SPF guidance](https://learn.microsoft.com/en-us/defender-office-365/email-authentication-spf-configure)
and the [CISA baseline](https://github.com/cisagov/ScubaGear/blob/v2.0.0/PowerShell/ScubaGear/baselines/exo.md).

## Local answer

After a run, `auditex explain <run-dir>` (or `auditex run ... --explain`) answers in plain sentences what is wrong in
the tenant, the most severe first, and what is right. The value rules decide every verdict and the order. A local model
only chooses which prepared sentences and values to show for each check, and Auditex checks and renders every word, so
the model cannot change a verdict or drop a check that is not met, and text from the tenant cannot add words to the answer. A choice
that does not pass the checks shows that check's fixed text, and the answer says how many checks did.

- The answer is written into the run as `local_answer.json`, shown as a `local_answer` section by `auditex report
  render`, and returned by the read-only MCP tool `auditex_local_answer`; each re-checks the stored answer against the
  run first.
- The optional runtime is installed with `pipx install --force "auditex[local-answer]"` (keep any other extras inside the brackets), or `python -m pip install -e '.[local-answer]'` in a source checkout. The first use of a model downloads
  one pinned, verified file once; after that the answer runs offline. Nothing about the run or the tenant is sent
  anywhere.
- `--model` chooses the model; the guide lists the shipped choices, the download sizes, the measured speed and what
  happens on a computer without a GPU.

See [the local answer guide](local-answer.md) for how to start, what it downloads and what it never does.

## Validation before release

Review the checks in [the runbook](../development/runbook.md#development-and-release-checks). Offline validation and local tests do not establish live provider acceptance. At minimum:

- contract smoke passes,
- full tests pass,
- customer pack verifies,
- no-secret scan is clean,
- docs match current commands,
- Google and Microsoft sample runs still validate,
- the public audit surface remains read-only.
