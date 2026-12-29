# Internal SCuBA parity check

`scripts/scuba-parity.py` compares the verdicts of CISA's own SCuBA tools (ScubaGear for Microsoft 365, ScubaGoggles
for Google Workspace) with Auditex's SCuBA answers, policy by policy, and puts every difference in a named category.
It is internal: absent from the public `auditex` CLI, MCP, shipped content and customer documentation. It never
signs in, calls a tenant or runs either CISA tool; it reads files that already exist.

## What it does

Inputs:

- a CISA result file: ScubaGear `ScubaResults_<uuid>.json` or ScubaGoggles `ScubaResults*.json`. The tool is
  detected from the policy ids (`MS.*` or `GWS.*`, never both) and checked against `MetaData.Tool` when present.
  The file must be strict JSON of at most 64 MiB, with no NaN, and the `Results` layout of both tools (product,
  then groups, then `Controls` rows with `Control ID` and `Result`). Two adapter-supported ScubaGear shapes are
  accepted, each only inside the embedded export `Raw`: a repeated `accepted_domains` key directly in `Raw` (the EXO
  and Security Suite exporters both write it), and the repair of PowerShell's empty-array defect (`"key": ,`, the
  report then says `cisa_input_repaired: true`). Any other duplicate key, or a repair in `Results`, `MetaData` or
  anywhere else, is refused. `MetaData` (with `Tool`) is read from the file itself either way.
- an Auditex run folder (its `model_assessment.json`) or the assessment file itself. Every policy row is checked
  against the row schema of the file's own `schema_version` (every version `validate_assessment` supports, so
  older assessments still load; an unknown or non-string version is refused) and against the writer's provenance
  rules for a rule answer: `validation_status` valid, no model attempts, latency or hashes, exactly the two claims,
  every known claim citing `e0`, a value-rule class only in a 2026-11-05 or later file, and a verdict the pre-check
  class can carry (closed gate: not_applicable; empty required list: not_met; absent section or field:
  not_assessed). A row that fails is refused (exit 2), never mapped to a verdict. A value-rule row that passes the
  schema but fails the writer's own semantic and citation checks (catalogue cell, reason, citation and the claims they
  imply, as `validate_assessment` applies them) is unusable: category `auditex_row_invalid`, no verdict, exit 1 under
  `--strict`. A row from the retired model layer
  reads `not_assessed` with reason `not_a_rule_answer`. Google Workspace rows use the same row contract with the GWS
  id pattern, and their rule answers get the same writer's checks against the Google Workspace catalogue: a rule answer
  of another class, or one under a schema version that names no baseline, is `auditex_row_invalid` too. The manual
  answers saved for GEMINI.3.1, 3.2 and 4.1 before these had a rule are still read.
- or, for Microsoft 365, `--same-input`: the script runs the internal ScubaGear export adapter
  (`docs/development/scubagear-export-adapter.md`) on the `Raw` export inside the same ScubaResults file and compares
  ScubaGear's verdicts with Auditex's answers on that identical input. Every difference is then a rule or adapter
  difference, not a collection difference. The adapter runs in a private temporary directory that is removed
  before the script returns; its assessment is read in memory and nothing from the export reaches `--out`.

Outputs, in a new or empty `--out` directory (created mode 0700, files mode 0600): `scuba-parity.json` and
`scuba-parity.md` and nothing else, one row per policy id in either input with the CISA `Result` literal, the CISA
verdict class, the Auditex verdict and reason code, the category and any divergence ids. Neither file copies tenant
names, ids, domains, `Details` text, the report UUID or paths. Each file is written to a unique temporary name and
then linked to its final name, which fails rather than replace an existing file; on a failure the script removes
only the files this invocation created, so a concurrent run into the same directory never loses its reports.
Stdout gets one JSON line of counts.

Exit codes: 0 compared; 1 compared with `--strict` and at least one `disagreement`, `auditex_row_invalid`,
`auditex_not_assessed` or `auditex_decided`; 2 unusable input, with one fixed message on stderr that never contains a
path or input text.

```sh
.venv/bin/python scripts/scuba-parity.py ScubaResults_x.json --same-input --out <new-dir>
.venv/bin/python scripts/scuba-parity.py ScubaResults_x.json <auditex-run-dir> --out <new-dir> [--strict]
```

### Verdict vocabularies

| CISA `Result` | class | decided |
|---|---|---|
| `Pass` | pass | yes |
| `Fail` | fail | yes |
| `Warning` (SHOULD or MAY not met) | fail | yes |
| `N/A` (3rd Party or Not-Implemented: a manual check) | manual | no |
| `No events found` (ScubaGoggles) | no_events | no |
| `Error`, `Error - Test results missing` | error | no |
| `-` (ScubaGear: deleted control) | deleted | no |
| `Omitted`, `Incorrect result` | the class of `OriginalResult` or `OmittedEvaluationResult`; `omitted` or `annotated_incorrect` when neither is present | as that class |

Any other `Result` string, or an original-result field outside the table, is refused (exit 2). The shared
literals match the export adapter's `VERDICT_MAP` (a test pins it). One deliberate difference: the adapter's
baseline treats an `Omitted` row as not assessed, while parity compares the tool's own verdict behind the overlay. Two ScubaGoggles
rows for one control with different classes become `conflicting_rows` (not decided).

Auditex verdicts come from the `requirement_met` claim exactly as `value_rule_verdict` derives them: `met`,
`not_met`, `not_applicable` (inferred true with `policy_not_applicable`) and `not_assessed`. The reason code is the
rule precheck's `reason_code`, else its class (`absent_section` and so on), else `rule_not_implemented`,
`policy_not_in_catalogue` or `not_a_rule_answer`. A code that no shipped rule config (`configs/*.json`) or divergence entry names is
reported as `unlisted_reason_code`, so free text in an assessment never reaches the report. Each row is
checked against the row schema of the assessment's own `schema_version`, so older assessments still load.

### Categories

| category | meaning |
|---|---|
| `agree` | pass with met or not_applicable, or fail with not_met |
| `documented_divergence` | a non-agreement that matches a documented D row (named in the row) |
| `auditex_row_invalid` | the Auditex value-rule row fails the writer's own semantic or citation checks: unusable, never a verdict; `--strict` exits 1 |
| `auditex_not_assessed` | the CISA tool decided and Auditex did not: unknown is not safe, but find out why |
| `auditex_decided` | the CISA tool could not decide and Auditex did |
| `disagreement` | both decided, opposite answers, nothing documented: needs a look |
| `neither_decided` | neither side decided |
| `cisa_only`, `auditex_only` | the policy id is in one input only (product subset, version suffix or catalogue gap) |

| `release_delta` | a non-agreement whose policy, CISA class and Auditex verdict match a cited pair in the pinned-release map (`RELEASE_DELTAS`); the map is empty until a pair is proven against the exact rule revision. Never an `Error` row |

Order: `agree` first, then `neither_decided` (so a D row never applies when neither side decided), then
`documented_divergence`, then `release_delta`, then the rest.

### Divergence map

`scripts/scuba-parity-divergences.json` maps a policy id to a D id. Each entry names the CISA classes it covers
(`pass`, `fail`, `manual` for ScubaGear N/A, `no_events` for ScubaGoggles) and the Auditex verdicts, optionally the
Auditex reason codes, and cites its source row. `error`, `deleted`, overlay and conflicting rows never match a D
row: a failed prerequisite is not a documented rule difference.

- `gws-design 8.3 Dn` and `gws-design 8.3a Dn`: the Google Workspace rule design's divergences from ScubaGoggles v1.1.0, rows D1 to
  D10 and the 25 Nov 2026 addendum rows D11 to D22, with a one-line summary of each under `rows`. Policy scope
  comes from the design's per-policy table (rule kind and not_assessed reasons). D10 (Error against
  `section_not_collected`) has no entries: both sides are undecided, so it is `neither_decided` by construction.
- `output-contract Dn`: rows D23 (GMAIL.14.1 applies with Gmail on in any unit), D24 (the CC.6.1 privileged
  set), D26 (an organisational unit without a setting event) and D27 (CC.10.1 judges each list on its own) of the
  ScubaGoggles divergence table in `docs/reference/output-contract.md`, added after the design addendum, with their summaries under `rows`. Their entries carry the verdicts and reason codes the shipped rules
  give in those cases: D23 `not_met` (`unit_violates`) or `not_assessed` (`data_unusable_setting_value`) against
  `pass`; D24 `not_met` (`admin_uses_external_sso`) against `pass`; D26 `not_assessed`
  (`data_unavailable_unit_without_event`) against `pass`; D27 `not_met` (`unit_violates`) against `pass`. D24's `not_assessed` answers have no entry: an
  unprovable role holder gives `data_unavailable_user_read_incomplete`, which any incomplete user or role read also
  gives, and an unplaceable named admin gives `data_unavailable_org_unit_lineage`, so a D24 label on either pair would
  call an unrelated data gap documented; neither carries one. `parity-triage-commoncontrols D3002` covers a
  zero-super-admin read for CC.6.1 and CC.6.2, identified by `data_unusable_super_admin_count`. A refused or
  unreadable role read instead gives `data_unavailable_user_read_incomplete` and carries no D3002 label.
  CC.6.2 against a ScubaGoggles `fail` with `data_unavailable_user_read_incomplete` has no entry either: an
  inconsistent or partial user read proves no super admin count, so Auditex withholds while ScubaGoggles counts the
  accounts it holds; that is a data gap, reported as `auditex_not_assessed` (AIRR R1, seed 6102 index 71).
- `parity-i304 Dn`: rows D3800 to D3802, the three Gemini policies (GEMINI.3.1, 3.2 and 4.1) that ScubaGoggles marks for a
  manual check and Auditex decides (rows D28 to D30 of the output contract's table). Each covers `manual` against `met`,
  `not_met` or `not_applicable`; `not_assessed` against `manual` is `neither_decided` and needs no entry. The sweep lists
  an upstream manual check without scoring it.
- `m365-spec Dn`: the value-rules spec v3.9.1 divergences from the pinned ScubaGear Rego. These are derived from
  the spec's replay vectors whose disagreement reads `expected: Dn` (vectors sha256 recorded in the file),
  grouped by policy and D id, with the Rego gold mapped to a CISA class and the rule's verdict and reason codes
  kept. One line for each id under `rows` says what differs. Gold `not_applicable` maps to both `pass` and `manual`
  because the vectors do not say which ScubaGear shows; ScubaGear's only undecided non-error result is N/A.
- `parity-run-limits Dn`: Microsoft 365 answers that stay not assessed because a run reads, or knows that it did not read, what
  narrows a setting: PIM for Groups behind a highly privileged role (D3500), and further conditions or exceptions of the
  external mail rule (D3501). The same reading of a switched-off Safe Attachments or default app management policy, of
  narrowed DLP locations and of user-level Teams external access lands on verdict pairs that the `m365-spec` rows cover.
  Conditional Access policy plans have no entry: ScubaGear reads none, and no generated tenant has one, so its answers rest
  on the policies alone.
- `parity-visible-warning Dn`: a value that meets the letter of the pinned ScubaGear rule and not the text of the
  baseline. D3600: a rule that prepends only a space to the subject of external mail warns nobody, so Auditex answers
  not met. ScubaGear counts the characters and passes.
- `parity-app-centric Dn`: evidence that ScubaGear judges although it may no longer apply. D3700: after a sign-in with a
  certificate the org-wide app settings of Teams are not read, and ScubaGear answers MS.TEAMS.5.1v2 to 5.3v2 from the app
  permission policies. They no longer apply if the tenant has moved to app centric management, so Auditex answers not
  assessed.
- `parity-replaced-settings Dn`: a setting that Microsoft replaced and the pinned ScubaGear rule still reads. D3803:
  MS.SHAREPOINT.2.1v1 and 2.2v1 when a newer per-service default link setting disagrees with, or cannot be read beside,
  the older one. ScubaGear reads the older one only and passes.
- D19 (no top-level event before a child-unit violation) matches `no_events` only, never `Error`.

An entry may name a `condition`: the tenant state the difference comes from, described under `conditions` in the file.
Such an entry applies only where that state was checked and found (`scripts/scuba_parity/conditions.py`); the same
verdict pair with another cause stays open.

| condition | entries | in the sweep |
|---|---|---|
| `inherited_under_off_top_unit` | D21, for the Google policies that depend on a service | checked on the tenant model |
| `null_power_bi_denial_reason`, `tenant_id_not_canonical`, `consent_settings_group_without_name` | D2604, D2610, D2617, D2005 | checked on the export; no real export holds these states |
| `subject_prefix_without_visible_text` | D3600 | checked on the export |
| `clocks_differ`, `break_glass_accounts_configured` | D8, D9 | never holds: both sides judge at one instant, and no break-glass account is configured |

`scuba-parity.py` and the acceptance replay check no condition, so there these entries explain nothing. In a
`scuba-parity.py` report the row stays open and lists the entry under `unchecked_divergences` (`check D8` in the
Markdown): look at the tenant to see whether the state is there. For D8 that is an enforcement date between the times
of the two runs, for D9 a break-glass account in the ScubaGoggles configuration.

The `gws-design` and `m365-spec` entries are generated from the owner's records, not by hand; regenerate them when
a design D row or the spec changes. The `output-contract` entries are kept by hand with the contract table. Keep the
conditions when you regenerate. Limits: an entry without a condition matches the verdict pair and reason code, not the
evidence, so a real fault that lands on a documented pair with the same reason code is labelled documented. A reason
code narrows that only where the policy has several codes for the verdict. For some policies every way to pass is
documented against a ScubaGear fail, so the acceptance replay does not rely on this file for that pair: it lists each
tenant that ScubaGear fails and Auditex passes, and any other one fails the replay.
Spec rows relabelled after v3.9.1 (the replay test's review relabels) may leave an entry that no longer matches
anything, which is harmless.

### Version pinning

The framework mapping and rule oracle have different histories:

| reference | what it is | used by |
|---|---|---|
| ScubaGear Rego at commit `2446ad723b7f55031cc02c8aca244d731d468cba` (module 2.0.0) | the rule oracle the value-rules spec v3.9.1 replays; seven products | value rules, export adapter, parity |
| ScubaGear v2.0.0 baselines | current framework catalogue label; the 18 mapped controls are a subset | framework mappings |
| ScubaGear v1.8.0 baselines | historical framework label before the catalogue update, not the current label | historical mappings only |

Parity targets ScubaGear release [v2.0.0](https://github.com/cisagov/ScubaGear/releases/tag/v2.0.0)
(tag `6e5a1a421b36c5a1fb3fd983b8c4bcd5b7a6c61d`). The rule oracle is eight commits behind that tag.
The release asset's internal baseline version is `2.10.20 [updated 10/20/2026]`, distinct from the tool version.
The v2.0.0 same-input sample covers seven products but not every ID. At the reviewed snapshot it had 101 common IDs,
eight CISA-only manual IDs and one Auditex-only ID, so `full_parity` is false. The v1.8.0 comparison is historical:
it uses Defender IDs in place of Security Suite and is not a v2.0.0 parity result. The synthetic sweep's Microsoft
sample uses the pinned oracle commit above; its Google Workspace sample uses ScubaGoggles v1.1.0. Neither is a live
release comparison.

### Tagged Entra changes

The [tagged AAD Rego](https://github.com/cisagov/ScubaGear/blob/v2.0.0/PowerShell/ScubaGear/Rego/AADConfig.rego)
and [AAD utilities](https://github.com/cisagov/ScubaGear/blob/v2.0.0/PowerShell/ScubaGear/Rego/Utils/AAD.rego)
show four distinct changes relative to the oracle:

- `MS.AAD.3.2v2` reads user, group, application and guest exemptions under the v2 key; the oracle reads v1.
  Auditex explicitly withholds for an ambiguous v2 exemption key.
- `MS.AAD.5.5v1` detects a missing `passwordAddition` restriction in either application or service-principal scope.
  Auditex has its own missing-entry cells.
- `MS.AAD.9.1v1` uses agent exclusions separately from app exclusions and broadens and normalises resource matching.
- `MS.AAD.9.1v1` can return N/A when a readable inventory has P2 but no Agent 365/E7 licence and no qualifying policy.
  Auditex uses the pinned P2 logic.

`MS.AAD.5.6v1` still calls the unchanged `PasswordAdditionFullyBlocked` helper; its direct changes and those of
5.7 are report wording, not the new 5.5 predicate. The synthetic fixture
`tests/fixtures/scuba-parity-regressions/aad-release-v2.jsonl` was replayed with OPA 1.20.2 against both the
pinned oracle and tagged Rego, using the same inputs. The observed CISA classes are:

| Synthetic boundary | pinned | v2.0.0 tag | Auditex |
|---|---|---|---|
| v2 exemption key | fail | pass | not_assessed |
| missing application restriction | pass | fail | not_assessed |
| missing service-principal restriction | pass | fail | not_assessed |
| P2, readable SKU inventory without agent licence | fail | manual | not_met |
| agent exclusion | pass | fail | not_assessed |
| normalised agent resource | fail | pass | not_assessed |

These observations establish the fixture-specific upstream pairs, not a general classification of all inputs for a
policy. Actual non-agreements retain their normal categories; `RELEASE_DELTAS` remains empty.

### Tagged manual coverage

At the reviewed snapshot, the eight baseline IDs below existed in tagged baseline and Rego but not the Auditex
rule catalogue. The tagged Rego classifies them as manual; a `Shall/Not-Implemented` entry with
`RequirementMet: false` is also manual, not an automated failure. Sources: tagged
[AAD baseline](https://github.com/cisagov/ScubaGear/blob/v2.0.0/PowerShell/ScubaGear/baselines/aad.md),
[Power Platform baseline](https://github.com/cisagov/ScubaGear/blob/v2.0.0/PowerShell/ScubaGear/baselines/powerplatform.md),
[Security Suite baseline](https://github.com/cisagov/ScubaGear/blob/v2.0.0/PowerShell/ScubaGear/baselines/securitysuite.md),
and their corresponding [Rego files](https://github.com/cisagov/ScubaGear/tree/v2.0.0/PowerShell/ScubaGear/Rego).

| ID | level | manual evidence |
|---|---|---|
| `MS.AAD.2.2v1` | SHOULD | administrator notification of high-risk users; detections alone do not establish the setting |
| `MS.AAD.4.1v1` | SHALL | security logs forwarded to the agency SOC; reading events does not prove forwarding |
| `MS.AAD.8.3v1` | SHOULD | invitations restricted to authorised external domains |
| `MS.POWERPLATFORM.3.2v1` | SHOULD | connector allowlist; an empty approved list can be correct and rules can be directional |
| `MS.POWERPLATFORM.4.1v1` | SHALL | CSP enforcement for both Power Apps types in each Dataverse environment |
| `MS.SECURITYSUITE.3.5v1` | SHOULD | DLP restrictions for apps and Bluetooth, qualified by device onboarding |
| `MS.SECURITYSUITE.4.2v1` | SHOULD | alert delivery to a monitored address or SIEM |
| `MS.SECURITYSUITE.5.2v1` | SHALL | at least three months searchable and twelve months retrievable audit retention |

**Shipped coverage:** this checkout has no rule row for these eight IDs. If the separate manual-retention slice ships,
5.2 becomes an explicit `not_assessed` manual result and the other seven remain gaps; do not reuse the snapshot count
as a claim about a later build. The Power Platform collector is disabled by default, and its existing isolation and
environment reads do not establish the two manual Power Platform controls.

`MS.POWERPLATFORM.2.3v1` is in Auditex and [tagged Rego](https://github.com/cisagov/ScubaGear/blob/v2.0.0/PowerShell/ScubaGear/Rego/PowerPlatformConfig.rego)
but absent from both tagged active baseline Markdown and the release asset. It remains an Auditex-only baseline ID,
not a reason to delete the rule. Its pinned no-baseline-text assessment state is preserved.

ScubaGoggles is pinned to v1.1.0, the release the Google Workspace rules were built against. The report records the CISA tool version, `version_matches`, the
rule reference, the release-delta policies and `full_parity`, which is true only when the version matches and no row
is open as the sweep counts it: no `disagreement`, `auditex_row_invalid`, `auditex_not_assessed`, `auditex_decided` or
`release_delta`, and no id on one side only. A result from another release is still compared but is never reported as matching: a
v1.8.0 report shows `MS.DEFENDER.*` as `cisa_only` and `MS.SECURITYSUITE.*` as `auditex_only`, and the Markdown
says it is not a parity result.

## Synthetic sweep and its portable evidence

`scripts/scuba-parity-sweep.py` runs the same comparison at scale on generated tenants: a spec
(`scripts/synth_tenants/specs/`) names the provider, seed, count, as-of date and mix, and every tenant regenerates
from the spec and its index, so no tenant is ever stored. Each tenant is judged by Auditex's value rules and by the
pinned CISA Rego (ScubaGear through batched OPA, ScubaGoggles through its driver in a network-blocked subprocess);
lane B runs Auditex's other read path on every Nth tenant and must give the same answer.

- Agreement is `agree / scored`, where `scored` is every judgement minus `manual`, `neither_decided` and the
  documented `not_expressible` ones. Tenants whose upstream run errored, and manual policies, are not scored and are
  reported beside the figure. A run is publishable only when it is whole (every shard, and the number of tenants the
  spec asks for), every tenant could be rendered, upstream errors stay within 1% of the tenants, and there are 0 open
  items, 0 lane B differences and 0 harness failures.
- The upstream clock is pinned: every OPA call evaluates at the spec's as-of date at 12:00 UTC, the instant Auditex
  evaluates at, and the run header records it (`upstream_clock`). Without the pin ScubaGoggles' Common Controls 2SV
  rules read the wall clock and the same tenants give different answers on different days.
- The run header, the report and each reproducer name the value pools: `pool_id`, and for Microsoft 365 also
  `teams_pool_id`, which covers the Teams rule vectors that the Teams sections also draw from. A shard with other pools
  is refused, and so is a report that regenerates tenants (`--minimise`, `--rego-coverage`) from other pools or from a
  Microsoft 365 run that recorded no `teams_pool_id`.
- The OPA binary has to report the pinned version before a run starts, because the run header names that version.
- A report names the pins that the run header recorded, not today's, and refuses a header without them or two providers
  with different ones. `--minimise` and `--rego-coverage` judge the tenants again, so they stop when the pins, the value
  pools or the builders are no longer the recorded ones.
- A shard writes `aggregate.json` last. A shard that lacks `rows.jsonl` or `timings.json` is reported and never
  publishable.
- A cluster can hold documented and open rows, when the divergence depends on the tenant. It then lists
  `open_examples`, and its reproducer starts from one. A reproducer has to give an open row with the cluster's whole
  signature, the upstream text template included, under the rules that classified the row.
- `goggles_driver.py venv` records the digest of the requirements in the driver venv after a complete install. Other
  requirements rebuild it beside the old one, which stays until the new one is complete. A venv without that record is
  refused by the driver and by a sweep: delete it and build it again.
- Cell coverage counts each (policy, verdict and reason) cell of the rule catalogue: measured (50 or more hits),
  thin (1 to 49), unreachable by specification (listed in `scripts/scuba-parity-unreachable.json` with the rule file
  and lines that cannot produce it from a real read; a test checks every citation exists), generator limitation
  (reached only by a generator not on main) and insufficient coverage (none of these). An unhit cell is never
  reported as covered.
- A run is reproducible when two runs of the same commit, spec and pins give byte-identical shard aggregates, row
  files, run headers and report files (timings excluded); the digest is SHA-256 over the sorted list of relative file
  names and their SHA-256.

A portable export of a sweep holds only aggregate files (summaries, combined coverage, the per-cell class table with
its reasons), the per-file hashes of a small replay, tool pins with published checksums, the as-of date, seeds,
selectors, exclusions, recorded compute hours with missing receipts listed separately, and a standard-library verify
script. That script checks every hash, scans for local paths and identifiers, recomputes every ratio and class total
from the aggregate files and, given network access, replays the small sample from the public commit and compares its
digest. Per-tenant rows, reproducers, logs and platform paths stay out of an export.

## Running it against a real tenant

The project has not run either comparison against a real tenant. Both runs read live tenant data: keep the CISA
output files and the Auditex runs on encrypted storage, never in a repository, a shared `outputs/` folder or a log,
and run them only against a tenant you are authorised to test.

### (a) ScubaGear against a Microsoft 365 test tenant, on Windows

ScubaGear runs only on Windows PowerShell 5.1, so it runs on a Windows machine (a disposable VM is best, since it
holds a certificate and the results for the length of the run), read-only.

Non-interactive sign-in (ScubaGear's non-interactive prerequisites page, noninteractive.md): a certificate-based service principal,
`Invoke-SCuBA -AppID <app-id> -CertificateThumbprint <thumbprint> -Organization <lab-tenant>.onmicrosoft.com`.
All three go together; client secrets are not supported; the certificate must be in `Cert:\CurrentUser\My` of the
account that runs ScubaGear (a Power Platform requirement).

What the tenant needs for that service principal (`serviceprincipal-workflows.md`):

| product | grant | blast radius |
|---|---|---|
| Entra ID | Graph application: Directory.Read.All, Policy.Read.All, PrivilegedAccess.Read.AzureADGroup, PrivilegedEligibilitySchedule.Read.AzureADGroup, RoleManagement.Read.Directory, RoleManagementPolicy.Read.AzureADGroup, User.Read.All | read only |
| Exchange Online, Security Suite | Exchange.ManageAsApp plus the Global Reader role | Global Reader is read only |
| SharePoint | Sites.FullControl.All (SharePoint API) | write-capable on every site; ScubaGear only reads, but the grant itself can write: test tenant only, removed after the run, or run without `sharepoint` |
| Teams | Global Reader role | read only |
| Power BI | admin portal setting "Service principals can access read-only admin APIs", scoped to a security group holding the principal; no API permission | read only |
| Power Platform | one-off `Add-PowerAppsAccount` then `New-PowerAppManagementApp -ApplicationId <app-id>` | registers the app as a Power Platform management app |

Needs an administrator at a keyboard (interactive admin sign-ins that no script can do):

1. Create the service principal. `New-ScubaGearServicePrincipal` creates the app, permissions, roles and
   certificate and returns the app id and thumbprint; it needs Application Administrator (or Global, Security or
   Cloud App Administrator) and prompts for delegated consent. Doing it on the Windows machine puts the certificate
   straight into the right store.
2. Power Platform registration: an interactive Power Platform Administrator or Global Administrator sign-in.
3. Power BI admin portal setting and the security group.

Then the run, on the Windows machine:
`Install-Module ScubaGear -RequiredVersion 2.0.0 -Scope CurrentUser`, `Initialize-SCuBA` (installs dependencies and
OPA), `Invoke-SCuBA -ProductNames * <sign-in parameters> -OutPath <work-dir> -Quiet` (in v2.0.0 the wildcard
expands to all seven catalogue products, Security Suite and Power BI included). Copy `ScubaResults_*.json` to
encrypted storage on the computer with Auditex, delete it and the certificate from the Windows machine, then:

1. `scuba-parity.py <ScubaResults> --same-input --out <dir>`: rule and adapter parity on identical input.
2. An Auditex run of the same tenant within the hour, then `scuba-parity.py <ScubaResults> <run> --out <dir>`:
   end-to-end parity including collection.
3. Triage every `disagreement`, `auditex_not_assessed` and `auditex_decided`; a new deliberate difference gets a D row
   first, then a regenerated map.

### (b) ScubaGoggles against a Google Workspace test tenant

ScubaGoggles v1.1.0 is untrusted code: install it (`pip install scubagoggles==1.1.0`) in its own virtual
environment outside the Auditex checkout, fetch OPA with `scubagoggles getopa`, and run
`scubagoggles gws --credentials <key.json> --subjectemail <super-admin> --outputpath <dir> --quiet`. Keep the key
in a private temporary file and remove it after the run. There is no same-input mode for Google
Workspace: ScubaGoggles' `Raw` is its own provider shape, not Auditex evidence.

Scopes, both under domain-wide delegation of the same service account client id:

| scope | ScubaGoggles | Auditex core |
|---|---|---|
| admin.reports.audit.readonly | yes | yes |
| admin.directory.domain.readonly | yes | yes |
| admin.directory.orgunit.readonly | yes | yes |
| admin.directory.user.readonly | yes | yes |
| admin.directory.rolemanagement.readonly | yes | yes |
| admin.directory.group.readonly | yes | yes |
| cloud-identity.policies.readonly | yes | yes |
| admin.directory.customer.readonly | yes | no |
| cloud-identity.inboundsso.readonly | yes | no |
| admin.directory.user.security, apps.alerts, gmail.settings.basic, admin.directory.device.mobile.readonly, admin.directory.device.chromeos.readonly | no | yes |
| apps.groups.settings, apps.licensing | delegated-admin service account (no domain-wide delegation): the Groups Reader role and a custom License Read role assigned to the service account | apps.groups.settings in the everything preset only |

Needs a super admin at a keyboard (Admin console and Cloud console):

1. Add `admin.directory.customer.readonly` and `cloud-identity.inboundsso.readonly` to the existing domain-wide
   delegation entry. Both are read only.
2. Assign the Groups Reader role and a custom License Read role to the service account, and enable the Groups
   Settings and Enterprise License Manager APIs. Without them ScubaGoggles cannot read group settings or
   licences, and the rows that depend on them do not decide (or run without the `groups` baseline).
3. Name the super admin to use as `--subjectemail`.

Then the Auditex run of the same tenant within the hour (`auditex google run`, `auditex assess`) and
`scuba-parity.py <ScubaResults> <run> --out <dir>`. Expect `neither_decided` for `No events found` rows and
`documented_divergence` for the D rows; triage the rest as in (a).
