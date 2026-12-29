# Auditex Output Contract

Contract version: `2026-12-25`. It adds the fields listed under "Added or changed after 2026.12.1, by area" to `2026-12-05`, and changes or removes some values there. Earlier bundles remain readable. `REFS_MUST_RESOLVE_SINCE` stays `2026-10-22`, so the legacy-bundle cut-off does not move.

## Local sensitive-user operator input (additive)

Microsoft 365 runs, including offline replay and guided audit flows, accept
`--sensitive-users FILE` or `AUDITEX_SENSITIVE_USERS_FILE` (the flag wins).
An empty environment variable is treated as unset; demos never load this input.
The regular local UTF-8 file is opened once read-only before collection, capped
at 256 KiB and 10,000 entries, and rejected as a usage error if empty or invalid.
Entries are e-mail strings in a JSON array or one per plain-text line;
`name;email` is accepted. Addresses are trimmed, lower-cased, de-duplicated and
sorted. Blank plain-text lines are ignored. Parser errors show a fixed message;
direct validation can give a physical line number. Neither quotes the input.

`run-manifest.json` adds `operator_inputs.sensitive_users`:

```json
{"supplied": true, "count": 2, "hmac_sha256": "<64 lower-case hexadecimal characters>"}
```

`supplied` is a boolean. When true, `count` is an integer of at least 1 giving
the number of unique normalised addresses; `hmac_sha256` is HMAC-SHA256
of their UTF-8 newline-joined list, sorted, **without** a trailing newline,
using a per-run key from `secrets.token_bytes(32)`. When absent,
the entry is `{"supplied": false}`; older bundles may omit it altogether.
No addresses, display names or source path are recorded in that entry.

The sole list copy is `operator-inputs/sensitive-users.txt`, mode 0600 inside
a 0700 directory: bare normalised addresses, one per line, with a final newline.
The key is stored as exactly 32 **raw bytes**, without encoding or a trailing
newline, only in `operator-inputs/sensitive-users.key`, also mode 0600.
Both appear in `artifacts` and `redacted_artifacts` in the run manifest and are
listed as `redacted_operator_input` in `bundle-hashes.json`, without a file
checksum or byte length. The writer places a `.gitignore` containing `*` in
`operator-inputs/`, including in custom output directories; it receives the same
integrity exclusion. **REDACTED** means this local personal
data and the key must not be disclosed: their contents are excluded from the evidence index,
AI context, logs, reports, built-in exports and customer packs. Customer packs
may carry their relative paths and exclusion reasons, but never the files or
their checksums or byte lengths. Shareable, customer-pack and explainer derivatives
retain at most the boolean `supplied`; the operator count and HMAC stay local.
The key never leaves
the private area, including through run-copy helpers. The source path
is redacted from recorded command arguments. No list is uploaded.

The copy is loaded only into the in-memory rule view of `MS.SECURITYSUITE.2.1v1`,
under `SecuritySuite["MS.SECURITYSUITE.2.1v1"].SensitiveUsers`. A supplied,
verified list allows that rule to decide when the remaining evidence is usable.
The Exchange collector selects `TargetedUsersToProtect` transiently and replaces
it with the bound `TargetedUsersCoverage` summary described below before any
payload or diagnostic leaves the adapter. A valid summary can establish target
membership; flags, actions, policy scope, licensing and precedence still have to
satisfy the existing rule. Literal target strings are never saved in the run.
`MS.SECURITYSUITE.2.3v1` receives the separate verified PartnerDomains input
in its own private rule view; neither input enables the other policy.
Offline assessment of a copied bundle uses the same checks and rule view.
ScubaGear export assessment retains its existing provider-config path.

The projection requires `supplied: true`, a positive integer count and a
64-character lower-case HMAC, regular non-symlink list/key files within the
non-symlink `operator-inputs` directory, collect's 256 KiB / 10,000-entry bounds,
canonical list bytes validated by collect's parser, and a matching count and
HMAC over the captured list, key and manifest. Verification does not reopen
those files. The existing closed synthesis outcome `operator_input_required` means
that a verified required input is unavailable, including absent, false, malformed,
unreadable or tampered inputs; `oversize` identifies a list byte or entry bound.
The rule still reports `section_not_collected` in those cases.
`config_list_empty` applies only when a direct ScubaGear rule configuration has
no usable SensitiveUsers entries, including absent, null, empty, blank-only or
non-string-only lists. It does not describe a missing verified private input
in a run bundle. Additional files
in `operator-inputs` are never loaded by projection and retain their normal bundle
integrity accounting; they do not invalidate an otherwise verified list.

Addresses bypass the model shape gate and projection budgets only in the private
rule view. They never enter projection views, assessment cases, assessment records, sidecars,
AI context, logs, reports, exports or packs; rule reasons remain constant text.
The synthesis outcome `projected` for SS 2.1 describes its private rule view;
its projected view remains `not_collected`. The copy must never become a persisted
rule-view section. On resume the current invocation
replaces it, or removes it and records `supplied: false` if no input is supplied.
Resume retains the same key when replacing a supplied list and recomputes its
HMAC; clearing the list removes the key too. A missing or invalid key for an
existing HMAC is an error, never a silent key rotation. Supplying a list after
clearing it generates a fresh key.
Support can call `azure_tenant_audit.sensitive_users.verify_sensitive_users(run_dir)`
to recompute the HMAC from the private files and compare with
`hmac.compare_digest`. It returns false for missing, malformed or inconsistent
inputs. This proves consistency, not authenticity against an operator who can
rewrite the manifest and both private files.

The definition is `properties.operator_inputs.properties.sensitive_users` in `schemas/run_manifest.schema.json`.

### TargetedUsersCoverage v1

Each usable anti-phish policy row in `raw/exchange_policy.json` carries a
`TargetedUsersCoverage` object instead of `TargetedUsersToProtect`. Known
membership has exactly these fields:

```json
{"version": 1, "state": "known", "input_hmac_sha256": "<64 lower-case hexadecimal characters>", "input_count": 2, "protected_nonempty": true, "missing_count": 0}
```

The input count and HMAC refer to the run's verified private SensitiveUsers
list, not the policy's protected-user list. `protected_nonempty` records whether
the literal comparison found any non-empty protected value; `missing_count`
counts configured addresses absent from that set. Membership is true only for
a non-empty protected set with no missing configured address. The private rule
view validates the closed shape, exact types, count invariants and matching
count/HMAC against the same captured private snapshot used for configuration.
Invalid or unbound summaries supply unknown membership, without a literal-list
fallback. An explicit false protection flag or action remains decisive.

Other states are exactly `{"version": 1, "state": "unusable"}`,
`{"version": 1, "state": "not_collected"}` or
`{"version": 1, "state": "over_limit"}`, without counts or HMAC.
The runtime validator and `schemas/targeted_users_coverage.schema.json` define
the shape; Python also checks cross-field and input-binding invariants.

Collection counts all raw list entries before filtering or de-duplication and
permits at most 10,000. The compact JSON list, including brackets, separators
and escapes, must occupy at most 262,144 strict UTF-8 bytes. The adapter reads
stdout in bounded chunks and terminates and reaps a child that exceeds 64 MiB
before decoding. Limits produce `over_limit`; below-limit invalid fields
produce `unusable`. These are Auditex bounds. Unexpected live wire shapes
remain unverified and are treated as unusable evidence.

For this sensitive operation, events and error results omit stdout, stderr
and sample text on every path, including successful warnings and helper
exceptions. Only controlled outcomes and numeric command metadata remain.
Other selected policy settings stay available to SS 2.2-2.4. Unknown row fields
are discarded, and no target list reaches raw samples, logs or returned rows.

The validated summary is retained locally in normalised anti-phish records and
the evidence index. Its private binding is used only in SS 2.1's rule view.
Every shareable, customer-pack and explainer boundary drops the entire
`TargetedUsersCoverage` and `TargetedUsersCoverageBinding` subtree, including
embedded JSON. Sensitive-user manifest derivatives retain at most boolean
`supplied`; malformed private metadata is withheld. Other counts are retained.
Local evidence is unchanged. Customer-pack derivative hashes and seals cover
the transformed bytes; a customer pack is not a privately reassessable bundle.

Offline replay sanitises the sample before saving it or running collectors.
Fresh literals are summarised against the new run's binding; an imported
summary without fresh literals cannot be rebound to that run. Replay preserves
the fixed `command_output_cut` and `incomplete_evidence` diagnostics on failed
anti-phish reads. Resume reuses a known summary only when the saved operation
is a complete, supported read and the summary's shape, count and HMAC match
the current verified input and retained key. A recorded empty success remains
reusable. An unsafe read or a changed or cleared list invalidates Exchange reuse;
the collector reruns when available, otherwise no usable membership proof is
carried forward. It never replaces an old summary's HMAC to make it match.
Reassessment of an unchanged original bundle uses that bundle's own verified
private files. The independent ScubaGear export path keeps literal comparison
and ignores reserved run-summary fields.

## Local partner-domain operator input (additive)

Microsoft 365 runs (`auditex run`, `azure-tenant-audit`), offline replay and
`auditex guided-run` accept `--partner-domains FILE` or
`AUDITEX_PARTNER_DOMAINS_FILE`; the flag wins and an empty environment value
means unset. Demos never read the operator's file. These domains are not personal
data, but they are customer-confidential. The file is opened once with `O_RDONLY`,
`O_NOFOLLOW` where available and `fstat` to require a regular file; special files
and links are rejected. The limits are 256 KiB and 10,000 entries before
uniquing. UTF-8 with an optional initial BOM is accepted; NUL, invalid UTF-8,
empty lists and invalid entries stop the run. Parser errors show a fixed message;
direct validation can name a physical line. Neither exposes source content or its
path.

Use one bare domain per line or a JSON array of domain strings. Blank text lines
are ignored; `#` comment lines and `name;domain` entries are rejected. Normalisation
trims whitespace, lower-cases, strips one trailing dot, then sorts unique entries.
A domain must have at least one dot, at most 253 characters after normalisation,
and labels of 1-63 ASCII letters, digits or hyphens, without leading or trailing
hyphens; the final label cannot consist entirely of digits or match `0x` followed
by hexadecimal digits. Non-ASCII domains are
rejected with a sanitised error; supply an ASCII DNS name (punycode is accepted).
E-mail addresses, leading `@`, URLs and wildcards
are rejected. An explicit subdomain is a literal domain, without expansion.
This follows v3.9.1 SS 2.3's `PartnerDomains` shape and exact trimmed, lower-case
set comparison; it defines no IDNA conversion or wildcard semantics.

`run-manifest.json` records `operator_inputs.partner_domains` as
`{"supplied": false}` when absent, otherwise:

```json
{"supplied": true, "count": 2, "hmac_sha256": "<64 lower-case hexadecimal characters>"}
```

Only the unique count and HMAC are recorded, never the domains or source path.
The HMAC covers the normalised UTF-8 newline-joined list **without** a final
newline. Each run uses a random 32-byte key from `secrets.token_bytes(32)`,
**separate from the sensitive-users key**. The private copy is
`<run-dir>/operator-inputs/partner-domains.txt`: bare sorted normalised domains,
one per line with a final newline. Its raw key is exactly 32 bytes at
`<run-dir>/operator-inputs/partner-domains.key`. Both files are 0600 in a 0700
directory and appear in the manifest's `artifacts` and `redacted_artifacts`.
The shared `operator-inputs/.gitignore` contains `*` and stays while either
operator input is supplied.

Both exact paths and `.gitignore` are excluded from bundle hashes with
`redacted_operator_input`, without file checksum or byte length. Other files
planted under `operator-inputs/` are hashed at finalisation or reported as unlisted
afterwards. The domains and key never enter evidence, its index, AI context,
logs, reports, built-in exports or customer packs; the flag's path is redacted
in command lines, including command-runner, response and Google redactors.
Packs may carry relative exclusion paths and manifest metadata, never the private
files. No list is uploaded. Rule views containing these domains must stay in
memory. Assessment consumes only the verified private snapshot for SS 2.3.

Resume replaces the list using the same private key and recomputes the HMAC.
No supplied input clears only this channel's list, key and metadata; the other
channel remains intact. A missing, short, linked or otherwise invalid key for
an existing HMAC is an error, never silent rotation. Supplying again after
clearing generates a new key. Support can call
`azure_tenant_audit.partner_domains.verify_partner_domains(run_dir)` to compare
manifest count and HMAC against the private files using `hmac.compare_digest`.
It returns false for absent, malformed or inconsistent inputs. This establishes
consistency, not authenticity against someone able to rewrite all three files.

`schemas/run_manifest.schema.json` defines
`properties.operator_inputs.properties.partner_domains`, identical to `sensitive_users` (boolean
`supplied`; when true require positive integer `count` and a lower-case 64-hex
`hmac_sha256`; when false forbid both; reject other properties). Assessment loads
the verified snapshot only into `SecuritySuite["MS.SECURITYSUITE.2.3v1"].PartnerDomains`
in that policy's private rule view. SensitiveUsers is loaded independently; ordinary
absence of either input leaves only its own policy unconfigured. Unsafe or
inconsistent private material still refuses run admission. Neither list enters
projection views, the shape gate, assessment cases or assessment/report output.

## Private pseudonym key (additive)

Every run sealed by 1.5.0 on storage with locking holds a private pseudonym key,
`operator-inputs/pseudonym.key`: 32 random bytes, the file 0600 in a 0700
`operator-inputs/` folder, beside `operator-inputs/.gitignore` holding `*`.
Collection creates it when it seals the run, after every digested artefact and
just before `bundle-hashes.json`, which names it under `excluded` with reason
`redacted_operator_input` and no checksum or byte length. The key is in no other
artefact: not in `run-manifest.json`, `summary.json`, `validation.json`,
`ai_context.json`, the evidence index, a report, preview, customer pack, export,
notification, MCP output, log or error message. A customer pack never copies
`operator-inputs/`. A re-finalised or resumed run keeps its key, and nothing in
Auditex removes, shortens or replaces a published key.

Pseudonyms (D5 person-name masking, privileged-user display names and immutable
ids in projections) are `HMAC-SHA256(key, text)` cut to 16 lower-case hex digits,
keeping their prefixes (`User `, `Id `, `Guid `, `user-`); the strategy label is
`keyed-hmac-sha256-v1`. Without the key, knowing the run folder, its manifest or
any other run metadata reproduces no pseudonym. The key protects people who hold
outputs; anyone who can run Auditex against the run folder can still mask a name
of their choosing with the run's key, and that caller can already read the
evidence beside it. A person keeps one pseudonym in every output derived from the
run, across re-renders and after the run folder moves; a copy with
`operator-inputs/` shares the key. Outputs built from several runs (MCP
`auditex_diff_runs` and `auditex_compare_runs`, and every other comparison, diff
or drift output that masks names) use the first-listed run's key for every run's
names, so they line up with that run's own reports; listing the runs in the
other order uses the other key. Output with no run uses a fresh random key for
that output only.

A keyless run is one made by 1.4.0 or earlier, one copied without
operator-inputs/, or one sealed on storage without locking. Auditex never writes
into it while reading: reports, previews, customer packs, notifications, `assess`
and every MCP tool mask it with a temporary key held in memory, one per run (its
folder and the `run_id` its manifest records) per process, so the files of one
customer pack and the calls of one MCP server session agree, and another command
or a restarted server gives different pseudonyms. A run whose manifest records
no usable `run_id` (missing, null, not a string or empty) gets a key for one
command or tool call only, so no other run ever shares it. Such output says so in one
fixed line (`pseudonym_notice` at the top level of JSON reports, results and
customer-pack files, `pack-manifest.json` and the redacted copies under
`source-artifacts/` included, and of MCP run-tool results, a closing line in
Markdown and HTML reports, customer-pack Markdown (`README.md` included) and
notification text, a closing CSV row whose `id` is `pseudonym_notice`, the SARIF
run property `auditex.pseudonym_notice` and the OSCAL metadata `remarks`; the
pack's `checksums.sha256` and its byte-for-byte copy of `bundle-hashes.json`,
which hold no pseudonym, carry none): its pseudonyms are not stable across
sessions until
`auditex report prepare-key RUN_DIR` is run once. That command creates the key,
prints `created` (or `present` when the run already has one) and exits 0; it is
the only command besides collection that writes a key and is not offered over
MCP. A key that appears later is used from the next command or tool call on;
one command or tool call keeps the key it resolved first for each run.

The key is created only under an exclusive lock on the run folder, through a
temporary file (`.pseudonym.key.<24 hex>.tmp`, registered as private before its
bytes are written and named in `bundle-hashes.json` like the key if a crash
leaves one) that is flushed and then renamed into place. Storage without locking
(every lock error except would-block, try-again and interrupted; Linux network
storage answers this way, because NFS emulates the lock with one that needs a
file open for writing) never gets a key: collection seals the run keyless and
logs `pseudonym_key.unavailable` with reason `nolock` in `audit-log.jsonl`, and
`prepare-key` refuses there until the run is copied to local storage. Between
machines on network storage, locks depend on the server's lock service. The run
folder is flushed after `operator-inputs/` is created and `operator-inputs/`
after the key is published, where the storage supports it. Where a folder cannot
be flushed (storage that cannot flush a folder, a flush that fails after the
key was published, the moment between publication and the flush, and macOS,
where a flush does not empty the disk's own cache), a power loss soon after
creation can lose the key's folder entry; outputs made before the loss then do
not match the key created next.

A key that is not exactly 32 bytes (`damaged`), or a key or folder with any group
or other permission bit (`permissions`), refuses every derivation of that run,
local reports with policy explanations included, until the operator restores,
restricts (0600 and 0700) or removes it; Auditex never repairs or widens it, and
removing it starts a new pseudonym series. A link, FIFO, folder, hard link or
file of another owner at the key's name is refused like any private input. The
guard refuses the key, by name, case alias, link, standard input or output
destination, wherever an ordinary input is admitted. CLI refusals exit 2 with a
fixed message that names `operator-inputs/pseudonym.key` and never a path or
key bytes.

Pseudonyms in outputs rendered by 1.4.0 or earlier came from the run path and do
not match those of 1.5.0; re-render and re-share where that matters. 1.4.0 reads
a 1.5.0 run (the key is outside the folders it reads) but rejects its
`model_assessment.json`, so a 1.4.0 render of a 1.5.0 run omits policy
explanations.

## CE+ practice run (optional, additive)

`auditex report ce-plus <run-dir> [--format json|md|html] [--output PATH] [--as-of YYYY-MM-DD]` reads one finished
run bundle (Microsoft 365 or Google Workspace) and contacts no tenant. It writes nothing into the run unless
`--output` points there; `reports/ce-plus.json`, `.md` and `.html` are accepted post-finalization names. The
payload (`schema_version` `ce-plus-practice-v1`, schema `schemas/ce_plus_practice.schema.json`) is a pure function of
`baseline_alignment.frameworks.cyber_essentials` in `reports/report-pack.json`, the run manifest, the coverage rows,
the shipped action catalogue `configs/ce-plus-practice.json` and the as-of date (default today, UTC; it feeds only the
evidence age). It adds no verdict, uses no model and is not a Cyber Essentials assessment. Output is always redacted
under the shareable profile. Exit 0 for any report, including one where every requirement is unknown; exit 2 for an
unsafe or unreadable run directory, a missing or unparseable `run-manifest.json`, a bad `--as-of` or a redaction
refusal (a malformed, unreadable or changed normalised file), each with fixed text and no path.

**Evidence state** per requirement, first match wins: `evidence_unknown` (row missing or malformed:
`row_missing_or_malformed`; section missing: `cyber_essentials_section_missing`), `outside_tenant_evidence`
(`manual`, `ce_plus_assessor_test` or `provider_responsibility`), `gap_observed` (row `fail`), `gap_accepted` (row
`accepted_risk`; an Auditex waiver is not a scheme exemption), `supporting_only` (`supporting_evidence_only` or
`no_mapped_rules`), `evidence_unknown` (a deciding rule not evaluated, with the rule's reasons),
`evidence_observed_partial` (every deciding rule evaluated with no gap and the row reads
`partial_requirement_no_gap_found`), otherwise `evidence_unknown` (`state_unreadable`, which also covers an empty or
null rule list); a row whose `reason` is not a string reads `row_missing_or_malformed`. Rule statuses are
re-worded: `fail` to `gap_found`, `pass` to `no_gap_found`, `not_assessed` to `not_evaluated`, `accepted_risk`
kept; anything else is `not_evaluated` (`status_unreadable`), and so is a verdict on a rule not marked evaluated, with
the rule's own reason where it has one. A waived rule whose evidence was incomplete is one: the row stays `gap_accepted`,
carries the flag `missing` and names the reason in `unknown_reasons`. Rule
reasons are mapped to a closed set of the codes the engine writes: a `code:detail` reason keeps its detail only for
`registration_report_incomplete:<count>`, `attack_routes_without_finding:<count>` and for
`collector_not_complete:<collectors>` naming the rule's own collectors, otherwise the code alone. The engine's counted reasons keep their count when the prefix and suffix are
the engine's own (`os_lifecycle_unknown_for_<n>_devices` and the other device and Defender `*_for_<n>_devices`
reasons, `<n>` one to nine ASCII digits), as do the Exchange `<source>_not_read_in_full` reasons for the Exchange
sources; any other reason reads `reason_unrecognised`. Ids that are not id-shaped (ASCII letters, digits, `.`,
`_`, `-`) are dropped.

**Flags**, independent of the state and rolled up in `evidence_quality`: `missing` (a deciding rule not evaluated, or
the state is `evidence_unknown`), `truncated` (a truncated list or section gap from the coverage rows or the
manifest's `coverage_gaps` for a collector feeding any of the requirement's rules, supporting ones included; no coverage data reads `coverage_data:
unavailable`), `stale` (evidence age over the catalogue's `stale_after_days`, 14; tenant-evidence requirements only;
the evidence date is the manifest's `as_of`, else `created_utc`; for an offline replay, whose folder is as old as the
replay and not as its evidence, only an `as_of` before `created_utc` counts, which is one the operator gave;
`evidence_age_days` is `null` when no evidence date is established, when no as-of date is given or when the
as-of date is before the evidence date) and `conflicting` (a catalogue conflict holds: every policy rule
`no_gap_found` and at least one state rule `gap_found`; a not-evaluated rule asserts no conflict). At run level
`requirements_version_mismatch` is added when the section's `version` differs from the catalogue's. A requirement id
the shipped catalogue lacks, from a control row or the section's own `uncatalogued_requirement_ids`, is never copied:
the row is dropped and `dropped_requirement_id_count` (a non-negative integer, each distinct id once, each non-string
entry once) counts them; every report states the count ("none" for zero). There is no list of such ids. A
bundle without the section renders its requirements version and finding counts as "not established". `run` carries
the run id, platform, evidence date, as-of date and age; it carries no tenant name.

**Ranking.** An action applies to a requirement it lists when its platform matches (`any`, or the run's `m365` or
`google_workspace`; an unknown platform gets only `any` actions) and its trigger holds: `rule_gap`,
`rule_not_evaluated`, `conflict`, `requirement_state`, `assessor_test` or `stale_evidence`. `coverage_gained` sums the
state weights of the requirements covered (gap observed 3, unknown 2, every other state 1) plus the conflict weight
(1) where a conflict holds; `rank_score = coverage_gained * 4 // effort_weight` (quick 1, moderate 2, extended 4).
Order: score descending, effort weight ascending, action id ascending. The weights are catalogue data and product
defaults, not scheme rules. `requirements` always has the 30 catalogue rows in catalogue order and `assessor_tests`
the five CE+ tests, each `witness_status: assessor_witness_required`. A customer pack adds `ce-plus-practice.md` and
`ce-plus-practice.json` (customer-pack profile, no as-of date) when the run's report pack carries the section; a pack
directory reused for a run without the section loses an earlier run's copies of both files when the previous
`pack-manifest.json` lists them as generated; a file of that name the previous manifest never listed is left in
place, and `verify-pack` reports it as `unexpected_file`. The practice run itself adds nothing to the bundle.

## Contract history

Version `2026-12-25` (the release after 2026.12.1) covers the paragraph "Added in `2026-12-25`" and everything under "Added or changed after 2026.12.1, by area" below. A run that was finalized under an earlier version keeps that version in its manifest, still loads and validates, and can be compared with a new one. A tool that reads runs or shared output should look at these changes first:

- Values that changed their form: the domain of a DNS read in the shareable exports and the customer pack is a pseudonym everywhere; Google `truncated_sections` name the kind of list without an address; the count keys of `ai_safe/run_summary.json` name the kind of read without its object; Google account ids and the ids of role assignments and consents in shareable output are `Id <digest>`, also inside finding ids and record keys.
- Values that are new in a known field: `not_assessed` reasons such as `dmarc_record_unreadable` and `attack_routes_without_finding:<n>`, the returned value `invalid_record`, and new `error_class` values on Google coverage rows.
- Rows and fields that are no longer written: per-site `sitePermissions` rows, the Google `aliases:<user>` coverage rows, and the descriptions of Google groups and calendars in the normalised records.
- Verdicts: controls that read `pass` or `met` on missing or unusable evidence no longer do. The changelog lists them under "Verdicts that change".

Findings and SharePoint `framework_thresholds` can carry `cis_m365_v8`. The report pack adds
`baseline_alignment.frameworks.cis_m365_v8` beside the existing `cis_m365_v7` results. Both keys use the same
control-row schema. New v8 rules check the Global Administrator count, consent workflow safeguards and SharePoint
sharing settings. Saved consent settings may have `notify_reviewers` and `reviewer_count`. An enabled workflow in
an older bundle needs evidence for those settings before it can pass v8.

The normalized `identity_control_verdicts` section can carry `cis_v8_mfa_strength` and
`cis_v8_phishing_resistant_mfa`. Each uses the `enforced`, `not_enforced` and `unknown` vocabulary. One enabled policy
must establish the required authentication strength and scope. Excluded users and groups need documentary review,
including when the operator identifies an excluded user as an emergency access account. An incomplete policy read,
an unverified strength or a policy plan rule that may satisfy the control holds the affected verdict open.
The CIS v8 findings are `ca.cis_v8_mfa_strength_not_enforced` and
`ca.cis_v8_phishing_resistant_mfa_not_enforced`.

Version `2026-12-05` (2.5.0) adds breach-sweep evidence for federation configuration, inbound partner synchronisation, directory audit changes, Google OAuth authorisation spread and security-mail rules. The report pack adds optional `context_rows`. See the breach sweep sections below for the evidence shapes.

The optional `operator_inputs.sensitive_users`, `operator_inputs.partner_domains`
and `redacted_artifacts` manifest keys and the private-input integrity exclusions
above are additive under this version.

Added in `2026-12-25` (older bundles still load and validate). `gate-drift` gains `worsened_count_at_or_above_threshold` and `worsened_at_or_above_threshold` (see "Drift
gate: findings that got worse"). A handoff gains the limitation `run_status` when the run status is not `ok`, a CSV
export can end with more than one `row_source` row, and an entry of `omitted_sections` can carry `artifact` in place of
`read_with`. The `overall_status` of a notification is `invalid` when the run failed contract validation. Notifications
from a probe carry `probe_mode` and a `scope_notice`, and label the result an access check. In the MFA
verdicts of `identity_control_verdicts.json`, `excluded_locations` stays but is always empty (see "MFA verdicts:
conditions that leave a sign-in out"). `probe`'s `evidence_gates` and `can_trust` judge a collector by all its reads; a read skipped as
`m365_cli_not_used` makes it partial, any other skipped section does not.
The `auth-context.json` of a Google Workspace run gains `workspace_identity` (`matched`, `unverified` or `not_requested`;
a probe can also hold `mismatch`). `verify-pack` can report `invalid_accepted_risks`, and an issue repeats a value of the
pack only as text, a number or a list of them.

Added within `2026-11-11` in 2.2.0 (`CONTRACT_VERSION` is unchanged and older bundles still load and
validate). The report pack gains an optional `breach_sweep` block, described under "Breach sweep block". The manifest's
`rule_parameters` gains `breach_window_days` (see "Breach sweep" in the guide).

Added within `2026-11-11` in 2.2.0 (`CONTRACT_VERSION` is unchanged and bundles from earlier versions
still load and validate), breach sweep: the `security` collector gains the `breachAudits` list and the normalised
section `breach_audit_events` (see "Breach-sweep audit read"). Bundles without them stay valid.

Added within `2026-11-11` in 2.2.0 (`CONTRACT_VERSION` is unchanged and bundles from earlier versions
still load and validate). Google Workspace runs add the normalised sections `google_policy_settings`,
`google_setting_events`, `google_sso_assignments` and `google_org_units`, each with a read-state record, and the DNS
posture fields `alias`, `resolver_error`, `query_name`, `inherited`, `records` and the DKIM `selectors` map (see
"Google Workspace evidence scope, domains and rules"). `model_assessment.json` gains schema version `2026-11-27` with a
required `baseline`; a Google Workspace run is answered against the ScubaGoggles v1.1.0 baseline (138 `GWS.*`
policies), while Microsoft 365 runs and default exports emit `2026-11-27` (exports selecting no manual policy emit
`2026-11-22`; see "Evidence discipline" and "SCuBA answers for
Google Workspace"). Removed: a Google Workspace bundle no longer records an explicit customer ID. The manifest and
snapshot `customer_id` hold `my_customer` or null, and a consumer that read the real ID from them must stop.

Version `2026-11-11` (1.5.0). Pseudonyms come from a private per-run key: the run key `operator-inputs/pseudonym.key`, made at collection, excluded from the hash manifest and never copied (see "Private pseudonym key"); keyless runs (made by 1.4.0 or earlier, copied without operator-inputs/, or sealed on storage without locking) use a temporary key held in memory, say so in their output, and get a key from the new `auditex report prepare-key`. The projection label is `keyed-hmac-sha256-v1`; `schemas/model_assessment.schema.json` accepts it and `run-salted-sha256-v1` in place (its `schema_version` stays `2026-11-05`), and writers emit only the new label. `schemas/bundle_hashes.schema.json` lists `redacted_operator_input` among the `excluded` reasons, which writers of `2026-10-22` already wrote. Pseudonyms made by 1.4.0 or earlier do not match; 1.4.0 rejects a 1.5.0 assessment.

Version `2026-11-08` (1.3.0). Removed, from the Gmail settings, Alert Center and group-settings text exclusions (live output only; offline fixtures follow): the length and presence fields derived from text the collector no longer requests, for example the vacation message and signature lengths. Presence stays only where a non-text field reports it, and no value rule read a removed field. Added since 1.2.4 (new in this version): the skip reasons `teams_token_unavailable` and `teams_powershell_not_supported` on section gaps with `status: skipped`, and the preservation of `status: skipped` on the coverage rows of an offline replay (added in 3e8c1bd); and, from the PIM role policy reads of `identity_governance` (see "PIM role policy reads"), the normalized artefact `normalized/privileged_roles.json`, the `governance_objects` record kinds `role_management_policy_assignment` and `role_management_policy_rule`, the coverage rows `roleManagementPolicyAssignments`, `roleManagementPolicyRules` and `roleManagementPolicyRulesFanout`, and the `collection_gaps` reasons `endpoint_unavailable` and `artefact_withheld` (with its `reasons` field).

Documented here for the first time but already present in 1.2.4 code or docs, so not changes of this version: the validation codes `unwaived_accepted_status` and `unknown_finding_status` (see "Finding status"), the manifest keys `rule_parameters` (see "Rule parameters and reassessment") and `replay_source`, the rule parameter `break_glass_accounts`, the coverage rows of an offline replay, the ledger's `graph.redirects`, the gate codes `bundle_integrity_mismatch`, `bundle_integrity_invalid`, `bundle_integrity_absent`, `expected_manifest_sha256_mismatch` and `expected_manifest_sha256_invalid`, `coverage_gaps[].section_gaps` and `surface_coverage[].section_gap_collectors` (see "Collection limits and coverage gaps"), the warnings `section_gap_not_recorded` and `observed_call_outside_declared`, `observed_ledger.log.empty`, the replay row error class `section_absent`, the per-collector `since` and `until` of a checkpoint, the `casMailboxSmtpAuth` section of `exchange_policy_objects` and the reasons of "Rules that need the whole input".

Version `2026-10-22` (released in 1.2.4). This version makes evidence traceable. The validator resolves every evidence reference against the bundle; references carry `collected_at`, `content_hash` and `resolved`; a proof row is `supported` only when its reference resolved and a finding's `confidence` follows from how many resolved; finalization writes `bundle-hashes.json`, which handoff, the explorer and customer-pack creation recompute; and the OSCAL export is OSCAL 1.1.2 Assessment Results that validates against the official schema, with the run manifest's `created_utc` as its collection time. It adds the validation codes `unresolved_evidence_ref`, `evidence_ref_hash_mismatch`, `unresolved_report_proof_table_ref`, `unresolved_report_evidence_ref` and `legacy_unresolved_ref` (see "Evidence references and traceability"). Bundles written under earlier versions stay readable, but the validator now reports any of their references that do not resolve, and handoff, the explorer and the gates recompute validation, so an older bundle with such references reads as invalid; its files are not rewritten.

Version `2026-10-20` records every list that was cut short as a coverage gap (see "Collection limits and coverage gaps") and adds the `truncated_list_reported_ok` and `collection_gap_not_recorded` validation codes. Bundles written under `2026-04-21` stay valid: a coverage row is checked only when it carries a `truncation_reason`, and older rows that flag `collection_truncated` on an `ok` row carry none.

Auditex treats completed run directories as product contracts, not incidental implementation output. Public `run` and `probe` flows must finish through the shared bundle finalizer so the same required artifacts and validation semantics are applied.

### Added or changed after 2026.12.1, by area

These changes make up version `2026-12-25`. A line says so where a field was removed or a value changed its meaning.

#### Google Workspace Gemini conversation settings

- `GWS.GEMINI.3.1v1`, `3.2v1` and `4.1v1` have a `setting` rule instead of `manual_only` (issue 304). A value changed: their `rule_precheck.rule_id` ends in `.setting`, their `section` cites `gws_tenant` and `gws_policies`, and they can read `met`, `not_met` or `not_applicable` as well as `not_assessed`. No field, status or reason code is new. An assessment saved with their manual answer still validates, with either text the manual rule wrote. See D28 to D30 under "SCuBA answers for Google Workspace".

#### Microsoft 365 identity, consent and policy rules

- New rules `ca.strength_sms_voice_only`, `ca.strength_sms_voice_only_unverified`, `identity.mfa_phone_only` and
  `identity.mfa_phone_only_unverified`, all low, with the finding ids `conditional_access:strength_sms_voice_only:<policy
  id>`, `conditional_access:strength_sms_voice_only:unverified`, `identity:mfa_phone_only` and
  `identity:mfa_phone_only:unverified`. They claim no benchmark control. The two `_unverified` rules record missing
  evidence and join the list under "SARIF and OSCAL exports". See "Retirement of Microsoft-provided SMS and voice".
- `normalized/conditional_access_graph.json`: the record of an enabled policy that asks for an authentication strength
  gains `sms_voice_requirement` with `state` (`yes`, `no` or `not_determined`), `reason`, `authentication_strength` and
  `allowed_combinations`.
- `normalized/auth_method_registration_objects.json`: new `methods_registered`, `mfa_phone_only` (`yes`, `no` or
  `not_determined`) and `mfa_phone_only_reason`. The findings that quote a registration record carry the new fields too.
  The raw `auth_methods.userRegistrationDetails` rows gain `methodsRegistered`.
- New comparison reasons `sms_voice_requirement_not_determined:<n>`, `conditional_access_policies_not_read_in_full`,
  `mfa_phone_only_not_determined:<n>` and `mfa_method_names_not_collected`. `registration_report_incomplete:<n>` also
  applies to the two `identity.mfa_phone_only` rules.
- No field, status or exit code was removed or changed.
- `normalized/cross_tenant_default_objects.json` and `cross_tenant_partner_objects.json`, and the raw
  `cross_tenant_access` sections: each `b2b_*_access` value can now also be scoped or unknown; new
  `b2b_*_access_scope` with `access_type` and targets for `users_and_groups` and applications.
  Trust, automatic consent and `is_service_default` flags are Boolean when read. An unreadable default flag is null
  in raw evidence and omitted in the normalised record. The two normalised consent keys were previously always present.
  A raw partner trust flag is also Boolean when read and null otherwise. If the raw partner record lists the flag name
  in `unreadable_trust_flags`, the normalised record omits it and does not inherit the default. With no such marker,
  an absent or null partner flag still inherits a readable default and appears in `inherited_from_default`.
  Earlier bundles keep their recorded Boolean values. Values converted to Boolean by earlier collectors cannot be
  distinguished from the Booleans Graph actually returned.
- `normalized/identity_control_verdicts.json`, `administrator_mfa`: new `undecided_reasons` (per narrower verdict
  field) and `undecided_conditions`. `ca.enforcement_unverified` adds the same reason codes to
  `returned_value.reasons` after the existing `<field>_unknown` entries.
- `normalized/identity_control_verdicts.json`, `user_consent`: prefixes and policy ids are compared without regard to letter
  case. New `unrecognised_policies` (only when there are any) with the reason `permission_grant_policy_not_recognised`; the
  verdict is then `unknown` and `consent_mode` can be `unknown`. The assigned values stay as Graph returned them. A
  limited policy beside one that is not evaluated reads `limited`, not `unknown`, and keeps the `reasons`; the
  `returned_value` of `consent_policy.user_consent_limited` then carries them too.
- `identity.*_mfa_not_registered` are also raised for an account whose registered methods the policy does not allow
  (`is_mfa_registered` true, `is_mfa_capable` false), with their own title, description and remediation. The
  `returned_value` of `identity.privileged_mfa_not_registered` gains `is_mfa_capable`. The ids are unchanged.
- New rule `consent_policy.app_password_lifetime_not_capped`, mapped to `cis_m365_v7` `5.1.5.4`. The `returned_value` is
  `policy_switched_off`, `restriction_missing` or `restriction_not_met`. Findings of
  `app_credentials.secret_long_validity` no longer carry `cis_m365_v7` in `framework_mappings`, because an old secret does not
  show whether the tenant caps new ones.
- `normalized/consent_policy_objects.json`: new record with `source_name` `defaultAppManagementPolicy`, `lifetime_cap`
  (`capped`, `not_capped` or `unknown`) and `lifetime_cap_reason`. New reasons `app_management_policy_not_read` and
  `app_password_lifetime_unknown:<reason>`.
- New reason `admin_consent_setting_not_read`. `identity.global_admin_sprawl` can read `not_assessed` with
  `admin_set_unknown:group_eligible_members_not_collected` where it was `pass`.
- `normalized/exchange_policy_objects.json`, transportRules records: new `add_to_recipients` and
  `recipient_actions_read`.
- `normalized/governance_objects.json`, role schedule records: new `expiration_type` and `end_date_time`.
- `normalized/break_glass_assessment.json`: new `operator_account_ids`, only when the operator gave a list.
- New finding id `app_consent:<principal-id>:application_permissions` under the existing rule
  `app_consent.high_privilege`; `returned_value` lists the permission names and recommendations carries
  `high_risk_application_permissions`.
- `identity_governance:standing_privilege_only` keeps its id and rule. Its title changed, `affected_objects` names the
  principals instead of `role_assignment_schedules`, and `returned_value` now carries `permanent_assignment_count` and
  `permanent_assignments`.
- `app_consent` fan-out: `fanout_scope` is now `role_grants_of_risky_resources_and_service_principal_owners`,
  `fanout_limit` is 1000, new `role_grant_resource_count`; `fanout_target_count` and `rows_collected` count the
  principals whose owners were read. servicePrincipalAppRoleAssignments covers only the eight Microsoft services with
  risky permissions, no longer the first ten principals, and its rows carry appRoleValue when the resource names the
  role.
- New `not_assessed` reasons in `rule_statuses`: `superseded_by:ca.admin_mfa_not_enforced`,
  `application_permission_not_identified`, `consent_client_owners_not_read`, `cross_tenant_access_scoped`,
  `cross_tenant_access_not_read`, `cross_tenant_access_targets_not_recorded`, `cross_tenant_default_policy_not_read`,
  `partner_mfa_trust_not_read`, `automatic_user_consent_not_read`, `guest_invite_setting_not_read`, `secure_score_not_returned`,
  `role_schedules_not_read_in_full`, `role_assignment_schedules_not_returned`, `role_assignment_schedule_incomplete`,
  `role_assignment_end_date_not_read`, `role_group_members_not_known`, `remoteDomains_not_read_in_full`,
  `remote_domains_not_returned`, `remote_domain_auto_forward_not_returned`, `transportRules_not_read_in_full`,
  `transport_rule_recipients_not_returned`, `transport_rule_recipient_without_address`,
  `transport_rule_state_not_recognised`, `accepted_domain_names_not_returned`. `acceptedDomains_not_read_in_full` is
  now also used by `exchange.transport_external_redirect`.
- Compare and gate-drift: a vanished `identity_governance.standing_privilege_only` finding is resolved only when both
  runs recorded the same emergency-access list.
- Bundles recorded before this version read not assessed for a blocked cross-tenant setting without recorded targets,
  and for enforced transport rules without AddToRecipients.
- `normalized/privileged_roles.json`: `Notification_*` rules gain NotificationLevel (as Graph returned it). The raw
  role policy rule rows gain notificationLevel.
- `collection_gaps`, `identity_governance.privileged_roles`, reasons: new cause
  `assignments_without_schedule:<role-id>`; `unreadable_schedule` can now appear without a role id when an instance
  names no role.
- `normalized/effective_admin_set.json`: a role held at two scopes has one entry in roles for each scope; the record's
  scope no longer depends on the order of the rows.
- `normalized/teams_policy_objects.json`: federation records gain `customize_federation`. New not-assessed reason
  `federation_user_policies_not_read` for `teams.external_federation_open`, unless `customize_federation` is false: a
  missing or null value is not a reading.
- MS.EXO.7.1v1: a transport rule whose `PrependSubject` holds only spaces or invisible characters does not qualify. The
  answer is `not_met` (`no_qualifying_rule`) where it was `met`.
- Raw Exchange evidence: transport rules gain ConditionCount and ExceptionCount, DLP policies gain
  <location>LimitCount, Safe Attachments policies gain Enable. Raw Teams federation gains CustomizeFederation.
- `model_assessment.json`: MS.TEAMS.5.1v2 to 5.3v2 read `not_assessed` with `required_evidence_section_not_collected` and
  the limitation `required_evidence_section_not_collected:tenant_app_settings` when the sign-in used a certificate. They
  read `met` or `not_met` from `app_policies`. The cell is `section_not_collected`, and its reason text goes on after the
  section name to say why the app permission policies do not answer instead. This applies to runs, to earlier runs that
  are assessed again and to imported ScubaGear exports. Saved assessments with the earlier answers still validate.
- An imported export whose `tenant_app_settings` is null or empty reads `not_assessed` for the same policies unless
  `teams_successful_commands` names the command that reads them.
- Projection report: `privileged_users` and `privileged_roles` can be `not_collected` with detail roleDefinitions or
  RoleTemplateId and `missing_field` when one of the eight role definitions is missing; Rules.NotificationLevel can
  appear in `ignored_fields`. A populated NotificationLevel of All, Critical or None no longer withholds the section.
- Runs made before this change read not assessed for the affected policies, because the new fields are missing from
  them. Imported ScubaGear exports that lack the fields keep their answers.

#### DNS and mail records

- New rule ids: `dns_posture.dmarc_policy_invalid` (high), `dns_posture.dmarc_not_reject` (low),
  `dns_posture.dmarc_rua_missing` (low). `dns_posture.dmarc_missing` and `dns_posture.dmarc_multiple_records` now also
  map to MS.EXO.4.2v1 and MS.EXO.4.4v1.
- New rule id `dns_posture.dmarc_ruf_missing` (low), mapped to `cis_m365_v7` `2.1.10`, MS.EXO.4.4v1, NIST AU-6 and SI-4 and
  ISO A.5.14 and A.8.16. `2.1.10` can now read `fail` where it was `pass`, and `not_assessed` when the raw records have no
  `forensic_addresses`. The `spf_*` and `dmarc_*` rules also judge `*.onmicrosoft.com` domains (`dmarc_*` not on
  `*.mail.onmicrosoft.com`, neither rule on a Microsoft domain with `email_service` false). A `dns_posture` rule that
  judges none of the tenant's domains reads `not_assessed` with `no_domain_records`; it read `pass`.
- `dns_posture.dmarc_rua_missing` and `dns_posture.dmarc_ruf_missing` can carry `framework_thresholds` with one row for
  `cis_m365_v7`. `breached` is false for a domain that says it sends no mail (`v=spf1 -all`, no DKIM key found, policy
  reject): `2.1.10` asks it for no report address. `breached` and `observed` are null when an SPF or DKIM answer that decides
  this was not read; `2.1.10` then reads `not_assessed` with the new reason `mail_sending_not_established`.
- `auditex compare` and `gate-drift` ask about a `dns_posture.*` or `google.dns_*` finding on the record of its own domain
  when the other run has one. The reason `rule_inputs:no_domain_records` then means that this domain was not judged there,
  for example because its `email_service` is false.
- Raw and normalised domain records gain `email_service`, written only as false: Exchange does not list the domain among
  its accepted ones or lists it as a coexistence domain, or, when that list was not read, Microsoft Graph lists it without
  the Email service.
- Raw `dmarc` sections gain `record_invalid` (true for a record that only looks like DMARC) and normalised records
  `dmarc_record_invalid`; `dns_posture.dmarc_missing` then returns `invalid_record`. Normalised records gain
  `dmarc_rua_own_count`, the `mailto:` addresses other than CISA's, and `dns_posture.dmarc_rua_missing` is raised when it is
  0 and `dns_posture.dmarc_rua_invalid` is not raised. The parent's DMARC record is looked up for `*.onmicrosoft.com` domains too.
- The raw `dmarc` section of a Google domain gains `own_record_skipped`, written only as true: the domain publishes a record
  of its own that Google's record selection cannot read, and the section holds the parent's. The `google.dns_dmarc_*`
  rules leave such a domain open.
- Raw `dmarc` sections gain `duplicate_tags`: those of `p`, `sp`, `pct`, `rua` and `ruf` that the record gives more than
  once. It is written only when there are any. `pct`, `aggregate_addresses` and `forensic_addresses` (with their `_invalid`
  lists) are null for a duplicated tag. Normalised `dns_posture_objects`
  records gain `dmarc_duplicate_tags` and `dmarc_ruf_count` (addresses of the organisation itself); `dmarc_rua_count` and
  `dmarc_ruf_count` are missing for a duplicated list. The `dns_posture` rules that read a duplicated tag read
  `not_assessed` with `dmarc_record_unreadable` or `dmarc_pct_unreadable`. A Google Workspace run raises
  `google.evidence_unknown` with check `dns_dmarc_policy` or `dns_dmarc_pct` (one finding each for all its domains), and comparisons give the reason
  `rule_inputs:dmarc_record_unreadable`. A bundle without `forensic_addresses` in its raw records leaves
  `dns_posture.dmarc_ruf_missing` not assessed.
- Raw `dns_posture.domainPosture` gains `unresolved_records` (names of the record sections that were not answered;
  `resolver_error` then holds the first failure), `dmarc.inherited` and `dmarc.query_name` for a parent's record, and
  `mta_sts.record_invalid` and `tls_rpt.record_invalid`. Changed meaning: a `resolver_error` with `unresolved_records`
  no longer means that every section is unknown.
- `dkim.selectors_unresolved` can now appear beside found selectors, on a record without a `resolver_error`.
- Raw `dns_posture.domains` gains `status` (`partial`), `error_class` (`malformed_response`) and `error` when Graph
  returned a domain whose `isVerified` is no Boolean. The `domains` coverage row says the same, so a `dns_posture` rule
  without a finding reads `not_assessed`. Raw `spf_records`, `dkim_records` and `dmarc_records` are then `failed` with that
  `error_class`, unless the Exchange accepted domains name the mail domains. A Google domain or alias without a Boolean
  `verified` already had such a gap for null, text and numbers; a missing flag is now one too.
- Normalised `dns_posture_objects` records gain `unresolved_records`, `spf_all_missing`, `dmarc_inherited`,
  `dmarc_policy_absent`, `dmarc_rua_count`, `mta_sts_record_invalid` and `tls_rpt_record_invalid`. The flags are
  written only when true.
- Changed values: `mta_sts.dns_present` and `tls_rpt.present` are false for a record that senders ignore.
  `dns_posture.mta_sts_missing` and `dns_posture.tls_rpt_missing` then return `invalid_record`.
  `dns_posture.spf_passthrough` returns `absent` for a record without an `all` term. `dns_posture.dmarc_monitor_only`
  returns the policy that applies to the domain.
- New MTA-STS policy `fetch_status` value `certificate_error`. `dns_posture.mta_sts_policy_invalid` is no longer
  raised for `unreachable`, HTTP 429 or 5xx; the rule reads `not_assessed` with `mta_sts_policy_not_fetched`.
- `publicFootprint` and `public_footprint_objects` have a row for every verified domain; new `discovery_status` value
  `not_looked_up`. `report_pack.public_footprint` gains `not_looked_up_count`, and `tenant_id_public` is null for such
  a domain, as it is in the finding's returned value. The limit is recorded as `dns_posture.public_footprint` in
  `normalized/bounded_samples.json` and does not make the collector partial.
- New `not_assessed` reasons in `baseline_alignment`: `dmarc_record_unreadable`, `spf_all_unreadable` and
  `public_footprint_incomplete`.
- `ignored_failures` of a projected SCuBA section can list `dns_posture.posture`, `dns_posture.public_footprint` and
  the failed copy of a duplicate Graph read.

#### SharePoint, mailboxes and Conditional Access

- Conditional Access policy plans (see "Conditional Access policy plans" under the identity control verdicts). Raw
  `conditional_access` gains `conditionalAccessPlans` (`id`, `displayName` of each plan) and, when there is a plan,
  `conditionalAccessPlanRules` (one row per plan: `planId`, `rules` with `id` and `state`). Their coverage rows are
  `section_scoped`, so a refused, cut or failed plan read is a section gap and leaves the collector and the run `ok`. A
  tenant that Graph does not offer the plans to has a `skipped` row with the new reason `policy_plans_not_offered`, which
  is not a gap. The fan-out row is `conditionalAccessPlanRulesFanout` (100 plans).
- `identity_control_verdicts`: the three Conditional Access records gain `policy_plans` (`state`, `plan_count`,
  `enabled_rule_count`, `affected_plans`, `error_class`). A negative verdict that an enabled plan rule could change reads
  `unknown`, with the one reason `policy_plans_<state>` and the new field `policies_only_verdict`, and
  `policies_only_readings` where a narrower reading was negative too. `single_policy_verdict` can be `unknown` while `verdict` is known, and `undecided_reasons` can then appear on `effective_mfa`. For a run from
  before the plans were read, `limitations` of a negative verdict has one more sentence.
- New values of known reason fields: `policy_plans_enabled_rule`, `policy_plans_rule_state_unknown`,
  `policy_plans_truncated` and `policy_plans_not_read`, and for the break-glass rules also `policy_plans_not_collected`.
  They appear in the rule statuses of `baseline_alignment`, after `rule_inputs:` in `compare` and `gate-drift`, and in the
  `risk_based_conditional_access` signal, which reads `unknown` instead of `off`.
- `ca.enforcement_unverified`: `returned_value` gains `policy_plans` and `policies_only_verdict` when the plans are the
  reason.
- `ca.break_glass_exclusion_missing` and `ca.break_glass_exclusion_unverified` read `not_assessed` unless the run read
  that no plan rule is enabled or Graph does not offer the plans. A break-glass finding that is gone from a later run
  which did not read the plans is therefore `not_reassessed`, no longer `resolved`.
- `model_assessment.json`: the cells `union_possible` and `policy_field_unusable` of the ten Conditional Access policies
  each accept one more reason text, for policy plans. The explanation of such an answer sends the reader to the rules of
  the plans instead of asking for the policy evidence again. The schema version and every saved answer stay valid.
- `auditex gate` blocks with `incomplete_coverage` (exit status 2) a run that would pass while an answer at or above the
  threshold is withheld for the policy plans, and `gate-drift` does the same when the baseline does not already have that
  finding open. `--allow-partial` does not accept it. The result gains `withheld_answers` (`rule_id`, `severity`,
  `policy_plans`). See "Withheld answers and the gates".
- `gate-drift`: a finding that the baseline withheld because it did not read the plans is listed under `newly_assessed`
  with the reason `rule_inputs:policy_plans_<state>`, not under `new`.
- `compare` and `diff`: the policy plans are needed for a break-glass rule to pass, not to raise its finding, so a
  break-glass finding that only the later run has is `new`.
- New finding `conditional_access:mfa_single_policy:unverified` (rule `ca.enforcement_unverified`): MFA is required of
  everyone, but whether one policy requires it is withheld.
- `probe`: the capability row of the plan list reads `not_applicable` for a tenant that is not offered the plans.
- `normalized/sharepoint_tenant_settings.json`: new record `sharepoint_tenant_settings:sharepoint_admin`, only when
  that opt-in read succeeded. Its values win over the Graph records.
- `raw/sharepoint_admin.json`: the row also keeps `CoreDefaultShareLinkScope`, `OneDriveDefaultShareLinkScope`,
  `CoreDefaultShareLinkRole` and `OneDriveDefaultShareLinkRole` from the same answer. No request or permission is added.
- `sharepoint_tenant_settings:sharepoint_admin`: new optional fields `core_default_share_link_scope` and
  `onedrive_default_share_link_scope` (`not_set`, `anyone`, `organization` or `specific_people`). A value of any other
  form is listed under `unrecognised` with the same names.
- **Value changed:** `MS.SHAREPOINT.2.1v1` and `2.2v1` can answer `not_assessed` where they answered `met`: the older
  setting is compliant and a newer one that replaces it is set to anything but Specific people (scope) or View (role),
  or is null, not an integer or outside Microsoft's enumeration. The reason code stays `data_unusable_item_value` and
  the rule cells stay `field_unusable` (null or not an integer) and `value_outside_set` (outside the enumeration, or a
  disagreement); each gains reason texts that name the newer field. See "Divergences from ScubaGear".
- **Value changed:** in the same cases for the two scopes, baseline alignment reads CIS `7.2.7` and SCuBA
  `MS.SHAREPOINT.2.1v1` `not_assessed` in place of `pass`, with the new reasons
  `sharing_settings_disagree:default_sharing_link_type` and `sharing_setting_unusable:default_sharing_link_type`. They
  stand in the way of a pass only: a broad older setting that only the later run has is `new` in `compare` and `diff`.
- Conditional Access audit diff (raw `ca_exclusion_diff`, normalised `ca_exclusion_diffs[]`): new fields
  `old_excluded_guest_types` and `new_excluded_guest_types`, present when either side excludes guests and both sides
  were readable.
- `conditional_access_graph`: new `created_date_time`; `mfa_enforcement.requires_mfa` can be null and is true for an
  authentication strength that requires MFA; relationship `resolution` has the new value `built_in`, which
  `dangling_references` does not count.
- `breach.ca_exclusion_recent`: for a policy never edited, `returned_value` carries `created` in place of `modified`.
- Inbox rules (raw `messageRules`): new `forwards_externally_state` (`resolved` or `unknown`) and
  `limited_to_named_senders`; `forwards_externally` and `forwards_internally` are null when unknown.
- `inbox_rule_objects`: new `forwards_externally_state: unknown` and `limited_to_named_senders: true`; the forwarding
  fields are left out when unknown.
- `mailbox_forwarding.hide_from_user` can be medium as well as high.
- `mailbox_forwarding` is partial (`incomplete_evidence` on the mailbox's `messageRules` row) when an enabled rule has
  unreadable actions or a forwarding recipient without a readable address.
- `full_counts` in `ai_safe/run_summary.json`, `ai_context.json` and `normalized/snapshot.json`: the read of one mailbox
  user, group or domain is counted under its kind (`message_rules`, `mailbox_settings`, `mail_folders`, `posture`,
  `public_footprint`), with the counts added up. Before, each had a key of its own that held the identifier. The change is
  needed because the summary declares `contains_pii: false`. For the same reason `truncated_sections`,
  `normalization_incomplete_sections` and `collection_limited_sections` of `ai_safe/run_summary.json` name a cut
  eDiscovery read `ediscovery.case.searches`, without the case.
- `ai_safe/run_summary.json`: `top_findings[]` rows lose `id` and `title` and gain `rule_id`. The removal is needed
  because both can hold personal data.
- `baseline_alignment` controls: new `rules_not_covered`, listing site permission rules no current run can judge. Such
  a control can now be `pass`; the rules stay `not_assessed` in `rule_statuses`.
- Site permission rules read `site_permissions_not_read` whenever a snapshot holds no site permission rows, also in a
  replay that lost the skip row.
- `sharepoint_access` no longer writes per-site `sitePermissions` rows or a `sitePermissionsFanout` row; the skip row
  and the empty `sitePermissionsBySite` section stay.
- `onedrive_posture` raw `oneDriveSites` and `teamSites` carry `error`, `error_class`, `collection_truncated` and
  `truncation_reason` of the `sites` read.
- Rule inventory and rule packs: new optional field `coverage_note`.
- MS.SHAREPOINT.1.3v1: `not_applicable` only for SharingCapability 0, with a new reason text. Saved assessments with
  the earlier texts or value 3 still validate.
- `external_identity_objects` and `consent_policy_objects` no longer hold a record for a refused read.

#### Attack paths and the explorer

- New fields in `attack_graph` of `reports/report-pack.json`: `routes_found` (each shared route counted once; above
  `path_count` when some routes are not listed) and `routes_without_finding` (a list of `{rule_id, count}`).
- New rule reason `attack_routes_without_finding:<n>` for `attack_path.app_owner_to_tier0`,
  `attack_path.no_mfa_to_tier0` and `attack_path.privilege_escalation`. These rules read `not_assessed` where they
  could read `pass` before. `auditex compare` and `gate-drift` report a vanished finding of such a rule as
  `not_reassessed` (`rule_inputs:attack_routes_without_finding:<n>`), and the CE+ practice run keeps the code with its
  count.
- `attack_paths`: a delegated grant for one user has a target of its own, with the id
  `graph_delegated:<permission>@<user-id>` and a name that contains the user. Path and finding ids of routes through
  an administrator's own grant therefore change once; ids of routes through grants for everyone do not.
- `attack_paths`: at most ten paths as before, but the best path of each attack-path rule always keeps a place, and
  footholds share a path only when they belong to the same rule. Findings for routes that rest on an ordinary user's
  own consent are no longer raised.

#### Google Workspace

- New reason text for `data_unavailable_manual_check`. Saved assessments with the text that releases up to 2026.12.1 wrote still
  validate.
- Changed values in `truncated_sections` (`normalized/snapshot.json`, `ai_context.json`, `run-manifest.json`): the list
  of one group or user is `google_directory.groupMembers`, no longer `google_directory.groupMembers:<address>`, and each
  name is listed once.
- New `error_class` values on Google Workspace coverage rows, blockers and capability `endpoint_statuses`:
  `api_not_enabled` (HTTP 403 `accessNotConfigured` or `SERVICE_DISABLED`, before `insufficient_permissions`) and
  `interrupted` (a collector that an operator's interrupt stopped or kept from starting; one failed row named
  `collector`).
- Changed `error_class` on Google Workspace reads: HTTP 403 `quotaExceeded` and `dailyLimitExceeded` are
  `rate_limited` (before `insufficient_permissions`); timeouts, dropped connections, DNS, TLS and token exchange
  network faults are `google_transient` (before `client_error`).
- A capability row whose only failures are `api_not_enabled` is `partial` with `blocker_kind` `service_absent`, no
  `missing_permissions` and a next step to enable the API (before `blocked_by_scope` with every scope of the
  collector).
- The Google probe writes a second row, `calendars`, for `google_calendar_posture`. The `mailboxSettings` probe row
  can carry a `note` when no mailbox was tried.
- An interrupted live Google run logs the event `run.interrupted` and exits 1 as `partial`; before, it left no bundle.
- Exit status 2 before any run folder is written: an offline sample without a collector of the provider it is replayed
  for, and a Microsoft 365 live run whose run folder already exists (without `--resume-from`).
- An offline replay ignores top-level sample keys that name the other provider's collectors; before, they were
  replayed as complete collectors.
- New stderr text of `auditex google run`: one line per collector (live only) and the closing outcome lines. Stdout is
  unchanged.
- New reason code `data_unavailable_unit_without_event` (verdict `not_assessed`, cell `unit_without_event`) for the
  `setting_event` kind.
- Changed reason text of the `setting_event` met answer (`no_unit_violates`). It now says that the last logged change
  is compliant at the top level and in every organisational unit in scope, and that an override on a group older than
  the log would not show.
- Changed answers, codes unchanged: SITES.1.1, COMMONCONTROLS.16.1 and 16.2 give `data_unavailable_setting_absent`
  instead of met without a top-level state; COMMONCONTROLS.10.1 gives `unit_violates` when the top unit's list or any
  unit's or group's own list leaves a service unrestricted; COMMONCONTROLS.10.1 and 10.2 give
  `data_unavailable_setting_absent` instead of met without the top unit's list.
- New optional field `unrecognised_field: true` inside a policy `value` in `raw/google_policies.json` and
  `normalized/google_policy_settings.json`, set when the value held a field outside its schema. A known field missing
  from such a value reads as `data_unusable_setting_value`.
- The value of `provisioning.conflicting_accounts_management` can now carry `conflictingAccountsManagement` as well as
  `option`.
- Changed answers, codes unchanged: COMMONCONTROLS.1.1 to 1.5 judge a 2-step verification setting saved under its
  snake_case name (`allow_enrollment`, `enforced_from`, `allowed_sign_in_factor_set`, `enrollment_grace_period`) as they
  judge the camelCase one. Before, such a field was not seen: on the top unit Google's default was judged in its place, and
  on another unit the answer was withheld. The raw and normalised evidence keep the name that was read (issue 361).
- New finding rule `google.dns_dmarc_pct_partial` (medium, category `dns`, collector `google_dns_posture`,
  `returned_value` is the percentage).
- New rule ids: `google.dns_spf_passthrough` (high; `returned_value` is the qualifier, or `absent`) and
  `google.dns_spf_multiple_records` (high; `returned_value` is the domain).
- New diagnostic finding `google.evidence_unknown:user_admin_flag`.
- `normalized/google_users.json`: `is_admin` and `is_delegated_admin` are left out when Google did not return a
  boolean; before, they were written as `false` or `true`. `is_privileged` stays a boolean.
- `breach_sweep.signals[].context_rows` is now also written for `gws.super_admin`, with `artifact_path`
  `normalized/google_breach_events.json`. The shape is unchanged.
- New breach reasons and limits: `internal_domains_unknown`, `no_mailbox_read` and `admin_flag_unreadable`.
  `inactive_mailboxes_not_read:<n>` now also applies to `gws.gmail_forwarding_filter`, and
  `token_authorise_window_short` now reads `partial` instead of `not_assessed`.
- A signal answered only by mapped hygiene rules (`gws.gmail_forwarding_filter`) lists the gaps of those rules in
  `limits` as `<rule-id>:<reason>`.
- New rule reasons in the framework tables and the practice run: `no_users` and `subject_scoped`. Clean Drive and
  Calendar rules change from `pass` to `not_assessed`.
- `google.super_admin_singleton`: `returned_value` is an object with `active_super_admin` and `inactive_super_admins`
  when inactive super admins exist, otherwise the address as before.
- `google.suspended_admin` is also raised for archived admins. `google.super_admin_sprawl` counts active accounts
  only.
- A run whose Google users list is empty is `partial` and exits with status 1.
- Finding ids changed: `google.user_2sv_not_enrolled:<user>`, `google.user_2sv_not_enforced:<user>`,
  `google.never_logged_in_user:<user>` and, for ordinary users, `google.stale_user:<user>` become
  `<rule>:organisation`. `returned_value` is then an object with `object_count`, `objects` (first 50),
  `objects_truncated` and, by rule, `enforced`, `org_policy`, `threshold_days` and `privileged`.
  `google.stale_user:<administrator>` stays as it was. compare and gate-drift map the old ids to the new one.
- New coverage rows on Google runs: `oauthGrantsFanout`, `groupMembersFanout` and `groupSettingsFanout`, with
  `fanout_limit`, `fanout_total` and `truncation_reason: fanout_limit`. When repeated failures stopped the read, these
  rows and `mailboxSettingsFanout` carry the error class of that failure instead of `collection_limit`.
- The coverage rows `aliases:<user>` are no longer written, and the raw `aliasesErrors` section is always empty in a
  live run. Raw `aliases` rows keep `userKey`, `id`, `primaryEmail` and `alias`, without `kind` and `etag`. Raw
  `users` rows gain `aliases` and `nonEditableAliases`.
- The `users` row of `google_gmail_settings` and the `groups` row of `google_groups_settings` carry a `note` and
  `authenticated_read: false` when the list of `google_directory` was used. The `sharedDrives` row always has
  `authenticated_read: false`, and `missing_permissions` when its token was refused.
- Raw `google_reports` logs and normalised `google_activity_events` keep only the time, `uniqueQualifier`, actor
  address and event names, and for the login log the `login_challenge_status` and `is_suspicious` parameters. Raw logs
  read with `--since` or `--until` carry `time_window`, and `normalized/bounded_samples.json` has a record for each.
- Removed from normalised records: `description` of `google_group` and `google_calendar`, and `smtpMsa` in Gmail
  send-as entries.
- New checks of `google.evidence_unknown`: `mobile_last_sync` and `chromeos_last_sync`.
- Scope catalogue: `drive.readonly` moves from `required_permissions` to `optional_permissions` of
  `google_drive_posture`, `scope_warnings` also covers optional scopes, and `admin.reports.usage.readonly` is gone.
- An offline Google sample with report activities or events that cannot be read now ends partial (exit status 1).

#### Breach sweep

- New rule id `breach.app_credential_added` (signal `m365.app_credential`), mapped to the same frameworks as its
  sibling credential rules.
- `breach_sweep.signals[]`: new optional field `accepted_finding_count` (integer, 1 or more) and new limit
  `waived_findings:<n>`; also in the shortened MCP summary. `schemas/report_pack.schema.json` is updated.
- New per-rule reasons `credential_start_unusable` and `app_role_unresolved`. `activity_read_failed` is now also used
  for Google Workspace signals.
- `breach_sweep.audit_span` is null when every Google breach event stream failed.
- The reason `wave_2_planned` is no longer written; older bundles can still hold it.
- `m365.mail_forwarding_rule` reads `found` for an open `mailbox_forwarding.external_inbox_rule` finding, which moves
  from `supporting_finding_ids` to `finding_ids`.
- `breach.unverified_app_high_scope_consent` also covers application permissions; its returned value gains
  `permission_type` (`delegated` or `application`).
- `normalized/breach_audit_events.json` events gain `key_credential_diffs[]` (`object_id`, `old_key_ids`, `new_keys[]`
  with `key_id` and `key_type`); raw targets gain `key_credential_diff`. Key names are never kept.
- The `google_breach_events_read_state` record gains `failed_events`, present only when a stream failed, and
  `incomplete_reason` can be `activity_read_failed`.
- Microsoft 365 bundles saved before this change did not read the new audit activities, so a replay reads the
  credential signal partial instead of clear.

#### Comparison and the drift gate

- Object diff (`compare`, `diff`, `auditex_diff_runs`, `auditex_compare_runs`) gains `not_compared`: a list of `kind`,
  `direction` (`added` or `removed`), `count`, `run_without_evidence` (`baseline` or `current`) and `reason`
  (`collector_<status>:<collector>`, `collector_not_run:<collector>`, `section_failed:<collector>.<section>`). Those
  rows are no longer in `changes.<kind>.added`, `changes.<kind>.removed` or the `summary` totals.
- `finding_delta` gains `product_versions` (`baseline`, `current`, `warning`).
- New `not_reassessed` reasons: `breach_window_moved`, `rule_not_in_current`, and `rule_inputs:<reason>` from the
  breach coverage checks. The sign-in rules in a tenant without P1 now give `rule_inputs:signin_activity_unavailable`
  instead of `collector_partial_success`. New `newly_assessed` reason: `rule_not_in_baseline`.
- The gate-drift result gains `product_versions`, `newly_assessed` and `newly_assessed_count`. Findings listed there
  are not in `new` and do not fail the gate.
- New gate-drift code `run_order_invalid` (status `blocked`, exit status 2), with `baseline_created_utc` and
  `current_created_utc` when both are readable.
- For two runs `baseline_diff` equals `adjacent_diffs[0]`; both keys stay.
- The Auditex entry of an external assessment comparison gains `integrity` (`status`, `manifest_sha256`); a run that
  fails the hash check is refused with exit status 2.
- `auditex rules inventory --license-tier` with a tier that no rule names exits with status 2 instead of printing an
  empty list; the MCP tool `auditex_rules_inventory` returns an error for it.

#### Reports and exports

- Changed values in the shareable exports and the customer pack: the domain in the call names `posture:<domain>` and
  `public_footprint:<domain>`, in `doh://<domain>` and the discovery and MTA-STS addresses, in the errors of these reads,
  in `public_footprint.domains[].domain` and in `exposure.federated_domain_metadata_public` is the pseudonym that the
  domain has in the DNS records and findings. A resolver error keeps the label in front of the domain (`_dmarc`,
  `_mta-sts`, `_smtp._tls`, `default._bimi` and the DKIM selectors `selector1`, `selector2`, `s1`, `s2`, `google`,
  `default`, `k1` and `mail`); with any other selector the whole query name has one pseudonym. The error of a failed
  MTA-STS policy read is `<error class>: <reason> (mta-sts.<pseudonym>)` there: `timed out`, `host name not found`,
  `connection refused`, `certificate not valid for the host`, `certificate not accepted` or `details withheld`. The run
  folder keeps the full text. The ledger id of such a call is `<collector>:<call>:<pseudonym>:<n>`, and the id
  of a read that covers all domains (`dns_posture:spf_records:<n>`) stays readable.
- `coverage_gaps[]` (`run-manifest.json`, `summary.json`, report pack) gains `unread_collectors`: `collector`,
  `status`, `error_classes`. `collectors` still holds every collector of the surface; the gap's `message` now names
  only the unread ones.
- The `collectors` of the report pack's coverage limitations now name only the collectors that were not read in full.
- JSON report: new top-level fields beside `sections`: `findings_available` (always), and `sampled_lists`,
  `unjudged_policies`, `policies_without_explanation` and `unselected_collectors` (only when they hold something), and
  `access_check_only` (only `true`, for a probe). `limitations` can have a row with `surface` `scuba_policies` and
  `status` `not_judged`.
- SARIF carries a notification of level `note`, and OSCAL a remark, that names the collectors the run did not select or
  says that the run was a probe. The CSV of a probe has a closing `row_source` row that says so.
- The handoff gains `unselected_collectors`, and its `quality` gains `selected_collector_count` and
  `selectable_collector_count`, only when the run left collectors out, and `access_check_only` for a probe. The counts
  include a collector that the preflight found blocked and leave out a retired one that an older run still names; the existing list `selected_collectors` holds only those that made
  calls. Its status,
  its limitations and their count do not change.
- The receipt of `auditex report render` gains `evidence_missing`. A missing `blockers/blockers.json` is not named there
  when the manifest records `overall_status` `ok` and `autopilot_quality.blocker_count` 0; `auditex blockers` and
  `auditex_list_blockers` then
  answer `blockers: []` with `evidence_missing: false`. The proof table sets `evidence_missing` only when the report pack
  is missing or it has findings without proof rows, not for an empty register.
- SARIF results: new `physicalLocation`, `partialFingerprints.primaryLocationLineHash`, `auditex.impact`,
  `auditex.remediation` and `auditex.returned_value`; `message.text` now holds title and description; repeated
  `logicalLocations` are written once.
- SARIF: findings that only record missing evidence have `kind` `open` and `level` `none` (before: no kind and the
  severity level).
- SARIF rules: `tags` holds at most 20 entries, and a rule with more has the full list in `auditex.tags`; rule texts
  come from the shipped rule.
- SARIF run: new `invocations` entry and the properties `auditex.run_status`, `auditex.coverage_complete` and
  `auditex.incomplete_surfaces`.
- OSCAL: findings that only record missing evidence have the target reason `other` (before: `fail`), a remark and the
  property `auditex.assessment` `not_assessed`. The result gains the properties `auditex.run_status`,
  `auditex.coverage_complete` and `auditex.incomplete_surface`, and a remark when coverage was not complete.
- SARIF and OSCAL carry platform, tenant name, run ID, dates and coverage of the run, under the active redaction
  profile, also when the manifest and summary sections are left out.
- `normalized/coverage_ledger.json`: a collector that ended `ok` but skipped every read has `coverage_status`
  `not_run` (before: a `complete_*` status), with the shared skip reason or `every_read_skipped` as `coverage_reason`.
- `assurance.score` loses three points for each skipped section, so its `grade` can change.
- `surface_coverage`: `sharepoint_admin` moves from `other` to `collaboration` and `data_exposure`,
  `directory_relationships` from `other` to `identity`.
- The attack path summary and the control simulator no longer count `google.collector_issue`,
  `google.evidence_unknown` and `google.internal_domains_unknown` as weaknesses, as was already so for the Microsoft
  365 equivalents.
- CSV report: new columns after `framework_mappings`, in this order: `returned_value`, description, confidence,
  evidence, disposition, `waiver_expires_on`. The first eleven keep their position, and status stays the recorded
  value. A closing `row_source` row can say that the run fails its integrity check or that its policy assessment could
  not be used.
- JSON report: new top-level field integrity (status, summary), always present, and `policy_assessment_unusable`
  (true, only when it applies).
- The results of auditex report render, auditex export run (built-in exporters) and the MCP report preview gain
  integrity (status, summary). The exit status does not change.
- `evidence_missing` of a report can name `model_assessment.json` and an unreadable normalized file.
- Local OSCAL: the uuid of observations and findings and the subject-uuid are scoped to the tenant, or to the run
  without a usable tenant identity. They change once; shareable exports are unchanged.
- Verify-pack result: new field `expected_digests` (for each supplied value: expected, matched). New issue codes
  `file_not_in_checksums`, `manifest_source_mismatch` (field, helper) and `expected_pack_manifest_sha256_mismatch`.
  New option --expect-pack-manifest-sha256.
- Verify-pack: an expected digest that is empty or not 64 hexadecimal characters is a usage error with exit status 2.
  An empty value was skipped before, and a malformed one gave a mismatch with exit status 1.
- `permissions.json` and the MCP permissions ledger: each collector row gains `permissions_checked`, and counts gains
  `collectors_with_unchecked_permissions`.
- `handoff.json`: counts gains `observed_sharepoint_admin_rest_requests`. `reviewer_summary.known_limits` now also
  holds the limitations found at handoff time when the report pack lists limits of its own.
- SARIF result property and OSCAL observation property `auditex.evidence_total`: the number of evidence references,
  only when there are more than ten.
- `verify-pack`: `stale_accepted_risk` is also raised for an accepted risk whose `expires_on` has passed since the
  pack was written; `stale_count` and `findings` include it. The result of the same pack can therefore change with
  time.
- `auditex report customer-pack` and the MCP pack tool refuse a run whose `bundle-hashes.json` would have to be masked
  (exit status 2). Such a pack was written before and could not be verified.
- The package no longer holds the file `report-sections.json` in `configs/`; nothing read it.
- Raw `security.directoryAudits` rows lose the old and new values of properties that no rule reads, and
  `additionalDetails`. The property names stay.
- Shareable output: `ip_address`, `ipAddress`, `serial_number` and `serialNumber` hold a pseudonym, and the name
  fields of owners, members, principals and targets of type user hold one as well.
- Shareable output: the name fields of OneDrive sites, of `translation_catalog` rows about people, of
  `directory_relationship_objects` of type user and of Gmail send-as addresses hold a pseudonym, and so does the account
  name in a OneDrive address. Google account ids and the ids of role assignments, role schedules and consents are
  `Id <digest>` wherever they are quoted, for example `google.admin_2sv_not_enrolled:Id <digest>`. The run folder keeps all of
  them as read.
- With just `-h` or `--help`, `auditex summarize`, `auditex blockers` and `auditex diff` print help to stdout and
  exit 0. They used to exit 2. Missing run arguments still exit 2. To name a run directory called `-h` or
  `--help`, use `./-h` or `./--help`.
- `auditex` with an unknown first word exits with status 2 and prints `auditex: unknown command; run auditex --help
  for the list`.

- `schemas/model_assessment.schema.json` (version `2026-11-27`) now requires exactly the six `gws_*` projection sections
  in a Google Workspace assessment and binds policy ids to the envelope baseline. `auditex` already refused files that
  break either rule, so no valid file is refused and no written field changes; a check with the schema alone is stricter.

#### Notifications

- Exit code: `auditex notify send --execute` returns 1 for the statuses `failed`, `blocked` and `partially_sent` (0
  before); `sent`, `commented` and `deduped` return 0. The preview without `--execute` still returns 0.
- Notification payload, new fields: `contract_status` (`valid`, `invalid` or null), `contract_issue_count`, `as_of`
  and `created_utc` (from the manifest, null when absent).
- Notification payload: `finding_count`, `open_count`, `accepted_count`, `blocker_count` and `coverage_gap_count` are
  null when no source of the run recorded them; they were 0 before.
- Notification result, new status for the smtp sink: `partially_sent`, with `refused_recipient_count` and `reason`.
- Notification result for jira and github: a 2xx reply that names no issue key, issue number or comment id is `failed`
  with a `reason`; it was `sent` or `commented` with a null key or number before.
- Notification preview (`auditex_notify_preview` and dry run): an unknown sink gives status `blocked` with a reason
  that lists the sinks; it was `planned` before. The reason text of the blocked result for an unknown sink changed as
  well.
- The payload JSON inside a Jira or GitHub ticket can hold fewer `action_plan` rows, and then has the additional field
  `action_plan_rows_left_out`; when even that is too long the ticket holds the summary only. The payload in the
  command's own result stays whole.

#### Commands and runs

- An empty run folder argument (`""`, as an unset shell variable gives) is refused with exit status 2 and `Refusing
  <argument>: unsafe input.`, where `<argument>` is `run-dir`, or `compare`, `baseline` or `current` for those options. It
  was read as the current directory. Six `report` commands, `probe summarize` and `notify send` exited 0 even when that held
  no run. Inside a run folder `report ce-plus`, `customer-pack` and `explorer`, `export run`, `assess`, `explain` and
  `compare` did too. `.` still names the current directory.
- Response features: `response_message_trace_cmdlet` of the probe is `supported` when the module can open a session; its messages
  changed. `user_audit_history` without `--since` and `--until` is refused with `missing_argument`.
- Manifest, additive: `resumed_utc` on a resumed run. Changed meaning: `created_utc` of a resumed run stays the date
  of its first session instead of the resume date.
- Manifest: a Microsoft 365 replay records `as_of` when `--as-of` was given.
- `summary.json`, additive: `collected_at` on the row of a collector carried forward; its message says when it was
  read. `summary.md` has a `Resumed:` line on a resumed run.
- `summary.json`: a checkpointed collector whose earlier result does not stand, and that the resumed session does not
  run, has a `failed` row with the reason (`error_class` `incomplete_evidence` unless the checkpoint names one).
- `checkpoints/checkpoint-state.json`, additive: `tenant_id` on live Microsoft 365 runs, written before the first
  read.
- `normalized/bounded_samples.json`, additive: records of `kind` `time_window` (key `time_window:<collector>.<list>`,
  `rows_collected`, `since`, `until`). The raw `signIns` and `directoryAudits` sections carry `time_window`.
- New rule reason `time_window_limited:<collector>.<list>` with status `not_assessed` for `security.risky_signin` and
  `security.privilege_change_event`.
- `api-inventory.json`, additive: `observed_ledger.log.interrupted_lines` and `safety.interrupted_log_lines`, present
  only when a line was cut off.
- New audit log events `run.log_line.interrupted` (`file`, `text`) and `run_lock.unavailable`. `run.aborted` is no
  longer written when the preflight blocks every collector; that run is finalised with blockers, gaps and
  `validation.json`, and still exits 1.
- CE+ practice run: `evidence_collected_utc` and `evidence_age_days` are `null` for an offline replay without a given
  `--as-of` date, and use `as_of` before `created_utc` otherwise.
- Exit status 2 instead of 0: offline replay of a file with no collector section (both platforms); Microsoft 365 runs
  with an unknown name in `--collectors` or `--exclude`, an unusable `--since`/`--until` window or a missing `--env`
  file.
- Exit status 2 instead of 1 with a traceback: a tenant or run name that is no folder name, and a missing `--config`
  file.
- New refusals with exit status 2: a run folder in use by another process, a run folder started with another tenant
  ID, and a resume of a folder that records no tenant.
- Additive: new `not_reassessed` reason `run_evidence_overlaps` in `compare` and `gate-drift`, given when the later
  run was resumed and its `created_utc` is not later than the baseline's `resumed_utc`, else `created_utc`.
- Changed meaning: `compare` orders a resumed run by `resumed_utc`, and `gate-drift` checks the run order by it.
  Additive: `resumed_utc` on the run rows of `compare`, and `baseline_resumed_utc` and `current_resumed_utc` in a
  `run_order_invalid` result. The compare markdown prints both times.
- Changed meaning: the OSCAL result `end` of a resumed run is `resumed_utc` plus `duration_seconds`.
- Additive: `observed_ledger.log.interrupted_requests` in `api-inventory.json`, present only when an interrupted line
  was a `GET`. `safety.observed_log_complete` is false in that case, while `safety.read_only` can stay true. Until now
  `read_only` true implied a complete log.
- Additive: `collected_at` on a collector in `checkpoints/checkpoint-state.json`, and on the `summary.json` row of a
  collector that was read again but kept earlier evidence.
- `created_utc` of a resumed run is the earlier of the manifest's date and its earliest collector checkpoint.
- A run folder that names more than one directory ID is refused on resume with exit status 2 and a message of its own.
- `run.log_line.interrupted` is no longer written for `audit-debug.log`, whose unfinished line is ended in place, nor
  for a row that only lacked its line break.
- `validation.json` and recomputed validation: `invalid_json_artifact` is now also raised for a file under
  `normalized/` or `ai_safe/`, for `findings/findings.json` and for the file that `coverage_path` names when the file
  exists and is not JSON of its shape. No new code.
- `missing_manifest_artifact` is now also raised for `findings_path` and `coverage_path` (`details` holds the field
  name). A run finalized earlier fails validation only if such a file is really damaged or missing.
- Hash check: a `bundle-hashes.json` that lists a path twice, or holds a `sha256` value that is not 64 lower-case
  hexadecimal characters, has status `invalid` (before: `verified` or `mismatch`). A row that spells a path in another
  way than finalization does (`./summary.json`) counts as `missing`.
- Resumed Microsoft 365 runs: the audit log event `collector.progress.kept` with `collector`, `item_count` and
  `read_since`. The checkpoint and the `summary.json` row of `mailbox_forwarding` have the existing field
  `collected_at` when mailboxes were taken over, and `created_utc` is no later than the oldest of them.
- `checkpoints/mailbox_forwarding-progress.jsonl`, in the folder of an interrupted run. A finished run holds it only when
  its sweep ended partial without using every stored mailbox.
- On standard error, `Refusing <field>:` is followed by `the disk is full or its quota is used up.`, `the disk
  is read-only.`, `the disk reported a read or write error.` or `too many files are open.` for storage errors. The
  exit status stays 2.
- The constant notice in `audit-debug.log` now reads `INFO: Evidence index read in place, without a temporary copy.`

- Google Workspace assurance reports policy collection under security and governance, and SSO assignments under identity
  and security. Activity collectors contribute audit-log coverage. Breach activity also contributes security coverage, and
  token authorization activity contributes apps coverage.

#### Devices, detection and scores

- `secure_score.low_overall` compares the score before it is rounded. Its `returned_value` ends in `(under 50%)` for a score
  that is below half and rounds to 50%. `baseline_alignment.secure_score.overall.percentage` stays rounded.
- `baseline_alignment.secure_score` chooses the latest dated score by UTC instant and ID. Conflicting or unreadable
  control readings have `microsoft_state: no_data` and `agreement: no_microsoft_data`.
- `os_lifecycle_unknown_reasons` in `device_posture_summary`: macOS 14 devices now count under `release_not_in_table` (they were
  past end of life), and so do iOS and iPadOS 15 and 16 devices (they were supported).
- An iPhone on iOS 17 now raises `intune.device_os_end_of_life` (medium). It read as supported, because iPads still get updates. New
  optional field `apple_device` (`iphone`, `ipad` or null) on the normalized device, from `operatingSystem` and `model`, and new
  reason `apple_device_type_unknown` in `os_lifecycle_unknown_reasons`.
- `os_lifecycle_table_verified_on` is `2026-12-25`. The end dates of Android 7, 8, 9, 10 and 13 changed; the state did not.
- `intune.device_os_end_of_life`: medium instead of high for Windows build 14393, whose `extended_support_until` is `2029-10-09`.
- `framework_mappings.mitre_attack`: `T1685` replaces `T1562` (`intune.defender_av_off`, `intune.defender_realtime_protection_off`,
  `detection.no_alert_policies`), and `T1685.002` replaces `T1562.008` (`detection.unified_audit_log_disabled`,
  `detection.mailbox_audit_disabled`, `detection.mailbox_audit_bypass`). MITRE revoked the old identifiers.
- `baseline_alignment` `rule_statuses[]`: an `accepted_risk` entry can now have `evaluated` false and a `reason`, when
  the rule's evidence was incomplete. Before, `evaluated` was always true there. `rules_evaluated` in the Cyber
  Essentials `evidence` counts follows.
- `baseline_alignment.frameworks.cyber_essentials.controls[]`: `not_assessed_reasons` can now also appear on an
  `accepted_risk` row.
- CE+ practice run: a waived rule with incomplete evidence reads `not_evaluated` with its reason, and the requirement
  stays `gap_accepted` with the flag `missing` and the reason in `unknown_reasons`.
- `baseline_alignment.secure_score.controls[].auditex_state`: new values `not_assessed` and `accepted_risk`.
  `no_finding` now means that every mapped rule was evaluated and found nothing.
- `baseline_alignment.secure_score.controls[].agreement` and `agreement_counts`: new value `auditex_not_assessed`. A
  waived finding now gives `agrees` or `auditex_only`; before, it counted as no finding.
- `normalized/defender_av_objects.json`, `defender_av_summary`: new field `state_out_of_date`.
- `normalized/sharepoint_permission_edges.json`: new optional fields `target_user_principal_name` and `target_email`,
  filled only from a bundle that holds site permissions.
- New `not_assessed` reasons: `platform_unknown_for_<n>_devices`, `defender_state_out_of_date_for_<n>_devices`,
  `update_ring_only_notifies`, `update_ring_mode_not_returned`, `site_principal_address_not_read`,
  `service_issue_status_not_returned`.
- `os_lifecycle_unknown_reasons` in `device_posture_summary`: new reason `lifecycle_table_out_of_date`.
  `jailbreak_unknown` now includes devices of unknown platform that report no jailbreak value; they were in
  `jailbreak_not_applicable`.
- `intune_depth.update_ring_deferral_excessive`: new evidence reason `update_ring_only_notifies`, where
  `install_delay_days` is null, `returned_value` also has `automatic_update_mode`, and the title differs when it is
  the only reason.
- New finding ids `app_credentials:service_principal:<object-id>:<secret_expired, secret_expiring,
  secret_long_validity, certificate_expired or certificate_expiring>` under the existing rule ids.
- `auditor_score`: `score` is at most 74 and `grade` at most `usable` for a run that is partial or has coverage gaps.
  `evidence_depth`, `finding_confidence` and `report_usability` no longer count findings that only record missing
  evidence. `finding_count` and `unsupported_claim_count` still count every finding.
- `report_qa.checks.every_finding_has_evidence` and `all_findings_high_confidence` are false when there are coverage
  gaps and every finding only records missing evidence.
- The title of the detection signal `mailbox_audit_bypass_clear` changed. Its name did not.

#### Microsoft 365 collection

- `validation.json`, additive: `details` of an `observed_call_outside_declared` warning has `sharepoint_admin_rest`, up
  to five undeclared SharePoint administration calls. Before, they were only counted. The gate warnings name them too.
- `copilotUsageReports` of `copilot_governance`: `id` and `reportPeriod` are `D28` instead of `D30`.
- `auth_methods` declares `AuditLog.Read.All` instead of `Reports.Read.All` in the capability matrix, the permission ledger and
  the set-up guide. The `sentinel_xdr` and `defender_cloud_apps` descriptions and permission notes changed.
- Raw `intune_depth.deviceConfigurationAssignments`: when assignment reads failed, new `failed_operation_count` and
  `status` (`partial`, or `failed` when no list was read). When none was read it also has `error` and `error_class`,
  so a replay marks the read as failed.
- Raw `mailbox_forwarding.messageRules` and `mailboxSettings`: new `collection_truncated` and `truncation_reason`
  (`operator_limit`) when `--top` cut the sweep. The `users` coverage row is then `partial` with `collection_limit`,
  so such a run is partial; before, `--top` had no effect on this collector.
- Coverage rows of reads that were not sent because of an announced wait are `failed` with the existing error class
  `graph_http_429` and an error that begins with `Not sent:`.
- The `mailFolders:<user>` coverage rows of `mailbox_forwarding` are `section_scoped`: a mail folder that was not read no longer
  makes the collector `partial`. The gap is listed as `mailFolders` with the reason `mail_folder_permission_not_granted`, or
  `read_failed`. The section gap of a read that is made once per object is named without the object.
- Breach signal `m365.mail_forwarding_rule`: `partial` instead of `clear` when one of the rules it maps
  (`mailbox_forwarding.external_inbox_rule`, `mailbox_forwarding.hide_from_user`, `exchange.mailbox_forwarding_configured`,
  `exchange.transport_external_redirect`) could not be judged; `limits` names the rule and its reason.
- `auditex compare` and `gate-drift`: new reason `section_gap:<reason>` for a finding on a refused or cut read when the other run
  names the same section as a gap.
- When `mailbox_forwarding` completed in the other run, `auditex compare` and `gate-drift` judge a finding on an inbox rule
  (`mailbox_forwarding.external_inbox_rule`, `mailbox_forwarding.hide_from_user`, `breach.inbox_rule_*`) on the record of that
  rule there; otherwise the reason stays `collector_<status>`. It is `resolved` when the rule is gone or off, and
  `not_reassessed` when that rule could not be judged, or with `rule_inputs:mailbox_not_read` when the mailbox was skipped or its
  user is listed without a read. `auditex compare` calls it `new` when the baseline read the mailbox and does not hold the rule,
  and `newly_assessed` when the baseline could not judge it; `gate-drift` counts both as new.
- `auditex compare`: a breach finding whose event is older than the baseline is `newly_assessed` when the baseline's audit read
  has the state `not_assessed`. `gate-drift` counts it as new.
- `breach.inbox_rule_forward_and_hide` has the reason `inbox_rule_recipient_not_read` for a rule that hides mail and whose
  recipient cannot be judged.
- `blockers/blockers.json`, `diagnostics.json` and the collector findings of a Microsoft 365 run: a read that is made once per
  object, was refused with the same class for at least ten objects and succeeded for none is one row and one finding. The
  row's `item` is `<read>:*`, such as `messageRules:*`, its `endpoint` has `{id}` in place of the object, and its new field
  `refused_read_count` holds the number. The finding cites that row and states the number in `error`. `coverage.json` keeps
  a row for each object. A user without a mailbox (`reason` `no_mailbox`) raises no blocker.
- Coverage of a probe and of the check before a run: the `users` row of `mailbox_forwarding` is a `bounded_sample` of at most 500
  users, and the `breachAudits` row of `security` one of `--top` events for each activity. A run reads both as before.
- Coverage rows of `mailbox_forwarding`: an answer that holds only an error object now has `incomplete_evidence`
  instead of `malformed_response`; an answer without a rule list keeps `malformed_response`. Unreadable mailbox
  settings are `failed` instead of `ok`. `duration_ms` is the time of the shared batch.
- `intune_depth.policies_without_assignments` reads `not_assessed` with `policy_assignments_not_read_for_every_policy`
  when profiles exist and no assignment row was read.
- New audit log events: `graph.request.throttle_wait` (`services`, `wait_seconds`, `mode`),
  `graph.request.throttle_hold` (`urls`, `services`, `remaining_seconds`, `mode`) and `graph.batch.failed` (`urls`,
  `error`, `error_code`). `graph.request.retry` has the new reason `token_refused`. `run.started` records `page_size`
  as null when none was given.
- `blocker_kind`, `blocker_reason` and `next_step` keep their values, but some collectors now get another one
  (`auth_scope` or `runtime` instead of `tenant_policy`, `license` or `service_absent`).
- `raw/app_credentials.json`: `applicationCredentials` and `servicePrincipalCredentials` gain `result_limit`,
  `collection_limit_reached`, `collection_truncated`, `truncation_reason` and `bounded_sample`. New sections, written
  only when the read left a gap: `servicePrincipalSignInActivities`, `applicationOwners`,
  `applicationFederatedCredentials` and `servicePrincipalOwners`, with `item_count` and the error or cut markers.
- `app_credentials`: with `--top` the collector is `partial` when a list was cut. `federated_credentials` is null,
  where it was an empty list, when the client could not read it. `capability_gated` stays on a failed sign-in report
  row only; `coverage_note` has new wording and also appears when the report was cut.
- `raw/`, `chunks/` and `raw/sample_input.json`: rows of `securityAlerts`, `xdrAlerts`, `deviceConfigurations`,
  `deviceConfigurationProfiles` and the eDiscovery `cases`, `searches` and `operations` keep only a fixed field list.
  The other Graph fields are removed; the findings cannot be fixed otherwise. The normalised records do not change.
- `sentinel_xdr`: coverage rows carry the fields of the shared runner (`result_limit`, `page_count`,
  `collection_truncated` and so on), and long lists use `chunk_files`. A reply without its list, here and in
  `defender_cloud_apps`, has `error_class` `incomplete_evidence`.
- `purview` and `ediscovery` rows and sections of retired operations: `command` is null and `command_variants` is
  empty. eDiscovery rows gain `optional`. A resumed Purview export row carries `checkpoint_resume: true` and the item
  count of the older run.
- `capability-matrix.json`: `exchange` (was `supported_effective_role`, `command_toolchain_required`) and `purview`
  (was `supported_exact_scope`, `blocked_by_scope` or `blocked_by_role`) are `not_applicable` with the reason
  `m365_cli_not_used` and no missing permissions.
- `configs/collector-definitions.json` and the MCP collector list: `command_collectors` is empty for `purview`,
  `ediscovery` and `exchange`, and `holdPackages` is gone from the eDiscovery `query_plan`.
- Probe `summary.json`: tool and guard rows have the status `ok` or `failed` (was `supported` or `blocked`) and can
  carry `error_class`. `capability-matrix.json` and `toolchain-readiness.json` keep their words.
- `auditex probe live`: exit code 2 for an unknown `--surface` name, and no run folder.
- Response runs: a result at the 5,000-row limit gives `overall_status` `partial`, exit code 1, and coverage ledger
  `partial_success` with the reason `result_limit_reached`. The payload gains `collection_truncated` and
  `truncation_reason`. A lone `--since` or `--until` is a `missing_argument` blocker. A dry run plans one Exchange
  command where it planned two.
- `observed_ledger.instrumentation.power_platform` and `observed_ledger.instrumentation.power_bi` in
  `api-inventory.json`, always false.
- Power Platform coverage rows (`type: bap`) carry `method` (GET, or POST for `tenantSettings` and
  `environmentCreation`). In `api-inventory.json` these two calls now read `method: POST` with `access_mode: read`;
  they are not counted as mutating calls.
- A `tenantSettings` answer of `power_platform` without any of the three service switches has status `skipped`,
  `section_scoped: true`, reason `power_platform_service_switches_not_returned` and no rows. It used to be `ok` with
  one row of nulls. The collector's status does not change because of it.
- `business_connector_count`, `non_business_connector_count` and `blocked_connector_count` are null in the raw
  payload, and absent from the normalised record, when a connector group cannot be counted.
- A Power Platform list with an entry that is no object has status `failed` and error class `incomplete_evidence`.
- New rule reason `accepted_domain_type_not_returned` for `exchange.dkim_signing_disabled`.
- A failed Exchange Online connect has error class `session_not_connected`; it could be `command_not_authenticated` or
  `command_error`. Exchange Online reads that are not started after two unanswered ones have the same class, status
  `failed` and `duration_ms` 0.
- `command.completed` events of the DLP policy, DLP rule and Defender rule reads have no `stdout_sample`;
  `stdout_bytes` stays.
- New audit event `collector.exchange_session.stopped` with `error_class`.

#### MCP server

- New field `unreadable_artifacts` (list of run-relative paths, only when a file cannot be read) in
  `auditex_list_blockers`, `auditex_api_inventory`, `auditex_permissions_ledger`, `auditex_summarize_run` and the
  commands `auditex blockers`, `auditex summarize`, `auditex report api-calls` and `auditex report permissions`. The
  damaged value is left out, `evidence_missing` is set, and the API inventory gives `present: false`. A handoff over a
  damaged API inventory reads `incomplete`.
- New fields `run_status` (null when the run's `summary.json` cannot be read) and `partial_workload_notice` in the
  result of an MCP tool whose command reported its run folder.
- New `error_class` value `command_running` from an MCP tool that runs a command, while another command is running;
  `returncode` is null and nothing was started.
- `auditex_local_answer` no longer returns the top-level `text`; `fields_omitted: ["text"]` says so. The stored
  `local_answer.json` and its schema are unchanged.
- `auditex_summarize_run` drops more than before for a run whose summary does not fit one response: sections as
  before, then the lists and objects inside `manifest` and `metadata`, then the fields of `summary` that also stand at
  the top of the answer (`provider_scorecard`, `coverage_gaps`, `surface_coverage`). Each is named in
  `omitted_sections`.
- Run-summary citations and local artifact hints identify the file that supplied each section, including normalized
  coverage and authentication files. A summary whose JSON root is a list is reported as unreadable evidence.
- On page 2 and later of a cut MCP result, `summary`, `compare_context` and `status_reasons` can be `{"omitted": true,
  "field": NAME, "bytes": N, "page": 1}`, and `result_verdicts` leaves out the values of a field that page 1 shows
  whole.
- MCP pagination gives a complete result one page even when a later page is requested first. The error retains the
  run verdict fields. Omitted verdict sizes count compact UTF-8 bytes.
- `tenant_text_paths` of the comparison tools lists the leaf paths of `drift_summary`, `finding_delta` and
  `risk.top_open_findings` instead of `/**`; Auditex's own values there are no longer fenced. The proof table and the
  handoff gain paths for finding ids and waiver text.
- A cut `stdout` or `stderr` holds its start and its end with `…<N chars omitted>…` between them, and the text of
  `result_truncated.rest` changed.

#### Set-up and guides

- New coverage row in `exchange_policy`, written only when the read gives no domain: `name` `initialDomain`, `type`
  `graph`, `endpoint` `/domains`, `status` `failed`, `error_class` from the Graph classification (for example
  `insufficient_permissions`) or `incomplete_evidence`. The matching diagnostic recommends `Directory.Read.All`.
- New `customer_reason` text for `exchange_policy` with `error_class` `insufficient_permissions`: it names the initial
  domain read and `Directory.Read.All`.
- `required_permissions` of `exchange_policy` and `power_platform` is now `["Directory.Read.All"]` (before: empty),
  and `mailbox_forwarding` adds `Directory.Read.All`. In the capability matrix `exchange_policy` keeps
  `supported_effective_role` when the permission is granted. Without it the row lists the permission in
  `missing_permissions`.
- `minimum_role_hints` and the role recommendations no longer contain `Exchange Reader`, `Intune Reader` or
  `eDiscovery Reader`.
- Probe folders of the default surface no longer hold `windows365` rows or `raw/windows365.json`; they appear when the
  surface is named.
- `raw/windows365.json` of a probe that names the surface comes from Microsoft Graph v1.0 (before: beta), so it no longer
  holds the fields that only beta has. The three coverage rows name the path, such as
  `/deviceManagement/virtualEndpoint/cloudPCs`, in `endpoint` (before: the full beta address). `api_version` was already
  `v1.0`, which is now true.
- Toolchain row `exchange_online_module`: an unreadable answer is `blocked` with `error_class` `toolchain_unavailable`
  (before: `supported`).
- `auditex setup-guide m365 --format json`: new field `exchange_permission_grants` (list of `api`, `permission`,
  `note`); `exchange_application_permissions` is unchanged; `minimum_role_hints` is always `["Global Reader"]`. In
  Markdown the heading `Role Hints` is now `Directory Role`. When the Power Platform collector is selected,
  `scope_warnings` lists `Management application (Power Platform)` as `write_capable` and
  `provider_assertions.broad_permissions_recorded_as_scope_risk` is `true`. Markdown displays that warning.
  Google Markdown gives OAuth desktop consent or domain-wide delegation instructions according to `auth`.
- `auditex doctor --json`: in a source checkout `venv` has a new field `error` (for example `venv_incomplete`,
  `venv_python_missing`, `python_too_old`; null when ready), and its `status` can be `untested`. A local command that
  cannot be started gives the error `command_not_started`.
- Exit status 2 of `auditex guided-run` when the audit was saved but the requested report could not be written.
- Exit status 2 for an explicit `--permission-hints` file that is not valid JSON, cannot be read, has no
  `collector_permissions` object or holds an entry that is not an object.
- `verify-pack` result: new field `notices` (list of text), also from the MCP tool.
- `data-handling.json`: new field `provider_assertions.basis` (`declared`). `write_capable_scopes` can hold
  `Sites.FullControl.All (SharePoint)` and `Management application (Power Platform)`, and `scope_risk` then reads
  `write_capable_scope_present`.
- `data-handling.json`: a run whose token holds `Group.Read.All` and no write-capable scope reads
  `content_capable_scope_present` instead of `read_only_scopes`.

#### SCuBA parity checks

- A `2026-11-05` assessment may hold the reason text that 1.3.0 to 1.5.0 wrote for an empty DNS answer (MS.EXO.3.1,
  MS.EXO.4.1 to 4.4), and a Google Workspace assessment may hold the reason text that 2.1.0 to 2026.12.1 wrote for a
  met answer from the admin log. Both validate.

#### Release checks and verification

- Auditex verify (`auditex.verify/1`): no field, status or exit code is added or removed. When at least one SBOM is
  present, `checks` can hold an extra `sbom` row with status `not_checked` whose `subject` is a wheel or sdist that no
  SBOM describes; with `--require sbom` that gives exit 2 where it used to be 0.
- Auditex verify: a malformed SBOM gives an `sbom` row `not_checked` (it was a traceback with exit 1).
- Auditex verify: a `tag` row in another project's checkout is `not_checked` when `--repo` is not given (it was
  `mismatch`, exit 1, for an unsigned, lightweight or otherwise signed tag).
- Auditex verify: an `attestation` row is `mismatch` when the certificate names no deployment environment or one other
  than `pypi`.

#### Local answer and secrets

- `local_answer.json`: `frames_version` is now `answer-frames-v2`. The schema still admits `answer-frames-v1`, so a
  saved answer passes bundle validation, but the report section and `auditex_local_answer` refuse it as made by
  another Auditex version until `auditex explain` is run again.
- `local_answer.json`: `items[].text` always holds the severity and the reason when they are catalogue text, and every
  remediation step once one is shown. `summary.text` always opens with the counts, the number of checks and, when
  above 0, the number not assessed. `selection` still holds only what the model chose.
- The partial-coverage line changed from "Partial: the rules assessed N of the T ..." to "Partial: this answer covers
  N of the T ..." in the local answer and "Partial: this report covers N of the T ..." in the Google report section.
- `normalized/auth_context.json`: `token_claims.freshness.status` is `stale` from 300 seconds before expiry (before:
  3600 seconds). The values stay `fresh`, `stale`, `expired` and `unknown`.
- `auditex explain` keeps exit status 2 when the answer cannot be saved, but now prints the finished answer first. A
  sealed answer, a symbolic link or a folder that cannot be written is refused before a model is downloaded or run.


## Breach sweep block (optional, additive)

`reports/report-pack.json` may carry `breach_sweep` (closed sub-schema in `schemas/report_pack.schema.json`), built by
`azure_tenant_audit.breach.report` from the signal catalogue (`configs/breach-signals.json`), the findings, the coverage
ledger and the normalised snapshot. Microsoft 365 and Google Workspace runs write it; probe runs do not, and neither
does a run that collected none of the evidence any signal reads. A bundle without it stays valid.

| Key | Meaning |
|---|---|
| `window_days` | The breach window used (`--breach-window-days`, default 30). |
| `audit_span` | `window_start`, `window_end`, `days` (whole days covered), `complete`, and when the log's retention is known `covered_start` and `retention_days`, of the audit-log read; null when the run had none. |
| `counts` | Signals by status: `found`, `clear`, `partial`, `not_assessed`. |
| `signals[]` | `id`, `provider` (`m365` or `gws`), `title`, `wave`, `status`, `reason`, `finding_count`, `finding_ids` (first 10), `supporting_finding_ids` (first 10), `limits`, and optional `accepted_finding_count` and `context_rows`. |

`status` is `found` when a breach rule of the signal has an open finding (a signal without a breach rule uses
its mapped hygiene rules, and the mail signal also counts its external forwarding rules); `clear` only when every section and audit stream the signal needs was read in full for the
window; `partial` when it was judged on less than asked (`retention_limited:<days>`, `activity_stream_missing`,
`audit_span_short:<days>`, `collector_partial:<c>`, `collection_truncated`, `events_read_incomplete`); otherwise
`not_assessed` (`collector_not_run`, `collector_blocked:<c>`, `section_absent`, `invalid_window`, `subject_scoped`,
`activity_read_failed`, and the per-rule reasons listed in the guide). A bundle written before every signal had
its rules can also carry `wave_2_planned`.
A waived finding does not make a signal `found`. The row then carries `accepted_finding_count` and the limit
`waived_findings:<n>`, so a `clear` that rests on a waiver shows it. `audit_span` is null when every stream of the
audit read failed.
For the partner signal, a short read without a recorded addition gives `not_assessed` with `audit_span_short:<days>`.
An observed addition gives `found` and retains the short-span reason in `limits`.

The partner signal supplies one `context_rows` entry per configuration with a boolean `is_service_provider: true`.
Each entry carries the bundle-relative `artifact_path` `normalized/cross_tenant_partner_objects.json`, a
`json_pointer` of the form `/records/<i>` into that file, and the message
“service-provider partner configured; this alone does not prove an active GDAP/DAP grant”.
These observations leave the signal’s status and finding count alone. Missing or non-boolean flags are unknown.
The Google super admin signal supplies one entry per in-window super admin grant to an address that matches no super
admin the run read. It points into `normalized/google_breach_events.json`, and its message gives the time of the grant.
Older signals without `context_rows` and older context rows without `artifact_path` remain valid.

`auditex_summarize_run` lifts the block to the top level
of its result and never drops it; under the 48 KB cap it keeps each signal's id, status, reason and finding counts. The Markdown and
HTML reports render it as the `breach_sweep` section. See
[the breach sweep guide](../guides/breach-sweep.md).

## Required root artifacts

Every successful bundle must contain:

- `run-manifest.json`
- `summary.json`
- `reports/report-pack.json`
- `index/evidence.sqlite`
- `ai_context.json`
- `validation.json`

Finalization also writes `bundle-hashes.json`, the SHA-256 of each non-excluded artifact (see "Bundle hash manifest"). It is not a required artifact, so bundles finalized before it existed stay valid.

`validation.json` is built last and records the contract version, required artifact list, issue count, and issue details. The final `run-manifest.json` mirrors this with `schema_contract_version`, `contract_status`, and `contract_issue_count`.

An evidence file that is there and is not JSON of its shape fails validation with `invalid_json_artifact`: every file under `normalized/` and `ai_safe/`, `findings/findings.json`, and the file that the manifest's `coverage_path` names. When the manifest names a `findings_path` or `coverage_path` that does not exist, the issue is `missing_manifest_artifact`.

The finding register accepts both a list and the historical `{"findings": [...]}` wrapper. A non-object list entry raises `invalid_finding_row` with its index. Malformed findings in `reports/report-pack.json` raise `invalid_report_pack_findings`, including when the proof table is absent. The manifest's `coverage_gaps`, `section_gaps` and `truncated_lists` fields are optional list containers. If a present container has another type, validation reports `invalid_manifest_gap_container` and still checks the coverage evidence for unrecorded gaps.

Current bundles may also stamp `provider_adapter_version` and `api_inventory_recorder_version`. These are internal conformance markers for the shared provider finalization path, not customer-facing contract breaks.

Microsoft 365 and Google Workspace bundles record `run_dir` in the manifest, checkpoint and SQLite index as the name of the run folder. Resume events use that same name. An offline `run.started` event records the sample's filename. Absolute paths in recorded command lines and absolute waiver paths appear as `<local-path>/<file name>`. A relative waiver path is kept as supplied. Offline fixture provenance records the names of the lab seed run and its manifests.

PowerShell readiness and launch diagnostics identify the executable by name. Paths in local module lookup errors are reduced to filenames. Errors opening a Google OAuth client file describe the problem without the file path. Console diagnostics may still identify local paths.

Bundle writers preserve paths, URL query values and policy text in tenant evidence as read. A resumed run updates the checkpoint's `run_dir` before sealing the bundle, including when every completed collector is carried forward. It appends to existing audit logs, where rows written by earlier versions may still contain absolute paths. The customer pack reduces absolute `run_dir` and `waiver_path` values when packaging an older bundle.

Tenant identity is mirrored in the manifest, summary, report summary, AI-context
run metadata and SQLite `run_meta`. `tenant_id_requested` preserves the operator's
input; `tenant_id` contains the canonical observed UUID for Microsoft 365.
`tenant_identity` records status, source artifact pointers and conflicts.
`verified` means the recorded organization/token tenant observations agree;
it does not authenticate a saved bundle or verify a token signature. Input
labels and aliases alone produce `unknown`; explicit synthetic fixtures retain
that status. Google Workspace runs leave `tenant_id` and `tenant_id_requested` unset.
Conflicting evidence or mirrored metadata invalidates a bundle. Comparisons, explorers and drift gates reject
conflicting Microsoft 365 identities and different established tenant UUIDs, while allowing renamed labels for the
same UUID. Google Workspace compare and drift match the recorded domain label case-insensitively, including for
older bundles. When no distinct domains are recorded, the existing legacy tenant-label fallback applies. The basis
is recorded in `compare_context.identity_basis` and `legacy_fallback`. Compare and drift withhold legacy Google
customer IDs from their output. Shareable SARIF and OSCAL use the recorded Google Workspace domain for stable
deduplication when an export fingerprint key is configured. Without a domain, deduplication is scoped to the run.

Known-bad or seeded offline bundles may also stamp optional `fixture_provenance` metadata in `run-manifest.json` and `reports/report-pack.json`. This is replay metadata for regression fixtures, not live tenant evidence.

Google Workspace run manifests record `as_of` as an RFC 3339 timestamp. It is the replay's
evaluation instant for offline runs and the collection end for live runs. Assessments of
older live bundles derive it from the recorded start and duration when both are valid. A
Microsoft 365 replay records `as_of` only when `--as-of` was given; a live Microsoft 365 run records none.

New bundles also include `data-handling.json`, `audit-plan.json`, and `api-inventory.json`; validation keeps the required artifact list stable so older bundles remain readable.

## Evidence eligibility at projection boundaries

The following is the internal contract for adapters and their consumers. It does
not change public JSON, migrate old bundles, or itself change a verdict.
The table states the rules that the markers of the projections (`collection_status`,
`complete` flags, unusable entries) follow. A consumer checks that the scope, time, type, precedence and every
required read satisfy its own policy before reducing evidence. A timestamp from
a different read is not a substitute. Unknown time cannot prove a time window.

| Input state | Eligible conclusions |
| --- | --- |
| Absent | No value is proved; withhold the affected decision as `not_assessed`. |
| Denied | A failed required read is unknown, even if a value is present. A separately successful observation can still prove a violation or hit when the rule makes it independently decisive. |
| Truncated | A valid observed violation or hit can be decisive where the rule's quantifier permits it; an unseen member may exist, so universal passes and no-hit conclusions require complete coverage. |
| Malformed | The malformed part proves no value. A separately valid observation can be decisive only where the rule permits it; otherwise withhold the decision. |
| Complete-empty | An explicitly successful, complete empty read proves absence within its scope and time. The rule may require a member and fail, or may allow an empty set; emptiness alone is not a pass or `not_applicable`. |
| Complete-valid | Apply the rule to the valid values only after all required reads, scope, precedence and time preconditions are satisfied. |
| Before-change | Read and validate the historical representation under its published contract. Missing read state, scope, time or ambiguous precedence is unknown, not proof of completeness; retain an established decision only when the old evidence actually supports it. |

An observed violation is independently decisive only when the particular rule
requires no other unknown antecedent or overriding precedence to establish it.
Likewise a breach hit can establish a finding within its observed scope without
proving tenant-wide coverage. A universal `met` or breach `clear` requires all
relevant reads and members to be complete, valid and in scope for the required
time window. Existential passes also require an eligible witness. A closed
applicability gate yields `not_applicable` only when its antecedent is positively
proved and the rule specifies that outcome; absent, denied, truncated,
malformed or old evidence alone never proves the gate. SCuBA verdicts remain
solely the value rules' decisions; breach statuses retain their own vocabulary.
`NOT_COLLECTED` remains `{"collection_status": "not_collected"}`. These internal
states are not new public verdicts or required bundle fields.

## Evidence discipline

`model_assessment.json` is an optional root artefact written by `auditex assess`.
Assessment is rules only: the model layer is removed and nothing is called. Current outputs use
`endpoint_host: "none"`, `model_name: "rules-only"` and omit `serving`.
Its schema is `schemas/model_assessment.schema.json` (version `2026-11-27`), listed
by the schema manifest and checked when present by bundle validation. A Google Workspace
assessment uses this version with `baseline: "cisa-scubagoggles-v1.1.0"` and
`scope_post_check: {"status": "not_applicable"}`. The version also accepts
`cisa-scuba-m365-v3.9.1` as a baseline. Every policy id and the projection section catalogue
must match the envelope baseline. `2026-11-27` widens `policy_id` to `^(MS|GWS)\.[A-Z]+\.\d+\.\d+v\d+$`; a
Google Workspace file holds only `GWS.*` ids and the six `gws_*` projection sections of
`configs/scuba-gws-policy-sections.json` (see "SCuBA answers for Google Workspace"). The schema file itself requires
exactly those six sections and binds each policy id to the baseline: `GWS.*` ids to `cisa-scubagoggles-v1.1.0` and
`MS.*` ids to `cisa-scuba-m365-v3.9.1`. A Microsoft 365 run or ScubaGear export assessment
that includes the manual audit retention policy uses `2026-11-27` with `baseline: "cisa-scuba-m365-v3.9.1"`.
Other Microsoft 365 selections use `2026-11-22` with an implicit Microsoft 365 baseline. The in-memory export
assessment includes the same manual row by default and honours explicit policy selections like the file adapter. The historical schema is preserved in `schemas/model_assessment-2026-11-22.schema.json`.
`2026-11-22` is
`2026-11-05` plus the optional projection-section field `rule_view` (`adapter` or `variant`),
which names the value-rule view still built for a `not_collected` section; the schema itself
rejects it on a `projected` section. Beside `rule_view: variant`, optional
`rule_view_omitted_fields` lists, sorted, the recognised settings the rule variant dropped as
unusable (SharePoint: names from its fixed setting list, never values), apart from the model
diagnostic in `detail`. A `2026-11-22`
value-rule answer also cites a section its rule reads beyond the policy's catalogued case sections
(SS 7.1 to 7.3: `built_in_protection_rules`) by its own evidence id after the case's (`e4` there), so
`e1` onwards keep their meaning; `2026-11-05` answers, and `2026-11-22` answers written before
that change, cite the case's sections only and still validate. Both versions are otherwise
validated by the same rules, with one exception kept to `2026-11-05`: an SS 7.1 to 7.3 answer from
the earlier Safe Links writer that cites exactly the five sections it read (`atp_policy_rules`,
`defender_license`, `protection_policy_rules`, `safe_links_policies`, `safe_links_rules`) still
validates, including one on the since-retired `no_rules_configured` cell. A `2026-11-22` file
rejects both: it must cite what the current rule reads and use its current cells. A `2026-11-05`
answer of MS.EXO.3.1 or MS.EXO.4.1 to 4.4 for an empty DNS answer also validates with the
reason text that 1.3.0 to 1.5.0 wrote. In a file of any version, the reason texts that releases
up to 2026.12.1 wrote for a met Google Workspace answer from the admin log, for a Google Workspace policy
left to a manual check, and for MS.SHAREPOINT.1.3 at a restricted sharing level, still validate. Nothing else differs. The known older versions `2026-10-27`,
`2026-10-27.1`, `2026-10-28`, `2026-10-29` and `2026-11-05` use their byte-preserved,
date-named schema files; `2026-11-05` is the most recent of these and never carries `rule_view`.
The five oldest files keep their published `$id`, `.../schemas/model_assessment.schema.json`,
which all five share. The `2026-11-22` and `2026-11-27` schemas have distinct published ids
(`.../schemas/model_assessment-2026-11-22.schema.json` and
`.../schemas/model_assessment-2026-11-27.schema.json`). Auditex selects a schema by the
assessment's `schema_version`. Earlier readers that do not recognise a version reject it.
Malformed or unknown-version optional assessments produce warnings and never change
the deterministic gate result. It contains
`generated_at`, `run_id`, `endpoint_host`, `model_name`, prompt convention
`named-enums-v1`, the pinned `system_prompt_sha256`, totals and policy rows.
Historical model records remain valid, including serving and shadow provenance.
The following attempt/hash descriptions apply to those historical records; current rule rows make no requests.
Each row records claims, limitations, recommendations, `validation_status`, reason,
`latency_ms`, HTTP POST `attempts` (including format, thinking and `cache_prompt` negotiation; at most 5),
`thinking_disabled`, `thinking_stripped`, prompt and response
hashes, and a comparison against mapped `cisa_scuba` baseline alignment in the report
pack (`agree`, `disagree` or `not_assessed`), with `baseline_match` (`exact`,
`version_mismatch` or `none`). Prompt hashes cover the canonical JSON
system/user message array (UTF-8, sorted keys, compact separators, no newline).
Response hashes cover the final attempt's assistant text used for JSON parsing,
after removal of a leading thinking block. They are null when the final attempt
failed at transport level or supplied no assistant text. Skips have no
prompt or response hash. No raw invalid answer or API key is retained.

Within `2026-10-29` (since superseded by `2026-11-05`), two additive changes (older files still validate; the schema version is unchanged): model
rows (and `model_shadow`) may carry `finish_reason`, the final reply's token (`stop`, `length`, ...) or null when
no reply arrived or the server sent none or a non-token value; it is absent from rule and skipped rows, and the
validator rejects it there. A row whose reply was lost in transit twice (connection error, timeout, cut-short,
empty or non-JSON body, no chat-completion choice or no assistant text) is `unknown` with reason and sole
limitation `model_transport_failed` and no response hash; `model_endpoint_unavailable` now means an HTTP error
status or an oversized reply, not retried. Earlier `2026-10-29` files recorded such transport losses as
`model_response_invalid` or `model_endpoint_unavailable`. A third additive change: the envelope may carry
`serving`, the request settings the client sent after negotiation: `cache_prompt` is `disabled` (`cache_prompt:
false` sent, as benchmarked) or `server_default` (the server rejected the field, so llama-server may reuse a
cached prompt prefix and greedy answers can depend on the previous request), and `response_format` is
`json_object` or `not_sent`. `server_default` departs from both the production request and the benchmark protocol
(which sent `cache_prompt: false`); `not_sent` departs from the production request only, since the benchmark never sent a
response format. Assistant text that is not valid Unicode (a lone surrogate sent as a JSON `\ud800` escape) is
`model_response_invalid` and retried like any invalid answer; its response hash covers the text encoded as UTF-8
with `surrogatepass`, which equals plain UTF-8 for valid text.

The four verdict totals are disjoint: `answered` counts validated known requirement verdicts, `unknown`
counts validated abstentions, endpoint failures and transport losses, `invalid` counts exhausted answer
validation retries (whose claims are unknown), and `skipped` counts policy IDs absent
from the catalogue (`policy_not_in_catalogue`). The 102 original policy items preserve
their training text, including the intentionally empty Power Platform excerpt.

A catalogue policy without a registered value rule uses
`reason: "rule_not_implemented"` and exact
`reason_text: "Not assessed: Auditex has no rule for this policy yet."`. Its status is `unknown`,
both claims are unknown with null values and empty evidence IDs, limitations and recommendations
are empty, latency and attempts are zero, hashes are null and thinking flags are false. No
`finish_reason`, `rule_precheck`, `model_shadow` or `post_check` is permitted. A rules-only file is
marked by `endpoint_host: "none"`, by `model_name: "rules-only"` or by any such row; any one marker
requires the whole file to have both envelope values, no `serving` and no model-answered or shadow rows.
Mixed files fail validation. Preserved legacy schemas reject this reason and keep their earlier envelope
checks; the unreleased `2026-11-05` schema is extended in place.

**Customer term and internal values.** Customer-facing text says met, not met, not assessed and not applicable.
The contract keeps the internal values and does not rename them. A row's `requirement_met` claim carries the
`status` (`confirmed`, `inferred` or `unknown`) and `value` (`true`, `false` or null); `comparison.model_status`
is `pass`, `fail` or null. The value-rule inventory (`configs/scuba-value-rules.json`) uses the cell outcomes
`met`, `not_met` and `not_assessed` (its loader also accepts `not_applicable`). Mapping for rule rows, as the code writes it (the `requirement_met` and `comparison.model_status` columns hold for every row; a model row can carry other limitations and recommendations):

| Customer term | `requirement_met` claim | `comparison.model_status` | Other fields |
| --- | --- | --- | --- |
| met | `confirmed`, `true` | `pass` | no limitation |
| not met | `confirmed`, `false` | `fail` | recommendation `review_policy_against_baseline_text` |
| not assessed | `unknown`, null | null | missing sections: `required_evidence_section_not_collected`, `collect_missing_evidence_section`; collected but unusable evidence: `evidence_unusable` and the reason-specific recommendation below |
| not assessed | `unknown`, null | null | `rule_not_implemented`, constant `reason_text`, empty limitations and recommendations |
| not applicable | `inferred`, `true` | null | limitation `policy_not_applicable` |

A model row that abstains (`unknown`), fails to answer (`invalid`) or is skipped has no customer verdict and reads
as not assessed; the comparison `result` is `not_assessed` whenever the row has no `pass` or `fail` status or the
baseline has none. That `result` value and the baseline's `not_assessed` status are the same customer term. The
four verdict totals (`answered`, `unknown`, `invalid`, `skipped`) are internal counters and keep their names.
Rules decide all product answers; every catalogue policy has a value rule, so no current row reports
`rule_not_implemented`.
No model answers a product policy; the shipped deterministic template explainer describes value-rule answers and never changes them.

Version `2026-10-28` adds deterministic pre-checks from the shipped
`configs/scuba-rule-precheck.json`, resolved through the engine resource resolver.
For a policy with a value rule the value-rule result is returned first, in this order: the shared closed
gate, then the rule's missing or `not_collected` sections, then the rule kind. The remaining classes below are
compatibility shims in `azure_tenant_audit/scuba_precheck.py`; they run only when no value rule answered (a policy
without a catalogue row), and they keep the historical `rule_precheck` class names:

1. A present, usable gate section and field with a typed value in the closed set
   produces `closed_gate`: requirement `inferred` true, limitations exactly
   `["policy_not_applicable"]` and no recommendations. This takes priority even
   when another dependent section is absent or marked `not_collected`.
2. Otherwise, a missing or unusable gate section/field for a gated policy, or any
   missing dependent section for any policy, produces `absent_section`: requirement
   `unknown` with null value, with limitations naming unavailable sections or fields.
   A `not_collected` marker is unavailable, including a gate section marker.
3. Otherwise a registered field rule whose field is missing inside a collected section
   produces `absent_field` (unknown, as above).
4. Otherwise a registered list rule whose section was collected as exactly `[]` produces
   `empty_required_list`: requirement `confirmed` false (the ten AAD policies that need a
   matching Conditional Access policy; see [AI assessment](../guides/ai-assessment.md#rule-pre-checks)).
5. A policy with no registered value rule is `rule_not_implemented`; no model decides.

Explicit null sections keep their default semantics outside registered gate fields. A visibly
closed gate makes the other dependent evidence moot.

Rule rows have `reason: "rule_precheck"`, `validation_status: "valid"`, zero attempts
and latency, null prompt/response hashes, and false thinking flags. Their
`rule_precheck` object contains `class` (`closed_gate`, `absent_section`, `absent_field`: a Rego-read field missing inside a collected section, answered unknown by a registered field rule, or `empty_required_list`: a collected, exactly empty list that every passing verdict of the policy needs an entry of, answered not met by a registered list rule), `rule_id`,
`section` (an ordered array of affected section names), `field` (a path or null) and
`value` (the normalised gate value or null). Missing gate inputs share the
`absent_section` class and name the field. Absence rows carry
`required_evidence_section_not_collected` plus one limitation per unavailable input,
`required_evidence_section_not_collected:<section>[.<field>]`, and recommend
`collect_missing_evidence_section`. Criticality remains confirmed from the policy item.
`empty_required_list` rows have a null `field` and `value`, requirement `confirmed` false citing
`e0` and every section, no limitations and the one recommendation
`review_policy_against_baseline_text`, as an oracle not-met verdict; the comparison treats them as
model `fail`. Precedence is `closed_gate`, `absent_section`, `absent_field`, then `empty_required_list`.
`totals.rule_answered` counts every class, overlapping `answered` and `unknown`;
the four verdict totals still sum to the policy count.

Version `2026-11-05` adds the `value_rule` class and the shipped
`configs/scuba-value-rules.json` inventory (`spec_version` `v3.9.1`, addenda A1 and A2).
The original v3.9.1 pin covers 102 policies and 1,084 cells. The shipped decision inventory for those same policies
has 1,090 cells after the Safe Links corrections:

| Area | Policies | Policy suffixes (`MS.<area>.`) |
| --- | --- | --- |
| Entra ID (AAD) | 31 | `1.1v1`, `2.1v1`, `2.3v1`, `3.1v1`, `3.2v2`, `3.3v2`, `3.4v1`, `3.5v2`, `3.6v1`, `3.7v1`, `3.8v1`, `3.9v1`, `5.1v1`, `5.2v1`, `5.3v1`, `5.5v1`, `5.6v1`, `5.7v1`, `6.1v1`, `7.1v1`, `7.2v1`, `7.3v1`, `7.4v1`, `7.5v1`, `7.6v1`, `7.7v1`, `7.8v1`, `7.9v1`, `8.1v1`, `8.2v1`, `9.1v1` |
| Exchange Online | 12 | `1.1v2`, `13.1v1`, `2.2v3`, `3.1v1`, `4.1v1`, `4.2v1`, `4.3v1`, `4.4v1`, `5.1v1`, `6.1v1`, `6.2v1`, `7.1v1` |
| Power BI | 8 | `1.1v1`, `2.1v1`, `3.1v1`, `4.1v1`, `4.2v1`, `5.1v1`, `6.1v1`, `7.1v1` |
| Power Platform | 8 | `1.1v1`, `1.2v1`, `2.1v1`, `2.2v1`, `2.3v1`, `3.1v1`, `5.1v1`, `6.1v1` |
| Defender (SECURITYSUITE) | 21 | `1.1v1`, `1.2v1`, `1.3v1`, `1.4v1`, `2.1v1`, `2.2v1`, `2.3v1`, `2.4v1`, `3.1v1`, `3.2v1`, `3.3v1`, `3.4v1`, `4.1v1`, `5.1v1`, `6.1v1`, `6.2v1`, `7.1v1`, `7.2v1`, `7.3v1`, `8.1v1`, `8.2v1` |
| SharePoint | 8 | `1.1v1`, `1.2v1`, `1.3v1`, `2.1v1`, `2.2v1`, `3.1v1`, `3.2v1`, `3.3v2` |
| Teams | 14 | `1.1v1`, `1.2v2`, `1.3v1`, `1.4v1`, `1.5v1`, `1.6v1`, `1.7v2`, `2.1v2`, `2.2v2`, `2.3v2`, `4.1v1`, `5.1v2`, `5.2v2`, `5.3v2` |

Microsoft 365 run assessments, file-based ScubaGear export assessments and in-memory ScubaGear export assessments
also include one manual extension, `MS.SECURITYSUITE.5.2v1`, by default or when explicitly selected. It is always
`not_assessed` with cell `manual_check` and reason code `data_unavailable_manual_check`.
The baseline excerpt (`e0`) is its sole citation and `rule_precheck.section` is empty. The explainer has no
collection key for the cell. It asks the operator to confirm that audit logs are searchable for at least three
months and retrievable for at least twelve months. The row uses an unknown requirement, an empty limitations list
and `review_policy_against_baseline_text`. It adds one to each of `unknown` and `rule_answered` when selected.
Collection, the original decision cells and their scores retain the v3.9.1 contract.
The file-based ScubaGear adapter sidecar gives manual policies disposition `manual` with empty `sections`;
they count in the ceiling's `total`, but not its `assessed` count. Other dispositions are `assessed` and `withheld`.
[ScubaGear v2.0.0 requirement](https://github.com/cisagov/ScubaGear/blob/v2.0.0/PowerShell/ScubaGear/baselines/securitysuite.md#L857-L866),
[operator instructions](https://github.com/cisagov/ScubaGear/blob/v2.0.0/PowerShell/ScubaGear/baselines/securitysuite.md#L917-L932),
[manual classification](https://github.com/cisagov/ScubaGear/blob/v2.0.0/PowerShell/ScubaGear/Rego/SecuritySuiteConfig.rego#L819-L836).

For a value-rule policy, a usable closed gate wins, then the rule's ordered read
set determines missing or marked sections, then the value predicate answers before
the old absent-field and empty-list checks. The closed gate is decided by the shared
`configs/scuba-rule-precheck.json` gate and recorded as the rule's `closed_gate` cell
(`value_rule` class, verdict not applicable); for MS.TEAMS.2.2v2, 2.3v2 and 4.1v1 an
M365 environment other than exactly `commercial` that the gate does not close is the
not-assessed `environment_unknown` cell. The `value_rule` metadata adds `cell`,
`reason_code` and `reason_text` to `rule_id`, `section`, null `field` and null
`value`. The cell, code and reason text must match the shipped policy inventory.
These fixed texts contain only section names, setting names, known enum names
or generic descriptions of counts. A not-assessed rule answer cites only
the sections that explain it and uses the existing unknown claim. Only `section_not_collected`
uses `required_evidence_section_not_collected`, its named section limitations and
`collect_missing_evidence_section`. Addendum A1 is additive within the unreleased `2026-11-05`
schema: collected but unusable evidence uses `evidence_unusable` plus
`evidence_unusable:<section>:<kind>` for each cited section. Kinds `blocked`, `absent`,
`unusable` and `undecidable` recommend, respectively, `check_licence_or_permissions`,
`recollect_unusable_evidence`, `recollect_unusable_evidence` and
`review_policy_against_baseline_text`. Customer text reads not assessed plus the constant
catalogued reason; no evidence text is interpolated and these recommendation ids define
no display wording. Offline pack parity (`as_pack_response(..., legacy=True)`) retains the earlier vocabulary.
Previously written `2026-11-05` answers keep the earlier limitation and recommendation vocabulary and still
validate, with one exception: a rule fault written before this change carries the cell `rule_evaluation_failed`,
the validator now rejects it, and the fault record's cell is `null`. Complete assessment-byte preservation
therefore cannot be claimed for that path; re-run the assessment to obtain the current record.
A1 and A2 are accepted exactly: 68 contract cells carry their contract on the cell itself, through
`cited_variants`, and `reason_texts_by_code` with `reason_codes`: the exact citation variants for 64 cells (A2 adds
`[protection_policy_rules]` to SS 6.1 and 6.2 `rule_scope_unusable` and `[built_in_protection_rules]` to SS 1.3
`list_element_unusable`), the two paired reason codes and texts for AAD 6.1 `orphan_sub_domain`, and the specified
citation order for the three SS 7.x `preset_rule_unusable` cells. Every not-assessed cell in the original inventory carries `evidence_kind`
(null for `section_not_collected`), its `limitations` and its `recommendations`, which the loader checks against the
reason code; the closed text lists that name any subset (missing sections, AAD 3.5v2 methods, SS 3.2 locations, SS 4.1
alerts) hold every reachable text. Other codes, texts, citation lists and citation orders are rejected; the former
separate `cell_contracts` table and `rule_failure` entry are rejected too.
Value-rule spec ruling D29 (v3.1 ruling 3: an empty DNS answer is not distinguishable from a failed lookup) is reversed for
`dmarc_records`: each tree-walk step in an entry's `log` carries an `outcome` (`answers`, `empty` or `nxdomain`), and an entry
with empty `rdata` whose every step is `nxdomain` reads `no_record` (not met) for MS.EXO.4.1v1 to 4.4v1. A failed, SERVFAIL or
timed-out step raises in the collector and never reaches an entry; an `empty` step, or an entry without step outcomes (older
bundles, the v3.9.1 replay), still reads `domain_unusable.rdata_empty`. The cell's reason text names the NXDomain exception for those cases. An
empty `dkim_config` list (the collector wraps `Get-DkimSigningConfig` so an empty answer is a list) reads `no_signing_config`
for MS.EXO.3.1v1.
A met or not-met answer confirms the
requirement and cites every section in the model case; not-met recommends baseline
review. The validator checks the inventory, sections, claims and text but cannot
re-run the predicate, because the assessment bundle does not contain its input
evidence. The prior `2026-10-29` schema is preserved separately and still validates.

Optional Power BI / Power Platform collection adds the following reason within the
unreleased `2026-11-05` assessment schema:

| Reason | Customer text | Recommendation |
| --- | --- | --- |
| `optional_collection_not_enabled` | Not assessed: the optional Power BI / Power Platform collection was not enabled for this run. | None |

It applies only to the catalogue's Power BI / Power Platform policies and their
optional collector sections when missing. Each collector is checked separately in
`run-manifest.json`'s `selected_collectors` list (fallback `collectors` when the key
is absent). An absent, empty or invalid list means unknown selection and retains
the generic reason. A valid list contains unique names from
`configs/collector-definitions.json`; names are canonical lowercase snake case,
with no whitespace. Selected collectors retain their existing failure reasons.
Probe bundles and ScubaGear exports retain the generic missing-evidence reason.
The projection records the reason only on `not_collected` optional sections;
licensing and tenant-ID sections remain independent. The private rule view carries
this cause to an `absent_section` precheck with the exact constant `reason_text`,
one `optional_collection_not_enabled` limitation and no recommendation. The
validator checks the policy, cited sections and matching projection reasons.
Assessment-case evidence remains the exact `not_collected` marker. The optional-collection
reason is independent of legacy `AUDITEX_DISABLE_VALUE_RULES`, which is ignored. Only
explicit optional-collection provenance selects it; value rules remain enabled.

A rule that fails on collected evidence (an Auditex fault, not a tenant setting) answers
the shared reason `rule_evaluation_failed`, catalogued once under `shared_reasons` and added within
`2026-11-05`. It is not a cell: `rule_precheck.cell` is `null` (the assessment schema allows a null cell from this
version) and it is dispatched before any cell lookup. The reason code is `rule_evaluation_failed`, the constant text
"Not assessed: Auditex could not evaluate this policy on the collected evidence. This is a product fault, not a
tenant setting.", the `unknown` claim citing every section the rule reads, no limitation and the new
recommendation `report_product_fault`, which means: report the fault to
`contact+auditex@magrathean.uk`. The failure is logged with the rule id and the
exception class name only; no exception text or evidence reaches the row or the log. The earlier representation, a
cell named `rule_evaluation_failed`, is rejected by the dispatch checker, the pre-check response builder, the
validator and the explainer adapter. A policy without a value rule has the second shared reason,
`rule_not_implemented` ("Not assessed: Auditex has no rule for this policy yet.", no limitation and no
recommendation). Serving answers it as the row-level reason described above, never as a `rule_precheck` record (the
rule-record checkers refuse that code); the catalogue holds its constant text and a test pins the serving constant to it.
No route produces it today because every catalogued policy has a rule.

Serving rules read an in-memory rule view on both the run-bundle and internal
ScubaGear export paths, taken after
withholding and before pruning, the shape gate, the item budget and redaction
(`docs/reference/security-privacy.md`); it is never written to an artefact. A
section the run or export did not collect still answers not assessed (section not
collected).

Version `2026-10-29` replaces the P1 stub with a read-only tier-1 ScubaGear
ProviderExport projection. Incomplete, failed, sampled, truncated, malformed or
unavailable sections become exactly `{"collection_status":"not_collected"}`.
No partial record, empty list or null stands for unknown collection. An explicitly
complete empty source enumeration can still project as a known empty collection.
Pre-checks
always run, including when every section is unavailable; a dependent missing-section
row is answered by its rule, subject to the closed-gate precedence above. The envelope
retains `limitations: ["projection_not_implemented"]` only when no section can be
projected at all, for compatibility. Otherwise envelope limitations are empty; there
is no `projection_partial` limitation.

The required `projection` envelope is separate from the assessment-case evidence:

- `schema_version: "2026-10-29"`.
- `sections`: every section referenced by the shipped policy catalogue, with
  `status` (`projected` or `not_collected`), `reason` (null for projected;
  `missing_artifact`, `optional_collection_not_enabled`, `incomplete_shape`, `collector_error`, `oversize`, `powershell_only`,
  `not_applicable_to_platform`, `tenant_isolation_unconfirmed` (Power Platform tenant isolation never configured),
  or for the DNS sections `dns_posture_not_run` and
  `dns_records_not_saved` otherwise), optional `unsupported_conditions` (CA
  field paths that cannot be represented), and `source` (relative artefact paths
  actually read, including authoritative chunks). New `incomplete_shape` results
  also carry `detail`: `field` (the first failing check's dotted field path, without
  array indices) and `kind` (`missing_field`, `unexpected_field`, `unseen_enum_value`,
  `unseen_shape` or `invalid_type`). Paths use adapter/ProviderExport field names;
  CA restriction paths retain their existing Graph spelling. `$` denotes a failure
  of the whole section or source shape that cannot be attributed to a single field;
  arbitrary unknown keys become `unrecognisedField`, since keys can contain personal
  data. Enum failures may include `value` only for finite numbers or explicitly
  recognised non-personal enum tokens. Currently the string allowlist is the
  `AllowInvitesFrom` tokens `everyone`, `none`, `adminsAndGuestInviters` and
  `adminsGuestInvitersAndAllMembers`; unfamiliar strings, display names, e-mails and
  free text are omitted; redaction is unconditional and `--no-redaction` is rejected. This diagnostic allowlist does
  not widen the frozen pack enum domain: `everyone` still withholds the section.
  `detail` is optional in schema `2026-10-29` for backwards compatibility, and is
  never included in assessment-case evidence. CA `unsupported_conditions` lists the non-empty restrictions of
  enabled policies. A projected CA section may also carry `dropped_conditions` (sorted
  `<policy id>:<field path>` strings: the unsupported conditions dropped from policies that are
  not enabled; the id is the policy's GUID, else `policy<position>`) and `null_lists_read_as_empty`
  (sorted ProviderExport field paths of list fields Graph returned as null); a withheld section
  carries neither.
  An `oversize` section carries `detail` only when a scan bound ran out: `kind`
  `scan_bound` and `field` the bound (`scan_max_rows`, `scan_max_bytes` or
  `scan_max_chunks`); an `oversize` without `detail` exceeded the projection budget.
  Optional `scan` (`rows`, `bytes`, `chunks`) reports how much source the section's
  operation reads scanned, projected or not: rows examined, bytes read (chunk lines,
  or the size of the inline payload file) and chunk files opened. Optional
  `ignored_failures` lists the `<collector>.<operation>` names of operations that
  reported a failure the section does not read (collection health, below).
  A `collector_error` section read an operation the collector recorded as failed
  (`error`, `error_class` on the envelope, coverage row, ledger diagnostic or collection
  gap); its `detail` is `error_class` (the collector's class, never the error message)
  and, when attributable, `operation` (`<collector>.<operation>`). The class is checked
  against one vocabulary, `COLLECTOR_ERROR_CLASSES` in
  `azure_tenant_audit/scuba_assessment.py`, shared by the projection and the validator: the
  classes this engine's collectors, adapters, preflight and offline replay write, plus
  `graph_http_<status>` for an HTTP status the Graph classifier does not name. Any other
  value, however token-shaped (`alice_smith`), reads `unclassified`, and the validator
  rejects an unknown class. Optional `ignored_fields` lists, sorted, the field paths the
  source carried that the training shape does not know (names only, never values; a key
  that is not an identifier is masked as `unrecognisedField`). Only OData annotations
  (`@odata.type`, `authenticationStrength@odata.context`) are excluded; every other source
  field an adapter does not project is listed, at every adapter boundary: the SharePoint
  settings row, the authorization policy and its default-role permissions, each SKU row
  and service plan, each administrator's user row, each Conditional Access policy
  (including `id`, `createdDateTime` and `templateId`), the privileged role rows and the
  PowerShell and DNS rows. The normalised records the product writes itself
  (`effective_admin_set`, `sharepoint_tenant_settings`) are read by named field and not
  listed. An extra field that cannot change the meaning of a projected one never
  withholds: the adapter projects only the fields it selects and the projected object
  passes the same frozen shape gate. Field presence depends on the token, not on the
  tenant. Unseen enum values, wrong types and missing fields still withhold. Where an
  extra field can scope or qualify a kept one, only an empty or demonstrably harmless
  value is ignored; a populated one withholds the section as `incomplete_shape` with
  `detail` `{field: <path>, kind: unexpected_field}`. Conditional Access: a known
  restriction with a value (`unsupported_conditions`), or a populated unknown field inside
  `conditions` or `grantControls` (`unrecognisedField`), withholds when its policy is enabled;
  a null or empty restriction, an empty unknown field there, or any unknown top-level field, is
  ignored, and on a policy that is not enabled the populated ones are dropped and listed under
  `dropped_conditions` instead (the pinned rules read enabled policies only). `privileged_roles`: on a role,
  assignment, rule or rule `Setting`, a populated extra withholds unless it restates what
  is kept: `DirectoryScopeId` `/` (tenant-wide), a `RoleDefinitionId` or `TemplateId` equal
  to the row's `RoleTemplateId`, a rule `Target` whose caller and level are the ones the rule
  `Id` names (operations `All`, no target objects, inherited or enforced settings), a
  notification `RecipientType` the `Id` names, and identity or audit metadata (`Id`,
  `Description`, `IsBuiltIn`, `CreatedDateTime`, `ModifiedDateTime`, `CreatedUsing`). An
  administrative-unit `DirectoryScopeId`, any `AppScopeId`, `MemberType`, `Status`,
  approval stages or an unknown field withholds, so a scoped
  assignment is never read as tenant-wide. A `NotificationLevel` of `All`, `Critical` or
  `None` is kept out of the projected shape and passed to the value rules, which read an
  alert rule as unknown unless its level is `All`; any other level withholds. `privileged_users`: every role an administrator
  is listed with must be held at directory scope `/` in the admin set's `roles`; a role held
  only at another scope withholds (`roles.scope`, `unseen_enum_value`, the scope never
  echoed), one whose scope is unknown too (`missing_field`), and a scoped assignment of a
  role also held tenant-wide changes nothing.
  `scuba_config` alone carries `synthesis` (see its row below): `source`
  `synthesised:default-config`, `basis` `scubagear_default_config`, `m365_environment`
  (`value`, and `basis` `openid_discovery`, `licence_sku`, `assumed_default`, `ambiguous` or `unreadable`; the last two leave `value` null and withhold the environment-gated policies),
  `break_glass` (`source` `none`, `operator` or `unrecorded`; for an operator list the entry,
  unresolved, unverified, user and group counts and `state`, never the entries) and `policies`,
  the outcome for every policy that reads the section (`projected`, `operator_input_required`,
  `break_glass_unresolved`, `environment_ambiguous`, `unseen_shape` or `oversize`).
  Sections outside this package's
  tier-1 adapters remain `not_collected` with `missing_artifact`, even if other
  Auditex summary artefacts exist for that surface. No summary count is treated as
  a ProviderExport object. Non-M365 bundles use `not_applicable_to_platform`.
- `redaction`: `enabled`, strategy `keyed-hmac-sha256-v1` (assessments written by
  1.4.0 or earlier carry `run-salted-sha256-v1`, which still validates), and counts
  `user_display_names`, `email_addresses`, `immutable_ids`. The key is the run's
  private `operator-inputs/pseudonym.key` (see "Private pseudonym key"), read only
  while `redact` is on and never created by projection; a keyless run uses its
  temporary key. User display names become `User <pseudonym>`; non-null immutable
  IDs become `Id <pseudonym>`, each the run key's pseudonym of the value.
  No identity-to-pseudonym table is persisted. E-mail local parts anywhere in
  projected string values become `***`, retaining the domain. GUID principal IDs,
  role and policy names remain available. No key or salt is written: the envelope
  schema and validator reject either member; counters never enter assessment cases.
  ScubaGear exports have no run folder: their key is derived in memory from the whole
  export, so only a holder of the export can derive it. Pseudonyms support
  pseudonymisation, not anonymisation or a disclosure guarantee.
- `bounds`: the projection budget `max_items` (default 40, on Google Workspace 300,000)
  and `max_chars` (default 12,000 canonical JSON characters, on Google Workspace
  134,217,728), and the scan bounds `scan_max_rows` (default
  250,000), `scan_max_bytes` (default 268,435,456, 256 MiB) and `scan_max_chunks`
  (default 10,000). The scan bounds are absent from assessments written before they
  existed. `--projection-max-items`, `--projection-max-chars`,
  `--projection-scan-max-rows`, `--projection-scan-max-bytes` and
  `--projection-scan-max-chunks` accept positive integers.
  - The projection budget applies to the section that would reach the model, never
    to the source read to build it. The item bound covers top-level collections, user
    dictionaries and nested lists of the projected object; the character bound its
    canonical JSON. Both are checked on the projected object, again after redaction
    and after enum-name annotation; exceeding either replaces the whole section
    with the marker and reason `oversize` (no `detail`). Nothing is silently sliced.
    A tenant with thousands of users still projects `privileged_users` when it has
    a handful of administrators.
  - A tenant whose administrator set exceeds the budget withholds `privileged_users` as
    `oversize`: the budget counts each administrator's `roles` list as well as the
    administrators, so one administrator holding more than 40 distinct privileged roles
    (seen on a real tenant: 88, with 130 role assignments and 145 role definitions in the
    authoritative chunks) is enough. Nothing is sliced to fit, since a partial role list
    would read as a narrower admin set. There is no supported operator action today:
    `--projection-max-items` would let the section through, but the default budget is the
    retained projection limit and a larger section is outside it, so the default stays. Whether such a
    tenant should get a summarised role list or a larger budget is an open product question.
  - The scan bounds are safety limits on one source read, whatever the budget: rows
    examined in one operation, bytes read (the chunk lines of one operation, and the
    size of any JSON artefact read whole, such as an inline payload or a normalised
    file) and chunk files listed. Exhausting one withholds the section as `oversize`
    with `detail` `{field: <bound>, kind: scan_bound}`. Raise them only for a tenant
    that really exceeds them: a section that keeps its source rows (conditional
    access, the PowerShell sections, DNS) holds up to the bound in memory, while
    `privileged_users` and `service_plans` stream and keep only the administrators or
    the distinct plans.
  Row-level pack limitation IDs are unchanged.

The removed `--no-redaction`, `--endpoint`, `--model`, `--dry-run` and `--shadow-model-on-precheck`
options are rejected by `auditex assess` (exit 2), and `AUDITEX_MODEL_*` and
`AUDITEX_DISABLE_VALUE_RULES` are no longer read. Redaction is always enabled.

Projection reads inline `raw/<collector>.json`, offline `raw/sample_input.json`,
or export-only `raw/<collector>/<operation>/summary.json`. Non-empty `chunk_files`
are authoritative; all chunks and counts must validate. Guard-refused chunks
produce a constant evidence-issue code and `chunk_index`, never the refused path
or rows from that file. Dependent collector fan-out stops with incomplete-evidence
coverage; inline samples do not replace refused chunks. Duplicate JSON keys and
non-finite constants are rejected in both JSON and JSONL. Chunk iteration stops
at a scan bound: cumulative bytes, including whitespace, at `scan_max_bytes`, rows
at `scan_max_rows` and chunk files at `scan_max_chunks`; the projection budget is
not involved. Source rows are streamed where the projection is small: `privileged_users`
reads the effective admin set first, then scans `identity.users` once and keeps only
the rows of those principal IDs (an administrator's ID on two user rows, or a user row
without a text ID, withholds the section; a repeated ID of any other user is not
checked, since no index of the list is kept), and `service_plans` streams
`licensing.subscribedSkus` and keeps only the distinct plans.

Collection health is judged per operation. Coverage rows, the coverage ledger,
collection gaps, the manifest's coverage gaps and per-record failure metadata for an
operation the section reads, or for the collector as a whole, override apparently
usable payloads. A failure of another operation of a collector the section reads,
one the collector's payload also carries (for example `identity.userSignInActivity`
refused with `license_required`, which no adapter reads), does not withhold: it is
listed in the section's `ignored_failures`. Attribution comes from a row's `list`,
`name` or `source`, from a coverage-ledger row's `diagnostics[].item` (only a partial
or blocked ledger row, or one that is complete, can be attributed that way), or from
the operation key of a raw envelope; a derived `<operation>Fanout` row counts as its
operation, and the identity collector's `privilegedGroupFanout` row is a derived name of that collector
(so a failed fan-out is listed under `ignored_failures` for `tenant_id` and withholds `privileged_users`). The `dns_posture`
rows of one domain (`posture:<domain>`, `public_footprint:<domain>`) are derived names too, so a failed one does not
withhold the raw SPF, DKIM and DMARC records. A failure that cannot be attributed to such an unrelated operation (the
collector as a whole, an unrecognised name, a diagnostic without an item) still
withholds. `privileged_users` reads `identity` `users`, `groups`, `servicePrincipals`,
`roleDefinitions`, `roleAssignments` and the privileged-group fan-out
(`roleAssignableGroupMembers`, `privilegedGroupFanout`), and `identity_governance`
`roleAssignmentSchedules` and `roleEligibilitySchedules`: the sources of the effective
admin set. `privileged_roles` reads `identity_governance` `roleAssignmentScheduleInstances` and
`roleEligibilitySchedules`. A manifest `coverage_gaps`
surface summary that merely lists a collector stands only when no coverage row or
ledger row exists to say which operation failed. Empty collections require an explicit successful
collection status, completeness flag or complete coverage entry. A bare empty array
or empty chunk manifest is insufficient; an empty shape must also occur in a frozen
pack row. Chunk paths must remain
under that collector's raw operation or chunks directory. Symlinks and paths
outside the bundle are refused. The projection performs no network, PowerShell,
collection or file writes and adds no collectors. Only the existing assessment
output is written. The original bundle seal and deterministic findings are unchanged.

Complete inputs required for the tier-1 sections follow. Missing properties are
never filled with assumed tenant settings. PascalCase denotes ProviderExport keys;
Graph camelCase is converted recursively for the selected fields.

| Section | Required saved evidence and projection |
| --- | --- |
| `SPO_tenant` | `normalized/sharepoint_tenant_settings.json` with collected, agreeing canonical sharing and OneDrive capabilities; raw `sharepoint_access.sharePointSettings` or `onedrive_posture.sharePointSettings` with all remaining settings. Emits one dict with `SharingCapability`, `ODBSharingCapability`, `DefaultLinkPermission`, `DefaultSharingLinkType`, `FileAnonymousLinkType`, `FolderAnonymousLinkType`, `SharingDomainRestrictionMode`, `RequireAnonymousLinksExpireInDays`, `EmailAttestationRequired`, `EmailAttestationReAuthDays`. Capabilities use the Management Shell mapping 0 disabled, 1 new/existing guests, 2 anyone, 3 existing guests; other enums use the shared numeric maps. Expiry -1 is retained. No `_name` companions are projected; assessment-case construction adds them later. Graph-only settings are usually insufficient: Graph carries `SharingCapability` and `SharingDomainRestrictionMode` only. When the opt-in `sharepoint_admin` collector's `tenantSettings` read is `ok`, its one row supplies `ODBSharingCapability`, `DefaultSharingLinkType`, `DefaultLinkPermission`, `RequireAnonymousLinksExpireInDays`, `FileAnonymousLinkType`, `FolderAnonymousLinkType`, `EmailAttestationRequired` and `EmailAttestationReAuthDays` in place of any Graph spelling of them (an `ODBSharingCapability` must agree with a collected normalised OneDrive capability when one exists), and `raw/sharepoint_admin.json` joins the section's `source`. The same merge feeds the SharePoint rule view. The row's `CoreDefaultShareLinkScope`, `OneDriveDefaultShareLinkScope`, `CoreDefaultShareLinkRole` and `OneDriveDefaultShareLinkRole` are read by the rule view only, as read; the model evidence does not carry them. A ScubaGear export hands the rules those it holds. A run without that collector, or whose read was skipped or failed, keeps the Graph-only answers. |
| `conditional_access_policies` | Full raw `conditional_access.conditionalAccessPolicies`, not `conditional_access_graph` counts. Requires `DisplayName`, `State`, selected `Conditions` applications, authentication flows, client app types/applications, sign-in/user/agent risks and all user inclusions/exclusions; `GrantControls` built-ins, operator and authentication strength, including `AllowedCombinations` when non-null. Every policy must match a whole observed pack shape. A null, empty or all-empty unsupported condition or control (`null`, `{}`, `[]`, `""`, or an object whose members are all such; `false` and `0` are values) is read as absent, whichever way Graph serialises an unset one. A non-empty unsupported condition or control (locations, platforms, devices, session controls, `includeGroups`, `includeGuestsOrExternalUsers`, the application and service-principal filters and the other restriction keys) on an **enabled** policy withholds the entire section with `incomplete_shape`; the field paths appear in `unsupported_conditions`. The same on a policy whose `State` is `disabled` or `enabledForReportingButNotEnforced` does not withhold: every pinned ScubaGear Conditional Access rule requires `policy.State == "enabled"` (`AADConfig.rego`, the ten `*BaseCheck` functions for MS.AAD.1.1v1, 2.1v1, 2.3v1, 3.1v1, 3.2v2, 3.6v1, 3.7v1, 3.8v1, 3.9v1 and 9.1v1; 3.3v2 reads the 3.1v1 result), so such a policy cannot change a verdict. It stays in the projection with its `State`, and what was dropped from it is recorded as `dropped_conditions` (`<policy id>:<field path>`). A schema list field (`IncludeUsers`, `ExcludeRoles`, `ClientAppTypes`, `BuiltInControls` and the rest) that Graph returns as `null` is read as `[]` and recorded as `null_lists_read_as_empty`: the pinned Rego reads a null list as an empty one (`Count`, `ContainsValue` and `ConvertToSet` in `utils/KeyFunctions.rego`; an `in` over either is false), and Graph's reference documents no nullability for these collections. The result must still match a whole observed pack shape, so a null that reads as an empty list the pack never held withholds as `unseen_shape`. Every dropped or normalised value is recorded. When the projected section is withheld this way, the value rules read a private rule view of the same policies that also carries the location, platform, device, workload-identity and application-filter conditions and the grant's `TermsOfUse` and `CustomAuthenticationFactors`: a populated terms of use or custom control is one more way to satisfy the grant, so beside the required control under operator `OR` the policy does not meet the requirement, under `AND` it still does, and with no usable operator it is unknown. Any other populated grant control is unknown to the rule, and a populated condition the rule cannot read withholds the rule view too, never dropped. A run also tells the rules what it read of the Conditional Access policy plans (rule-only, never projected or cited). A not met answer of the ten policies then reads not assessed when an enabled plan rule may hold what the policies lack: `union_possible` with a reason text of its own when a rule is enabled, `policy_field_unusable` with one of its own when the plans or the state of a rule were not read in full. A met answer stays, and so does every answer of a run from before the plans were read, of a tenant that is not offered them and of a ScubaGear export, which holds none. |
| `authorization_policies` | Raw `external_identity.authorizationPolicy` or `consent_policy.authorizationPolicy`; singleton `Id`, `AllowInvitesFrom`, `GuestUserRoleId`, default-role `AllowedToCreateApps` and assigned permission grant policy IDs. One complete source is enough: a failed duplicate is listed under `ignored_failures`. Two complete sources must agree. Graph `defaultUserRolePermissions.allowedToCreateSecurityGroups` and `allowedToReadOtherUsers` are accepted and dropped: dependent SCuBA policies do not read them and the pack shape has no such fields. Other default-role permission fields (`allowedToCreateTenants`, `allowedToReadBitlockerKeysForOwnedDevice`) are dropped and listed in `ignored_fields`. |
| `service_plans` | Full raw `licensing.subscribedSkus`, streamed, each `servicePlans` entry with `servicePlanId` and `servicePlanName`. Emits distinct `{ServicePlanId, ServicePlanName}` rows of the plans whose `provisioningStatus` is `Success`, as ScubaGear's exporter does (`ExportAADProvider.psm1`); a disabled or pending plan is left out, a plan without a status is kept, and a tenant with no provisioned plan projects an empty list. Conflicting duplicate IDs invalidate the section. Licence counts alone do not suffice. |
| `privileged_roles` | An existing `normalized/privileged_roles.json` with ProviderExport-shaped `records`: `DisplayName`, `RoleTemplateId`, complete assignments (`PrincipalId`, start/end timestamps when present, each null or `/Date(ms)/`) and PIM `Rules` with source metadata and typed expiration, notification or approval settings. The `identity_governance` collector reads the PIM role policies of the directory roles and the normaliser writes this file when every read behind it succeeded in full ("PIM role policy reads" below); a refused, missing or cut read leaves no file, so the section is `missing_artifact`, never an empty list (a refused schedule read, which the section reads itself, is reported first as `collector_error`); so does an artefact the builder withholds although every read succeeded, which is named in `collection_gaps` as `identity_governance.privileged_roles` (reason `artefact_withheld`, see "PIM role policy reads"), and the section lists that gap under `ignored_failures`. Rows may carry the normalized `key`, which is never projected. No frozen v7 rule shape matches an expiration or an approval rule as Graph returns it: every frozen rule that carries `IsExpirationRequired` also carries `NotificationRecipients` and a `Setting` object, every frozen rule with a `Setting` object also carries `IsExpirationRequired`, `MaximumDuration` and `NotificationRecipients`, and the pack has no null or empty form of any of them on those rules. The pack rows are ScubaGear Rego unit-test inputs, not exporter output; the pinned exporter writes the properties Graph returns for each rule type and pads nothing. The normaliser does not pad either: a rule carries exactly the properties Graph returned for its type, so an artefact built from Graph rules matches no frozen whole shape and is withheld as `incomplete_shape` with detail `{field: "$", kind: "unseen_shape"}` until a pack that holds its shape (or real exports) is frozen (`PACK_SHAPE_DIGESTS` changes with the pinned model, never before). No rule defaults are fabricated, and no null or empty value stands in for a property Graph did not return. The value rules read a narrower view: the eight highly privileged roles of the SCuBA baseline by role template id, with the notification level of every alert rule (null when the run did not read it). An artefact that lacks one of the eight withholds the section (`RoleTemplateId`, `missing_field`), because every tenant defines them. |
| `privileged_users` | Complete `normalized/effective_admin_set.json`, no unresolved principals, plus a complete scan of raw `identity.users` (streamed; only the administrators' rows are kept). Every effective user needs `displayName` and an explicitly present nullable `onPremisesImmutableId`; emits `User1..UserN` entries with `DisplayName`, `OnPremisesImmutableId`, `roles`. The identity collector selects the immutable ID on its existing paged user read, including users after the hybrid sample's first 100; this adds no endpoint or per-user reads and needs no new permission. That read requests 100 to 500 rows per page without an operator row limit and stops at 250,000 users. A remaining next link is a `pagination_not_followed` coverage gap, never a complete user inventory. A run of 50 consecutive empty pages that still carry next links is also stopped as a gap, and its coverage message says so. Live collection writes each page to a chunk and retains only a 20-row sample in memory; projection scans at most 250,000 rows, 256 MiB or 10,000 chunks. Older bundles can supply the same property from `domains_hybrid.syncSampleUsers` for users in that sample (conflicting duplicates withhold). An administrator neither read holds withholds the section (`missing_field`). A cut identity user list is a coverage gap and withholds the section (`collector_error`); a projection scan bound withholds it as `oversize` with `kind: scan_bound`. Those withheld sections produce an unknown requirement with `required_evidence_section_not_collected` in the existing model precheck. Without Entra ID P2 the PIM schedule reads are refused with `license_required`; such a refusal with no rows is the no-P2 case, the admin set comes from the directory role assignments (the effective admin set records the schedule sources `not_applicable`) and the refused reads are listed in `ignored_failures`. Any other refusal of a schedule read withholds (`collector_error`). `privileged_roles` has no such variant: every frozen shape carries PIM `Rules`, so a refused schedule read withholds it as `collector_error`. The value rules read only the users who hold one of the eight highly privileged roles of the SCuBA baseline, each with those roles alone; a role definition list that lacks one of the eight withholds the section (`roleDefinitions`, `missing_field`). A run also tells the rules which of the eight roles a group holds, active or eligible (rule-only, never projected or cited). The PIM for Groups settings and eligible members of such a group are not read, so MS.AAD.7.1v1 to 7.3v1 and 7.6v1 to 7.9v1 read not assessed when that could change the answer; a violation the group cannot undo stays not met. |
| `tenant_id` | Canonical non-zero Entra UUID from the run identity in `run-manifest.json` or saved raw organisation evidence. Recorded and observed UUIDs must agree; a conflict or domain/authority alias cannot become a tenant ID. Synthetic demo UUIDs remain synthetic, without upgrading the run identity's verification status. |
| `scuba_config` | **Synthesised, not collected** (ScubaGear's operator configuration file has no tenant source): ScubaGear's default configuration, the tenant's cloud and the run's emergency-access list (`rule_parameters.break_glass_accounts`), shown to each reading policy in the shape its training rows carry. AAD policies see `{"Aad": null, "CapExclusions": <empty lists>, "RoleExclusions": <empty lists>}`, MS.AAD.9.1v1 with `M365Environment`; MS.EXO.1.1v2 sees `null` (no allowed forwarding domains); Teams policies see `{"M365Environment": ...}`; the three SecuritySuite projected views stay `not_collected` (`operator_input_required`). The private SS 2.1 and SS 2.3 rule views receive verified SensitiveUsers and PartnerDomains respectively from their independent local operator inputs described above; neither list enters the projected views or shape gate. SS 3.2 no longer reads `scuba_config` in its value rule. `M365Environment`: the public OpenID discovery `dns_posture` saves (`tenant_region_sub_scope` `GCC` is `gcc`; under the US Government scope, `DODCON` is `gcchigh` and `DOD` is `dod`), else licence SKUs sold only in a US Government cloud, else `commercial` (`assumed_default`); disagreeing signals withhold the four environment-gated policies (`environment_ambiguous`). A discovery lookup that failed for one domain is passed over while another domain answered; when none answered and one failed, those policies are withheld. An emergency-access list is resolved as `--break-glass-accounts` is, to object IDs (never the entered names), and placed under the `Aad[...]` entry the policy's Rego reads (for MS.AAD.3.2v2 that is `MS.AAD.3.2v1`, a shape the training data never held, so that policy's projected view is withheld as `unseen_shape` whenever an exclusion list exists) for the policies whose Rego honours an exclusion: `CapExclusions` for MS.AAD.1.1v1, 2.1v1, 2.3v1, 3.1v1, 3.2v2, 3.6v1, 3.7v1, 3.8v1, 3.9v1 and `RoleExclusions` for MS.AAD.7.4v1. An unresolved entry, an unreadable user or group list, or a manifest that did not record the list withholds those ten (`break_glass_unresolved`); a view whose whole shape training never held (users and groups together on MS.AAD.3.8v1 or 7.4v1) is withheld from that policy's projected view (`unseen_shape`). The shape and size gates apply to the projected views only: each policy's private rule view is the synthesised view itself, so the value rules still read a recorded exclusion list (MS.AAD.3.2v2, 3.8v1 and 7.4v1 included), and `synthesis.policies` describes the projected view. Only a failure that leaves no view (`break_glass_unresolved`, `environment_ambiguous`, `operator_input_required`) withholds the rule view too. The section's top-level value is the AAD default; each policy's own view is what its prompt carries. |
| `dmarc_records` | Saved raw `dns_posture.dmarc_records` with `{domain, rdata[]}` containing complete TXT answers. Parsed posture alone is insufficient. |
| `spf_records` | Saved raw `dns_posture.spf_records` in a complete observed pack shape, including its `compliant`/`message` fields where present. Only explicit `domain`, historic `doamin`, `rdata`, `compliant` and `message` fields are permitted; missing values or spelling variants are never synthesised. |
| `dkim_records` | Saved raw `dns_posture.dkim_records` with `{domain, rdata[]}` containing complete TXT answers. |
| DNS sections, missing | `dns_posture` now saves raw SPF, DKIM and DMARC answers with resolver logs. A run that did not select it still withholds those sections; failed or truncated reads also withhold them. Rules read the health-checked answers and logs before the projected view's shape and budget checks. |
| `dkim_config` | Exchange raw `exchange_policy.dkimSigningConfig`: `{Domain, Enabled}`. |
| `accepted_domains` | Exchange raw `exchange_policy.acceptedDomains`: `{Name, DomainName}`. Graph verified domains are not a substitute for accepted-domain policy. |
| `transport_config` | Exchange raw `exchange_policy.transportConfig`: `{Name, SmtpClientAuthenticationDisabled}`. The command selects both fields. Normalised `transportConfig` records are keyed by `Name`; this changes record keys and finding ids compared with older runs. |
| `org_config` | Exchange raw `exchange_policy.organizationAuditConfig`: `{Identity, Name, AuditDisabled}`. The command selects all three fields. Normalised `organizationAuditConfig` records are keyed by `Identity`. Live `Identity` serialisation remains unverified; an unreadable value withholds the section. |
| `meeting_policies` | Teams raw `teams_policy.meetingPolicies`: records containing only the validated fields `Identity`, `AllowAnonymousUsersToStartMeeting`, `AllowCloudRecording`, `AllowExternalParticipantGiveRequestControl`, `AllowPSTNUsersToBypassLobby`, `AutoAdmittedUsers`. Summary policy objects cannot supply missing fields. |
| `sharing_policy` | Raw `exchange_policy.sharingPolicy` with `Name` and string `Domains`, available to the rule view. The model shape gate still withholds shapes without a frozen pack witness. |
| `protection_alerts` | Raw `exchange_policy.protectionAlerts` (Security & Compliance session), rule view only: `{Name, Disabled}` per alert policy; `Severity`, `Category` and `IsSystemRule` are listed under `ignored_fields`. |
| `dlp_compliance_policies` | Raw `exchange_policy.dlpCompliancePolicies`, rule view only: `Name`, `Enabled`, `Mode`, `Workload` the five location lists (entries other than `All` stored as `location`) and one `<location>LimitCount` per location: how many exceptions, sender groups, adaptive-scope exceptions or administrative units narrow it, a count without names (null when the run did not read it). MS.SECURITYSUITE.3.2v1 reads a location that holds `All` as covered only when its count is 0. When the collector skipped the read because the session offers no DLP cmdlet (`license_required`, reason `dlp_licence_not_detected`) and `defender_dlp_license` reads false, the section is a known-empty list, so SS 3.1-3.4 read "licence not detected"; any other failure withholds it with the collector's error class. |
| `dlp_compliance_rules` | Raw `exchange_policy.dlpComplianceRules`, rule view only: `Name`, `ParentPolicyName`, `Disabled`, `IsAdvancedRule`, `AdvancedRule`, `ContentContainsSensitiveInformation` (always a list), `BlockAccess`, `BlockAccessScope`, `NotifyUser` (same-length `recipient` placeholders), `NotifyUserType`; empty on the same licence condition as `dlp_compliance_policies`. |
| `defender_dlp_license` | Raw `exchange_policy.dlpLicense`, rule view only: one `{Count}` row from `Get-Command Get-DlpCompliancePolicy`; true when the count is above 0, false at 0. A non-integer, negative or missing count, or a failed read, withholds it. |
| `tenant_app_settings` | Teams raw `teams_policy.tenantAppSettings`, rule view only. A read answer gives `{SettingName, SettingValue}` per setting (`SettingValue` passed as read, so the rules judge a missing or non-string value; `Users` and `Groups` are never kept); a setting without a `SettingName` withholds the section. The unified app settings answer only a user sign-in, so an app-only certificate run records `tenantAppSettings` as a section-scoped coverage row with `status: skipped` and reason `teams_powershell_not_supported` and sends no request; from that skip alone the adapter gives the rules `[{"CertificateBasedAuth": true, "OrgSettingsRead": false}]`, ScubaGear's certificate-authentication input plus the fact that the org-wide setting was not read. MS.TEAMS.5.1v2 to 5.3v2 then read not assessed with reason `required_evidence_section_not_collected` for `tenant_app_settings`, also when `app_policies` was read: the app permission policies no longer apply if the tenant has moved to app centric management, and nothing that was read says whether it has. The reason text says this after the section name. An imported ScubaGear export that holds the certificate entry gets the same answer, where ScubaGear itself passes or fails on the policies (D3700 in `scripts/scuba-parity-divergences.json`). `app_policies` answers only when the app settings were read and do not hold the setting that the policy asks for; an imported export without any setting has to name the command among its successful ones. Every other gap (`teams_token_unavailable`, `unsupported_environment`, a failed read) leaves the section not collected. |

PowerShell sections can also use existing `normalized/exchange_policy_objects.json`
or `normalized/teams_policy_objects.json` records only when the matching `source_name`
retains every required ProviderExport field. The usual lossy normalisation does not;
counts, shortened settings or renamed labels cannot recreate missing values.

The synthetic offline demo projects `service_plans`, `tenant_id` and `privileged_users`
(its 46 users are scanned, its seven administrators projected). All 102 original policies receive
value-rule answers and the audit retention row requires manual confirmation. Its original
anonymous SharePoint defaults, high-severity sharing findings and explorer score of
65 remain intact. Missing SharePoint fields, unsupported CA scope, failed coverage,
source bounds and sparse PowerShell records are withheld rather than upgraded.
Portable tests assert each projected complete section matches one frozen pack shape;
`tests/fixtures/scuba-projection-shapes-v7.json` pins whole-object keys, nesting,
types and observed enum domains, with source-file SHA-256s, row counts and a row/evidence
witness for every shape. List cardinality is ignored but empty lists and
combinations of distinct item shapes remain distinct; numbered user keys represent
a collection of complete user shapes. Derived SharePoint enum annotations are
excluded from raw shapes and applied only when the assessment case is built. All shape
variants require a real train/test witness; paths or types from separate variants
are never combined to authorise a new object.

Area adapters now supply additional private rule evidence. Their registration does not
relax the frozen model shape gate; collected sections can reach rules while remaining withheld from the model.

| Surface | Run-path rule evidence and remaining gaps |
| --- | --- |
| Entra | The additional authentication-method, application-management, directory-setting and delegated-permission-classification adapters are not merged. Rules remain enabled but missing evidence is not assessed. |
| Exchange | `remote_domains`, `transport_rule` and `sharing_policy` now have adapters; `admin_audit_log_config` is supplied by the Defender adapter module. A `remote_domains` row with no usable `DomainName` or `AutoForwardEnabled`, or one that is not an object at all (null, a string, a number, a list), beside a usable one reaches MS.EXO.1.1v2 as an empty (unusable) object while the projected section is withheld (`rule_view: adapter`), so a forwarding domain still reads not met and otherwise the policy reads not assessed; an empty list, or one with no usable object, is withheld from the rule too. A `transport_rule` row carries `ConditionCount` and `ExceptionCount` (null when the run did not read them): MS.EXO.7.1v1 is met only by a rule whose one condition is the external sender and that has no exception. |
| Security Suite | Sixteen Exchange/Defender list sections and `defender_license` have adapters. A `safe_attachment_policies` row carries `Enable` (null when the run did not read it): a policy that is off scans nothing, whatever its `Action`. Recipient names are stored as the placeholder `recipient`, so two rule scopes that name users or groups are never taken for the same scope. Explicit licence refusals are distinguished from inferred ones; inferred licence state withholds dependent evidence. DLP policy/rule, DLP licence and protection-alert adapters remain absent. |
| Teams | `meeting_policies`, `app_policies`, `broadcast_policies`, `client_configuration`, `federation_configuration` and `tenant_app_settings` have adapters. A `federation_configuration` row carries `CustomizeFederation` (null when the run did not read it): when it is not `false`, user-level external access policies, which are not read, may replace the organisation-wide list, so MS.TEAMS.2.1v2 still reads not met for an open list and reads not assessed otherwise. |
| Power Platform | `dlp_policies`, `environment_creation`, `environment_list` and `tenant_isolation` have adapters. Environment `display_name` is discarded; only machine identifiers and rule settings are retained. `domain_settings` remains absent on the run path. |
| Power BI | `powerbi_access_denied_reason`, `powerbi_license_found` and `powerbi_tenant_settings` have adapters for explicit access/licence state and tenant settings. |

Power BI policies `MS.POWERBI.2.1v1`, `MS.POWERBI.3.1v1`, `MS.POWERBI.4.1v1`, and `MS.POWERBI.4.2v1`
require each group in an enabled setting's restriction list to supply a complete GUID. For Power Platform DLP
coverage, a blank environment identifier makes the relevant policy scope or inventory entry unusable. Coverage
established by a separate usable policy still applies. An empty exclusion list is a valid scope.

All product rows make zero model calls. Shadow mode and its flag are removed.
Historical model/shadow records still validate under their recorded contracts, with the original
attempt, hash and nested-policy consistency checks.

#### Scope post-check

Current rule-only assessments collect the `scope_post_check` envelope for local review,
independently of verdicts. The row-level marking code has been removed; current assessments
never add `post_check` or the `scope_narrowed` limitation to a row, and continue to write
`totals.scope_narrowed: 0`. No output or schema version changes.
The table `configs/scuba-scope-blind.json` is shared by the envelope summary, historical
validation and tests.

ScubaGear's Rego ignores some Conditional Access scope conditions. The envelope names enabled
policies carrying a condition that a tabled item they could have decided ignores. Disabled and
report-only policies do not count. A candidate must carry a grant of the item and every check
its Rego makes of a deciding policy; the table's `source` cites those checks. A condition the
Rego reads for every item that policy could decide is omitted. An unscoped candidate does not
suppress another candidate's scoped entry. The private rule view and its verdicts are unchanged.

`scope_post_check` contains:

- `status`: `evaluated` or `not_evaluated`.
- `source`: `projection` when the Conditional Access section was projected, otherwise `raw`;
  `null` when not evaluated. Raw bundle evidence uses the projection reader's health checks,
  no-symlink opens and scan bounds, so withheld projections can still yield the scope caveat.
- `reason`: `null` when evaluated; otherwise `missing_artifact`, `incomplete_shape`, `oversize`
  or `not_applicable_to_platform`. More than 1,000 candidate policies exceeds the retained bound.
- `count`: the number of enabled candidate policies carrying an ignored scope condition.
- `policies`: distinct names in sorted order, each with sorted `conditions`, bounded by the
  projection item budget. Names have e-mail local parts masked before being cut to 200 characters;
  the removed `--no-redaction` is rejected by `auditex assess` (exit 2). Conditions are `conditions.locations`,
  `conditions.platforms`, `conditions.devices`, `conditions.clientApplications` and
  `conditions.clientAppTypes`. The grant operator is never listed in the envelope.

An all-inclusive or unstated location/platform include with no exclusions is unscoped, as is
`ClientAppTypes` of exactly `all`, or all agent identities with none excluded. Named or trusted
locations, exclusions, platform subsets, device filters and restricted application sets can
narrow scope. The envelope lists a condition only when an item the candidate could decide
ignores it; a textbook legacy-authentication block or compliant all-agent block is not listed
merely for its required client types or agent selection.

Historical row metadata remains readable under its recorded contract. A marked model row has
`post_check` containing `kind: scope_narrowed`, sorted distinct `policies`, sorted `conditions`
and a positive `count`; its limitations contain `scope_narrowed` and its total counts the mark.
Historical row conditions may also include `grantControls.operator` where the table permits it.
These fields and their schema members remain supported, including files without any scope fields.
Validation still rejects a mark on a non-met or rule row, a not-applicable answer, an untabled
policy, disallowed conditions, unsorted or over-counted lists, inconsistent limitation/mark pairs
or totals, a mark without an evaluated envelope, or an envelope source inconsistent with the
projection. No report, export or explorer renders these rows today; a future historical-row
renderer must present a marked result as **met per ScubaGear, scope narrowed**, naming the
policies and conditions rather than presenting a clean pass.

`model_assessment.json` is a private, named post-finalisation output and may be unlisted by the
original hash manifest; that manifest is never rewritten. It is reported as an unlisted
limitation, and an already sealed output cannot be replaced. The removed dry-run option once wrote
`model_assessment_prompts.jsonl`; no current command writes it.
Consumers should validate optional assessment JSON before using it. Model assessment
never changes findings or the deterministic rule-based baseline alignment. See
[Run and read the result](../guides/ai-assessment.md#run-and-read-the-result) for the `auditex assess` instructions.

Findings must include `evidence_refs`. Each reference must identify at least `artifact_path`, `artifact_kind`, `collector`, and `record_key`. Bundle validation checks duplicate finding IDs, missing references, malformed references, references pointing at missing artifacts, and references whose record does not exist in the artifact they name (see "Evidence references and traceability").

`reports/report-pack.json` includes `proof_table` for board, CLI, and MCP review. New proof rows flatten every finding evidence reference into `finding_id`, `rule_id`, `proof_status`, `collector`, `artifact_path`, `artifact_kind`, `record_key`, and optional JSON pointer or endpoint fields; from `2026-10-22` they also carry `collected_at`, `content_hash` and `unresolved_reason`, and `proof_status` is derived from resolution. A finding's `proof` summary gains `supported_count`, the number of its references that resolved. The same pack now also carries `reviewer_index` with `start_here`, `prove_this`, and `known_limits` rows so customer reviewers can move from posture to proof faster. The validator accepts older per-finding proof summaries, and validates the stricter row shape when the new fields are present. Operators can render the same rows with `auditex report proof-table <run-dir> --format md`. Enterprise handoff starts with `auditex report customer-pack <run-dir> --output-dir <dir>`, `auditex report verify-pack <dir>`, or `auditex report handoff <run-dir> --format md`. The pack writes a README, handoff, full report, API ledger, permission ledger, proof table, JSON copies, selected customer-safe source artifacts, `checksums.sha256`, and generated-file/source-artifact hashes. `pack-manifest.json` source now also carries `validation_summary` and `reviewer_summary`; `verify-pack` checks those against `handoff.json` so customer start-point truth cannot drift. The handoff, API call, permission, and proof-table commands all accept `--output <path>` for persisted customer packs.

Microsoft 365 report packs can also carry `detection_coverage` (`signals[]` with `name`, `title`, `status` of `on`, `off`, or `unknown`, `reason`, `why_it_matters`, and an `evidence_ref` into `normalized/detection_signal_objects.json`, plus `score`, `counts`, `assessed_ratio`, and `limitations`) and the informational `public_footprint` (`domains[]` with discovery status, authentication type, and an `evidence_ref` into `normalized/public_footprint_objects.json`). Every verified domain has a row; the OpenID discovery read covers the first 25, and the others show what Microsoft Graph says about them with `discovery_status` `not_looked_up` and `tenant_id_public` null. `not_looked_up_count` counts them, `method` says so, and the limit is recorded in `normalized/bounded_samples.json` as `dns_posture.public_footprint`. `score` is computed over `on` and `off` signals only; `unknown` is never counted as `off`. Both sections survive the coverage-gap refresh of the report pack. New normalized sections: `detection_signal_objects`, `public_footprint_objects`, and `identity_protection_objects`. Contract `2026-10-22` adds `intune_policy_assignment_objects`, keyed `intune_policy_assignment:<policyId>`, with `policy_id`, `policy_name` and `assignment_count` for every policy the Intune assignment read returned, including those with none. It also adds `sharepoint_tenant_settings` and `break_glass_assessment` (see "Microsoft 365 sharing, federation and emergency-access rules"). It also adds `device_posture`, `compliance_policy_objects`, `update_management_objects` and `defender_av_objects` (see "Microsoft 365 device, update and malware evidence"); `devices` and `exchange_policy_objects` records gain fields.

The detection score excludes signals with incomplete or contradictory evidence. Contradictory mailbox audit bypass
counts leave the signal unknown. An enabled Conditional Access policy establishes the risk signal when it has
readable risk conditions and targets low, medium or high risk. An unreadable policy leaves the signal unknown
unless another enabled policy establishes it. A sign-in log read with only an error class is still a failed read.

Microsoft 365 runs that include the `conditional_access` or `consent_policy` collector also write `normalized/identity_control_verdicts.json`, one record per tenant and control, keyed `identity_control_verdict:<control>`. `control` is `effective_mfa`, `administrator_mfa`, `legacy_authentication_block` or `user_consent` (the last only when `consent_policy` ran). `verdict` is `enforced`, `enforced_with_exclusions`, `not_enforced` or `unknown` for `effective_mfa` and `administrator_mfa`; `blocked`, `blocked_with_exclusions`, `not_blocked` or `unknown` for `legacy_authentication_block`; `restricted`, `limited`, `unrestricted` or `unknown` for `user_consent`. `enforced` and `blocked` need every principal excluded from all of the qualifying policies to be an emergency access account the operator listed with `--break-glass-accounts`: a policy that targets everyone but excludes a role, a guest type, or any other user or group does not require MFA of them, and that reads `*_with_exclusions`, which baselines treat as a gap and never as a pass. Exclusions are compared by person as well as by id: a user excluded by id from one qualifying policy, through a group the run read the members of (role-assignable groups, nested groups included) from a second and through an administrator role they hold from a third is outside all of them, and is listed as a `user` exclusion with the route each policy takes (`via`: `policy_id`, `type`, `id`). A group whose members the run did not read (and the operator did not list as emergency access) might contain any principal: a principal that one policy excludes by a route the run can see, and every other qualifying policy excludes only through such a group, is added as a `possible` exclusion (`possible: true`, with `members_read: false` on that policy's `via` entry), so the MFA and legacy verdicts read `*_with_exclusions` and the administrator verdict reads `unknown` (`administrator_exclusion_unresolved`) unless another policy covers the administrator. A role that is not an administrator role is judged by its id. `unresolved_operator_accounts` lists the entries of `--break-glass-accounts` that matched no collected user or group (or more than one); the verdict is judged without them and the findings name them. `limited` user consent means users can still consent (the Microsoft-managed policy `microsoft-user-default-recommended` and its companion `microsoft-user-default-allow-consent-apps`, or `microsoft-user-default-low`); CIS 5.1.5.1 asks for none, so only a tenant that assigns no self-service consent policy reads `restricted`. A negative verdict needs a complete read: a policy list that was blocked, truncated or never collected gives `unknown`, with the cause in `reasons` and the endpoint states in `policy_collection`, `security_defaults` and `authorization_policy`. `basis` lists what establishes a positive verdict (`security_defaults`, `conditional_access_policy`). When security defaults are on beside a qualifying policy that has gaps, security defaults alone establish the verdict and `basis` lists only `security_defaults`: the policy is not a basis for a Conditional Access benchmark control. Security defaults keep the tenant verdict (and Cyber Essentials, Zero Trust and Secure Score read it as enforcement), but CIS `5.2.2.1` to `5.2.2.3` and SCuBA `MS.AAD.3.2v1` and `MS.AAD.1.1v1` audit a Conditional Access policy: when `basis` lacks `conditional_access_policy`, baseline alignment reads those controls `not_assessed` with the reason `conditional_access_policy_required:basis_security_defaults` instead of `pass` (`_verdict_basis_requirements` in `configs/control-mappings.json`). For `effective_mfa`, `qualifying_policies` are the enabled policies that require MFA for all users on all cloud apps, `excluded_principals` are the principals excluded from every qualifying policy (`type`, `id`, resolved `display_name`, and `sanctioned`, true for an emergency access user or group the operator listed), `unsanctioned_exclusions` and `unsanctioned_exclusion_count` are the part of that list that is a gap, `sanctioned_exclusion_source` is `operator` or `none`, `limitations` carries the caveat that per-user (legacy) MFA states are not read (empty for a plain `enforced`), `non_qualifying_mfa_policies`, `report_only_mfa_policies` and `unverified_policies` carry each near-miss policy with its `reasons`. The `effective_mfa` verdict is the reading Cyber Essentials takes: an administrator role or administrator that every qualifying policy excludes is covered when a role-targeted MFA policy (a near miss only for `not_all_users`) includes the role and leaves nobody out, and the row is marked `covered_by_policy_ids` (the policy is listed in `supplementary_policies`, and the row is not counted in `unsanctioned_exclusions`); groups, other users and roles the policy does not include are never covered this way. `single_policy_verdict` is the reading CIS v7.0.0 5.2.2.2 and SCuBA `MS.AAD.3.2v1` take, which look for one policy that leaves nobody out: it does not credit that cover, and `ca.mfa_split_across_policies` (low, CIS and SCuBA only) is raised when the two differ. `registration_context` repeats the registration counts as context only: registration never produces `enforced`. `legacy_authentication_block` carries the same exclusion fields on its `blocking_policies`. A policy blocks legacy authentication only when it names both legacy client app types (`exchangeActiveSync` and `other`, as ScubaGear and the CIS audit require) and no location condition limits it. Two otherwise identical block policies that each name one of them block both, but neither is the one policy the benchmarks look for: the verdict stays `not_blocked` with the reason `legacy_block_split_across_policies` and the policies in `block_split_across_policies`, and `ca.legacy_auth_not_blocked` is raised at medium, not high. A block of every client type (a country block that exempts the trusted countries), or a legacy block that includes only some locations or excludes any, is a near miss (`legacy_client_app_types_not_targeted`, `narrowed_by_location`, `excludes_locations`). `administrator_mfa` reads MFA against the effective administrator set only: security defaults enforce it (but not a phishing-resistant method), and so does a qualifying policy that targets all users, or every directory role an administrator holds (a role-targeted policy needs a complete administrator set, otherwise `unknown` with the reason `administrator_set_unknown`). Conditional Access does not apply a role-targeted policy to a role held for an administrative unit, so such a role never shows that a policy reaches its holder, and a role whose scope was not read leaves it undecided. What every qualifying policy shares in its exclusions then decides: an excluded administrator role someone holds, or an excluded administrator user, gives `not_enforced` (those administrators are not required to use MFA) unless another enabled policy that reaches them requires it; an excluded group, or a guest type while a guest administrator is possible, gives `enforced_with_exclusions`. Policies are combined per administrator: a role-targeted policy that reaches only some roles (`covers_only_some_administrator_roles`, listed in `non_qualifying_mfa_policies`) still requires MFA of the administrators it reaches, so it covers the role an all-users policy excludes (`supplementary_policies` lists the policies relied on), and role-targeted policies that each reach some administrators cover them together (`enforced` with no qualifying policy, when the administrator set is complete). When the only policy that could cover an excluded administrator cannot be verified, or excludes a user or a group whose members were not read, the verdict is `unknown` (`authentication_strength_unverified`, `administrator_exclusion_unresolved`), not `not_enforced`. While the administrator set is incomplete, an excluded administrator role nobody is known to hold also reads `unknown` (`administrator_set_unknown`) unless a policy that includes the role and leaves nobody out covers it, and a covering role policy that excludes a user is doubted (the user may be a holder the set is missing). The record adds `administrator_set` (`state`, `role_count`, `administrator_count`), `administrator_exclusions`, `phishing_resistant_verdict` (the same reading over the policies whose grant requires a phishing-resistant authentication strength: the built-in one, or a custom strength that allows only FIDO2, Windows Hello for Business or certificate-based multi-factor credentials, and not as one of several alternatives) and `phishing_resistant_policy_ids`. `administrator_mfa` also carries two stricter, static readings that never change `verdict` (Cyber Essentials reads the roles held today): `role_catalog_verdict` (`enforced`, `not_enforced`, `unknown`) judges the policies against the CIS v7.0.0 5.2.2.1 administrator role list, 15 roles by template id (Application, Authentication, Billing, Cloud Application, Conditional Access, Exchange, Global, Helpdesk, Password, Privileged Authentication, Privileged Role, Security, SharePoint and User Administrator, Global Reader), and `phishing_resistant_role_catalog_verdict` judges the phishing-resistant policies against ScubaGear's eight default privileged roles (Global, Privileged Role, User, SharePoint, Exchange, Hybrid Identity, Application and Cloud Application Administrator). A role is covered when a verified policy includes it (all users, or the role) and does not exclude it, whoever holds it today; `role_catalog_uncovered_roles` and `phishing_resistant_role_catalog_uncovered_roles` list each role that is not (`id`, `name`, `reason`: `not_included` or `excluded`). When one of these narrower readings is `unknown` while `verdict` is known, `undecided_reasons` names why per field and `undecided_conditions` lists the policy conditions that were not evaluated; `ca.enforcement_unverified` repeats them. Security defaults cover every administrator role (the phishing-resistant reading still reads `not_enforced`). Findings from these verdicts cite the verdict record and the Conditional Access policy records it names. `normalized/conditional_access_graph.json` policy records gain `targeting`: the raw include and exclude lists for users, groups, roles and guests, applications, `client_app_types`, platforms, locations, risk levels, the device filter (`device_filter_mode` and `device_filter_rule`) and the grant (`operator`, `built_in_controls`, `authentication_strength`). A policy that excludes platforms, applications or devices (exclude-mode filter) never qualifies as enforcing MFA or blocking legacy authentication; the near-miss `reasons` are `excludes_platforms`, `excludes_applications` and `device_filter_excludes_devices`, and the policy summary records `excluded_platforms`, `excluded_applications` and `device_filter`. `normalized/consent_policy_objects.json` authorization policy records gain `permission_grant_policies_assigned`, `allowed_to_create_apps` and `guest_user_role_id`. New rules: `ca.mfa_not_enforced` (also raised, at medium, for `enforced_with_exclusions`), `ca.legacy_auth_not_blocked` (also for `blocked_with_exclusions`), `ca.admin_mfa_not_enforced` (high for `not_enforced`, medium for `enforced_with_exclusions`), `ca.mfa_split_across_policies` (low; CIS `5.2.2.2` and SCuBA `MS.AAD.3.2v1` only: everyone is required to use MFA, but only by combining an all-users policy with a role policy), `ca.admin_mfa_role_set_incomplete` (medium; CIS `5.2.2.1` only, not Cyber Essentials or Secure Score; raised when administrator MFA is enforced but the CIS role list is not covered, for example a policy for the roles held today, or an all-users policy that excludes a role nobody holds), `ca.admin_phishing_resistant_mfa_not_enforced` (low; raised only when administrator MFA is enforced but no phishing-resistant strength reaches every administrator, or the phishing-resistant policies do not cover ScubaGear's privileged roles), `consent_policy.user_consent_unrestricted`, `consent_policy.user_consent_limited` (medium) and `identity.privileged_mfa_not_registered`, plus the diagnostic `ca.enforcement_unverified` and `consent_policy.user_consent_unverified`, which an `unknown` verdict raises instead. An assigned self-service consent policy that is neither a recognised Microsoft built-in nor a tenant-defined one (an unrecognised `microsoft-` id) reads `unknown` with the reason `built_in_permission_grant_policy_not_evaluated`, and a tenant-defined one `custom_permission_grant_policy_not_evaluated`; `built_in_policies` and `custom_policies` list them. Registration reports (`identity.*_mfa_not_registered`) map only to the registration controls (CIS `5.2.3.4`, Secure Score `MFARegistrationV2`): they never decide an enforcement control.

**MFA verdicts: conditions that leave a sign-in out.** An MFA policy counts only when nothing in it lets a sign-in through without MFA. Besides the near-miss reasons above, these keep it from counting: `excludes_locations` (a location the policy exempts, trusted locations included), `excludes_applications` (also for an application filter in exclude mode), `not_all_cloud_apps` (also for an application filter in include mode) and `grant_operator_or_with_other_controls` (terms of use or a custom control as an alternative to MFA). So `excluded_locations` is always empty on a qualifying MFA policy and on the MFA verdicts, and `basis_summary` names the locations when they alone keep a policy from counting; `legacy_authentication_block` still fills it. A populated condition that Auditex does not read keeps the policy from counting and, when the policy might have decided the answer, makes the verdict `unknown`. There is no reason code for it: `basis_summary` names the conditions, and `reasons` can be empty. A role policy does not cover an administrator who is only eligible for the role in Privileged Identity Management, because it applies only after activation. An emergency access account on the operator's list never makes `administrator_mfa` read `not_enforced`.

**Conditional Access policy plans.** Microsoft Entra evaluates the rules of a policy plan (preview) beside the Conditional Access policies, and access needs every applicable policy and every applicable rule to be satisfied. A plan has no state; each rule has one. The `conditional_access` collector reads the plans and the state of their rules (Graph beta), never judges what a rule requires, and keeps `id` and `displayName` of a plan and `id` and `state` of a rule. Raw `conditionalAccessPlans` holds the plans, and raw `conditionalAccessPlanRules` one row per plan (`planId`, `rules`). A rule only adds requirements, so an answer that the policies make positive stands. A negative one stands only when the run read that no rule is enabled. The three Conditional Access verdict records carry the reading in `policy_plans`: `state`, `plan_count` and `enabled_rule_count` where plans were read, `affected_plans` (`id`, `display_name`, `enabled_rule_count`; at most ten) and `error_class`.

| `policy_plans.state` | What the run read | Negative verdict | Break-glass check without a finding |
| --- | --- | --- | --- |
| `no_enabled_rule` | Every plan and every rule. Each rule is `disabled` or `enabledForReportingButNotEnforced`, or there is none | stands | can pass |
| `not_offered` | Graph does not serve the plans to the tenant: HTTP 400 or 404 with exactly `Resource not found for the segment 'plans'` | stands | can pass |
| `enabled_rule` | At least one enabled rule | `unknown` | not assessed |
| `rule_state_unknown` | A rule whose state is missing or not one of the three above | `unknown` | not assessed |
| `truncated` | A list of plans or rules that was cut (`--top`, the bound of 100 plans, an access check) | `unknown` | not assessed |
| `not_read` | A plan or rule read that was refused, throttled, timed out or malformed, any other 400 or 404 included | `unknown` | not assessed |
| `not_collected` | The run is from before the plans were read | stands, and `limitations` says so | not assessed |

A withheld verdict has the one reason `policy_plans_<state>`, no `basis`, and `policies_only_verdict` with what the policies alone show; `policies_only_readings` holds the narrower readings that were negative as well, by name. The negative verdicts are `not_enforced`, `not_blocked` and both `*_with_exclusions`, because a rule can hold the control for the people a policy leaves out. The narrower readings (`single_policy_verdict`, `phishing_resistant_verdict` and the two role catalogue readings) are withheld in the same way when only they are negative, with the reason in `undecided_reasons`. The rules that read a withheld verdict are `not_assessed` with `policy_plans_<state>`, `ca.enforcement_unverified` names the plans, and the `risk_based_conditional_access` signal reads `unknown` instead of `off`. A verdict that is `unknown` for another reason keeps that reason. The SCuBA answers follow the same reading (see `conditional_access_policies` under the projected sections).

Microsoft 365 runs that include the `identity` or `identity_governance` collector also write `normalized/effective_admin_set.json`: who holds an administrator directory role, resolved once for every rule that needs it. A role counts as an administrator role when its name says administrator (or it is the Global Administrator template), the convention the privileged MFA and stale-account rules always used, or when it is one of the privileged built-in roles that do not say so, matched by role template id: Partner Tier1 Support, Partner Tier2 Support and Directory Writers. The section holds one `effective_admin_set_summary` record (key `effective_admin_set_summary:summary`) and one `effective_admin` record per principal that holds such a role (key `effective_admin:<principal id>`). Each `effective_admin` record has `principal_id`, `principal_type` (`user`, `group`, `service_principal`, or `unresolved` for an id no inventory resolves), `is_user`, `counted`, `display_name`, `principal_name`, `user_type`, `is_guest`, `enabled`, `roles`, `role_names`, `routes`, `scope`, `global_administrator` and `state`. Only users (and `unresolved` principals, which a role assignment can only hold as a user, a group or a service principal that the inventories rule out) are `counted`; a group or service principal that holds a role is listed with `counted: false`, and its members, nested groups included, are expanded to the users and service principals behind them. Each entry of `roles` has `role`, `role_definition_id`, `route`, `scope`, `global_administrator` and `records` (the `section` and `key` of the assignment, schedule and membership records it comes from, which findings cite). `route` is `direct_active` (an entry of `role_assignments`, or an active PIM assignment schedule), `pim_eligible` (a PIM eligibility schedule) or `via_group`, which also carries `group_id`, `group_name`, `group_assignment` (`active` or `eligible`, whether the group holds the role standing or through PIM) and `nested_group` when the user is reached through a nested group. `scope` of a record is `tenant`, `scoped` (every role is limited to an administrative unit) or `unknown`; a role held at two scopes has one entry of `roles` for each. A record is `unknown` when a role read did not return `directoryScopeId` and no role is known to be held tenant-wide. For counted principals the licensing collector adds `licence_state` (`known` or `unknown`, with `licence_reason`), `mailbox_licence`, `productivity_licence` and `licence_sku_part_numbers`; a licence counts only when an enabled Exchange Online mailbox plan (`EXCHANGE_S_STANDARD`, `EXCHANGE_S_ENTERPRISE`, `EXCHANGE_S_ESSENTIALS`, `EXCHANGE_S_DESKLESS`, `EXCHANGE_S_STANDARD_MIDMARKET`) or productivity plan (`OFFICESUBSCRIPTION`, `OFFICEMOBILE_SUBSCRIPTION`, `SHAREPOINTENTERPRISE`, `SHAREPOINTSTANDARD`, `SHAREPOINTWAC`, `TEAMS1`, `MCOSTANDARD`, `YAMMER_ENTERPRISE`) is part of an assigned SKU and not disabled for the user; a plan name is matched without a `_GOV` or `_EDU` suffix. A SKU that lists no service plans is classified from its part number against separate mailbox and productivity lists (`EXCHANGESTANDARD` and `EXCHANGEENTERPRISE` are mailbox only, `O365_BUSINESS` is productivity only), and a SKU on neither list leaves the principal's `licence_state` `unknown`. The summary has `state`, `reasons`, `sources`, `admin_count`, `global_admin_count`, `direct_active_count`, `pim_eligible_count`, `group_expanded_count`, `guest_admin_count`, `non_user_principal_count`, `unresolved_principal_count`, `licence_state` and `licence_reasons`. `state` is `complete` only when every source was read in full: `sources` lists `role_definitions`, `role_assignments`, `role_assignment_schedules`, `role_eligibility_schedules` and `group_membership_fanout` with their state (`collected`, `blocked`, `truncated`, `absent`, `not_applicable` or `not_needed`). Otherwise `state` is `unknown` and `reasons` names each gap, for example `role_eligibility_schedules_absent`, `role_assignments_truncated` or `group_membership_fanout_truncated` (the fan-out's `fanout_complete` was false or its list was cut). PIM schedules refused with `license_required` are `not_applicable`: that tenant has none to hide. A skipped `identity_governance` collector is `blocked` with detail `collector_skipped`, never `not_applicable`: a run skips a collector on a permission block, an exception or a missing raw file as well as on a missing licence, and a skipped collector leaves no payload to say which. The fan-out is `not_needed` when no group (or unresolved principal) holds a role and it was not collected. A section whose set is `unknown` still lists the administrators it read. **Not read:** PIM for Groups eligible membership (a user who is eligible to become a member of a role-assignable group) is not collected, so those users are not in the set; the set holds the standing members of such groups only. ScubaGear's `MS.AAD.7.1v1` instructions count them, so a tenant that relies on PIM for Groups can have more Global Administrators than the set shows. Collecting those schedules is a follow-up. `role_assignments` records gain `directory_scope_id` when the source returned it (the collector selects `directoryScopeId`). The `identity.global_admin_*` rules, `identity.privileged_mfa_not_registered`, `identity.privileged_stale_account`, `identity.guest_with_privileged_role`, `identity.service_principal_privileged_role`, `identity.admin_holds_productivity_licence` and `attack_path.no_mfa_to_tier0` read this section; their findings cite the `effective_admin` record and the records in its `roles[].records`, and the attack path finding records `effective_admin_set_state`. New rules: `identity.service_principal_privileged_role` (high; one finding per service principal that holds Global Administrator or Privileged Role Administrator, directly, PIM-eligible or through a role-assignable group: it is listed in the set with `counted: false`, so no administrator count includes it), `identity.admin_holds_productivity_licence`, `identity.stale_guest` (guests with no successful sign-in for 90 days, or `AUDITEX_STALE_GUEST_DAYS`; `build_findings(stale_guest_days=...)` overrides both) and `identity.guest_with_privileged_role`, plus the diagnostic `identity.admin_set_unverified`, which an `unknown` set raises (`identity:admin_set:unverified`, with `reasons` and `sources`) while `identity.global_admin_singleton` stays silent. Baseline alignment reads each of these rules as `not_assessed`, never `pass`, when the set is `unknown` (`admin_set_unknown:<reasons>`), absent (`admin_set_not_collected`), when licences were not read (`licence_data_unavailable:<reasons>`) or, for the sign-in rules (`identity.stale_guest`, `identity.stale_enabled_account`, `identity.privileged_stale_account`), when sign-in activity was unavailable (`signin_activity_unavailable`), including when the identity collector is partial only because `userSignInActivity` was refused with `license_required`. `identity.global_admin_singleton` and `identity.global_admin_sprawl` also carry `framework_thresholds`, one entry per framework bound (`framework`, `control_ids`, `metric`, `observed`, `minimum`, `maximum`, `breached`), from `_rule_thresholds` in `configs/control-mappings.json`: CIS `1.1.3` allows two to four Global Administrators and SCuBA `MS.AAD.7.1v1` two to eight. Baseline alignment reads each framework against its own `breached` value, so a finding for five administrators fails CIS `1.1.3` while SCuBA `MS.AAD.7.1v1` reads `pass`; a framework with no entry takes the finding as it is. `framework_thresholds` is optional and ignored by consumers that do not know it.

An unreadable assignment list on a present licensed-user row, an unreadable service plan, or disagreeing SKU rows
after applying the user's disabled plans leaves that principal's licence state unknown. A missing service plan list
or an explicit empty list can use the SKU part-number fallback. An explicit empty assignment list establishes that
the principal has no assigned licences. Older complete licence-only exports can omit unlicensed principals.

#### PIM role policy reads

Microsoft 365 runs that include `identity_governance` read the PIM role policies of the **directory roles** with two operations, both GET: `roleManagementPolicyAssignments` (`/policies/roleManagementPolicyAssignments` with `$filter=scopeId eq '/' and scopeType eq 'DirectoryRole'`, Graph v1.0; the API requires that filter and accepts no `$top`) lists which policy governs which role, and `roleManagementPolicyRules` reads `/policies/roleManagementPolicies/{id}/rules` once per distinct `policyId` (through `$batch` when the client has it; the endpoint accepts no `$top`), at most 250 policies. The aggregate coverage row is `roleManagementPolicyRules` and the derived fan-out row `roleManagementPolicyRulesFanout`; the section carries a `fanout` summary like the other fan-outs. A rule row keeps only `policyId`, `id`, `@odata.type`, `isExpirationRequired`, `maximumDuration`, `notificationType`, `notificationLevel`, `notificationRecipients` and `setting.isApprovalRequired`: the targets, the enablement and authentication-context settings and the approvers' names and ids (`approvalStages`) are not stored. No scope is added to the collector's `required_permissions`: `RoleManagement.Read.Directory`, which it already requires, covers these reads, and scope names are compared exactly (the capability matrix and the interactive consent flow), so a registration that grants the existing set is not shown as `blocked_by_scope` and is not asked to consent again. `RoleManagementPolicy.Read.Directory` is the least-privilege alternative for a new registration (the schedule reads still need `RoleManagement.Read.Directory`) and appears in the permission notes and the admin permission guide only. PIM for Groups policies need `RoleManagementPolicy.Read.AzureADGroup` and are not read. A policy id is a path segment and is percent-encoded (every reserved character, `/` included) in the request; the rows keep the id as Graph returned it.

`normalized/governance_objects.json` gains `role_management_policy_assignment` records (key `role_management_policy_assignment:<assignment id>`; `policy_id`, `role_definition_id`, `scope_id`, `scope_type`) and `role_management_policy_rule` records (key `role_management_policy_rule:<policyId>:<ruleId>`, because a rule id such as `Expiration_Admin_Assignment` repeats across policies; `policy_id`, `rule_id`, `rule_type`, `is_expiration_required`, `maximum_duration`, `notification_type`, `notification_recipients`, `is_approval_required`). Role schedules carry `expiration_type` (`noExpiration`, `afterDateTime`, `afterDuration`) and `end_date_time`.

`normalized/privileged_roles.json` is the ScubaGear ProviderExport shape that `auditex.scuba_projection` reads, one row per privileged directory role: `key` (`privileged_role:<role definition id>`), `DisplayName`, `RoleTemplateId` (the role definition id), `Assignments` (`PrincipalId`, `StartDateTime`, `EndDateTime`, from the active schedule instances `roleAssignmentScheduleInstances`; a date is a `/Date(ms)/` string, and both dates preserve Graph's top-level `startDateTime` and `endDateTime` of the instance: an explicit `null` stays `null`, an absent key stays absent, and a dated value is converted to `/Date(ms)/`) and `Rules` (`Id`, `RuleSource` the role's display name, `RuleSourceType` `Directory Role`, and the fields of its kind: `IsExpirationRequired` and `MaximumDuration` for `Expiration_*`, `NotificationRecipients`, `NotificationType` and `NotificationLevel` for `Notification_*`, `Setting.IsApprovalRequired` for `Approval_*`). The enablement and authentication-context rules are not carried; nothing else is copied. A role is privileged by the convention of the effective administrator set (above). The envelope says `collection_status: collected` and `complete: true`, so an empty list is a known empty one. The file is written only when the assignment, rule, schedule-instance and role-definition reads all succeeded in full (none cut, none refused, no policy read failed) and every privileged role has a policy with rules and readable instances (an instance without a principal, an unparseable date or a rule missing its typed field leaves no file). Nothing is defaulted or padded: a rule has exactly the properties of its kind and every value in it is Graph's own (an `Expiration_*` rule never carries `NotificationRecipients` or `Setting`, an `Approval_*` rule never carries `IsExpirationRequired`, `MaximumDuration` or `NotificationRecipients`, a `Notification_*` rule never carries `Setting`).

When every read succeeded in full and the artefact is withheld all the same, the collector stays `ok` and the reason is recorded in `normalized/collection_gaps.json`: one record `identity_governance.privileged_roles` with `reason: artefact_withheld`, `rows_collected: 0` and `reasons`, a sorted list of every cause found. A cause is `empty_policy_assignment_list` (the `roleManagementPolicyAssignments` list holds no row although the tenant has privileged roles) or a code and the role definition id it concerns, `<code>:<role definition id>`, where the code is `role_without_policy` (no directory-role policy assignment for the role), `conflicting_policies` (two policies for one role), `policy_without_rules` (the assigned policy has no rule row), `policy_without_exportable_rules` (it has rules, none an expiration, notification or approval rule), `unreadable_rule` (a rule lacks the typed field of its kind), `unreadable_schedule` (an active schedule instance of the role has no principal or an unparseable date; without a role id when the instance names no role), `assignments_without_schedule` (the role assignment list shows an active holder of the role and the schedule instances show none) or `role_without_name`. The projection still reports `privileged_roles` as `missing_artifact`; the gap is listed under that section's, and `privileged_users`', `ignored_failures` and does not withhold either. Nothing is recorded when a read behind the artefact failed or was cut (its own gap says so) or was never made (a bundle collected before these reads: that is "not collected").

`Assignments` come from `roleAssignmentScheduleInstances` (`GET /roleManagement/directory/roleAssignmentScheduleInstances`, Graph v1.0, paged, `RoleManagement.Read.Directory`, which the collector already requires), the source ScubaGear's pinned exporter reads (`Get-MgBetaRoleManagementDirectoryRoleAssignmentScheduleInstance`). Checked on a live tenant: for an assignment made outside PIM the instance's `startDateTime` is `null`, while its schedule in `roleAssignmentSchedules` carries the read time, so the schedules would read MS.AAD.7.5 as met where ScubaGear does not. `roleAssignmentSchedules` is still read for the effective admin set, the findings and the governance records. The instances also list assignments scoped to an administrative unit (`directoryScopeId`); they are copied without their scope and not filtered. The instance read is section-scoped (`section_scoped: true` on its coverage row): only this file reads it, so a failed read withholds the file and is named as a section gap in `collection_gaps`, while the collector stays complete and the rules that read the schedules keep their evidence. A licence refusal of the read (`license_required`) is recorded as a skipped section with that reason, so a collector partial only for its licence-gated PIM reads stays licence-limited.

A refused or missing policy read is recorded, never read as "no policies": the coverage row is `failed` with its error class, the collector is `partial` (a refused scope reads `blocked_permission` in `normalized/coverage_ledger.json`) and `normalized/collection_gaps.json` names the operation (`identity_governance.roleManagementPolicyAssignments` or `.roleManagementPolicyRules`) with `status`, `error_classes` and `reason`: `endpoint_unavailable` for an HTTP 404, or for Graph's HTTP 400 "Resource not found for the segment" (the endpoint is not served to the tenant or API version), and `read_failed` otherwise. When the assignment list could not be read, no rule is requested and no `roleManagementPolicyRules` section is written. A licence refusal (`license_required`) on either read is a licence-gated section like the PIM schedules (`baselines._LICENCE_GATED_SECTIONS`); when every failed rule read was such a refusal, the derived `roleManagementPolicyRulesFanout` row carries `license_required` instead of `incomplete_evidence` (and is licence-gated too), so the collector reads as licence-limited. A cut fan-out or a rule without a usable id is never excused by a licence. The projection lists these failures under `ignored_failures` for the sections that do not read them (`privileged_users`) and reports `privileged_roles` as `missing_artifact`.

Raw evidence remains local-only. `ai_safe/` artifacts are checked for sensitive key names and token-like values so redacted reasoning surfaces do not drift into raw credential or claim storage. The `top_findings` rows of `ai_safe/run_summary.json` name the
rule (`rule_id`), the `severity` and the `category` only: a finding's id and title can hold a person's address or name,
and are in `findings/findings.json`.

`data-handling.json` declares whether the bundle is read-only, whether body/file content was read, whether write actions ran, provider-specific no-content assertions, and scope risk. It is a declaration, not a measurement: `content_reads` and the content-read and `raw_secret_capture` fields of `provider_assertions` are fixed values, which `provider_assertions.basis: "declared"` says. Only the Microsoft 365 `observed_ledger` in `api-inventory.json` is read back from what was sent; a Google Workspace run has no such ledger. Google Workspace audit bundles must assert no Gmail body reads and no Drive file content reads. When a provider requires write-capable OAuth scopes for read-only settings visibility, `scope_risk` and `write_capable_scopes` make that blast radius explicit. A live Microsoft 365 run that selects `sharepoint_admin` or `power_platform` lists the access that collector needs outside Microsoft Graph as well, with its API: `Sites.FullControl.All (SharePoint)` and `Management application (Power Platform)`. `Group.Read.All` counts as content-capable, because it also allows reading group conversations, so a run that needs it reads at least `content_capable_scope_present`.

`audit-plan.json` records the autopilot evidence gates, expected collectors, required scopes, and quality gate (`complete`, `partial`, or `unusable`). When optional artifact paths are present in the manifest, validation checks the referenced file and its core semantics.

A collector is trusted in `live-readiness.json` and `audit-plan.json` only with at least one successful non-derived live read; successful empty reads count, while skipped, failed, derived and offline rows do not. Offline audit plans therefore have zero trusted gates. The permissions ledger also exposes gates that are not live-verified.

When Google Workspace probe dependencies are missing, the probe exits 2 and the coverage ledger reports `not_run`
with reason `missing_google_dependencies`. Readiness attributes the block to `local_tool`. A Gmail probe that finds no
eligible mailbox or samples one with Gmail disabled exits 0 and records `live_read: false`. Readiness leaves that
collector unverified and the coverage ledger reports `not_run` with reason `no_live_read` or
`mail_service_not_enabled`, respectively.

Quality still follows capabilities, coverage gaps and blockers, so when a sole collector's reads are all skipped without a section-scoped gap or blocker it can be `complete` with `human_reviewer_required: false` and `trusted_gate_count: 0`, while readiness is `setup_only`. After a preflight skip, the manifest and audit plan list the remaining collectors in `selected_collectors`, while readiness includes the original selection.

`live-readiness.json` and `audit-plan.json` classify each blocker as `auth_scope`, `admin_role`, `license`, `service_absent`, `local_tool`, `tenant_policy`, `runtime`, or `unverified`. They now share the same per-collector evidence-gate rows so reviewer wording, blocker kind, and next-step guidance stay aligned across both artifacts. This distinction is required for enterprise handoff because a missing local module, an unlicensed tenant workload, and a missing OAuth scope need different customer actions.

`api-inventory.json` also carries, additively and without a schema version change, `observed_ledger.sharepoint_admin_rest` (`request_attempts`, `methods_seen`, `endpoints`, `write_calls`, `refused`, `refused_count`), `observed_ledger.outside_declared.sharepoint_admin_rest`, and `counts.observed_sharepoint_admin_rest_requests` and `counts.observed_sharepoint_admin_rest_endpoints`, built from the `sharepoint_admin_rest.request` and `sharepoint_admin_rest.refused` audit events of the opt-in SharePoint admin read. Its non-GET calls join `safety.observed_write_calls`, its methods `safety.observed_methods`, and its refused requests `safety.refused_calls`. A ledger without the section reads as no such request.

`api-inventory.json` records the enterprise API call ledger: declared collectors, the collectors' declared call rows (`observed_calls`, the expected set), required and missing permissions, status, item counts, read/write classification, data class, and no-content-read safety. Its `schema_version` is `2026-10-22`. That version adds, additively: `observed_ledger` (the methods, endpoints and commands read back from `audit-log.jsonl`, the calls refused, and observed calls outside the declared set); `observed_ledger.teams_admin_rest`, `observed_ledger.instrumentation.teams_admin_rest` (`google_api`, `power_platform` and `power_bi` are always false there: no event records their requests) and `observed_ledger.outside_declared.teams_admin_rest`; `counts.observed_graph_requests`, `observed_graph_endpoints`, `observed_teams_admin_rest_requests`, `observed_teams_admin_rest_endpoints`, `observed_commands`, `refused_calls` and `observed_outside_declared`; `safety.observation_basis` (`transport_audit_log` or `coverage_ledger_only`), `observed_methods`, `observed_write_calls`, `observed_content_read_calls`, `observed_log_complete`, `malformed_log_lines`, `refused_calls` and `observed_outside_declared`; `observed_ledger.log` (`readable`, `malformed_lines`, `empty: true` for a log with no event at all next to calls the run declared, and `interrupted_lines` for lines an interrupted session left unfinished; `safety.interrupted_log_lines` repeats the count); and `command` and `command_variants` on declared command rows. `safety.read_only` and `safety.no_content_reads` are re-derived from the observed ledger and can only become stricter than the declaration; any refused call, unverified `$batch` request, malformed log line or empty log (a log with no event at all next to calls the run declared: it was emptied or never written, so it observed nothing) makes `read_only` false (and the audit-plane validator then rejects the bundle). An unfinished line counts as malformed only when what is left of it does not show a `GET` or an event that is no call. A run that declared no call, and an offline replay (`observation_basis` `offline_replay`), are not affected. The PowerShell adapter logs `command.completed` with the command words, the return code and the outcome (`status` `ok` or `failed`, `error_class`), and `command.failed` (timeout, exception, no `pwsh`) with the command words too; the ledger reads that status instead of `rc=<code>` and ends a command that never completed as `failed`. `validation.json` reports `observed_call_outside_declared` as a warning when the ledger saw a call the collectors never declared (`observed_ledger.outside_declared`), and `auditex gate` and `gate-drift` add a warning naming up to three of them. Consumers that ignore unknown keys are unaffected. Audit-plane bundles fail validation when this artifact reports tenant writes or body/file content reads. See `docs/reference/api-call-catalog.md` for the customer-facing review path.

An explicit empty `observed_calls` list declares no Graph or PowerShell calls. If that list is absent, the ledger has
no declared set for those comparisons. The ledger combines nonempty Graph `$select` and `$expand` values across
repeated query parameters. For a recorded Graph batch with one known method, that method applies to each inner URL.
When a batch records mixed methods, the method for each endpoint is `UNVERIFIED` and the summary retains the recorded
methods. A repeated PowerShell command is read-only only if every observation for that adapter was read-only.

Endpoint templates replace identifiers with `{id}`: a GUID, a segment with `@`, an all-digit segment, an opaque identifier of 24 or more characters that contains a digit or one of `_`, `=` and `-`, and the domain name in `/domains/{id}/federationConfiguration`. The declared federation read carries its `optional_permissions` in the call row. A long letters-only segment such as `deviceCompliancePolicies` or `roleEligibilitySchedules` is a resource name and is kept, so sibling endpoints stay distinct and an undeclared one is listed under `outside_declared`. Content-read detection (`safety.no_content_reads`) covers message and attachment endpoints, `$value`, driveItem and OneNote content, calendar `events` and `calendarView` (the default calendar, a calendar by id and a calendar inside a group), group `threads`, `conversations` and `posts`, `getAllMessages`, SharePoint list `items`, To Do `tasks` and the search query endpoint, and a `$select` of `body`, `bodyPreview`, `uniqueBody` or `content` or an `$expand` of a content collection, whether the query is passed as a parameter, left inside a next-page URL or carried in a `$batch` inner URL. It is a denylist: an endpoint it does not name is not classified as content. `observed_ledger.graph` also lists `redirects` (`from`, `host`, `path`, `count`: the hops `GraphClient` followed, never their query) and `redirects_refused` (a redirect that was not followed). Resource-token requests are counted under `auth.token_requests` like the Graph token request.

Run bundles are created with mode `0700` for the run directory and every directory under it and `0600` for every file, whatever the umask of the caller. A tenant or run name that contains `/`, `\`, `..` or a control character is refused, because the names form the run directory name.

Some Microsoft 365 rows are kept only in part, in `raw/`, in `chunks/` and in the copy of a replayed sample. An Intune configuration profile keeps its id, name, description, type, state, version, dates and update ring settings, and never the value of another setting (`omaSettings`, `productKey`, a Wi-Fi key); a custom Apple profile adds `payloadLength` and `hasPayload`. A security alert (`securityAlerts`, `xdrAlerts`) keeps its id, title, severity, status, category, sources and dates, and never its description or evidence list. An eDiscovery case keeps its id, name, status and creation date, a search its id, name and status, and an operation its id, type, action, status and dates; the search query and the export file details are discarded.

The Gmail `fields` masks omit vacation-responder text, send-as signatures and filter `criteria.negatedQuery` and `criteria.subject`. The filter read uses `criteria.query` in memory alongside the direct sender criterion and retains only the derived `from_security_sender` boolean and the previously collected address and action fields. Offline replay discards the same filter text fields, including any supplied subject or negated query. Graph automatic-reply text is replaced by `<field>Length` and `has<Field>` fields. Graph inbox-rule sender addresses are discarded and keyword lists become counts and presence booleans. The normalised `inbox_rule_objects` section retains `suppresses_security_sender` when the action and sender were classifiable. Older evidence without enough information for either rule leaves the affected classification unknown.

Gmail sender alternatives in `criteria.from` and query `from:` terms match when any option in the group matches a
known security sender. Separate sender constraints must all match and a matching sender exclusion rules out the
candidate. Unreadable sender expressions leave the classification unknown and add the
`gmail_security_filter_unreadable` coverage reason. Expressions are evaluated in memory and discarded.

`framework_mappings` uses canonical keys only: `cis_m365_v8`, `cis_m365_v7`, `cisa_scuba`, `ms_secure_score`, `ms_zero_trust`, `mcsb`, `cyber_essentials`, `google_workspace_baseline`, `nist_800_53`, `iso_27001`, `soc2`, `nis2`, `dora`, `mitre_attack`, and the deprecated `cis_m365_v3`. The validator still accepts `cis_m365_v3` for older bundles and operator overrides, but shipped mappings no longer emit it. Exporters treat those keys as stable taxonomy labels for SARIF, OSCAL, and the CSV `framework_mappings` column. `configs/framework-catalog.json` records the source version, date, URLs, and verified control ids for each benchmark key; see `docs/reference/framework-mappings.md`.

CSV reports (`auditex report --format csv`, `reports/rendered-report.csv`) never hand a spreadsheet a formula. Every text cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a single quote in front of it (the OWASP CSV injection guidance), whichever column or closing notice row holds it; a leading tab or carriage return is already written as `<U+0009>` or `<U+000D>`. The same quote goes behind each `;` that comes before such a character, because a spreadsheet that separates at semicolons starts a new cell there. Numbers the code writes itself stay numeric and unquoted. The one writer is `csv_safe_cell` in `auditex.reporting`.

The columns of a CSV report are, in this order, `id`, `title`, `severity`, `status`, `rule_id`, `collector`, `affected_objects`, `impact`, `remediation`, `expected_value`, `framework_mappings`, `returned_value` (the value that was found), `description`, `confidence`, `evidence` (each evidence file with its record key in brackets, separated by `; `), `disposition` and `waiver_expires_on`. New columns are added at the end. `status` is the status the run recorded. `disposition` is how that status counts on the day of the export, as in `gate`, SARIF and OSCAL: `accepted` or `closed` only with a matching, unexpired waiver, else `open`; it is empty in action-plan rows. Markdown and HTML show both in one place: `accepted_risk (waiver expires 2027-01-31)`, `accepted_risk (waiver expired 2026-11-30)` or `accepted_risk (no matching waiver)`, and the accepted-risk count of a Markdown report holds only the acceptances that stand.

A CSV can end with closing rows whose `id` is `row_source`; the next cell is the notice. They say that the rows come from the action plan because the findings section was left out, name the lists that were read only up to a row limit, name the policies that no finding rule judges, or say that the run fails its integrity check or that its policy assessment could not be used. A CSV, SARIF or OSCAL export is refused, and nothing is written, when the run's findings are missing or cannot be read, and when the findings section is left out of a SARIF or OSCAL export. JSON, Markdown and HTML reports are still written then, with a warning on stderr.

A JSON report has these fields beside `sections`, whichever sections are selected. The lists and `policy_assessment_unusable` are present only when there is something to say.

| Field | What it says |
| --- | --- |
| `findings_available` | `false` when the run's findings are missing or cannot be read: an empty `findings` list then does not mean that the run had none |
| `integrity` | The hash check of the run when the report was made: `status` (`verified`, `mismatch`, `invalid` or `absent`) and `summary`. See "Bundle hash manifest" |
| `policy_assessment_unusable` | `true` when `model_assessment.json` is in the run and could not be used (damaged, of another run or refused by this version), so the report shows no policy verdict. Left out with the `policy_explanations` section |
| `sampled_lists` | Lists read only up to a row limit: `collector`, `list`, `rows_collected` and `sample_limit` |
| `unjudged_policies` | SCuBA policies that rest on data no finding rule reads (Power Platform and Power BI) and that the run's rule assessment does not answer: `collector` and `policies` (policy IDs). `limitations` then has a row with `surface` `scuba_policies` and `status` `not_judged`, and `auditex assess` judges them |
| `unselected_collectors` | The collectors this platform has and the run did not select, by name, the ones that are off by default included. The report says nothing about what they read. A collector that was refused, or read in an earlier session of a resumed run, was selected. Left out when every collector was selected, when the run records no selection and for a probe |
| `access_check_only` | `true` for a run of `auditex probe live` or `auditex google probe`: it reads a few rows to test access and judges no rule, so an empty `findings` list says nothing about the tenant |
| `policies_without_explanation` | Assessed policies missing from `policy_explanations` because no explanation can be shown: `policy_id`, `verdict` and `reason`. Left out with that section |

`auditex report render` prints `evidence_missing`, the run files a selected section needed and that are missing or cannot be read, beside `format`, `output_path` and `sections`. It also prints `integrity`, as in the JSON report, and so does `auditex export run` for a built-in exporter. A report is still written when `integrity.status` is `mismatch` or `invalid`: Markdown and HTML then open with an "Integrity" line, CSV, SARIF and OSCAL carry the same sentence among their notices, and the command warns on stderr.

**Handoff run status.** A handoff whose run status is not `ok` (or is not recorded) carries a limitation with `surface` `run_status`, the recorded `status` and the reason, and its Markdown and the pack's readme show the status. Such a handoff is never `ready`.

**Withheld answers and the gates.** A verdict or signal that is withheld for the Conditional Access policy plans raises no finding, so the gates count it as missing evidence. `gate` fails as before when a finding is at or above the threshold. When none is, and an answer is withheld whose finding would have been at or above the threshold, the result is `blocked` with code `incomplete_coverage` (exit status 2) and `withheld_answers` lists each with `rule_id`, `severity` and `policy_plans` (the state). `gate-drift` does the same for the current run, except for a rule that the baseline already has an open finding of at that severity; one that was accepted or closed there does not count, because whether it is open again was not read. `--allow-partial` accepts incomplete collectors, not a withheld answer. A tenant with an enabled plan rule whose policies lack a control stays blocked at that threshold, because Auditex does not judge the rule and a waiver cannot be matched to an answer that raised no finding. In the other direction, `gate-drift`, `compare` and `diff` list a finding as `newly_assessed` (`rule_inputs:policy_plans_<state>`) when the baseline withheld it because a plan read was not settled and it is no more severe than what the policies showed there. It is `new` when the baseline read an enabled rule, which has gone since, and the break-glass findings are `new` whatever either run read of the plans.

**Drift gate: findings that got worse.** `gate-drift` fails when a finding in both runs is open and its severity rose to or above the threshold. `worsened_at_or_above_threshold` lists each one with `id`, `rule_id`, `severity` (now), `severity_before`, `title` and `collector`; `worsened_count_at_or_above_threshold` counts them, and a line under `warnings` names them. A Google finding that went away because Google no longer returns the field it was judged on is listed under `not_reassessed`, not `resolved`.

`reports/report-pack.json` carries `baseline_alignment`. For each of `cis_m365_v8`, `cis_m365_v7`, `cisa_scuba`, `ms_secure_score`, `ms_zero_trust`, and `mcsb` it lists the controls the shipped rules map to, with `status` (`fail`, `accepted_risk`, `pass`, or `not_assessed`), the mapped `rule_ids`, per-rule `rule_statuses`, and open `finding_ids`. Each `rule_statuses` entry has `rule_id`, `status`, and `evaluated`; a rule that was not evaluated also has a `reason`. An `accepted_risk` rule is `evaluated` only when its evidence was complete; otherwise it has `evaluated` false and the `reason`, because a waiver accepts the findings that were raised and not what could not be judged. A rule passes only when it was evaluated: every collector that feeds it completed and the evidence it reads was present. A control passes only when every mapped rule passed, except the rules in its `rules_not_covered`: `sharepoint.broad_link`, `sharepoint.external_principal`, `sharepoint.site_orphaned` and `sharepoint.site_weak_ownership` need site permissions, which the reader app's sign-in cannot read, so a run without them lists the rules there, keeps them `not_assessed` with a `reason` in `rule_statuses`, and decides the control on its other rules. A control with no other rule stays `not_assessed`, and a finding of such a rule in an older bundle still fails the control. `baseline_alignment.unmapped_findings` (`count`, `open_count`, `accepted_count`, `collectors` as a list of `{collector, count}`, `finding_ids`) counts findings with no `rule_id`, which no control can see. Every finding this version emits carries a `rule_id` (the finalizer refuses one without), so `count` is 0 for these bundles; a non-zero count marks a bundle from an earlier version or findings imported from elsewhere, and its open findings are not in any control row. `baseline_alignment.frameworks.cyber_essentials` is the exception: it lists every requirement in the catalog (Cyber Essentials Requirements for IT Infrastructure v3.3), not only the mapped ones, and each row adds `theme`, `requirement_status` (`automated`, `partial`, `manual`, `ce_plus_assessor_test`, or `provider_responsibility`), `citation`, `evidence_limits`, an `evidence` count object (including `rules_supporting`), a per-rule `confidence` (`full`, `partial` or `supporting`; a `supporting` rule is listed with its status but never decides the row), a row-level `confidence` for a failing row (`full` when a failing rule tests the condition the requirement names for the audited tenant, otherwise `partial`), and `ce_plus_test` where one applies. A row whose deciding rules were not all evaluated is `not_assessed` with `reason` `rules_not_evaluated` and `not_assessed_reasons` (the per-rule reasons); an `accepted_risk` row carries `not_assessed_reasons` too when a deciding rule was not evaluated in full; a row mapped only to supporting rules has `reason` `supporting_evidence_only`. A Google Workspace bundle lists only Google rules (a Microsoft rule on a Google tenant reads for a collector the run never had), and a Google rule that ran clean appears as evaluated; a Microsoft 365 bundle lists only Microsoft rules. Its `status` keeps the four values above, but a `manual`, `ce_plus_assessor_test` or `provider_responsibility` row is always `not_assessed` with `reason` `requirement_status:<status>`, and it is never `pass`. A `partial` row can be `fail` or `accepted_risk`; when its mapped rules are all evaluated and clean it is `not_assessed` with `reason` `partial_requirement_no_gap_found`, never `pass`. Only an `automated` row can be `pass`, and v3.3 has none. The section also carries `requirement_status_counts`, `uncatalogued_requirement_ids`, `document_url`, `effective_date` and a `disclaimer` that the output is assessor evidence, not a certification. `baseline_alignment.schema_version` is `2026-10-20` for this shape. `baseline_alignment.secure_score` reconciles the latest Microsoft Secure Score snapshot with Auditex findings: `overall` (score, maximum, percentage) and one row per mapped control profile with Microsoft's score and maximum, `microsoft_state`, `auditex_state` (`fail`, `accepted_risk`, `no_finding` when every mapped rule was evaluated and found nothing, otherwise `not_assessed`), and `agreement` (`agrees`, `auditex_only`, `microsoft_only`, `auditex_not_assessed` when Microsoft scores the control as implemented and Auditex could not check it, or `no_microsoft_data`). `normalized/security_score_control_profiles.json` holds the control profile ids, titles, and maximum scores used for that table.

### Local answer (optional, additive)

`local_answer.json` is an optional root artefact written by `auditex explain <run>` and by `auditex run --explain` (both
write the run's rule assessment first when it is missing). `auditex run --explain` answers the run folder whose
`run-manifest.json` the engine wrote during that call (a new run, or the folder a `--resume-from` run completed); when
no single folder was written it answers nothing and says to run `auditex explain <run folder>`. Its schema is
`schemas/local_answer.schema.json` (`schema_version` `local-answer-v1`), listed by the schema manifest and checked when
present by bundle validation: a damaged file, counts that disagree with its items or another run's `run_id` give the
warning `invalid_local_answer` and never change the deterministic gate result. Like `model_assessment.json` it is a
named post-finalisation output: it is not hashed, the integrity check reports it as unlisted, a copy already sealed into
the hash manifest cannot be replaced and a symbolic link is refused. The file came without a new contract version, so
runs of contract `2026-12-05` can hold it too.

It holds `run_id`, `generated_at`, the digest and frame versions it was made with (`answer-digest-v2`,
`answer-frames-v2`), `status` (`model`, or `fixed_text` when no model ran), `reason` (null, `runtime_missing`,
`runtime_version`, `download_failed`, `model_unverified` or `model_failed`), `model` (the choice and the pinned
repository, revision, file, size, SHA-256 and the publisher's licence, or null; an answer saved without the licence is
refused as made by another Auditex version and is made again), `runtime` (`llama-cpp-python` and its version, or null), the
counts by verdict, `fixed_text_items`, the run `summary`, one entry per item of the run's digest (`item`, `policy_id`,
`verdict`, the model's `selection` of sentence ids and value references or null, `fallback`, `failures` and the rendered
`text`) and the whole printed `text`.

- The value rules decide every verdict and the order: wrong first and the most severe first, then right, then the
  checks the run could not assess and those that do not apply. The model only selects sentence ids from each item's
  bank and value references; Auditex renders every word and every value, quoted.
- Some facts are shown whatever the model selected. Each item shows its severity and the rule's reason when they are
  shipped catalogue text. A remediation step, or the sentence that announces the steps, brings every step of that
  item. The run `summary.text` opens with the counts by verdict and the number of checks and, when there are any, the
  number that could not be assessed. `selection` holds only what the model chose.
- An answer made with an earlier frame version stays valid for bundle validation, but readers refuse it as made by
  another Auditex version; `auditex explain` makes it again.
- A rejected selection or an item the model did not answer shows the item's fixed text. The printed answer gives
  the count in `fixed_text_items`. Readers preserve the validated `failures[].check` codes for items and the summary
  and supply their own details. The `no_answer` code identifies an absent model response.
- Every item of the digest appears once, in the rules' order, whatever the model selected; no model output
  and no tenant text can drop, hide or reorder a not met item.
- Readers never trust the stored text. The report section and `auditex_local_answer` rebuild the run's digest from
  `model_assessment.json`, check every stored selection again, recompute every fixed text, the counts and the printed
  text, and show the answer only when all of it matches; otherwise the report leaves the section out and the MCP tool
  returns `status: unavailable` with the reason.
- `auditex explain` refuses a run that cannot take the answer (a sealed copy, a symbolic link or a folder that cannot
  be written) before it downloads or runs a model. When the final write still fails, it prints the finished answer,
  says that it was not saved and exits with 2.
- The report holds a `local_answer` section (JSON, Markdown and HTML; CSV, SARIF and OSCAL leave it out) when the run
  holds an answer that checks.
- Google Workspace runs are answered too. The assessment is admitted only when its `run_id` is the run's and its
  baseline is the run's platform's (`cisa-scubagoggles-v1.1.0` for `platform: google_workspace`, otherwise the
  Microsoft 365 baseline, which a file without `baseline` implies); anything else gives no digest. A Google row whose
  rule cites a section the assessment's own projection did not project is shown as the rules answer it without that
  section: `not_assessed`, required evidence not collected. The digest of a Google assessment carries
  `baseline: "cisa-scubagoggles-v1.1.0"`; a Microsoft 365 digest has no `baseline` key and is unchanged, and
  `digest_version` stays `answer-digest-v2`. For a Google digest the reason-text allow-list, the requirement sentences
  and the check count come from the GWS catalogue (each policy's kind cell reason texts plus the shared reasons; 138
  checks), the criticalities `SHALL` and `SHOULD` read as `Shall` and `Should`, and the prompts name a Google
  Workspace tenant. A partial assessment prints "Partial: this answer covers N of the 138 SCuBA Google Workspace
  checks in the shipped catalogue; the other M are not in this answer." (Microsoft 365: "... SCuBA checks ...").

The runtime is the optional extra `local-answer` (`llama-cpp-python` 0.3.38; PyPI ships it as source, so pip builds
llama.cpp, which needs CMake and a C and C++ compiler). Without it every item shows the fixed text and the answer says
what to install. Models (`--model eurollm`, the default, `qwen`, `mistral`, `gemma`, `small` or `ministral3b`) are pinned by repository, revision,
file, size and SHA-256 in `src/auditex/local_answer.py`. The first use downloads the chosen file from its publisher's
hub at the pinned revision into the user cache (`AUDITEX_MODEL_DIR` overrides the place), resuming an interrupted
download (a partial file that already holds every byte is checked and used without a request; one the hub refuses to
resume is deleted, so the next run downloads it afresh), and checks the size and SHA-256 of the file on disk before the
file is used; a second process that needs the same file waits for the first (`<file>.lock` beside it). Every later
load checks the SHA-256 again and needs no network. That download is the only network call: nothing about the run
or the tenant is sent, and there is no telemetry. A failed download, a file that does not verify or a model that stops
early gives the fixed text for the affected items; the audit is never lost and the run's exit status never changes.

### Evidence references and traceability

A reference `{artifact_path, artifact_kind, collector, record_key, ...}` resolves when all of these hold:

- `artifact_path` is relative and names a regular file inside the run directory. A path with a `..` segment, an absolute path, and a symlink that leaves the run directory are refused (`artifact_outside_run_dir`); a path that names no file is `artifact_missing`; a `.json` file that does not parse is `artifact_unreadable`; any other file type cannot be addressed by record (`artifact_not_addressable`).
- A string `json_pointer` takes precedence over `record_key`. An empty string addresses the JSON document itself. A null or absent pointer leaves resolution to `record_key`. An array index uses ASCII decimal digits with no leading zero except for `0`. An unresolved pointer reports `json_pointer_not_found`.
- Otherwise `record_key` names a record in the artifact (`record_not_found` otherwise). A normalized section is addressed through its `records` list, a list artifact (for example `blockers/blockers.json`) through its rows, and a JSONL artifact through its lines (`jsonl_line` is 1-based, `jsonl_line_not_found` when it is out of range or not JSON). A record is named by its `key` or `id`, or, as `index/evidence.sqlite` names it, `<section>:<value>` for its `id`, `display_name`, `name`, `collector` or `surface` (and `<section>:<index>` when it has none). A bare `display_name` or `name` does not name a record.
- A record's canonical name takes priority over an anonymous row's `<section>:<index>` alias wherever it appears in the same artifact.

Finalization seals every finding's references once the artifacts they cite are written and before the report pack is built. Each reference gains `resolved` (boolean), `unresolved_reason` (only when `resolved` is false), `content_hash` (the SHA-256, lowercase hex, of the artifact's bytes) and `collected_at` (the record's own `collected_at` or `observed_at` when it has one, otherwise the run manifest's `created_utc`; a value the builder set is kept). `content_hash` is the artifact as a whole, so it changes when any record in that file changes; it is not a per-record hash. The validator does not trust these markers: it resolves every reference again and compares `content_hash` with the artifact as it is now. Each artifact is read once for the findings, the proof table and the report sections together.

| Code | Severity | Raised when |
| --- | --- | --- |
| `broken_evidence_ref` | error | The artifact is missing, unreadable or outside the run directory; `details.reason` says which. |
| `unresolved_evidence_ref` | error | The artifact is usable but the record, JSON pointer or line is not in it. `details` has `finding_id`, `ref_index`, `artifact_path`, `reason` and the reference's `record_key` or `json_pointer`. |
| `evidence_ref_hash_mismatch` | error | A finding reference's `content_hash`, or a proof row's, no longer matches the artifact. |
| `legacy_unresolved_ref` | error | As `unresolved_evidence_ref` (and its proof-table and report-section forms), for a bundle finalized under an earlier contract version. See below. |
| `broken_report_proof_table_ref`, `unresolved_report_proof_table_ref` | error | A `supported` proof row's reference does not resolve (missing artifact, or missing record). |
| `unresolved_report_evidence_ref` | error | An attack-path hop, a detection signal or a public-footprint domain cites a record that does not resolve; `details.location` names it. |

A bundle is *legacy* when `run-manifest.json`'s `schema_contract_version` is earlier than `2026-10-22`, the version from which every reference must resolve (or absent). The cut-off is that fixed version (`REFS_MUST_RESOLVE_SINCE`), not the current `CONTRACT_VERSION`, so a later contract bump does not turn an edited `2026-10-22` citation into a legacy one. Such a bundle was written when references did not have to resolve, so a citation in it that names a missing record or pointer (for example `raw/app_consent.json` at `/servicePrincipalFanout`, a derived fan-out that has no row in the raw payload) is the old builders' pattern, not a sign of editing. Validation reports it as `legacy_unresolved_ref` instead of `unresolved_evidence_ref`, with the same `details`. It is still an error: the bundle does not validate, the gate still fails closed, and handoff and the customer pack still refuse it. The label is what lets handoff, the explorer and the gate say "legacy citations" rather than imply tampering, which the hash manifest and `evidence_ref_hash_mismatch` report. A missing or unreadable artifact is `broken_evidence_ref` whatever the bundle's age.

What follows from the markers:

- A proof row's `proof_status` is `supported` when its reference resolved and `unsupported` when it did not; a finding with no reference is `missing_evidence`. A reference nobody has checked (a bundle that predates the markers) keeps `supported`; the validator resolves it independently.
- A finding's `confidence` is `high` when every reference resolved, `medium` when some did and `low` when none did or it cites nothing. A value a finding builder supplied is replaced.
- `report_qa.unsupported_claims` lists every finding with no resolved reference, so a finding that cites only records that do not exist fails report QA. `reviewer_index.prove_this[].proof_status` is `partially_supported` when some of a finding's proof rows are supported and some are not.

What the finding builders cite, so that every reference resolves in a bundle the run wrote:

- A finding about one principal cites that principal's records: the Global Administrator finding cites the `role_assignments` record of the assignment and, where the evidence is the account state or an MFA registration, the `users` or `auth_method_registration_objects` record. A finding about a set cites up to 25 of its records; the finding itself carries the full count.
- A finding that rests on a read that returned nothing or only counts cites that read's `normalization_coverage` record (`normalization:<source>`), as `identity_governance.standing_privilege_only` does. `intune_depth.policies_without_assignments` cites the policy read the same way, and the empty assignments from `normalized/intune_policy_assignment_objects.json`: one row per policy the assignment read returned, each with `assignment_count`. It does not cite the assignment read's coverage row, whose `record_count` counts those per-policy rows (two for two policies) and so reads as if there were assignments.
- A collector issue cites the row of `blockers/blockers.json` it was built from (the collector-failure rows in `diagnostics.json` and `blockers/blockers.json` no longer carry their own `evidence_refs`; the incomplete-evidence rows from normalization still do), with `json_pointer` `/<row index>`, `endpoint`, `response_status` and `query_params`. A raw payload holds no row for a derived fan-out and a crashed collector writes none, so raw payloads are no longer cited for collector issues.
- A finding built with no citation of its own, and a Google Workspace collector issue, cite the collector's `normalized/coverage_ledger.json` record `coverage_ledger:<collector>`; the first is marked `evidence_ref_generated: true` because the reference is a stand-in, not a citation. Response-plane blockers cite their row of `blockers/blockers.json` by `json_pointer`.

### Bundle hash manifest

`bundle-hashes.json` is the last file finalization writes (schema: `schemas/bundle_hashes.schema.json`). It holds `schema_version`, `algorithm` (`sha256`), `run_id`, `created_utc` (the run manifest's), `artifact_count`, `artifacts` (`path`, `sha256`, `bytes` for every non-excluded file under the run directory, sorted by path) and `excluded`. The append-only logs (`audit-log.jsonl`, `audit-command-log.jsonl`, `audit-debug.log`) and operating-system metadata change after finalization by design, so they are named under `excluded` with a `reason` and not hashed. The manifest does not hash itself. `index/evidence.sqlite` is closed before it is hashed, so the file holds the whole index and not a stub with the data in a `-wal` sidecar, and no sidecar exists to hash. A SQLite sidecar (`index/evidence.sqlite-wal`, `-shm`, `-journal`) that turns up afterwards is an unlisted file the check refuses (`unexpected`, below): SQLite would replay a `-wal` file over the hashed index, so it could change what every consumer reads while the hashed file stays as it was. The `sqlite_sidecar` value of `excluded[].reason` is no longer written; older manifests may carry it. Its path is fixed; `run-manifest.json` lists it under `artifacts`.

Exactly six `operator-inputs/` paths, the private lists `operator-inputs/sensitive-users.txt` and `operator-inputs/partner-domains.txt`, their separate keys `operator-inputs/sensitive-users.key` and `operator-inputs/partner-domains.key`, the run's pseudonym key `operator-inputs/pseudonym.key` and the local `operator-inputs/.gitignore`, together with a private writer's leftover temporary of one of them (such as `.pseudonym.key.<24 hex>.tmp`), appear only in `excluded` with reason `redacted_operator_input`, without `sha256` or `bytes`; any other file under that directory is hashed at finalisation or reported as unlisted afterwards. This also applies to the customer pack copy of the hash manifest.

Consumers read the index read-only (`azure_tenant_audit.evidence_db.open_index_read_only`: SQLite `mode=ro&immutable=1`, which writes nothing, creates no sidecar, opens on read-only media and ignores a `-wal` file). When `bundle-hashes.json` lists the index and a sidecar stands beside it, `load_run_index_summary` returns nothing (callers fall back to the manifest) and the read-only validation reads the hashed main file alone: a private temporary copy of it where the storage is proved to be encrypted, else the file in place. An index no hash manifest covers (a bundle from before it existed) is not trusted while a non-empty `-wal` or `-journal` file stands beside it, because its data may still sit there: its summary is empty, and the run fails validation with `invalid_evidence_sqlite`. An empty `-wal` or any `-shm` file is ignored.

The check recomputes every listed hash and reports `status`:

| Status | Meaning |
| --- | --- |
| `verified` | Every listed file matches, no symbolic link sits in the run, no unlisted SQLite sidecar sits beside the evidence index, and no unlisted file sits at a path the product reads. Files added later that are named post-finalization outputs (`reports/explorer.html`, `reports/rendered-report.<json\|md\|csv\|html\|sarif.json\|oscal.json>`, `reports/{api-calls,permissions,proof-table,handoff}.{json,md}`) and unlisted files elsewhere (for example under `raw/`) are listed as `unlisted` and do not fail the check. |
| `mismatch` | A listed file changed (`modified`: `path`, `expected`, `actual`) or is gone (`missing`). A manifest row that leaves the run directory, or that spells a path in another way than finalization does (`./summary.json`), counts as missing. A symbolic link, to a file or a directory, sits anywhere in the run (`symlinks`; a link is never hashed or followed, and this holds for a bundle with no hash manifest too). A file the manifest does not list sits at a path the product reads (`unexpected`: the run root, `normalized/`, `findings/`, `blockers/`, `reports/`, `ai_safe/`) and is not one of the named outputs above, or an unlisted `index/evidence.sqlite-wal`, `-shm` or `-journal` sits beside the evidence index. |
| `invalid` | `bundle-hashes.json` cannot be read as a hash manifest (not JSON, no `artifacts` rows, a path listed more than once, a `sha256` value that is not 64 lower-case hexadecimal characters, or an algorithm other than `sha256`), or the file is gone although `run-manifest.json` lists it under `artifacts` (finalization registers it there before it writes it, so deleting the file cannot turn the check into `absent`), or the file is gone from a bundle whose `run-manifest.json` says it was finalized under contract `2026-10-22` or later (`schema_contract_version`), which writes it. The last two have `manifest_missing: true` and `manifest_missing_reason` (`listed_in_run_manifest`, `required_by_contract`); the message says the file is missing. `manifest_sha256` is set whenever the file exists. |
| `absent` | The bundle was finalized under a contract older than `2026-10-22`, before the manifest existed (`run-manifest.json` does not list it and its `schema_contract_version` is older or absent); it cannot be checked. |

Who checks, and what happens:

- `auditex report handoff` (and the MCP handoff tool) adds an `integrity` block (`status`, `summary`, counts, `modified_paths`, `missing_paths`, `unlisted_paths`, `manifest_sha256`) and recomputes validation, reported as `contract.recomputed` (`valid`, the issue counts and `issue_codes`, `matches_validation_json`, which is false when `validation.json` records a different verdict than the bundle gives now, and `legacy_unresolved_ref_count` and `only_legacy_unresolved_refs`). `handoff_status` is `unusable` when the integrity status is `mismatch` or `invalid` (a bundle that should have a manifest and has none reads `invalid`, with `integrity.manifest_missing` true and a summary that says `bundle-hashes.json is missing`, not that the run predates it), when the recomputed validation fails, when `validation.json` itself says invalid, or on a safety failure; `status_reasons` lists which (`bundle_integrity_mismatch`, `bundle_integrity_invalid`, `recomputed_validation_failed`, `legacy_unresolved_refs`, `validation_invalid`, `not_read_only`, `content_reads`, `write_actions`). `contract.valid` stays the verdict `validation.json` recorded. The bundle is still described, not refused: `handoff` always returns the payload, with a `bundle_integrity` or `contract_validation` limitation. When every recomputed error is a `legacy_unresolved_ref` the reason is `legacy_unresolved_refs` and the summary says it is a legacy bundle, not a sign of editing.
- `auditex report explorer` recomputes validation for `contract_valid` and adds `integrity` to the run payload. It shows a banner for a `mismatch` or `invalid` hash check ("Bundle changed since it was finalized"), for a failed recomputed validation ("Bundle does not validate"), and, when every error is a legacy citation, "Legacy evidence references do not resolve". The page is still written.
- Explorer lists runs in UTC timestamp order when every run records a creation time with an offset. Otherwise it labels the comparison with the supplied first and last positions. Finding counts are unavailable on a side whose source is missing or unreadable. Such a pair has no finding movement table. A readable empty source has a count of zero, and findings matched across product-version ID changes can move between severity bands.
- Explorer reads its report sections from the report pack declared by the run, using the default path when the manifest names none. It refuses an unreadable declared pack. A comparison side with no hash manifest is unverified, and detection uses only known signal states in its denominator. Risk-based policy counts use the recorded total and identify truncated names as examples.
- `auditex report customer-pack` refuses a bundle whose hash check is `mismatch` or `invalid` (a current-contract bundle stripped of its manifest included), and one whose recomputed validation fails whatever `validation.json` says: it raises `BundleIntegrityError`, the command exits with status 2 and no output directory is created. `absent` (a bundle finalized before the manifest existed) does not refuse, and the pack records it. The pack's `pack-manifest.json` carries `source.integrity`, its `README.md` states the status, `source-artifacts/bundle-hashes.json` is a copy of the manifest, and `verify-pack` checks that `source.integrity` still equals the `integrity` in `handoff.json`.
- `auditex gate` and `gate-drift` recompute validation and verify the hash manifest, and fail closed (exit status 2). `contract_invalid` covers a failed validation (when the errors include `legacy_unresolved_ref` the message and `contract.legacy_unresolved_ref_count` say so). `bundle_integrity_mismatch` and `bundle_integrity_invalid` block a run whose artifacts no longer match `bundle-hashes.json` (a symbolic link or an unexpected file included), with `integrity.modified` and `integrity.missing` naming up to ten paths; `bundle_integrity_absent` blocks a bundle finalized under contract `2026-10-22` or later that has no manifest (the integrity status is `invalid`, `manifest_missing_reason` `required_by_contract`), while an older bundle without one passes with a warning that its artifacts could not be checked. Files added after finalization that the manifest does not list are a warning. A run whose collectors completed but whose manifest names section-scoped gaps (`coverage_gaps[].section_gaps`, below) passes with a warning that lists them, and `coverage.section_gaps` in the result carries the same records; the rules that read those sections are `not_assessed`. The gate result carries `contract.integrity` (`status`, `checked_count`, `unlisted_count`, `manifest_sha256`). The contract version that decides `bundle_integrity_absent` is read from `run-manifest.json` inside the bundle, so it stops a bundle that merely lost its manifest and not one that was rewritten to look older; `--expect-manifest-sha256` (see "Expected manifest digest") stops that too: `gate` and `gate-drift` check it first and block with `expected_manifest_sha256_mismatch` when `bundle-hashes.json` has another digest or is missing, and with `expected_manifest_sha256_invalid` for a value that is not a SHA-256. `findings_inconsistent` also covers a finding whose `status`, `severity` or `rule_id` differs between `findings/findings.json` and the report pack (`disagreeing_findings` names up to ten ids), not only a different set of ids. The gates count the report pack's rows, so an edit to its statuses is caught by the hash manifest first and by this comparison for an editor who re-hashed.
- `auditex compare` does not recompute validation, but it verifies each run's hash manifest and recorded contract (`verification.integrity`, `verification.problem`: `bundle_integrity_mismatch`, `bundle_integrity_invalid` or `contract_invalid`). A pair with a failing run is `blocked` with reason `run_unverified:<baseline|current>:<problem>`, and a finding delta calls no finding resolved when either run fails (`not_reassessed` reason `run_unverified:...`). A bundle finalized before the hash manifest existed reads `absent`, which is unverified and not a problem; one finalized under `2026-10-22` or later that has none reads `invalid`. `--expect-manifest-sha256 <run-dir>=<digest>` (repeatable; see "Expected manifest digest") adds the problem `expected_manifest_sha256_mismatch`, and `verification` gains `expected_manifest_sha256` and `expected_manifest_sha256_matched`. The markdown header prints `Run verification`.
- `auditex compare` orders runs by their creation time, `created_utc`, taken from the run's evidence index (`index/evidence.sqlite`), else `run-manifest.json`, else `summary.json` (an ISO 8601 time or the compact `YYYYMMDD_HHMMSS` form; the run id breaks a tie). A resumed run counts from its `resumed_utc` instead, because its last session read the newest evidence and judged the rules; the row of a run carries `resumed_utc` when it has one, and the markdown prints both times. A run whose creation time is missing there, or cannot be parsed, cannot be placed in time: it comes after the dated runs, in the order given, and any pair that includes it (two undated runs too) is `blocked` with reason `run_created_utc_missing`, so an undated run never becomes the baseline or the current run by its run id or by argument order. `adjacent_diffs` holds each run against the next and `baseline_diff` the first against the last. With two runs that is one pair, compared once: `baseline_diff` equals `adjacent_diffs[0]`, so a reader needs only one of them. With three or more runs the markdown and stderr name every adjacent pair that was blocked, and the markdown counts only the runs that were compared (`2 of 3`).
- The object diff of `compare` and `diff` counts a row as `added` or `removed` only when the run without it read the row's source. When the collector of that source did not run or complete there, or the read of that section failed, the row is in neither list nor total and is counted under `not_compared`: `kind`, `direction` (`added` or `removed`, what the row would have been), `count`, `run_without_evidence` (`baseline` or `current`) and `reason` (`collector_<status>:<collector>`, `collector_not_run:<collector>` or `section_failed:<collector>.<section>`). A collector that is only partial still answers for the sections `normalization_coverage` records as collected whole. A run that recorded no collector coverage is compared as it stands.
- An unreadable finding in a comparison's report pack or fallback register blocks that pair with `run_evidence_malformed:<side>`, even without bundle hashes. Markdown counts submitted and successfully compared positions separately. Its no-differences conclusion includes the saved risk grade and score. A ChromeOS expiry finding is newly assessed when that device's baseline expiry evidence was unavailable, regardless of whether the baseline accepted the coverage finding.
- `auditex gate-drift` compares the `created_utc` of the two run manifests (`resumed_utc` for a resumed run) and blocks with `run_order_invalid` when the current run is not newer than the baseline (swapped runs, or one run given twice) or when either time is missing or unreadable. Run ids are not compared, because a pipeline may reuse a run name.
- Both drift runs require at least one completed collector. Incomplete runs with completed collectors require `--allow-partial`. The gates also require each findings source to have unique IDs, and trim and case-fold severity consistently for agreement and threshold counts.
- `auditex diff <run-a> <run-b>` and the MCP tool `auditex_diff_runs` diff the second run against the first in the order given, through the same gates as `compare`: a pair from different platforms (`same_platform_required`), with conflicting tenant identity (`tenant_identity_conflict`), with different established tenant UUIDs (`tenant_id_mismatch`) or from different tenants (`same_tenant_required`), or one where either run fails its bundle check (`run_unverified:<baseline|current>:<problem>`), is `blocked` with that `reason` and no changes. A finding gone from the second run because its collector did not complete there is `not_reassessed`, not resolved. `auditex diff` exits 1 for a blocked pair and 2 for a run file its guarded loaders refuse.
- Handoff `integrity` also carries `symlink_count`, `unexpected_count`, `symlink_paths` and `unexpected_paths`, and the `bundle_integrity` limitation lists them. A run with files the manifest does not list outside the product's read paths gets a limitation `{surface: bundle_integrity, status: unlisted_files, paths}` (not unusable); named outputs such as the explorer page do not raise it. They get their own limitation, `{surface: bundle_integrity, status: unhashed_outputs, paths}`: reports written into the run after it was finalized (`reports/explorer.html`, `reports/rendered-report.*`, `reports/{api-calls,permissions,proof-table,handoff}.{json,md}`) are readable by an assessor but not hashed, so nothing proves they match the run's evidence, and they are never copied into a customer pack. They are not added to `bundle-hashes.json`: that would change the manifest's digest after it was handed over and break every digest sent separately. The handoff is `ready_with_limitations` while such a file is there; regenerate the report from the run before relying on it. Handoff `safety` gains `observation_basis` (`transport_audit_log`, `offline_replay` or `coverage_ledger_only`), `replay_source` (the file an offline replay was replayed from, otherwise null) and `observed_log_complete`; `counts` keeps `api_calls` (the declared rows) and gains `declared_calls` (the same number), `observed_graph_requests`, `observed_commands` and `observed_outside_declared` (null when the bundle has no transport ledger). The `scope_risk` limitation gains `observation_basis` and never says Auditex "stayed read-only": with a transport ledger it says the audit log recorded no write, refused or content-reading Graph request or tenant command (the DNS, exposure and Power Platform lookups are outside the ledger); without one it says read-only behaviour was not observed for the run.
- `customer-pack` refuses a bundle with a symbolic link or an unexpected file exactly as it refuses `mismatch` (`BundleIntegrityError`, exit status 2), and a non-empty `--output-dir` that holds no earlier pack (`PackOutputError`, exit status 2); a directory that already holds a pack (`pack-manifest.json` of kind `auditex_enterprise_handoff_pack`) is reused only when every file and folder in it is one that pack lists (`pack-manifest.json` itself, its `generated_files` and `source_artifacts` paths, the lines of its `checksums.sha256`, and the folders holding them). Any other item, or any link, is refused before anything is changed (`PackOutputError`, exit status 2); the message names the first such item relative to the pack and asks for a new, empty output folder. The check records the SHA-256 of each listed file; the rebuild then replaces or removes exactly those files, each re-verified against that digest at the moment it is replaced or removed, and removes a folder of the earlier pack only when it is left empty. A file that appears after the check at a path the new pack writes, or a listed file whose bytes changed since, is refused (`PackOutputError`, exit status 2) and left as it is; a file that appears at any other path stays. A source artifact is copied only when it is a regular file reached without a link and, when the run has `bundle-hashes.json`, listed in it; a refused row has `present: false` and a `skipped_reason` (`symbolic_link`, `not_in_bundle_hashes`). Every source artifact is copied byte for byte except `run-manifest.json`, which records where the operator ran the audit: its copy has `run_dir` set to the run folder name, paths below the run made run-relative, and `waiver_path` and absolute paths in `command_line` reduced to `<local-path>/<file name>`. Its row in `pack-manifest.json` then has `transformed: "pack_relative_paths"` and `source_sha256`, the SHA-256 of the run's own `run-manifest.json` (the value `bundle-hashes.json` lists), next to `sha256`, the digest of the copy. The pack manifest has `schema_version` `2026-10-22` and `path_style: pack_relative`: `run_dir` is the run folder name, `output_dir` is `.`, and every path in `generated_files` and `source_artifacts` is relative to the pack. `handoff.json`, `api-calls.json`, `permissions.json`, `proof-table.json`, `report.md` and the Markdown files carry no absolute path of the operator's machine (paths below the run are run-relative, `review_commands` use `<run-dir>`). Packs written by earlier versions still verify, including after being moved. The command's printed result adds `pack_dir`.
- `auditex report verify-pack` loads `source-artifacts/bundle-hashes.json` from the pack. Whenever the pack carries it, whatever `source.integrity.status` the (editable) pack manifest and `handoff.json` claim, it requires the file's SHA-256 to equal `source.integrity.manifest_sha256` and every file under `source-artifacts/` that the pack manifest lists to match the hash the run was finalized with, or to be a declared derivative of that file, found by where the file sits and not by the row that names it (`bundle_hashes_digest_mismatch`, `source_artifact_bundle_hash_mismatch`, `source_artifact_not_in_bundle_hashes`, `invalid_bundle_hashes`). A pack that carries the file but claims a status other than `verified` is `source_integrity_status_inconsistent`. A pack with no copy is `missing_bundle_hashes` when it claims `verified` or when its copy of `run-manifest.json` says the run was finalized under `2026-10-22` or later; a legacy pack with no copy (`absent`) still verifies. Only `bundle-hashes.json` is copied byte for byte. Every other copy is a derivative and passes when its row has `transformed` (`pack_relative_paths` for `run-manifest.json`, `customer_pack_redaction` for the rest) and a `source_sha256` equal to the hash listed for it; the copy itself is then bound only by the pack's own hashes, so an edit that was re-hashed shows only against a digest received separately (`--expect-checksums-sha256` or `--expect-pack-manifest-sha256`), never against `--expect-manifest-sha256`. The result lists such copies under `transformed_source_artifacts`, and `notices` says so when neither of those two digests was given. It reports any file the pack does not list as `unexpected_file` (symbolic links included), and a file that `pack-manifest.json` lists without a line in `checksums.sha256` as `file_not_in_checksums`. What `pack-manifest.json` repeats from `handoff.json` and `permissions.json` has to equal it: `manifest_source_mismatch` names the `field` and, under `helper`, the file. `stale_accepted_risk` is read from both `handoff.json` and `pack-manifest.json`. `--expect-manifest-sha256` (the value the handoff reports as `integrity.manifest_sha256`), `--expect-checksums-sha256` and `--expect-pack-manifest-sha256` take values received separately (`expected_manifest_sha256_mismatch`, `expected_checksums_sha256_mismatch`, `expected_pack_manifest_sha256_mismatch`). A value that is not 64 hexadecimal characters, an empty one included, is a usage error (exit status 2). The result has `digests` (`bundle_hashes_sha256`, `checksums_sha256`, `pack_manifest_sha256`), `expected_digests` (by the same names, for each value that was given: `expected` and `matched`; empty when none was given), `source_integrity_status` and `transformed_source_artifacts`. The MCP tool `auditex_verify_customer_pack` takes the first two values and refuses a malformed one.
- `api-calls.md` and the `API Calls` section of `report.md` label the declared rows "Declared calls", state `Read-only` and `No content reads` with their basis (`observed in the transport audit log`, `replayed from <file>, no tenant contact` or `declared, not observed`) and an `Observation basis` line, and add `Observed calls (transport ledger)`: the basis, audit-log completeness, Graph requests attempted (batch requests, inner calls, unverified batches), methods seen, commands executed, refused calls and calls outside the declared set, with tables of requests (method, endpoint, version, count, statuses), Teams REST and SharePoint admin REST requests (method, host, path, count, statuses), commands (adapter, command text, count, statuses, read-only), refused calls and calls outside the declared set. A bundle with no `observed_ledger`, or a provider that is not instrumented (Google Workspace), says the call list is declared, not observed. An offline replay never claims transport observation: it has no tenant traffic, so its flags read `replayed from <sample file>, no tenant contact` (the file is `run-manifest.json`'s `replay_source.file`; a replay with no recorded file says `an offline sample file`), the observation basis is `offline_replay`, the ledger section says no transport ledger applies and the observed-call lines say none (the scope-risk limitation says nothing was observed about calls to a tenant). `api-inventory.json` of a replay carries `safety.observation_basis` `offline_replay`, `safety.replay_source` and `observed_ledger.basis` `offline_replay` (with `observed_ledger.replay`); reports derive the same wording for an older replay bundle that recorded `transport_audit_log`, from `mode` `offline` in the run manifest.
- `data-handling.json`: `auth_scope_summary.content_capable` lists scopes the scope catalog marks content-capable (Drive readonly), and `scope_risk` is `content_capable_scope_present` when there is no write-capable scope.

The manifest detects edits made after finalization to a bundle you hold. It is not signed, so it does not authenticate who produced the bundle, and anyone who can rewrite the bundle can rewrite the manifest too; send its SHA-256 (`integrity.manifest_sha256`) through a separate channel when origin matters.

#### Expected manifest digest

A bundle that someone rewrote together with its `bundle-hashes.json` passes the hash check, and the contract version that tells a current bundle from a legacy one is read from the same bundle, so a manifest that was removed and a version that was lowered make a current bundle look like one from before the manifest existed. The SHA-256 of `bundle-hashes.json` taken when the run was written, and kept somewhere the bundle's writer cannot reach, settles both. `verify-pack`, `gate`, `gate-drift` and `compare` take it as `--expect-manifest-sha256`:

```bash
shasum -a 256 <run-dir>/bundle-hashes.json            # when the run is written, in the trusted pipeline step
auditex gate <run-dir> --fail-on high --expect-manifest-sha256 <digest>
auditex gate-drift --baseline <old-run> --current <new-run> --fail-on high \
  --expect-manifest-sha256 <old-run>=<digest> --expect-manifest-sha256 <new-run>=<digest>
auditex compare --run-dir <old-run> --run-dir <new-run> \
  --expect-manifest-sha256 <old-run>=<digest> --expect-manifest-sha256 <new-run>=<digest>
auditex report verify-pack <pack-dir> --expect-manifest-sha256 <digest> \
  --expect-checksums-sha256 <digest of the pack's checksums.sha256>
```

`gate` also takes a bare digest. For `gate-drift` and `compare` each value is `<run-dir>=<digest>`; a run that is not named is not checked, and a value that names no run of the command, repeats a run with another digest or is not 64 hexadecimal characters is a usage error (exit status 2), never a check that quietly does not run. The check comes first: a run whose `bundle-hashes.json` has another digest, or none, is blocked (`expected_manifest_sha256_mismatch`; `compare` reads `run_unverified:<side>:expected_manifest_sha256_mismatch` and calls no finding resolved) whatever its other contents say. When it matches, the gate result's `contract.integrity` carries `expected_manifest_sha256` and `expected_manifest_sha256_matched: true`. The digest covers the manifest and so every artifact it lists; it does not cover files the manifest does not list (the named post-finalization outputs), and it proves nothing about who wrote the run before the digest was taken. The MCP compare tool does not take it yet.

### Finding status

The engine writes two finding statuses: `open`, and `accepted_risk` together with the waiver that matched (`waiver`, `waiver_applied`). A *matching waiver* names the finding or its rule (`finding_id` or `rule_id`) and every match field it populates equals the finding's, the test `apply_waivers` ran. Validation raises `unwaived_accepted_status` (error) for a finding whose status is `accepted_risk`, `accepted` or `waived` with no matching waiver, and `unknown_finding_status` (warning, `details.status` and the finding ids) for any other status, `closed` and `resolved` included. The gates read the status the same way: an accepted or closed status counts only when a matching waiver stands behind it, and any other finding is open (`unbacked_status_count` and a warning say how many claimed more). `accepted` and `waived` stay accepted spellings; `closed` and `resolved` are honoured only with a waiver. A waiver that has passed its `expires_on` date accepts nothing, whichever status value claims it: a finding whose `accepted_risk`, `accepted`, `waived`, `closed` or `resolved` status rests on an expired waiver counts as open in `gate` and `gate-drift` (`counts_by_severity`, never `accepted_count` or `closed_count`; `expired_waiver_status_count` and a warning say how many). At or above the threshold it fails, with `reason` `stale_accepted_risk` for an accepted status and `expired_waiver` for a closed one, and is counted in `stale_accepted_risk_count_at_or_above_threshold`; `gate-drift` lists it once, under `stale_accepted_risks_at_or_above_threshold` (not also as new or reactivated). A waiver with no `expires_on` never expires.

An operator's waiver file rejects repeated JSON keys and requires a string for each supplied `expires_on` or historical `expires` field. An omitted or blank date remains a waiver without an expiry and generates an accountability warning. An invalid waiver file ends the command with exit status 2 before collection.

`gate-drift` judges the baseline's recorded acceptance at its `as_of` date, or the end of its last session when `as_of` is absent. If the current run reports the same finding open after its acceptance lapsed, the gate lists it once as reactivated at or above the threshold. If the current finding retains the expired waiver, it appears once in the stale-acceptance list.

### Rule parameters and reassessment

`run-manifest.json` records the windows the run's rules were judged with under `rule_parameters`: `stale_sync_days` (Intune check-in, `--stale-sync-days`, `AUDITEX_STALE_SYNC_DAYS`, default 14), `stale_guest_days` (`AUDITEX_STALE_GUEST_DAYS`, default 90) and `stale_account_days` (90) on Microsoft 365, and `stale_user_days` and `stale_device_days` (`--stale-user-days`, `--stale-device-days`, default 90) on Google Workspace, each with a `schema_version`. A larger number is a laxer window. A finding that is gone from a later run is `resolved` by `compare` and `gate-drift` only when the later run used the same or a smaller window; otherwise it is `not_reassessed` with `rule_parameters_laxer:<name>`, or `rule_parameters_unrecorded:<name>` when either run did not record the window (a bundle from before it was recorded).

On Microsoft 365 `rule_parameters` also records `break_glass_accounts`: the emergency-access list the verdicts exempted (`--break-glass-accounts`, else `AUDITEX_BREAK_GLASS_ACCOUNTS`), de-duplicated and sorted, `[]` when none was given. It is a rule input, not a window: the Conditional Access rules (`ca.mfa_not_enforced`, `ca.admin_mfa_not_enforced`, `ca.legacy_auth_not_blocked`, `ca.break_glass_exclusion_missing` and the rest of the `ca.*` rules) judge the policies with those principals exempted, so they judge the same policies as enforced once a staff group is listed, and their findings vanish without anything having been fixed. A vanished finding of a `ca.*` rule, or of `identity_governance.standing_privilege_only`, is `resolved` only when both runs recorded the same list (compared case-insensitively, ignoring order); otherwise it is `not_reassessed` with `rule_parameters_changed:break_glass_accounts`, or `rule_parameters_unrecorded:break_glass_accounts` when either run did not record it. `rule_parameters.changed` lists the two lists and the gate-drift warning names the change. A list is an operator input that the run's `normalized/break_glass_assessment.json` already resolves to account names, so recording it adds no new disclosure. The gate-drift result carries `rule_parameters` (`baseline`, `current`, `changed`) and a warning when they differ; the gate result carries the run's `rule_parameters`.

A breach rule that looks back a number of days stops raising a finding when the event leaves the window, whether or not the change was undone. `compare` and `gate-drift` therefore call such a finding `resolved` only when the later run's window (up to its `as_of`, else to the end of the run, which for a resumed run is the end of its last session) still holds the event, or when the later run shows that the object is gone: the credential's `key_id` is no longer on the object, the Conditional Access policy no longer excludes a non-emergency principal, or the account is no longer a super admin. Otherwise the finding is `not_reassessed` with `breach_window_moved`. The coverage checks of the breach sweep apply as well: a refused or short audit read in the later run gives `rule_inputs:<reason>`.

When the later run was resumed and its first session (`created_utc`) is not later than the baseline (its `resumed_utc`, else its `created_utc`), part of its evidence can be older than the baseline's. No baseline finding is called `resolved` then: each absent one is `not_reassessed` with `run_evidence_overlaps`.

A collector that is partial only because a licence refused one section (see [framework mappings](framework-mappings.md)) counts here as it does in `baseline_alignment`: `identity` as read for every rule but the sign-in rules, which are `not_reassessed` with `rule_inputs:signin_activity_unavailable`, and `identity_governance` as not applicable.

`run-manifest.json` also records the release that judged the run: `product_version`, and `rule_ids`, every rule that release has for the run's platform. A finding of a rule the baseline's release did not have is `newly_assessed` with `rule_not_in_baseline`, not new; `gate-drift` lists it under `newly_assessed` (`newly_assessed_count`) with a warning and does not fail on it. A finding of a rule the later release no longer has is `not_reassessed` with `rule_not_in_current`. A run that did not record `rule_ids` gives no such reason, so its findings are compared as before. `product_versions` (`baseline`, `current`) is in the gate-drift result and in `finding_delta`, where `warning` says when the versions differ or one is not recorded; the gate lists the same text under `warnings`. Three findings got another id in an earlier release (`teams.external_federation_open`, `onedrive.external_sharing_enabled` and `ca.break_glass_exclusion_missing`); an older run's finding is matched with the current id, so an unchanged exposure is neither resolved nor new.

Google Workspace rules are reassessed against their inputs as Microsoft 365 rules are: a vanished `*_2sv_*` finding needs `google_directory` and `google_policies` complete in the later run and a `two_step_policy_status` that is not `unknown` (`rule_collector_<status>:<collector>`, `rule_inputs:two_step_policy_unknown`, `rule_inputs:two_step_policy_not_collected`); a vanished external-principal finding (`google.group_external_member`, the `google.gmail_external_*` and filter rules, `google.drive_external_permission`, `google.drive_domain_permission`, `google.calendar_external_acl`, `google.calendar_domain_acl`) needs `google_directory` complete and an `internal_domains_status` that is not `unknown` (`rule_inputs:internal_domains_unknown`).

### Rules that need the whole input (review v3)

A rule reads `not_assessed` with a reason, never `pass`, when an input it judges is missing:

- `registration_report_incomplete:<n>` (`identity.user_mfa_not_registered`, `identity.privileged_mfa_not_registered`, `identity.global_admin_mfa_not_registered`, `attack_path.no_mfa_to_tier0`): the registration rules read only the rows the registration report returned, so an enabled member user or a counted administrator with no row (or a row without an `isMfaRegistered` answer) was never judged. `<n>` counts them from `normalized/users.json` and `normalized/effective_admin_set.json`: every enabled member user and counted administrator for the user rule and the attack path, the counted administrators who are not Global Administrators for the privileged rule, the Global Administrators for the Global Administrator rule. An empty report, in a live run or an offline replay (`auth_methods` as `{}`, `null` or `[]` also makes the collector `partial` with `section_absent` rows), no longer passes CIS `5.2.3.4`, the Cyber Essentials MFA requirements, MCSB IM-6 and PA-1 or Zero Trust identities.
- `collector_not_complete:<collectors>` for the attack-path rules `attack_path.app_owner_to_tier0` and `attack_path.privilege_escalation`: the graph is built from `identity`, `app_consent` (ownership and grants), `directory_relationships` (group and application owners) and `identity_governance` (PIM-eligible assignments; a skipped, `not_applicable` one is tolerated). `app_consent` is partial in a tenant with more than 1,000 service principals, so these rules read `not_assessed` there unless a path was found.
- `sms_voice_requirement_not_determined:<n>`, `conditional_access_policies_not_read_in_full` (`ca.strength_sms_voice_only`), and `mfa_phone_only_not_determined:<n>`, `mfa_method_names_not_collected`, `registration_report_incomplete:<n>` (`identity.mfa_phone_only`): see [Retirement of Microsoft-provided SMS and voice](#retirement-of-microsoft-provided-sms-and-voice). The rules claim no benchmark control, so no control reads these reasons. `auditex compare` and `gate-drift` do: they do not call a vanished finding resolved.
- `attack_routes_without_finding:<n>` (`attack_path.app_owner_to_tier0`, `attack_path.no_mfa_to_tier0`, `attack_path.privilege_escalation`): the graph holds a route of this rule from `<n>` accounts or apps for which the rule raised no finding (see [Attack paths](#attack-paths)). `auditex compare` and `gate-drift` do not call a vanished finding of the rule resolved while such a route exists.
- `site_principal_address_not_read` (`sharepoint.external_principal`): a person a site is shared with has no sign-in name or email address in the bundle, so nobody can say which organisation they belong to. `normalized/sharepoint_permission_edges.json` records them as `target_user_principal_name` and `target_email`; a sign-in name with `#EXT#` is a guest.
- `service_issue_status_not_returned` (`service_health.active_service_issue`): an issue came back without a status that says whether it is closed. Every status that does not close an issue counts as active.
- `tenant_domains_unknown` (`sharepoint.external_principal`): an external principal is one outside the tenant's verified domains, which `domains_hybrid` reads. The rule is gated on `domains_hybrid` and needs a verified domain record in `normalized/domain_hybrid_objects.json`; the run's tenant name is added to the domain list only next to one that was read. `auditex compare` and `gate-drift` do not call a finding resolved when the later run's domain read failed (`rule_collector_<status>:domains_hybrid`, `rule_inputs:tenant_domains_unknown`).
- `risk_detail_hidden` (`security.risky_signin`): every sampled sign-in has a `hidden` risk level (no Microsoft Entra ID P2), so the rule, which skips a sign-in that reports no risk, judged nothing.
- `application_permission_not_identified`, `consent_client_owners_not_read` (`app_consent.high_privilege`): an application permission is known by its id only, or the owners of an application that holds a delegated grant were not read.
- `cross_tenant_access_scoped`, `cross_tenant_access_not_read`, `cross_tenant_access_targets_not_recorded`, `cross_tenant_default_policy_not_read` (`cross_tenant_access.default_b2b_*`), and `cross_tenant_access_not_read`, `cross_tenant_access_targets_not_recorded` and `partner_mfa_trust_not_read` (`cross_tenant_access.partner_inbound_no_mfa`), and `automatic_user_consent_not_read` and `cross_tenant_default_policy_not_read` (`cross_tenant_access.auto_user_consent_*`): the setting names some users or applications only, was not returned, or comes from a bundle that did not record what it applies to. In `normalized/cross_tenant_default_objects.json` and `cross_tenant_partner_objects.json` a `b2b_*_access` value is `allowed` or `blocked` for everyone and every application, `scoped` for some of them, or `unknown`; `b2b_*_access_scope` keeps the access type and the targets of `users_and_groups` and `applications`.
- `guest_invite_setting_not_read` (`external_identity.broad_guest_invite_policy`): `allowInvitesFrom` is missing or not a known value.
- `admin_consent_setting_not_read` (`consent_policy.admin_consent_workflow_disabled`): `isEnabled` of the admin consent request policy is missing or not a boolean.
- `app_management_policy_not_read`, `app_password_lifetime_unknown:<reason>` (`consent_policy.app_password_lifetime_not_capped`): the default or a custom app management policy, or the applications a custom one applies to, was not read in full, or it cannot be said whether a cap applies. `<reason>` is `limit_of_181_days`, `password_addition_not_readable` (no lifetime is set, and whether new passwords are blocked could not be read), or the cell of `MS.AAD.5.6v1` that `auditex assess` gives for the same policies, such as `moot_addition_blocked` when no new password can be added at all.
- `inbox_rule_folder_not_read:<n>` (`mailbox_forwarding.hide_from_user`): `<n>` enabled inbox rules move mail to a folder whose name was not read. `inbox_rule_state_not_read:<n>` (`mailbox_forwarding.external_inbox_rule`, `mailbox_forwarding.hide_from_user`): `<n>` rules forward or hide mail and came back without a readable `isEnabled`; `breach.inbox_rule_forward_and_hide` and `breach.inbox_rule_obscure_name` then have the reason `inbox_rule_state_not_read`. `inbox_rule_recipient_not_read:<n>` (`mailbox_forwarding.external_inbox_rule`): the recipients of `<n>` enabled rules cannot be judged.
- `secure_score_not_returned` (`secure_score.low_overall`): Microsoft returned no score with a maximum.
- `role_schedules_not_read_in_full`, `role_assignment_schedules_not_returned`, `role_assignment_schedule_incomplete`, `role_assignment_end_date_not_read`, `role_group_members_not_known` (`identity_governance.standing_privilege_only`): a schedule list was not read in full, the list of active role assignments is empty, or a privileged role has an assignment without a readable end date or a group with no standing member.
- `remoteDomains_not_read_in_full`, `remote_domains_not_returned`, `remote_domain_auto_forward_not_returned` (`exchange.remote_domain_auto_forward_enabled`), and `transportRules_not_read_in_full`, `transport_rule_recipients_not_returned`, `transport_rule_recipient_without_address`, `transport_rule_state_not_recognised`, `acceptedDomains_not_read_in_full`, `accepted_domain_names_not_returned` (`exchange.transport_external_redirect`): a value the rule judges was not returned. A bundle recorded before `AddToRecipients` was read has `transport_rule_recipients_not_returned`.
- `superseded_by:ca.admin_mfa_not_enforced` (`ca.admin_phishing_resistant_mfa_not_enforced`, `ca.admin_mfa_role_set_incomplete`): administrators need no MFA at all, so the narrower question is not answered.
- `malware_filter_settings_not_returned`, `casMailboxSmtpAuth_not_read_in_full`, `mailbox_smtp_auth_count_not_returned` (`exchange.*`, see the table above).

### Resumed runs and offline replay

`--resume-from` carries earlier collectors forward with the status they finished with and never reads an incomplete one as complete. A collector the checkpoint holds as `ok`, with its raw payload still on disk, is not run again and keeps `ok` (message `Resumed from checkpoint (ok)`); a collector the checkpoint holds as `skipped` because the tenant cannot have the data keeps `skipped` and reads `not_applicable`. A `partial` or `failed` collector, a collector the preflight skipped as blocked (checkpoint `error_class` `preflight_blocked`) and an `ok` collector whose raw payload is gone are run again, and the new observation replaces the earlier summary and coverage rows of that collector. Every collector that finished in an earlier session is part of the resumed run whether or not this session selects it: it is carried, added to `selected_collectors`, normalized and judged with the rest, so the report, `findings/findings.json`, the blockers and the normalized sections describe the whole run folder and not only what was selected (a resume with `--collectors licensing` after a run of four collectors still reports on all four). A checkpointed collector that is not part of the resumed session and was not carried (it did not finish, was skipped by the preflight, lost its raw payload or was read over another time window) keeps the run `partial` (event `run.resume.incomplete`). A resumed run rewrites `diagnostics.json`, `blockers/blockers.json` and `findings/findings.json` from what the whole run now holds and removes each (and its manifest fields) when nothing is left to report, as a fresh run that has none never writes them, so a collector that succeeds on resume no longer leaves the blocker an earlier session wrote; it removes `normalized/<section>.json` files the resumed run no longer produces. The writer seeds its coverage from `coverage.json` and from `index/coverage.jsonl` (the newest row of an endpoint wins), so a session that was interrupted before finalization keeps its collectors' coverage rows, and a carried collector with no summary row is added to `summary.json`. A collector checkpoint records the `since` and `until` it was read over; a time-windowed collector (`security`, `defender`) whose recorded window differs from the resumed session's is run again (a checkpoint with no recorded window is accepted only by a session with no window of its own). The event `run.resume` lists `completed_collectors` and `rerun_collectors`; a carried collector logs `collector.resumed`.

A resumed run keeps the `created_utc` of its first session or the time of its earliest collector checkpoint when that is earlier (an interrupted run has no manifest, and earlier versions wrote the date of the resume into it), so carried evidence never looks newer than it is; `resumed_utc` in the manifest and a line in `summary.md` give the time of the last resume. The `summary.json` row of a carried collector has `collected_at`, and its message says when it was read. In a resumed run an evidence reference takes `collected_at` from the checkpoint of its collector. When a collector was read again and kept part of its earlier evidence (`exchange_policy` after a failed new read, or a finished export operation), its checkpoint and its `summary.json` row have `collected_at` with the date of the oldest part, and the references use that. There is no age limit: a run can be resumed at any age, and its age stays visible.

A resume works per collector: one that a stopped session had not finished is run again from its start. `mailbox_forwarding` is the exception, because it reads the tenant mailbox by mailbox, twenty in one request. After each request it stores each mailbox that it read in full in `checkpoints/mailbox_forwarding-progress.jsonl`, and the resumed session reads only the others. A stored mailbox is read again when the user's entry or the tenant's verified domains have changed. The checkpoint and the `summary.json` row then have `collected_at` with the time of the oldest mailbox taken over, `created_utc` is no later than that time, and the event `collector.progress.kept` gives the number (`item_count`) and that time (`read_since`). The file is removed when the collector finishes, and finalization removes one that belongs to a collector the session did not run. It stays when the sweep ended partial without asking for every stored mailbox, for example because the user list could not be read: the next resume then takes them over.

The row of a collector that is not carried is replaced. When this session runs it, or the preflight blocks it, the new row stands alone. When it is not part of this session and its earlier result does not stand, the summary holds a `failed` row that says why, so its surface reads `blocked` and a coverage gap names it; a `partial` or `failed` collector keeps its earlier rows when they describe the read that its checkpoint records, and gets the `failed` row when the checkpoint is of a later, interrupted session. Stored pages (`chunks/<collector>/`) that the new raw payload does not name are removed.

`checkpoints/checkpoint-state.json` of a live Microsoft 365 run records `tenant_id`, written before the first read. A run folder that was started with another `--tenant-id` is refused with exit status 2 before any request; for a folder without the field the `run.started` events of its audit log decide, and a resume of a folder that names no tenant is refused. A folder whose manifest, checkpoint and `run.started` events (the token's directory ID included) name more than one directory ID is refused as well, whichever tenant is asked for. One process writes a run folder at a time: a second one is refused with exit status 2 (`in use by another Auditex process`). Storage without locking cannot enforce this and gets the event `run_lock.unavailable`.

When a session was cut off in the middle of a log or index line, the resumed session moves the unfinished line into a `run.log_line.interrupted` event (`file`, `text`) and continues on a clean line. The line is removed only when the event is written, so a full disk or another stop leaves it in place for the next session. A row that only lacks its line break is whole and stays, and an unfinished line of `audit-debug.log`, which is plain text, is ended where it is.

The private lists in `operator-inputs/` and the manifest are replaced together. When a process is killed in between, the next resume finishes or undoes the replacement, whichever the manifest on disk names, and removes the temporary files; until then the run can be refused as unsafe input.

`exchange_policy` and `dns_posture` are non-fatal default workload collectors.
A failed or partial read keeps its actual status, diagnostics,
coverage gap and customer reason; policies depending on unavailable evidence stay
`not_assessed`. When these are the only incomplete collectors, the overall run
status remains `partial`, but collection exits **0**, in live collection and offline
replay. One stderr line names the incomplete non-fatal collectors, says the run is
partial and directs the operator to diagnostics; the same line is in `summary.md`
and `summary.json` as `partial_workload_notice`. It includes no tenant data or error
text. Failures of required collectors and their authentication retain their
existing non-zero exits. No `ok_with_gaps` status is introduced. Coverage gates
continue to reject partial runs unless `--allow-partial` is supplied.

`--offline` replay (and `auditex demo`, the MCP `auditex_run_offline_validation` tool and `make contract-smoke`) honours the markers a sample section carries. A section with an `error` or `error_class`, or one flagged `collection_truncated` (or, in an older sample, `collection_limit_reached`), becomes a coverage row (`type` `offline_sample`: `status`, `error_class`, `error`, `item_count`, `collection_truncated`, `truncation_reason`, `result_limit`) written to `coverage.json`, and its collector is `partial`: the ledger reads `partial_success` (or `blocked_permission` for a permission error), the blocker is raised as in a live run, the manifest gaps and `normalized/collection_gaps.json` name the cut list, the run is `partial` (exit status 1, except for the non-fatal workload collectors above) and the rules that read the collector are `not_assessed`. A section with no marker needs no row and the collector stays `ok` and `complete_offline_sample`. A collector the sample holds but that holds nothing (`{}`, `null`, a list) delivered none of its sections: every section its live run records (`query_plan` in `configs/collector-definitions.json`; the Google Workspace sections in `auditex.google_workspace.collectors.COLLECTOR_SECTIONS`) is written as a failed row with `error_class` `section_absent`, the collector is `partial` and the replay exits 1, with the same non-fatal workload exception. A collector that holds any key is not second-guessed section by section: minimal fixtures omit sections on purpose and the plan is not a schema (a flat `{"value": [...]}` sample is such a delivery). A domain posture record that carries a `resolver_error` is written as a failed `posture:<domain>` row with `error_class` `dns_resolver_error`, as a live run does. The Google Workspace replay does the same, and its capability rows read `offline_sample`, so a clean replay is `complete_offline_sample` in the ledger, never `complete_exact_scope`. A replay records what it was replayed from in `run-manifest.json` as `replay_source` (`file`, the sample's file name and never its directory, and `sha256`), and its audit log's `run.started` event carries `mode: "offline"`; reports use both to say the evidence was replayed and that no tenant was contacted (see "Bundle hash manifest"). A sample that holds no collector of the provider it is replayed for is refused with exit status 2 before any run folder is written. A top-level sample key that names no collector of that provider (nor, for Microsoft 365, `response`, `toolchain` or `windows365`) is ignored for collection and findings: it gets no collector row, coverage row, raw file or finding, so the bundle validates, and the Microsoft 365 replay still copies it, minimised and sanitised as before, into `raw/sample_input.json`. `_fixture_provenance` is the one metadata key a sample may carry; it is read as provenance and never replayed as a collector. `--as-of YYYY-MM-DD` (on `azure-tenant-audit --offline`, `auditex run --offline` and `auditex google run --offline`) judges the replay's date-derived values at 12:00 UTC on that date (from 1970-01-01 to 2999-12-31) instead of the wall clock: operating-system end of support, app credential `expiry_state` and `expiry_days_remaining`, dormant applications, stale sync, whether an update ring's quality-update pause is still in force (`intune_depth.update_ring_deferral_excessive`), stale account and guest windows, Global Administrator password age, which app credentials count as current in the `attack_graph` of `reports/report-pack.json` and, on Google Workspace, ChromeOS auto-update expiry, stale user, administrator and device windows and 2-step verification enforcement dates. Without it the wall clock is used as before; a live run, a malformed date and a date outside that window are refused with exit status 2 before any run folder is written. The manifest records the date as `as_of`. Waiver expiry still reads the wall clock, so an old date cannot bring an expired waiver back into force. `make contract-smoke` passes one fixed date on every replay, so its recorded digests do not depend on the day it runs.

A Google Workspace run (offline or live) never exits 0 with a bundle that fails its contract validation: when `validation.json` reads `valid: false` the run exits 1 and logs the issue codes, whatever its collectors said. Its normalised records never share a record key. A record repeated identically (same key, same content: a replayed row) is kept once, before any count or finding is taken, so a repeat changes no count (a super admin listed twice is still one super admin; super admins are also counted once per address). When Google returns one id twice in a list with differing content (a user, group or Drive file), every record is kept and told apart by its content, never its place in the list: the record whose canonical content digest (SHA-256 of its sorted JSON) sorts first keeps the bare key, each other one gets `~` and the first eight hex characters of its own digest on `key` and `id` (more characters if that key is already held). Reordering the list changes no key, finding id or evidence ref, so compare and drift report no change. Two unreadable Gmail mailbox addresses are two `google_mailbox_setting` records, `redacted:mailbox:unreadable-1` and `-2`, each with `user_email` `redacted:mailbox`. A Drive file's `google.drive_anyone_with_link` and `google.drive_public_discoverable` findings are one per file and rule: with several `anyone` permissions under one rule the finding takes the worse severity, names the worst permission in `returned_value.permission` and lists every one in `returned_value.permissions`. The offline replay repairs lone UTF-16 surrogates in the sample once, before anything is derived from it, as the live run does for each collector payload and coverage row. On Google Workspace each lone surrogate is written as a visible escape of its code point, `<U+D800>`, not U+FFFD, so two ids that differ only there (`cal\ud800`, `cal\ud801`) stay two ids, and a finding names the right one; `summary.json` counts them in `lone_surrogates_replaced` and its data-quality note says they were escaped. The repair is idempotent, so replaying saved raw evidence changes nothing. Known residual: a hand-made sample holding both a literal `<U+D800>` and a raw lone surrogate at the same place maps them to one text (Google's API cannot return a lone surrogate, so a live run cannot meet this). The Microsoft 365 engine keeps U+FFFD.

A Microsoft 365 bundle's normalised records never share a record key either, and a repeated or conflicting row is handled when its read is taken, before any record, count, finding or evidence ref is built from it. A row identical to an earlier one that names the same object (`id`, `Identity`, `Id`, `Guid`, `ExternalDirectoryObjectId`, `DomainName` or `Name`; paging overlap, a replayed export) is read once, so it changes no record key, finding id, waiver match or count. A provider id that other sections join on is never rewritten: when the users, groups, applications, service principals, role definitions, role assignments, Conditional Access policies, user sign-in activity, PIM role schedules, user registration details or licensed users read returns distinct rows with one `id`, no row is picked over another: every row is kept as its own record (the record whose content digest sorts first keeps the bare key, each other one gets `~` and eight hex characters of its digest on `key` only, before any evidence cites it), and that read's `normalization_coverage` record gains the issue `{"code": "conflicting_rows", "field": "id", "conflicting_ids": <n>, "conflicting_rows": <n>}`, so it reads `partial` and every rule built on it, the effective administrator set included, says the evidence is incomplete. Rules join on these ids one-to-many and raise a risk any of the rows shows (a disabled Global Administrator row, a guest row, an unregistered MFA row, an older password or sign-in time, a role definition row naming Global Administrator), citing the rows that show it; an administrator field the rows disagree on (`enabled`) reads `null`. Policy objects of different operations that share an Identity (`Global`) are qualified by operation as before; distinct rows of one operation sharing a key, and distinct Exchange mailbox rows of one operation sharing a mailbox id, are all kept, the record whose content digest sorts first keeps the bare key and each other one gets `~` and eight hex characters of its digest on `key` only; `id` keeps the provider's value. A later mailbox operation still supersedes an earlier one for the same mailbox (`mailboxCount` over `mailboxInventory`). Findings that would still share an id are told apart the same way (the content digest that sorts first keeps the bare id). None of this changes a key or finding id for a run whose reads repeat nothing.

### SARIF and OSCAL exports

`auditex report render --format sarif` writes SARIF 2.1.0 and `--format oscal` writes OSCAL 1.1.2 Assessment Results. The tests validate both against the official JSON Schemas (vendored under `tests/schemas/`, so a test run needs no network).

The OSCAL shape changed with contract `2026-10-22`, because the earlier export did not validate against the schema (a finding had no `target`, and `target-ids`, `remediation` and `uuid-ref` are not OSCAL properties). Consumers of the earlier export must change:

- Each Auditex finding is one OSCAL `observation` (`methods: ["EXAMINE"]`, `collected`, `subjects` of `{subject-uuid, type: "inventory-item", title}`, and `relevant-evidence` rows `{href, description, props}` with the artifact path as `href` plus `#<json_pointer>` when there is one, and the `record-key`, `sha256` and `resolved` properties of the reference; the first ten references, and with more than ten the observation has the property `auditex.evidence_total` with the full number) and one OSCAL `finding`. The finding's `target` is `{type: "objective-id", target-id: <rule id as an OSCAL token>, status: {state: "not-satisfied", reason: "fail"}}`; the remediation text is its `remarks`. The finding's `props` carry `auditex.finding_id`, `auditex.severity` and `auditex.rule_id`, plus one `framework-control` property per mapped control, with `class` the framework key and `value` the control id; these replace `target-ids`. An empty value is never written, because the schema forbids it.
- Collection time is the run manifest's `created_utc`: the result's `start`, and its `end` (that time, or `resumed_utc` for a resumed run, plus the manifest's `duration_seconds`). An observation's `collected` is the earliest `collected_at` among its own evidence references, or the run's time when it has none. Only a bundle with no usable `created_utc` falls back to the export time, and the result's `auditex.collection_time_basis` property says `export_time` instead of `run_manifest_created_utc`. `metadata.last-modified` is the export time.
- `import-ap` is `#auditex-assessment-plan`, a fragment with no assessment plan behind it: the schema requires the field, and Auditex produces results without a plan.
- In the local profile the `uuid` of an observation or a finding and the `subject-uuid` are derived from the tenant (the tenant UUID, or the Google Workspace domain) and the finding ID or object name, so the same finding keeps its UUIDs from run to run and two tenants never share one. A run without a usable tenant identity uses its run ID instead.

SARIF keeps its shape. Each result's `properties` gains `auditex.confidence` and `auditex.evidence` (the first ten references with `artifact_path`, `record_key`, `json_pointer`, `content_hash` and `resolved`), `auditex.evidence_total` (the full number, only when there are more than ten) and `auditex.impact`, `auditex.remediation` and `auditex.returned_value` where the finding has them.

- **Text.** A result's `message.text` is the finding's title and its own description. The rule text comes from the shipped rule; a rule without shipped text keeps only what all its findings share.
- **Location.** Each result has one location, with a `physicalLocation` because GitHub Code Scanning requires one: `artifactLocation.uri` is the first evidence file, relative to the run folder (`findings/findings.json` when the finding cites none), and the region is always the start of that file. The record is named in `auditex.evidence`, not by a line. `logicalLocations` holds each affected object's name once, so two objects of the same name are one entry.
- **Fingerprint.** `partialFingerprints.primaryLocationLineHash` repeats `fingerprints["auditex/v1"]`, because Code Scanning tells alerts apart by that field.
- **Tags.** A rule has at most 20 `tags`, the Code Scanning limit. A rule with more keeps the full list in `auditex.tags`.

Both exports take the platform, tenant name, run ID, dates and coverage from the run itself, under the active redaction profile, whichever sections are selected.

**Missing evidence is not a failed control.** A finding that only records what the run could not read or establish (`collector.issue.*`, `coverage.gap`, `ca.break_glass_exclusion_unverified`, `ca.enforcement_unverified`, `ca.strength_sms_voice_only_unverified`, `consent_policy.user_consent_unverified`, `identity.admin_set_unverified`, `identity.mfa_phone_only_unverified`, `google.collector_issue`, `google.evidence_unknown` and `google.internal_domains_unknown`) is a SARIF result with `kind` `open` and `level` `none`. OSCAL has no third state: such a finding keeps `not-satisfied`, with the reason `other`, a remark and the property `auditex.assessment` with the value `not_assessed`. Read that property before you count a control as failed.

**A run that was not complete says so.** `auditex.coverage_complete` speaks about the collectors the run selected; when it did not select every one, a notification of level `note` (SARIF) or the result's `remarks` (OSCAL) say how many it selected and name the others. The same place says that a run was a probe. The SARIF run has `auditex.run_status`, `auditex.coverage_complete` and, where a surface was not read in full, `auditex.incomplete_surfaces` (`surface`, `status`, `collectors`); its one `invocations` entry has `executionSuccessful` `true` only for the run status `ok`, and a notification names what was not read. The OSCAL result has the properties `auditex.run_status`, `auditex.coverage_complete` and one `auditex.incomplete_surface` for each such surface (its status is the `class`), a remark, and a sentence in the control selection. Coverage is not complete either when a list was read only up to a row limit. Findings that rest on unread evidence are missing from such a file, so do not upload the SARIF file of a partial run over that of a complete one: Code Scanning would close the alerts of the missing results as fixed.

A finding accepted under a matching, unexpired waiver is a SARIF result with one `suppressions` entry (`kind: "external"`, `status: "accepted"`) and an OSCAL finding whose `auditex.status` property is `accepted` and whose `target.status.remarks` says the risk is accepted while the control stays not satisfied. In the local profile the SARIF `justification` and the OSCAL remark carry the waiver's `reason` (or `comment`). A shareable, customer-pack or explainer export never carries that free-text reason: the justification and the remark read `Accepted risk under a waiver, expires <YYYY-MM-DD>; the waiver reason is withheld from shareable output` (the expiry only when the waiver has a valid `expires_on`), so an identifier the operator typed into the reason cannot reach a recipient in any spelling.

### Attack paths

New graph-derived paths are explicitly conditional hypotheses:
`classification` is `conditional_hypothesis`, `execution_verified` is `false`,
and `unmet_preconditions` records the initial-access, authentication-policy,
credential-possession or PIM activation evidence still needed. Legacy
`no_mfa` identifiers remain for compatibility; their registration-report basis
does not establish that sign-in bypasses MFA. Expired or not-yet-valid app
credentials do not create credential entry edges by themselves.
Disabled users and service principals retain their observed inventory links,
but are excluded as footholds and from traversable privilege paths. This models
configured account state; it does not establish outstanding session state.

`reports/report-pack.json` carries `attack_paths` and, for Microsoft 365 runs with directory data, `attack_graph`. Both are derived offline from `normalized/*.json`; no extra tenant call is made to build them.

Graph-derived paths come first and have `kind: "privilege_graph"`. Each path has `id`, `source`, `source_type`, `foothold` and `foothold_reasons` (`ordinary_user`, `guest`, `no_mfa`, `third_party_app`, `multi_tenant_app`, `expired_secret`, `long_lived_secret`), `target` (a tier-0 directory role or a tier-0 Microsoft Graph permission), `hops`, `hop_count`, `eligible`, `risk_score`, `severity`, `techniques`, `summary`, `breakpoints`, `foothold_count`, and `also_reachable_from`. Each hop has `from`, `to`, `edge`, `technique` (MITRE ATT&CK id), and `evidence_ref` with the same required fields as finding evidence references, pointing at the normalized record the hop came from. Edge types are `member_of`, `has_role`, `guest_with_role`, `owns`, `owns_group`, `authenticates_as`, `has_app_role`, `consented`, `can_reset`, and the entry edges `no_mfa`, `credential`, and `third_party`. An entry edge is an optional first hop that shows how the foothold is reached; `hop_count` and the depth bound (5) count only the privilege hops after it. `breakpoints` lists the hops whose single removal leaves the source with no route to any tier-0 target within the bound. At most 10 paths are kept, ordered by `risk_score`; the best path of each attack-path rule always keeps a place. Footholds share one path only when they belong to the same rule.

A delegated grant leads to a tier-0 target when it was given for everyone (`consent_type` `AllPrincipals`) or by a user who holds a tier-0 role. A grant that any other user made for themselves never exceeds that user's rights: it stays in the graph as an edge, but not as a path. The target of a one-user grant names the user, and its id is `graph_delegated:<permission>@<user id>`.

For compatibility, graph paths also carry `chain` (edge types), `stage_count`, and `findings` rows (`stage`, `title`, `severity`, `finding_id`, `technique`). Listed high and critical paths also produce a finding (`attack_path.app_owner_to_tier0`, `attack_path.no_mfa_to_tier0`, or `attack_path.privilege_escalation`) whose `id` equals the path `finding_id` and whose `evidence_refs` are the hop references. When the graph has no path, `attack_paths` falls back to the keyword stage path `attack_path:primary`.

`attack_graph` summarises the graph: `node_count`, `edge_count`, `edge_counts`, `tier0_targets`, `tier0_principals`, `tier0_principal_labels`, `disabled_tier0_principals`, `footholds`, `foothold_counts`, `paths_found`, `routes_found`, `routes_without_finding`, `path_count`, `max_depth`, `max_paths`, and `read_only`. `paths_found` counts the footholds with a route and `routes_found` counts each shared route once; `path_count` is the number of paths listed, so `routes_found` above `path_count` means that some routes are not listed. `routes_without_finding` lists `{rule_id, count}`: the footholds with a route that the rule covers but that raised no finding of that rule, because the route is rated medium or low, is not listed, or runs from a user without MFA through an app the user owns. Such a rule reads `not_assessed` (`attack_routes_without_finding:<count>`), never `pass`. `edge_counts` and `foothold_counts` are lists of `{edge|foothold, count}` rows so that names such as `credential` never become JSON keys.

## Normalized and indexed surfaces

`normalized/*.json` payloads may expose `records`. Record rows need a stable machine key via `key`, `id`, `name`, `display_name`, `collector`, or `surface`.

Paged Graph collection stores the collected rows in the raw section's
`chunk_files`, with an inline `value` sample capped at 20 rows. `item_count`
counts the collected rows; `sample_truncated` indicates that the inline sample
is smaller. Normalization reads all declared chunks beneath the run directory
without appending the inline sample. Findings, graph analysis, evidence indexing
and normalized comparisons therefore use all readable **collected** rows.
Missing, malformed, duplicate or unsafe chunks and count mismatches produce
`normalized/normalization_coverage.json` issues and `incomplete_evidence`
blockers; the run finalizes as partial. Symlink escapes and paths outside the run
are rejected. Successfully saved pages survive a later-page collection failure,
except an `incomplete_evidence` safety stop: the standard chunk writer removes
that endpoint's chunks and metadata sidecars from disk and the artifact manifest.
An endpoint list with a non-object member produces `incomplete_evidence` even when another page was readable.
Reaching a collector ceiling with unread rows on the same page records `pagination_not_followed` even when the
operator's row window also ends there. SharePoint settings require a non-empty object for a successful probe or read.
Custom chunk callbacks must provide `discard(chunk_files)` to support this removal;
without it, the section is withheld but its previously written files remain.

A Microsoft Graph batch that returns more than one reply for the same request ID withholds that item as
`incomplete_evidence` while retaining uniquely matched replies. Later requests to a throttled service use the
remaining time from the original `Retry-After` deadline, including any time already spent retrying other items.

`normalized/snapshot.json` and the AI-safe summary expose
`normalization_complete`, `normalization_issue_count`,
`normalization_incomplete_sections` and `collection_limited_sections`.
Conditional Access policy rows without a usable ID add the `missing_policy_id` issue. They produce no policy or
relationship record. For policies with an ID, each graph record holds the relationships from its own row, even when
other policies share that ID. A target on both sides of a policy has separate `include` and `exclude` relationships.
Delegated permission grant records in `normalized/application_consents.json` contain `owner_count` only when complete
owner observations agree on the service principal's owner IDs. An empty complete list gives zero. Absent, truncated,
malformed or conflicting observations leave the count out while retaining the readable ownership edges.
Normalization completeness describes collected evidence, not the whole tenant;
`result_limit`, collection errors and fan-out limits still bound coverage, and
each cut list is recorded under "Collection limits and coverage gaps" below.
`full_counts` uses the maximum reported per-source inventory count rather than
adding duplicate inventories; `full_counts_basis` is
`maximum_per_source_not_unique_union`. Normalized counts describe actual records.
The chunk reader streams, while the final normalized snapshot is memory-resident.

### Breach-sweep audit read

The `security` collector reads `breachAudits` beside the 500-row `directoryAudits` sample: one filtered `GET /auditLogs/directoryAudits` per pinned `activityDisplayName` (`Add unverified domain`, `Add verified domain`, `Verify domain`, `Set domain authentication`, `Set federation settings on domain`, `Update conditional access policy`, `Add partner to company`, `Consent to application`, `Update application`, `Update service principal`, both spellings of `Update application - Certificates and secrets management`, `Add service principal credentials`; see the pinned activity test and Microsoft sources linked below), over the window `--since`/`--until` or, without them, the last `breach_window_days` (default 30) up to the run time. For `Consent to application`, the retained change fields are the service principal ID, app ID when supplied and permission names. For `Update application` and `Update service principal`, the retained federated credential change fields are the target object ID, old credential IDs, and new credential IDs with issuer hosts. For these two, the secrets activity and `Add service principal credentials`, the key ids before and after the change and the key types are kept as well, never a key's name. It uses the existing `AuditLog.Read.All` scope, GET only, and reads audit metadata, never message bodies or file content. A name outside the pinned set is never sent as a filter; an empty or wholly unknown list reads `not_assessed` with `not_assessed_reason` `no_valid_activities`, and a misspelled name beside valid ones is recorded as a failed stream (`error_class` `unknown_activity`) so the read is partial. A start that is not before the end, or a bound that cannot be parsed, reads `not_assessed` with `invalid_window` and sends nothing; without `--since` the start is `breach_window_days` before the effective end (`--until` or the run time). Each name is capped at 5,000 rows; a read cut there is a coverage gap (`collection_limit`), not a sample. Entra keeps audit events for 7 days (Free) or 30 days (P1/P2), so the section records `retention_days` (30 when the licensing read showed an Entra P1/P2 plan, else 7), `retention_basis` (`licence` when the licensing read showed the plan, `default` when the licence is unknown and 7 is assumed) and `covered_start` (the later of `window_start` and the run time minus the retention). A window starting before `covered_start` sets `retention_limited`, the coverage row `partial` and the window record `partial`; rules read it as `retention_limited:<days>`, never as complete. A domain rule whose pinned streams are missing from `activities` is not assessed (`activity_streams_absent`), and one with some missing, failed or partial is partial (`activity_read_partial` for a stream that is neither ok nor failed). The raw section and the offline sample copy keep only an allowlist: rows cut to the fields the rules read, the bounds, retention, counts and per-stream outcomes; free-text `error` and every other key are dropped. A stream whose `value` is not a list fails (`malformed_response`); a section that is not an object, or whose `value` is present but not a list, reads `not_assessed` (`malformed_section`, `malformed_value`). A row that is not an object or has no id, parseable time or activity name is never an event. Domain and partner events also need a target id: the window record counts malformed rows in `malformed_rows` (with `malformed_activities`) and the rules it may belong to read `malformed_rows:<n>`. The rules judge an interval, not a length: the covered interval (the latest of `covered_start`, `window_start` and `window_end` minus the retention, to `window_end`) must contain `[as-of - window, as-of]` within an hour, else the rule reads `audit_span_short:<days of the rule interval covered>`, so a stale or disjoint saved read is incomplete.

The raw section carries `value` (rows merged across names, deduplicated by id), `window_start`, `window_end`, `breach_window_days`, `retention_days`, `retention_basis`, `covered_start`, `retention_limited`, `activities[]` (each name's status, row count and truncation) and, when a read failed, `error` and `error_class`. One coverage row named `breachAudits` summarises it. The normalised section `breach_audit_events` holds one `breach_audit_window` record (`window_start`, `window_end`, `covered_start`, `retention_days`, `retention_basis`, `state` of `read`, `partial` or `not_assessed`, `reason`, `activities`) and one `breach_audit_event` record per event (`activity_time`, `activity_display_name`, `category`, `result`, `initiator_id`, `initiator_type`, `target_ids`, `modified_properties`). A modified property keeps its name only; old and new values are kept (cut at 256 characters) for `AuthenticationType`, `IssuerUri`, `PassiveLogOnUri`, `ActiveLogOnUri` and `FederationBrandName` on domain events. User principal names and display names are not copied, and the raw `breachAudits` rows and the offline `sample_input.json` copy are cut to the same allowlist (ids, time, activity, category, result, initiator and target ids, property names and the values above) before they are written. The raw section records the effective `breach_window_days` it was read for; a resume whose `--breach-window-days` is longer than the saved one, or whose saved section records none, re-runs `security`. Offline replay accepts the same raw section under `security.breachAudits`.

Conditional Access update events have a separate allowlist. Each raw `targetResources[]` entry carries the policy
`id` when known and `ca_exclusion_diff`. The normalised event carries `ca_exclusion_diffs[]`, with `policy_id`
beside the same diff fields. A `read` diff carries `old_excluded_ids` and `new_excluded_ids`, sorted and
case-normalised from the `excludeUsers`, `excludeGroups` and `excludeRoles` ID lists. The lists must describe the
same fields on both sides. When either side excludes guests or external users, the diff also carries
`old_excluded_guest_types` and `new_excluded_guest_types` in lower case (`guestsorexternalusers` for every guest); a
guest scope that cannot be read leaves both out and keeps the ID lists. A target with malformed, ambiguous or incomplete values has `state` `unparsable` and
omits both ID lists. The event retains metadata, with actor details and policy JSON discarded. The same projection
applies to the ordinary directory-audit sample, live and offline.

`breach.ca_exclusion_recent` uses the existing finding ID. It raises a medium finding for a recently edited enforced
policy with a current non-emergency exclusion, and raises it to high when a complete CA audit stream contains a
successful in-window update that added a principal or guest type still excluded by that same policy. A policy that was
never edited has no `modified_date_time`; its `created_date_time` decides instead, and `returned_value` then carries
`created` in place of `modified`. An excluded group whose members were all read and are all emergency accounts does
not count. The high finding cites both
records. Missing or short audit evidence and unreadable diffs leave the current-policy finding at medium. Existing
bundles keep their current-policy assessment. The [Entra audit activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities#conditional-access)
displays `Update Conditional Access policy`. The filter uses `Update conditional access policy`, the spelling used
in [Microsoft Sentinel’s case-sensitive query](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/Conditional%20Access%20-%20A%20Conditional%20Access%20usergrouprole%20exclusion%20has%20changed.yaml).

Application audit changes add six filtered activities to the same GET. `Consent to application` projects
`ConsentAction.Permissions` onto `consent_grants[]` in the normalised event. Each readable grant carries
`service_principal_id`, `app_id` when supplied and `permission_names` from the new side of the audit transition.
`Update application` and `Update service principal` project `FederatedIdentityCredentials` onto
`federated_credential_diffs[]`. A readable diff carries `object_id`, `old_credential_ids` and
`new_credentials[]` entries with `federated_identity_id` and `issuer_host`. An unrelated update has state `no_change`.
The same two activities, `Update application - Certificates and secrets management` and `Add service principal
credentials` project `KeyDescription` onto `key_credential_diffs[]`: `object_id`, `old_key_ids` and `new_keys[]`
entries with `key_id` and `key_type`. Identical types under the same ID collapse to one entry. An `X509CertAndPassword`
and `Password` sharing an ID are represented by the signing certificate type in the
[SAML signing pair documented by Microsoft](https://learn.microsoft.com/en-us/graph/application-saml-sso-configure-api#option-2-create-a-self-signed-certificate-and-upload-it-to-the-service-principal).
For other conflicting types under one ID, `key_type` is `unknown` and the ID remains eligible for a finding.
The secrets activity is read under two spellings, because Microsoft's reference
writes it with a hyphen and the log with an en dash and a trailing space.
An unreadable grant or credential diff has state `unparsable`. Raw targets carry the corresponding
`consent_grant`, `federated_credential_diff` or `key_credential_diff` object. The raw and normalised evidence retain no actor
details or original modified property values for these activities.

`breach.consent_granted_recent` combines all readable grants for the same service principal within an
audit event. It raises high when those permissions include a High or Critical
delegated permission from `configs/risky-delegated-permissions.json`, `Mail.Send`, `full_access_as_user`
or `EWS.AccessAsUser.All`. Other successful in-window consents raise medium. `breach.federated_credential_added`
compares old and new credential IDs on a successful in-window change. Each new ID raises high when the
principal holds a known tier-0 directory role or Graph application permission, and medium otherwise.
An update to the same credential ID or a removal does not raise an addition. The rules require readable
streams across the requested interval. Rule limits record `audit_span_short:<days>`, `collector_partial` or
`unparsable` as applicable. See the [Entra activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities#core-directory)
and [Sentinel's federated credential audit query](https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/AuditLogs/ServicePrincipalFederatedIdentityCredentialAdded.yaml).

The cross-tenant sync signal adds the Entra activity `Add a partner to cross-tenant access setting`.
For that activity the raw projection keeps only the new `tenantId` property value when it is a valid tenant UUID.
This value identifies the added partner even when the audit target has no resource ID. The normalised audit event
exposes it as `modified_properties[].new_value`.
[Entra audit activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)

### Inbound cross-tenant synchronisation

| Artifact | Records and coverage |
|---|---|
| `normalized/cross_tenant_sync_objects.json` | One `cross_tenant_sync_read` row with `state`, `partner_count`, `collection_truncated` and a `reason` when incomplete. Each attempted partner has a `cross_tenant_sync_partner` row with its `tenant_id`, `read_status` and an `is_sync_allowed` boolean when read successfully. |

The raw and replay section `cross_tenant_access.partnerIdentitySynchronization` carries `value`, `partner_count`,
`collection_truncated` and an optional `error_class`. The collector reads the existing paged partner list with
`GET /policies/crossTenantAccessPolicy/partners?$expand=identitySynchronization` and `Policy.Read.All`.
For a valid partner in a complete list, a null or absent `identitySynchronization` records `read` with
`is_sync_allowed: false`. An incomplete partner list is withheld and marks the collector partial. Malformed
expanded policies give this section a gap, so the signal reads `not_assessed` unless another listed partner's policy
proves a finding. API inventory records the partner GET once, and the derived coverage row reports on this section.
Replay still accepts the earlier `result_limit: 100` and `truncation_reason: fanout_limit` on capped reads and preserves
their gaps, including legacy `resource_not_found` rows. Bundles without this section remain valid.
[Microsoft Graph v1.0 list partners, example 2](https://learn.microsoft.com/en-us/graph/api/crosstenantaccesspolicy-list-partners?view=graph-rest-1.0#example-2-list-the-user-synchronization-policy-for-all-partner-configurations)

### Collection limits and coverage gaps

Compatibility notes for consumers of earlier bundles:

- The coverage row `result_limit` is now the effective limit: `null` without `--top`,
  the sample bound for a sampled list (500 for event logs, 100 for the hybrid sync
  sample), and the operator's limit otherwise. It used to repeat the raw `--top` value
  even when the list was unlimited or sampled.
- Google Workspace `truncated_sections` in `normalized/snapshot.json`, `ai_context.json` and the
  manifest changed format and meaning. It lists `<collector>.<list>` (for example
  `google_directory.users`) for each list that was cut, where it used to list the names
  of collectors whose total item count had reached `--top`. The list of one group or user is
  named by its kind (`google_directory.groupMembers`), without the address; the gap record in
  `normalized/collection_gaps.json` has the full name. `sample_truncated` is true
  only when a list was cut. Consumers that matched collector names must change; this is
  a breaking change. The Google `--top` default also changed from 100 to no limit, and
  `top_limit` is omitted from the manifest unless an operator set one.
- `normalized/normalization_coverage.json` records gain `truncation_reason` (null unless
  the list was cut) and `derived_fanout` (true for a fan-out wrapper section, which
  restates its own coverage row and is not a list). The AI-safe summary
  (`ai_safe/run_summary.json`) gains `collection_gap_count`.
- The audit log (`audit-log.jsonl`) records `graph.request.next_link_refused` with the
  refused host when a next-page link or absolute first URL outside Microsoft Graph is
  refused, and `collector.endpoint.finished` events carry `collection_truncated`.

Without `--top`, every list is paged to its last row, except `identity.users`,
which stops at a safety ceiling of 250,000 users. The ceiling also applies with
`--top 0` and with a `--top` above 250,000, so the user list never exceeds 250,000
rows. If a next-page link remains, it ends with an explicit `pagination_not_followed` gap. User registration details,
role assignments, Conditional Access policies, groups and applications on
Microsoft 365, and users, groups, OAuth tokens and devices on Google Workspace
are paged to the end.
`--top N` is an explicit operator limit for very large tenants, applied to every
list (`--top 0` means no operator limit; the `identity.users` ceiling still applies). A list that stops before its last row is a
coverage gap, never a silent pass:

- The list's coverage row (`coverage.json`) has `collection_truncated: true` and a
  `truncation_reason`: `operator_limit` (the `--top` limit was reached and the list
  continued), `pagination_failed` (a later page could not be read, so the rows read
  so far are a prefix; on Google Workspace also a page holding a row that is not an object, or a row
  list that is not a list, a `nextPageToken` that is present but not a non-blank string (only an absent or
  null cursor ends a list), a `nextPageToken` that was already followed, a one-call Directory list (`organizationUnits`, `items`) whose field is
  present but not a list or that carries any cursor: the readable rows are kept, the row is `partial` with
  `error_class` `malformed_response`, and the list proves no absence), `next_link_refused` (a next-page link outside Microsoft
  Graph was not followed), `fanout_limit` (a collector's own bound on how many
  objects it expands) `input_limited` (a derived result built from a list that
  was cut) or `pagination_not_followed` (a next-page link the collector did not
  follow, from an unpaged response or at a collector safety ceiling). A limit hit sets the row `status` to `partial` with `error_class`
  `collection_limit`, and `item_count` is the rows collected. A page that failed or
  was refused keeps `failed` and its error. A first page that cannot be read is a
  blocked read, not a truncation.
- On Google Workspace the list's raw section (`raw/<collector>.json`) carries the same gap: `status: "partial"`,
  `collection_truncated` with its `truncation_reason` and `result_limit` for a cut list, and `error_class` with a
  fixed `error` (the class only) for a failed read or a `pagination_failed` cut. A fan-out read marks the section
  it fills (`oauthGrants:<user>` marks `oauthGrants`), the Gmail users list marks `mailboxSettings`, the Groups settings
  groups list marks `groupSettings`, and `drivePermissions` marks `driveFiles`. An offline replay of those raw
  sections, and compare and drift over the replay, therefore record the same gap as the live run.
- The collector is `partial`, so the run is `partial` (exit status 1) and baseline
  rules that read it report `not_assessed` with `collector_not_complete:<collector>`
  instead of `pass`. Findings that name the collector issue are raised from the row.
- `normalized/collection_gaps.json` has one record per cut list: `collector`, `list`,
  `rows_collected`, `reason`, and `result_limit` and `endpoint` where known, with
  `source` `<collector>.<list>`, keyed `collection_gap:<collector>.<list>`, or
  `collection_gap:<collector>.<list>:<endpoint>` when the endpoint is known, so two
  cut reads of one list stay distinct. The file exists only when a list was cut.
  `normalized/snapshot.json` carries `collection_gap_count`; the Google snapshot
  also lists the cut lists in `truncated_sections` (`<collector>.<list>`) with
  `sample_truncated`.
- Each affected `coverage_gaps` row in `run-manifest.json` and `summary.json` has a
  `truncated_lists` array of the same `{collector, list, rows_collected, reason}`
  records, and its `message` names them. The manifest records the operator limit as
  `top_limit` when one was set.
- `collectors` in a `coverage_gaps` row holds every collector of the surface, also those
  that finished. `unread_collectors` names the ones behind the gap, each with `collector`,
  `status` and its own `error_classes`; `status` is `ok` for a collector that finished except
  for a section-scoped read, and `failed` for one that the preflight blocked. The `message`
  and the `collectors` of the report pack's limitations name only these.
- A collector whose every read was skipped reads `not_run` in `normalized/coverage_ledger.json`,
  with the shared skip reason (else `every_read_skipped`) as `coverage_reason`, although the
  collector itself ended `ok`; its rules are not assessed. Each skipped section takes three
  points off `assurance.score`, so a run with one never reads `complete` there.
- `sharepoint_admin` belongs to the surfaces `collaboration` and `data_exposure`, and
  `directory_relationships` to `identity`.
- `validation.json` reports `truncated_list_reported_ok` when a cut list sits in a
  manifest whose `overall_status` is `ok`, and `collection_gap_not_recorded` when the
  manifest's gaps do not name it.
- A **section-scoped** row (`section_scoped: true`, see below) is not a truncation of its
  collector: `list_truncations` leaves it out, whatever it flags, so a cut or refused
  section-scoped read cannot make a bundle invalid while the run reads `ok`. It is a
  section gap instead (next bullet).
- A section gap is a section-scoped read that was cut, refused or skipped while its collector stayed
  `ok`. `collection_gaps.section_gap_records` groups each read's rows with their derived
  `<section>Fanout` row into one record: `collector`, `section`, `status` (`failed` when the
  read itself failed, `skipped` when every row of the section was skipped, else `partial`),
  `reason` (the truncation reason, a reason that the read itself names, such as an explicit skip or
  `mail_folder_permission_not_granted`, or `read_failed`),
  `rows_collected`, `error_classes` and `fanout_total` where known. The run states them in
  four places without making the collector or the run `partial` (exit status 0):
  `run-manifest.json` and `summary.json` carry `coverage_gaps[].section_gaps`, with
  `scope: "section"` and `status: "partial"` when every collector of the surface is `ok`
  (`surface_coverage` then reads `partial` for that surface, with `section_gap_collectors`,
  and the provider scorecard and the report pack's limitations follow); `normalized/collection_gaps.json`
  lists each as a record with `section_scoped: true`, `status` and `error_classes` (a cut
  section keeps its truncation `reason`; a refused one has `reason` `read_failed`; a skipped one
  keeps its explicit skip reason; the one skip that is no gap is `conditionalAccessPlans` with
  `policy_plans_not_offered`, because Graph has nothing to read there); the handoff lists the
  coverage gap among its limitations and reads `ready_with_limitations`; `auditex gate` and
  `gate-drift` warn (see "Bundle hash manifest", where the gate checks are listed). `validation.json` reports `section_gap_not_recorded` as a
  warning when a section-scoped coverage row is not named in the manifest (a bundle written
  before section gaps were recorded stays valid).

Some bounds are samples by design and are not gaps: the Entra sign-in and directory
audit logs and the Google Reports event logs and Drive file crawl keep the most
recent 500 rows (narrow them with `--since` and `--until`), the hybrid sync check
reads the first 100 users, and capability probes and preflights read a few rows to
test access. Their coverage rows carry `bounded_sample: true` and
`collection_truncated: false`. An explicit `--top` below a sample bound is still a
gap; a `--top` at or above it does not raise the bound, on Microsoft 365 or Google Workspace.

An event log read only between `--since` and `--until` is a sample as well. The raw `signIns` and `directoryAudits` sections of the `security` collector, and every log of `google_reports`, then carry `time_window` (`since`, `until`), `normalized/bounded_samples.json` holds one record of `kind` `time_window` per log (key `time_window:<collector>.<list>`, with `rows_collected`, `since` and `until`), and `security.risky_signin` and `security.privilege_change_event` read `not_assessed` with `time_window_limited:<collector>.<list>` when no finding was raised (for `google.login_suspicious_event` and `google.admin_privilege_event`, which no framework table lists, the reason applies to `compare` and `gate-drift`), so a finding that a shorter window hides is `not_reassessed` by `compare` and `gate-drift`, never resolved. A Microsoft 365 run refuses a `--since` or `--until` that is not an ISO 8601 date or time, or a window whose start is not before its end, with exit status 2.

A list cut at such a bound is recorded in `normalized/bounded_samples.json` (written only when a list was cut or read over a time window): one record per list, key `bounded_sample:<collector>.<list>`, with `rows_collected`, `sample_limit` and, for the Entra sign-in and directory audit logs, `oldest` and `newest` (the timestamps of the rows kept). The raw section carries `bounded_sample: true` as well as the coverage row, so an offline or resumed bundle with no coverage row reads the same. The marker is set only when the list really continued past the bound. A rule whose question cannot be answered from a sample reads `not_assessed` with the reason `bounded_sample:<collector>.<list>` when no finding was raised: `security.risky_signin` (`bounded_sample:security.signIns`), `security.privilege_change_event` (`bounded_sample:security.directoryAudits`) and, on Google Workspace, `google.drive_anyone_with_link` and `google.drive_public_discoverable` (`bounded_sample:google_drive_posture.driveFiles`: the 500-file crawl; the Google normalized snapshot now writes `normalized/bounded_samples.json` too). A finding raised from the sample is real evidence and still reads `fail`; a log read whole (under the bound) can still read `pass`; `rule_inputs_gap` returns the same reason, so a vanished security finding in a later run is `not_reassessed`. `collection_gaps.SAMPLE_JUDGED_RULES` maps the rules; the hybrid sync users, the risky-user summary and the usage reports are recorded in the section but judged as samples by design.

Per-object fan-outs are not samples. Each reads only the first objects of its list and
adds a derived `partial` coverage row (`truncation_reason` `fanout_limit`, with
`fanout_total` and `fanout_limit`, `rows_collected` being the objects expanded) when more
exist, so the collector is `partial` and the rules that read it are `not_assessed`:

| Collector | Fan-out | Objects expanded | Coverage row |
| --- | --- | --- | --- |
| `intune_depth` | device configuration assignments | first 10 policies | `deviceConfigurationAssignmentsFanout` (section-scoped) |
| `teams` | team channels | first 10 teams | `teamChannelsFanout` |
| `app_consent` | service principal owners | first 1,000 principals, those that hold a grant first | `servicePrincipalFanout` |
| `identity` | members and owners of role-assignable groups | 50 groups | `privilegedGroupFanout` |
| `identity_governance` | PIM role policy rules of the directory roles | first 250 policies | `roleManagementPolicyRulesFanout` |
| `intune` | compliance policy assignments | first 100 policies | `deviceCompliancePolicyAssignmentsFanout` (section-scoped, see below) |
| `intune` | Defender antivirus state (`windowsProtectionState`) | first 100 Windows devices | `windowsProtectionStatesFanout` (section-scoped, see below) |
| `intune_depth` | update ring assignments | first 100 rings | `windowsUpdateRingAssignmentsFanout` (section-scoped) |
| `intune_depth` | quality and feature update profile assignments | first 100 profiles each | `windowsQualityUpdateProfileAssignmentsFanout`, `windowsFeatureUpdateProfileAssignmentsFanout` (section-scoped) |
| `conditional_access` | rules of the Conditional Access policy plans | first 100 plans | `conditionalAccessPlanRulesFanout` (section-scoped) |

The Intune assignment and Defender state fan-outs count identical eligible rows once toward the limit, keeping the
first occurrence. `input_record_count` still counts every eligible input row, and `fanout_total` counts distinct
observations, including differing rows with the same ID. A non-object member of a per-object Graph list makes the read
incomplete. A malformed first page is withheld. If a later page fails, the readable prefix carries the existing cut marker.
| `directory_relationships` | group members and owners, application owners | 100 groups and 100 applications | `relationshipGroups`, `relationshipApplications` and the per-parent member and owner rows |

**Section-scoped fan-outs.** The Intune fan-outs marked above (compliance assignments, Defender state, update ring and update profile assignments, and the beta update profile lists) differ from the others: their coverage rows carry `section_scoped: true`, do not flag `collection_truncated`, and do not make the collector `partial`. The collector's status comes from its base reads (`managedDevices`, `deviceCompliancePolicies`, `deviceConfigurationProfiles`; for `intune_depth`, its own lists), so a fleet of more than 100 Windows devices, or one failed assignment read, does not turn every other Intune rule `not_assessed`. The gap is kept in the section (`collection_truncated`, `truncation_reason`, a `fanout` summary with `scoped_gap`), listed under `collection_gaps`, and read by the rules that depend on it (`defender_state_truncated`, `policy_assignments_not_read_for_every_policy`, `ring_assignments_not_read_for_every_ring`), which never pass on it. A failed base list still makes the collector `partial`. The per-policy assignment reads of `intune_depth` (`deviceConfigurationAssignments` and its fan-out past 10 profiles) are section-scoped too: a tenant with more than ten profiles used to read the update ring rules `not_assessed` for that alone, so `ce.sum.automatic_updates` could never be evidenced. `intune_depth.policies_without_assignments` still reports `policy_assignments_not_read_for_every_policy`. Each section gap is named by the run (`collection_gaps`, `coverage_gaps[].section_gaps`, the handoff and a gate warning), whether the read was cut (`fanout_limit`, `operator_limit`, `pagination_failed`) or refused (`read_failed`, with the error classes), including a Defender state read for 100 of 150 devices, both beta update profile lists refused (403), a refused compliance assignment read, `windowsProtectionState` refused on every device and 111 compliance policies cut at 100.

A rule that reads a fan-out can still `fail` from what the expanded objects show. The
`intune_depth.policies_without_assignments` finding counts policies from
`intune_depth`'s own `deviceConfigurations`, and `identity_governance.standing_privilege_only`
needs `roleAssignmentSchedules` and `roleEligibilitySchedules` read in full; neither is raised when the read
failed or was cut. Baselines evaluate the Intune rule only when
`normalization_coverage` shows both the policy inventory and the assignments were read in
full (`device_configurations_not_collected`, `device_configurations_not_read_in_full`,
`no_device_configurations` and `policy_assignments_not_read_in_full` are the reasons it
reports otherwise). The assignment read also has to cover every profile: when the collector
stopped at its fan-out limit (the `deviceConfigurationAssignmentsFanout` gap, or fewer
`intune_policy_assignment_objects` rows than profiles), a profile it never expanded may be
assigned, so the finding stays silent and the rule reads `policy_assignments_not_read_for_every_policy`.
The rule counts device configuration profiles only: compliance policies, app protection policies,
Conditional Access policies and authentication-method policies are not counted.

The Google Workspace fan-outs run one call per object and are the slow part of a large
domain: `google_directory` makes one call per user (OAuth grants; the aliases come with the
users list) and one or more per group (members); `google_gmail_settings` makes eight calls per user
(auto-forwarding, filters, forwarding addresses, send-as, IMAP, POP, vacation and
delegates); `google_groups_settings` one per group; `google_calendar_posture` one per
calendar. A 20,000-user domain is about 160,000 Gmail settings calls on its own, so that
fan-out is bounded: `google_gmail_settings` reads at most 500 mailboxes without `--top` (the
`--top` value with it), and a longer user list records a `mailboxSettingsFanout` coverage row
(`truncation_reason: fanout_limit`) and makes the run partial. The OAuth grants are read for at
most 20,000 users, administrators and active users first; `--oauth-user-limit` changes that
number, `--top` does not, and users left out are an `oauthGrantsFanout` row of the same kind. For
a large domain set `--top` so the user and group lists, and with them the fan-outs, are limited;
every cut list is then recorded as a gap, which is the point.

A Google Workspace read of one call per user or group (OAuth grants, group members, group
settings, Gmail settings) stops when ten objects in a row fail with the same error class and
none was read before them, or, at any point, when the ten failures are `rate_limited` or
`google_transient`. The objects after them are one row, `oauthGrantsFanout`, `groupMembersFanout`,
`groupSettingsFanout` or `mailboxSettingsFanout`, with `truncation_reason: fanout_limit`, the
`error_class` that stopped the read, `fanout_limit` (the objects tried), `rows_collected` (the
objects read) and `fanout_total`.

When `google_directory` runs first, `google_gmail_settings` and `google_groups_settings` use the
users and groups it read, with any cut or page error of that list. Their `users` or `groups`
coverage row then has a `note` and `authenticated_read: false`, because the collector's own token
made no request.

For ordinary lists in the shared Graph endpoint runner, a later-page failure or refused
next link retains rows already read, in both the chunked and the in-memory path, with
`pagination_failed` or `next_link_refused`. Graph paging stops a repeated page URL with
`incomplete_evidence`. The shared endpoint runner then clears the affected endpoint's
payload and row count; the run writer also discards its chunks, metadata sidecars and
manifest entries. Other paging followers handle already-yielded rows themselves, so
cycle detection alone does not guarantee that an entire section is withheld.
Strict policy lists in the shared runner withhold the affected endpoint's evidence on
any read or validation failure, including exceeding 5,000 pages; ordinary lists have
no default page-count ceiling. The strict validator reads one additional page to
detect that ceiling, without publishing its rows.

The `directory_relationships` collector emits
`directory_relationship_objects` and `directory_relationship_coverage`.
Relationships have stable parent/relation/object keys; failed owner/member
reads retain an unknown count rather than claiming zero. Graph evidence points
to the individual observed relationship. Repeated compatible rows contribute
their available fields. Conflicting observations get separate record keys.
A coverage observation with unusable status or count is `unknown` with a null
count, and a failed observation keeps its failed status. The collector's
bounded inventories and link reads are documented in the [API call catalog](api-call-catalog.md).

Probe capability records use an explicit `key` derived from the surface,
collector, probe mode, operation name, endpoint or command, and toolchain.
Repeated observations of the same operation receive an occurrence suffix.
Shared labels such as `organization` or `servicePrincipalOwners` therefore
remain distinct across collectors and target objects; changing a result's
status, count or duration does not change its operation key.
Graph probe rows also carry `observed_permissions` from the sanitized token
claims, so the probe's API inventory records write-capable scope risk even
though its operations are read-only.

`index/evidence.sqlite` is rebuilt during finalization. The required tables are:

- `run_meta`
- `section_stats`
- `normalized_records`

Report and compare code can use this database as the durable lookup surface instead of rewalking every JSON file.

No list read drops its next-page link silently. `defender.secureScoreControlProfiles`, `defender.secureScores`, `licensing.subscribedSkus` and `identity.domains` were unpaged reads (the first returned 200 rows and a next link in a live run); they now go through the shared paging path without `$top` and are kept whole inline (the endpoint-spec flag `inline: true`), so an operator `--top` below the list length cuts them like any other list (below about 250 it makes `defender` partial). An unpaged response that still carries `@odata.nextLink` is a gap with `truncation_reason` `pagination_not_followed`, and the capability-gated list endpoint (`/identityGovernance/appConsent/appConsentRequests`) follows the next link or records the same reason; a reply without its list is a failed read with `error_class` `incomplete_evidence`. A test fails the build when a collector reads a list with a direct `get_json`.

**Google Workspace DNS posture.** Each new normalised `google_domain_posture`
record identifies an alias with `alias` and carries a Boolean `resolver_error`.
Successful DMARC reads carry `records`, the selected policy's `query_name`
and whether it was `inherited` from a parent. When the walk selects no policy,
`query_name` stays at the author domain's `_dmarc` name and `records` carries
that name's TXT answers for the Google Workspace DMARC value rules. Base
domains also carry SPF `records` and a DKIM `selectors` map, with empty lists
for answered selectors that published no matching record. Alias domains are read for DMARC.
Failed resolver reads leave record evidence unknown, and an incomplete
Directory read marks the domain inventory partial.
Shareable, customer-pack and explainer output carries these records, and the Microsoft 365
`dns_posture` records and DNS findings, as allow-listed predicates with pseudonymised domain ids instead (see
`security-privacy.md`, Output redaction boundary).

**Microsoft 365 DNS posture.** A domain that publishes no DMARC record of its own shows the parent's, which receivers
apply to it: `domainPosture` `dmarc` then has `inherited: true` and the `query_name` that answered, and the normalised
record `dmarc_inherited: true`. Its policy is judged by `sp=`, else `p=`. The normalised record also says what a
published record lacks: `dmarc_policy_absent` (no `p=`), `dmarc_rua_count` (0 without a report address) and
`spf_all_missing` (neither `all` nor `redirect=`). An MTA-STS record without a valid `id`, a TLS-RPT record without a
usable `rua`, a wrong version tag and several records at once are ignored by senders, so the record is not present:
`record_invalid: true` in the section and `mta_sts_record_invalid` or `tls_rpt_record_invalid` in the normalised record
say why, and `dns_posture.mta_sts_missing` or `dns_posture.tls_rpt_missing` returns `invalid_record`.

**DKIM CNAME parity.** For raw SCuBA records, a NOERROR CNAME-only answer is retained as `rdata`,
matching the pinned ScubaGear DoH fallback, and stops the selector walk as a non-key answer.
When the response instead carries NXDOMAIN (DoH `Status: 3`) with only CNAME answers, the walk
continues to the next selector and logs `Query returned NXDomain` with no query answers.
This response shape is inferred from RFC 6604, not observed live. The shared query API retains
the CNAME records and NXDOMAIN outcome. When other answers remain, CNAME entries are dropped.

A DNS resolver failure is unknown, never a missing record. The DNS-over-HTTPS client raises for SERVFAIL, REFUSED, FORMERR and NOTIMP; only NXDOMAIN and NOERROR without an answer mean the record is absent. A response with no `Status` (or one that is not a number) and a response with the truncation flag (`TC`) are not statements about the record either: they raise too, so a malformed answer cannot read "absent" and raise a false "missing" finding. A DKIM record with an empty `p=` is a revoked key (RFC 6376) and counts as an absent selector. An MTA-STS policy fetch that did not answer (unreachable, HTTP 429 or 5xx) is tried once more, then fails the domain's row with error class `public_lookup_error` and makes the collector `partial`; the policy rules read it as not fetched and raise no finding. A 404, an invalid file or a certificate that does not verify (`fetch_status` `certificate_error`) is an answer and stays a finding. Each posture lookup is retried once too. The domain's coverage row is `failed` with error class `dns_resolver_error`, so the `dns_posture` collector and the run are `partial`, a blocker names the error, and the rules read `not_assessed` with `collector_not_complete:dns_posture` (an offline bundle whose collector is complete but whose record carries `resolver_error` reads `resolver_error`). `unresolved_records` names the record sections (`spf`, `dmarc`, `dkim`, `mta_sts`, `tls_rpt`, `bimi`) that were not answered, and `resolver_error` holds the first failure. Those sections have their presence flag unknown (`present: null`; DKIM `selectors_unresolved`), the normalized `dns_posture_objects` record omits their `spf_present`, `dmarc_present`, `mta_sts_dns_present`, `tls_rpt_present` or `bimi_present`, and no finding is raised from them. The other sections keep their answers and their findings. When SPF and DMARC both fail, the rest is not asked and every section is unresolved. A record with a `resolver_error` and no `unresolved_records` (an older bundle, and every Google Workspace domain that failed) answered nothing: no SPF, DMARC, DKIM, MTA-STS, TLS-RPT or BIMI finding is raised for such a domain, and it no longer mutes `exchange.dkim_signing_disabled`.

Mailbox forwarding is read server-side: `Get-EXOMailbox -ResultSize 501 -Properties ForwardingSmtpAddress,ForwardingAddress,DeliverToMailboxAndForward -Filter 'ForwardingSmtpAddress -ne $null -or ForwardingAddress -ne $null'` returns the mailboxes that forward whatever the tenant size (it was the first 50 mailboxes of the tenant, recorded nowhere). The collector bound is 500 (`FORWARDING_MAILBOX_LIMIT`); one row more is requested so a longer list is detected, and then 500 are kept and the coverage row is `partial` with `truncation_reason` `fanout_limit`, `result_limit` 500 and `rows_collected` 500, so `exchange.mailbox_forwarding_configured` reads `not_assessed` unless a finding was raised. Normalized `mailboxForwarding` records carry `forwarding_address` (a forwarding contact) next to `forwarding_smtp_address`.

Fan-out gap rows (`deviceConfigurationAssignmentsFanout`, `teamChannelsFanout`) state the real total, the base list's `item_count`, and not the 20-row inline sample. `onedrive_posture` builds `oneDriveSites` and `teamSites` from every site read (and streams them to chunk files when the source was), so the OneDrive finding's `personal_site_count` and site list cover all sites; if the site list could not be read in full the derived sections carry `error_class` `incomplete_evidence`, and a failed or cut `sites` read passes its `error`, `error_class`, `collection_truncated` and `truncation_reason` on to them. The `app_consent` `servicePrincipalFanout` row carries `rows_collected`, the principals expanded.

The operations that only the CLI for Microsoft 365 read (all of `exchange` and `purview`, and the eDiscovery listings `caseOverview`, `searchList`, `holdList`, `exportJobs` and `reviewSets`) are recorded as skipped with the reason `m365_cli_not_used`. No command belongs to them any more: in the `purview` and `ediscovery` rows and sections `command` is null and `command_variants` is empty, and `configs/collector-definitions.json` lists none. An export operation that an older run completed keeps its `ok` row on resume, with `checkpoint_resume: true`. The capability matrix shows `exchange` and `purview` as `not_applicable` with the reason `m365_cli_not_used` and no missing permission, because they read nothing whatever is granted.

`app_credentials` applies `--top` to its three lists and reads the owners and federated credentials of the apps it kept. A list cut at that limit, or a failed later page, is marked in `applicationCredentials` or `servicePrincipalCredentials` like any other list. A sign-in activity report that was refused or cut, and a per-object read that failed, has a section of its own in the raw file (`servicePrincipalSignInActivities`, `applicationOwners`, `applicationFederatedCredentials`, `servicePrincipalOwners`) with `item_count` and the read's error or cut markers and no rows, so a replay ends partial as the live run did. Without the whole sign-in report `signin_data_available` is false. `federated_credentials` is null when it was not read.

`sentinel_xdr` reads incidents and alerts as `defender` does: `--top`, `--since` and `--until` apply, and long lists are streamed to chunk files.

### Microsoft 365 sharing, federation and emergency-access rules

These rules read tenant settings, not one record per site or per policy. Each one stays silent when
the setting it needs was not read, and baseline alignment reads it `not_assessed` (never `pass`) with
the reason shown.

**`normalized/sharepoint_tenant_settings.json`** holds one `sharepoint_tenant_settings` record per
collector that read the settings: `onedrive_posture` and `sharepoint_access` from `/admin/sharepoint/settings`, and
`sharepoint_admin` from the SharePoint admin API when that opt-in read succeeded. Each is keyed
`sharepoint_tenant_settings:<collector>`. Where more than one carries a setting, the rules take the admin value.
`read_state` is `collected`, `blocked` or `absent`. A
collected record carries the settings it could read, each in one canonical form whichever spelling
the payload used (Microsoft Graph names and strings, or SharePoint Online Management Shell names and
numbers): `sharing_capability` and `onedrive_sharing_capability` (`disabled`,
`existingExternalUserSharingOnly`, `externalUserSharingOnly`, `externalUserAndGuestSharing`),
`sharing_domain_restriction_mode` (`none`, `allowList`, `blockList`), `allowed_domain_count`,
`blocked_domain_count`, `default_sharing_link_type` (`none`, `direct`, `internal`, `anonymous`),
`anonymous_link_expiry_days` (0 when links never expire), `file_anonymous_link_type` and
`folder_anonymous_link_type` (`none`, `view`, `edit`). A setting the payload does not carry is
absent; one in a form this tool does not recognise is listed under `unrecognised` with its raw
text. Domain names are kept as counts. Microsoft Graph v1.0 returns the sharing capability and the
domain restriction mode; OneDrive's own capability, the default link type and the anonymous-link
settings are read only by the `sharepoint_admin` collector or from an export of the SharePoint Online Management
Shell, so on a Graph-only run those rules report `sharing_setting_not_read:<setting>`.

`onedrive_posture_objects` records gain `sharing_capability_source`: `tenant` when the collector
copied the tenant's single value onto the site, `site` when the site carried its own.

The federation record now uses `Identity` (`Global`) as its key. Its finding id is
`teams_policy:tenantFederationConfiguration:Global:external_federation_open`;
`compare` and `gate-drift` match the id of an older run with it.

`teams_policy_objects` records for `tenantFederationConfiguration` gain `allow_teams_consumer`,
`allowed_domains_state` (`open`: no allow list; `allow_list`; `unknown`: not collected or an unrecognised
shape), `allowed_domain_count`, `blocked_domain_count` and `customize_federation` (whether user-level external access
policies may replace the organisation-wide list; absent when it was not read).
The `AllowAllKnownDomains` marker must stand alone. An empty object from the cmdlet also means open federation,
while an explicit allow list with no domains permits no external domains. Only domain counts are retained.

| Rule | Condition | Severity | Not assessed when |
| --- | --- | --- | --- |
| `onedrive.external_sharing_enabled` | One finding for the tenant, with the personal sites in `evidence.sites` (up to 50, with the full count). The OneDrive capability is OneDrive's own (`onedrive_sharing_capability`) when read, otherwise the SharePoint value, which OneDrive inherits unless set stricter. Anyone links: high; new and existing guests: low; existing guests only or off: no finding | high, medium or low | `sharepoint_settings_not_collected`, `sharing_setting_not_read:sharing_capability` |
| `sharepoint.external_sharing_broad` | `sharing_capability` allows more than existing guests. Anyone links: high unless anonymous links are known to expire within 30 days and both file and folder links are known to be view-only (then medium); a setting that was not read never mitigates. New and existing guests: low. CIS v7.0.0 `7.2.3` allows new and existing guests, ScubaGear `MS.SHAREPOINT.1.1v1` passes only existing guests or off, so the low finding breaches SCuBA only (`framework_thresholds`) | high, medium or low | as above |
| `sharepoint.sharing_domains_unrestricted` | External sharing is on and `sharing_domain_restriction_mode` is `none` (medium; low when only existing guests may be shared with), or `blockList` (low). CIS v7.0.0 `7.2.6` accepts a block list, ScubaGear `MS.SHAREPOINT.1.3v1` passes only an allow list, so a block list breaches SCuBA only. Sharing off is not applicable | medium or low | `sharing_setting_not_read:sharing_domain_restriction_mode` |
| `sharepoint.default_link_type_broad` | `default_sharing_link_type` is not `direct` (specific people), the requirement of CIS v7.0.0 `7.2.7` and `MS.SHAREPOINT.2.1v1`: `anonymous` is high; `internal` and `none` (no default set) are low. With `direct`, a `core_default_share_link_scope` or `onedrive_default_share_link_scope` that is set to anything but `specific_people`, or is unrecognised, raises no finding and is not a pass | high or low | `sharing_setting_not_read:default_sharing_link_type`, `sharing_settings_disagree:default_sharing_link_type`, `sharing_setting_unusable:default_sharing_link_type` |
| `teams.external_federation_open` | `AllowFederatedUsers` is true and no allow list restricts it (`allowed_domains_state` `open`). Federation to an allow list (including an allow list object with no domains, which allows federation with none), federation that is off, and a configuration whose allow list was not collected, is empty, or has an unrecognised shape raise nothing. `AllowFederatedUsers` must be a boolean; any other value reads `federation_setting_not_read`. `AllowTeamsConsumer`, `AllowPublicUsers` and the blocked-domain count are evidence only | medium | `federation_configuration_not_collected`, `federation_setting_not_read`, `federation_allow_list_not_read`, `federation_user_policies_not_read` (`customize_federation` is not false: on, or not read) |
| `ca.break_glass_exclusion_missing` | See below | high or medium | `break_glass_accounts_not_identified`, `break_glass_accounts_unresolved`, `break_glass_exclusion_unverified`, `policy_plans_<state>` |

The tenant-level SharePoint findings have the ids `sharepoint_tenant:external_sharing_broad`,
`sharepoint_tenant:sharing_domains_unrestricted` and `sharepoint_tenant:default_link_type_broad`, one each at
most, and carry `framework_thresholds` rows (`framework`, `control_ids`, `metric`, `observed`, `requirement`,
`breached`) so that baseline alignment fails a control only for a framework whose requirement the finding
breaches: a low finding for new and existing guests or a block list fails the SCuBA controls and leaves the CIS
ones passing.

`dns_posture.dmarc_rua_missing` and `dns_posture.dmarc_ruf_missing` carry one such row, for `cis_m365_v7` with `breached`
false, when the domain says that it sends no mail: `v=spf1 -all` is its whole SPF record, no DKIM key was found and the
policy is reject. CIS `2.1.10` asks such a domain for no report address; `MS.EXO.4.4v1` fails all the same. `breached` is null
when an SPF or DKIM answer that decides this was not read, and `2.1.10` is `not_assessed`. Without the row the
finding counts for every control it maps to.

The OneDrive finding used to be one `high` finding per personal site (`onedrive_posture:<site>:external_sharing_enabled`)
repeating the tenant's setting. Its id is now `onedrive_posture:tenant:external_sharing_enabled`. A site
cannot be more permissive than the tenant, and the collector copies the tenant value onto every site, so
no site can show its own exceedance from collected data; a site that carries its own value above the
tenant's is listed in `evidence.sites_exceeding_tenant_setting` and counts at its own level.

**Emergency access.** `normalized/break_glass_assessment.json` holds one `break_glass_assessment`
record per run that collected Conditional Access policies (`break_glass_assessment:tenant`): `state`
(`assessed`, `no_accounts_identified`, `operator_accounts_unresolved`), `account_source` (`operator`,
`inferred`, `none`), the account labels, `unresolved_accounts`, `unresolved_account_details` (one `entry` and `reason` per unresolved entry: `not_found`, or `ambiguous_display_name` for a display name more than one account carries), `unverified_accounts` (object IDs that are not among the collected users or groups; they still match a policy's exclusion by id), `policies_in_scope` and
`policies_missing_exclusion`, and `operator_account_ids` (the object IDs of the accounts the operator listed, with the members read of a listed group). An entry is looked up in the full user and group lists the run read (the chunk files, never the 20-row inline sample) by object ID, user principal name, mail and display name; an entry that matches nothing is recorded in `unresolved_accounts` and named in the findings, never dropped. The same resolution is used by the break-glass check and by every identity control verdict. Conditional Access policy records gain `missing_break_glass_exclusion`,
`break_glass_in_scope`, `break_glass_enforces` (`mfa` or `block`) and the accounts the policy does and
does not exclude. The same list is the allow-list for the MFA and legacy-authentication verdicts: an exclusion of one of its users or groups does not count against them (see the identity control verdicts above). The accounts come from `--break-glass-accounts` (comma-separated object IDs, user
principal names, mail addresses, display names or group names, or `@file`, one per line) or `AUDITEX_BREAK_GLASS_ACCOUNTS`, in the same forms; a file path among the entries, in the file too, ends the command with exit status 2; the option
wins. Entries are separated by commas or semicolons (or lines in a file); spaces are part of an entry, so a group
is listed by its display name; a `#` that starts a line or follows whitespace begins a comment, and one inside an
entry (a guest user principal name contains `#EXT#`) does not; there is no limit on the number of entries. List the group your policies exclude when the accounts are excluded through it: a group counts as excluded when
the policy excludes it, or an excluded group whose members the run read (role-assignable groups) contains the account. A policy that excludes none of them but excludes a group whose members were not read, or that the run did not collect, is counted in `policies_exclusion_unverified`, not as missing. Without a list the accounts are inferred from users and groups whose name says break glass or
emergency access and from Global Administrator role holders (a role excluded with `excludeRoles` counts).
A policy is judged when it is enabled, requires MFA (a built-in `mfa` control or an authentication
strength), blocks, or requires a compliant or hybrid-joined device with no MFA alternative (`enforces` `device`: those
controls alone, or the operator is AND), and reaches the accounts: it targets all users, targets a role one of the accounts holds
(roles come from the effective administrator set; a group or an object the run did not collect has no known roles, so a role-targeted policy
is judged at `medium`, reach `administrator_roles_unverified`), or names one of the accounts or groups. Report-only policies, policies whose
grant is a session control, a password change or a device control with an MFA or other alternative, policies aimed at other groups or at
roles none of the accounts holds, and policies aimed at a user action or an authentication context (which cannot block a sign-in) are not judged. A judged policy passes when it excludes at least one listed
account or group; the finding is one for the tenant, `conditional_access:ca_break_glass_exclusion:tenant`,
that names each policy without an exclusion (`affected_objects`, `evidence.policies` with `enforces`,
`reach` and `broad`) and cites the policy records and the assessment. Severity is `high` only for an
operator-supplied list and a policy that can lock every administrator out (MFA, or a block that is not
legacy-protocol only, over all users or the Global Administrator role and all applications); otherwise `medium`. A policy for another administrator role (Helpdesk Administrator, say) cannot lock a Global Administrator out, so it is judged but never `high`. A device
requirement is judged but never broad, so it is `medium`, and an inferred list never rates above `medium`. This replaces one `high` finding per policy
(`conditional_access:ca_break_glass_exclusion:<policy id>`) raised for every enabled policy that excluded none
of every holder of seven roles.
An enabled rule of a Conditional Access policy plan can lock the accounts out too, and plan rules are not judged. Without a
finding, `ca.break_glass_exclusion_missing` and `ca.break_glass_exclusion_unverified` therefore read `not_assessed` with
`policy_plans_<state>` unless the run read that no rule is enabled or Graph does not offer the plans to the tenant, also in a
tenant without any policy. A run from before the plans were read shows nothing about them, so its check is not assessed
(`policy_plans_not_collected`). A finding stays: a policy that lacks the exclusion lacks it whatever the plans hold.

### Retirement of Microsoft-provided SMS and voice

Microsoft-provided SMS and voice authentication retires from 1 February 2027, and from 1 July 2027 for Global
Administrators and external users. Internal guests follow the February date. Microsoft's timeline covers the public cloud,
including GCC. A customer that has moved to a supported telephony provider keeps SMS and voice. **Auditex does not read
whether a telephony provider is configured**, and the texts say so.

Two rules report what depends on that delivery. Both findings are information about a later change: no MFA verdict and no
MFA registration rule changes, and the rules map to no benchmark control.

| Rule | Condition | Severity | Finding ids |
| --- | --- | --- | --- |
| `ca.strength_sms_voice_only` | An enabled policy requires an authentication strength in which every allowed combination contains `sms` or `voice`, and the strength is the only control or the operator is `AND`. After the retirement the policy blocks the users it covers. One finding for each policy | low | `conditional_access:strength_sms_voice_only:<policy id>` |
| `ca.strength_sms_voice_only_unverified` | The run could not tell that for one or more enabled policies. One finding for the tenant, with the reasons of at most 25 policies; `evidence.policies_not_listed` counts the rest | low | `conditional_access:strength_sms_voice_only:unverified` |
| `identity.mfa_phone_only` | The only MFA methods an account has registered are phone methods. One finding for the tenant | low | `identity:mfa_phone_only` |
| `identity.mfa_phone_only_unverified` | The registration report does not settle that for one or more accounts. One finding for the tenant | low | `identity:mfa_phone_only:unverified` |

The two `_unverified` rules record missing evidence, not a weakness (see [SARIF and OSCAL exports](#sarif-and-oscal-exports)).

**Policies.** A `conditional_access_graph` record of an enabled policy that asks for an authentication strength gains
`sms_voice_requirement`: `state` (`yes`, `no` or `not_determined`), `reason` (only for `not_determined`),
`authentication_strength` (`id` and `display_name`) and `allowed_combinations`. The combinations come from the policy, or
from the list of authentication strengths by id. A built-in strength without combinations is `no`, because each of them
accepts other methods. With the operator `OR` and another control the strength is not the only way in, so the state is `no`.
A policy that is off or in report-only mode has no field. The reasons are:

- `authentication_strength_not_readable`: the policy holds a strength without an id, or in another shape than Microsoft Graph returns.
- `authentication_strength_not_found`: no strength with that id was read. The list may have been refused.
- `allowed_combinations_not_returned`: the strength came back without a list of combinations.
- `authentication_strength_conflict`: two rows of the same strength allow different combinations.
- `authentication_method_not_recognised`: a combination without SMS or voice names a method that Auditex does not know.
- `grant_operator_not_read`: the policy has other controls and no readable operator.
- `policy_state_not_read`: the state is missing, or none that Auditex knows, so the policy may be enabled.

**Accounts.** An `auth_method_registration_objects` record gains `methods_registered` (the names of the method types, as
Microsoft Graph returns them, without a phone number, address or key), `mfa_phone_only` (`yes`, `no` or `not_determined`)
and `mfa_phone_only_reason` (only for `not_determined`). Phone methods are `mobilePhone`, `alternateMobilePhone` and
`officePhone`. `email` and `securityQuestion` serve password reset and are left out. The state is `no` when the account has
another MFA method that Auditex knows, or when the report says that it is not registered for MFA and names no phone method; the
registration rules report such an account. Microsoft documents the method names by example only, so a name that Auditex does not classify never decides
the answer. The reasons are:

- `method_names_not_returned`: no readable list of method names. A bundle from an earlier version has none.
- `method_not_classified`: beside phone methods, or alone, the account has a method that Auditex does not classify. A
  Temporary Access Pass is one of them, because it expires.
- `mfa_registration_not_returned`: the report does not say whether the account is registered for MFA.
- `no_mfa_method_listed`: the report says that the account is registered for MFA and names no MFA method.
- `registration_contradicts_itself`: the report says that the account is not registered for MFA and names a phone method.
- `conflicting_rows`: in the finding only, when two rows of one account disagree.
- `no_registration_row`: in the finding only, when the report has rows and none for an enabled user.

Disabled accounts are left out of the findings. `returned_value` has the full `account_count`. The finding lists at most 25
accounts by name (`affected_objects`, `evidence.accounts` and their records in `evidence_refs`), and
`evidence.accounts_not_listed` counts the rest; `normalized/auth_method_registration_objects.json` has them all.
The `returned_value` of `identity.mfa_phone_only_unverified` has the `reasons` and at most 10 `unclassified_methods`. That of
`identity.mfa_phone_only` has `accounts_by_retirement_date` and `not_determined_count`, and each account it lists has
`retirement_dates`:

- `2027-07-01` for an account that holds Global Administrator.
- `2027-02-01` for another member, when the effective administrator set is complete.
- Both dates when the run cannot tell: for a guest, because the registration report does not separate internal guests from
  external ones; for a member with `#EXT#` in the sign-in name; for an account that is only eligible for Global
  Administrator; and for a member while the administrator set is not complete.

### Microsoft 365 device, update and malware evidence

The `update_management_summary` record (section `update_management_objects`) also carries `profiles_with_unknown_assignments` (update profiles whose assignments were not read) and `update_profiles_gap`, which is absent when the profile reads are complete and otherwise one of `update_profiles_blocked`, `update_profiles_truncated` (a beta profile list that was refused or cut), `profile_assignments_blocked`, `profile_assignments_truncated`, `profile_assignments_absent` (assignments not read for a list that has profiles) or `profile_assignments_unknown`. A rule that exempts a tenant because an update profile is assigned reads this field, so an unreadable profile list is not read as "no profile assigned". An `absent` profile list (a bundle from before the lists were collected) is not a gap.

Cyber Essentials asks whether devices are encrypted, supported, patched and protected against malware. A
tenant audit sees part of that, through Intune and Exchange Online, and only for the devices Intune
manages. Every check is three-valued: a field that is absent, `Unknown` or unparseable is unknown, never a
pass and never a failure; a list that was blocked, cut or not collected makes the checks that read it
unknown as a whole. Baseline alignment reads an unknown rule `not_assessed` with the reason shown, and the
Cyber Essentials rows for these requirements are `partial`, so none reads `pass`.

**`normalized/devices.json`** records gain `is_encrypted`, `jail_broken` (`true`/`false`; Intune's
`Unknown` is left out), `owner_type` (`company`, `personal`, `unknown`; read from the v1.0 field
`managedDeviceOwnerType`, with the beta `ownerType` as a fallback), `enrolled_at`, `enrollment_type` and
`os_family` (`windows`, `macos`, `ios`, `android`), `apple_device` (`iphone`, `ipad`). A field the payload does not carry is absent.

**`normalized/device_posture.json`** holds one `device_posture_summary` record (`device_posture_summary:tenant`):
`read_state` (`collected`, `truncated`, `blocked`), `device_count`, `platform_counts`, and for each check how many
devices it says nothing about: `encryption_on`/`encryption_off`/`encryption_unknown`,
`jailbreak_clean`/`jailbreak_jailbroken`/`jailbreak_unknown`/`jailbreak_not_applicable` (Intune reports
jailbreak state for iOS and Android only), `last_sync_unknown`, `compliance_unknown` (compliance state not
`compliant`, `noncompliant`, `error` or `conflict`) with `compliance_in_grace_period` (the part of it that is
`inGracePeriod`), `os_lifecycle_unknown` with
`os_lifecycle_unknown_reasons` (`platform_missing` and `platform_unrecognised` count the devices that could be on any platform; without a jailbreak value they are `jailbreak_unknown`, and they hold the Defender and compliance policy rules open), and `os_lifecycle_edition_dependent` (the edition decides support, see below) as of `os_lifecycle_evaluated_on`. `auditex compare` ignores `os_lifecycle_evaluated_on`, and `run_offline` and `auditex demo` take an evaluation instant (`as_of`) so a replay is judged as of a fixed day; the demo tenant is pinned to the day its fictional snapshot was taken.

**`normalized/compliance_policy_objects.json`** holds one `compliance_policy` record per compliance policy
(`platform`, `policy_type`, `settings` (`passcode_required`, `passcode_min_length`, `encryption_required`,
`min_os_version`, `jailbreak_blocked`, `defender_required`, `firewall_required`, `threat_protection_required`,
`secure_boot_required`; a setting the policy type does not have is absent, so unknown), `assignments_known`,
`assigned`, `assigned_to_all_devices`, `assigned_to_all_users`, `group_target_count`, `exclusion_count`;
group ids are not kept), one `compliance_platform_coverage` record per platform (`device_count`,
`policy_count`, `assigned_policy_count`, `unassigned_policy_count`, `assignments_unknown_count`) and one
`compliance_policy_summary`. Microsoft Graph v1.0 does not return Defender settings for a Windows policy, so
`defender_required` is usually absent there. Compliance policies built from settings-catalog templates are
not listed by `/deviceManagement/deviceCompliancePolicies`.
An all-devices or all-licensed-users target, or a group target with an ID, establishes assignment.
An empty list or only readable exclusions establishes no assignment. When an unreadable entry leaves
assignment undecided, `assignments_known` is false and `assigned` is absent.

**`normalized/update_management_objects.json`** holds one `update_ring` record per Windows Update for Business ring
(`quality_deferral_days`, `feature_deferral_days`, `quality_deadline_days`, `quality_paused`,
`quality_pause_expires_at`, `automatic_update_mode`, and the assignment fields above), one `update_profile` record
per Windows quality or feature update profile (`profile_type`, `api_version` `beta`), and one
`update_management_summary` (read states, ring and profile counts, `rings_assigned`,
`rings_assigned_to_all_devices`, `profiles_assigned`, `windows_comanaged_device_count`, `windows_device_count`). Update rings are `deviceConfigurations` of the
`windowsUpdateForBusinessConfiguration` type, read from the v1.0 list the collector already holds; quality and
feature update profiles exist on Graph beta only.

**`normalized/defender_av_objects.json`** holds one `defender_av_state` record per Windows device whose state was
requested (`read_status` `ok`, `not_reported` for HTTP 404, `failed`; `av_state`, `realtime_state`,
`signature_state`; the raw `malware_protection_enabled`, `real_time_protection_enabled`,
`signature_update_overdue`, `product_status`, `tamper_protection_enabled`) and one `defender_av_summary`
(`windows_device_count`, `devices_expanded`, `devices_not_expanded`, `state_read`, `state_not_reported`,
`state_read_failed`, and `state_out_of_date`: states that were read but that the device last reported more than 14 days before the evaluation day, or without a date in `last_reported_at`). The state is read with `GET /deviceManagement/managedDevices/{id}/windowsProtectionState`
for at most 100 Windows devices; a larger fleet leaves a `fanout_limit` entry in `collection_gaps` and the section's `collection_truncated` flag. That gap is scoped to the section: the `intune` collector stays `ok` when its device and policy lists were read in full, so the other Intune rules keep their evidence and only the Defender rules read `defender_state_truncated`. The Intune reports API
(`getDefenderAgentsReport`, `reports/exportJobs`) is a POST export job and is not used.

**`normalized/exchange_policy_objects.json`** records for `malwareFilterPolicy` (`is_default`, `enable_file_filter`,
`zap_enabled`), `transportConfig` (`smtp_client_auth_disabled`), `casMailboxSmtpAuth` (`smtp_auth_enabled_mailbox_count`) and `dkimSigningConfig` (`dkim_enabled`,
`dkim_status`, `domain_name`) are new, and `acceptedDomains` records gain `domain_type` and `default_domain`. `transportRules` records carry `add_to_recipients` and `recipient_actions_read`, the recipient actions the row answered.

| Rule | Condition | Severity | Not assessed when |
| --- | --- | --- | --- |
| `intune.device_noncompliant` | `compliance_state` is `noncompliant`, `error` or `conflict`. One finding per device, `intune:<id>:device_noncompliant`. Supporting evidence for `ce.sum.vulnerability_fixes_14_days`, never a failure of it | medium | any device's compliance was never evaluated (`unknown`, no value, `configManager`) or the device is in its grace period (`inGracePeriod`: not compliant yet, access still granted); the device list was not read in full; there are no devices |
| `intune.device_encryption_off` | `is_encrypted` is false. One finding per device, `intune:<id>:device_encryption_off` | high on Windows and macOS, medium otherwise | any device has no value; the device list was not read in full |
| `intune.device_jailbroken` | An iOS or Android device reports `jail_broken` true | high | an iOS or Android device, or a device whose platform Intune did not report, has no value; the device list was not read in full |
| `intune.device_stale_sync` | No Intune check-in within the window: 14 days by default (the Cyber Essentials window for updates), `--stale-sync-days` or `AUDITEX_STALE_SYNC_DAYS` (1 to 3650; an invalid value is ignored) | medium | any device has no last-sync time; the device list was not read in full |
| `intune.device_os_end_of_life` | The release is past its end-of-support date in `configs/os-end-of-life.json` (see below) | high for a vendor-published date with no extended programme open, otherwise medium | the version is missing, unparseable or not in the table; the release has no end date and the table is out of date (`lifecycle_table_out_of_date`, see below); the Windows edition decides support (Home/Pro against Enterprise/Education, or a Long-Term Servicing edition sharing the build); the device list was not read in full |
| `intune.compliance_policy_missing_platform` | A platform has enrolled devices and no compliance policy of its type (`no_policy`), or none of its policies is assigned (`no_assigned_policy`). One finding per platform | medium | the policy list or its assignments were not read in full for the platform; Intune did not report the platform of a device (`platform_unknown_for_<n>_devices`) |
| `intune.defender_av_off` | `malwareProtectionEnabled` is false, or `productStatus` says the service is not running or runs without malware protection | high | the Defender state was not read for a Windows device, or the device list or the state fan-out was cut; Intune did not report the platform of a device (`platform_unknown_for_<n>_devices`); a state is undated or older than 14 days (`defender_state_out_of_date_for_<n>_devices`) |
| `intune.defender_realtime_protection_off` | `realTimeProtectionEnabled` is false | medium | as above, or the field is absent |
| `intune.defender_signatures_stale` | `signatureUpdateOverdue` is true, or `productStatus` says the signatures are out of date | medium | as above, or the field is absent |
| `intune_depth.update_ring_not_assigned` | Windows devices are enrolled, no update ring is assigned (none exists, or none has an assignment), no update profile is assigned and no Windows device is co-managed by Configuration Manager. A ring assigned only to groups is not flagged: group membership is not resolved. Update settings made through settings catalog policies, group policy or WSUS are not read | medium | the rings, their assignments or the device list were not read in full; there are no Windows devices; an assigned update profile or a co-managed device shows updates managed another way (`update_managed_by_other_means`); the beta quality or feature update profile lists, or their assignments, were refused or cut when no ring is assigned (`update_profiles_blocked`, `update_profiles_truncated`, `profile_assignments_blocked`, `profile_assignments_truncated`, `profile_assignments_absent`, `profile_assignments_unknown`, from `update_profiles_gap` on the update summary): "no profile" was not established; an assigned ring sets no deadline and only notifies the user (`update_ring_only_notifies`) or does not say how it installs (`update_ring_mode_not_returned`: `userDefined` or no value) |
| `intune_depth.update_ring_deferral_excessive` | An assigned ring lets quality updates wait more than 14 days: the deferral alone, or the deferral plus the deadline and restart grace period when a deadline is set (`install_delay_days` in the evidence); or it has them paused (a pause whose expiry has passed does not count); or it only notifies the user (`automaticUpdateMode` is `notifyDownload`) and sets no deadline, so nothing limits the wait (`update_ring_only_notifies`, `install_delay_days` null) | medium | no ring is assigned; a ring's settings were not returned; a ring sets no deadline and does not say how it installs (`update_ring_mode_not_returned`) |
| `exchange.malware_filter_weakened` | An anti-malware policy has the common attachment types filter or zero-hour auto purge off. Every policy is judged on its settings: the default one keeps the finding id `exchange_policy:malware_filter:default_weakened`, a custom one gets `exchange_policy:malware_filter:<identity>:weakened`. The recipients a custom policy covers (its malware filter rule) are not read | high when both are off, otherwise medium | `Get-MalwareFilterPolicy` was not read in full, returned no default policy or omitted a setting of any policy |
| `exchange.smtp_auth_enabled_tenant_wide` | `SmtpClientAuthenticationDisabled` is false for the tenant, or the tenant default is true and `casMailboxSmtpAuth` counts mailboxes that switch it back on for themselves (finding `exchange_policy:cas_mailbox:smtp_auth_enabled`, once per run, with the count and no address) | medium | `Get-TransportConfig` was not read or omitted the setting, or the per-mailbox count (`Get-CASMailbox`, an aggregate `Measure-Object \| Select-Object Count`, so the answer is never empty and no mailbox is named) was not read in full |
| `exchange.dkim_signing_disabled` | DKIM signing is off for an authoritative accepted domain other than `*.onmicrosoft.com`. If case-insensitive domain names repeat, a disabled record establishes the finding once. `DomainType` and `DomainName` are read whether Exchange returns names, integers or objects | medium | `Get-DkimSigningConfig` or `Get-AcceptedDomain` was not read, an accepted domain other than `*.onmicrosoft.com` came back without a readable type (`accepted_domain_type_not_returned`), an authoritative domain had no readable name (`accepted_domain_names_not_returned`), there is no custom domain, a domain has missing or unreadable signing state, or `dns_posture.dkim_missing` already reports the disabled domain (`reported_by:dns_posture.dkim_missing`) |

**Mail protection rules are judged on their own command rows.** The three Exchange rules do not wait for the whole `exchange_policy` collector: it runs multiple independent commands and is `partial` when a command genuinely fails. `Get-ProtectionAlert` and the DLP reads run in a Security & Compliance session that opens only in app-only certificate runs; their section-scoped skip (`ipps_session_not_opened`) alone does not make Exchange partial. Each rule reads `not_assessed` unless its own command rows were read in full (`malwareFilterPolicy`, `transportConfig` with `casMailboxSmtpAuth`, `dkimSigningConfig` with `acceptedDomains`), and `auditex compare` reassesses a vanished finding on the same rows. CIS `2.1.9` and ScubaGear `MS.EXO.3.1v1` now need `exchange.dkim_signing_disabled` as well as `dns_posture.dkim_missing`: selectors published in DNS no longer make them `pass` on their own. Exchange Online returns enumerations as integers in some builds, so the adapter asks for names (`ConvertTo-Json -EnumsAsStrings` where PowerShell has it) and the normalizer reads either form.

**End-of-life table.** `configs/os-end-of-life.json` is read from disk and never from the network. It records
`verified_on`, and for each Windows build (10 and 11, General Availability Channel) and each macOS, iOS, iPadOS and
Android major version: `end_of_support`, the earlier `end_of_support_home_pro` where Windows editions differ,
`ltsc_end_of_support` (the latest end date of a Long-Term Servicing edition that shares the build: LTSC, LTSB or IoT Enterprise LTSC), `extended_support_until` (Windows 10 Extended Security Updates, whose enrolment Auditex cannot see), `basis`,
`confidence` (`vendor_published` for Microsoft dates; `derived` for Apple and Android, which publish none),
`status` on the verification date, `sources` and a `note`. A device is past end of life only after the last day of the
latest date for every edition on its build, the Long-Term Servicing one included. Between the Home/Pro and Enterprise/Education dates,
and between the general date and `ltsc_end_of_support` on a build an LTSC edition shares (17763, 19044, 26100 and the like), `osVersion`
does not show the edition, so the state is unknown (`os_edition_dependent_for_<n>_devices`). A release without an end date
(current macOS, iOS, iPadOS and Android versions) is supported only while the table is fresh: more than 180 days after
`verified_on` it is unknown (`lifecycle_table_out_of_date`) until a newer Auditex brings a newer table. Windows Server shares some builds and is not a
Windows client here (`platform_not_covered`). Apple still patches iOS and iPadOS 17 for iPads only (last on 2026-12-21): an iPad is supported,
an iPhone is past end of life after `end_of_support_iphone` (2025-05-13), and a device whose `operatingSystem` and `model` show neither is unknown
(`apple_device_type_unknown`). macOS 14 and iOS and iPadOS 15 and 16 are left out of the table on purpose, so they are unknown (`release_not_in_table`): Apple
skipped macOS 14 in five rounds of security updates and then patched it on 2026-12-21, and last patched iOS 15 and 16 on 2026-05-11. Tests check the schema, that no release past its last day is labelled supported, and that every release cites a source.

**Detection coverage.** The `defender_alert_api` signal (title "Defender alert source present") is `on` only when an
alert from a Defender service (`serviceSource`) was seen, or a Defender service plan is licensed, and the alerts API
answers. An API that answers with an empty or Entra-only alert list is `unknown` (reason
`alerts_api_answered_no_defender_evidence` or `alerts_api_answered_licensing_not_read`), never `on`. The
`mailbox_audit_bypass_clear` signal (title "Mailbox auditing applies to every account") is `off` when an account is
exempt. It needs a count, and `alert_policies` needs a readable `Disabled` value: without one the signal is `unknown`
(`property_missing`).

### Google Workspace evidence scope, domains and rules

What a Google bundle states about how far its evidence reaches, and the sections the Google rules read.

**Subject scope.** Evidence that is one subject's view rather than the tenant's says so:

- A coverage row, a capability-matrix row and a finding carry `subject_scoped`: `admin` (the delegated admin's, or the signed-in user's, view) or `user` (each user's own settings, read by acting as that user). Drive (`driveFiles`, `sharedDrives`) and Calendar (`calendars`, `calendarAcls:*`) are `admin`; `calendarResources` is a tenant-wide Directory inventory and is unlabelled. A finding built from `admin` evidence also carries `evidence_scope` and ends its description with the same note.
- Drive sharing that `files.list` leaves out (shared-drive items, files the subject cannot share) is read file by file with `permissions.list`; the `drivePermissions` coverage row counts those reads (`item_count`) and any that failed (status `partial` or `failed`, exposure unknown). A My Drive file (no `driveId`) whose owners are all outside the tenant is not the organisation's exposure: its permissions are not read, it is not a gap, and the row's `out_of_scope_files` counts such files (a count only; the row is then written even with no reads). The tenant's domains come from the Directory domains list (every domain and alias name, verified or not, matched exactly and case-insensitively), which the Drive collector declares as an optional read-only scope (`optional_scopes`, in the scope catalogue's `optional_permissions`). Under domain-wide delegation it is in the run's requested scopes even when Drive is selected alone and is read on a token asking only for `admin.directory.domain.readonly`. An OAuth sign-in asks only for the required scopes of the selected collectors (and, for Drive, for `drive.readonly`), so under OAuth the domains list is read only when another selected collector requires the scope (Directory, DNS posture) and the grant holds it; otherwise it is not requested, not read, and every file stays in scope. `auth-context.json` records which applies as `drive_domain_read` (`delegation_own_token`, `oauth_required_scope` or `not_requested`; absent when Drive is not selected). A list that fails, is cut short, is empty or holds an unreadable row, and a file whose owners are missing, empty, malformed or lack an email, keeps every file in scope. An owner address proves its domain only in plain form: a dot-atom ASCII local part with no whitespace or control character, exactly one `@` and a valid domain name; any other address (a leading, trailing or embedded space, an empty or quoted local part, a second `@`) is unknown and is never trimmed and accepted. The Drive sharing findings (`google.drive_anyone_with_link`, `google.drive_public_discoverable`, `google.drive_external_permission`, `google.drive_domain_permission`) apply the same rule to files that `files.list` returned with permissions: a file positively owned wholly outside the tenant raises none of them, since its sharing is its owner's. Findings judge it from the normalised snapshot: `internal_domains_status` must be `known` with a Directory source (`internal_domains_source` `directory` or `directory+label`; the `--domain` label is part of the set, which can only keep more files in scope), the file record must carry `in_shared_drive: false` (a boolean written by the normaliser; a shared-drive item, or a record from an older bundle without the field, stays in scope), and every owner must be one valid address outside the set. A `partial`, `label_only` or `unknown` domain set, and missing, empty, malformed or inside owners, keep every finding as before. The count of files left out stays in `drivePermissions` `out_of_scope_files`; the findings add no field, id, name or address.
- The `error_class` of a failed Google read keeps three causes apart from a missing permission: `rate_limited` (also HTTP 403 `quotaExceeded` and `dailyLimitExceeded`), `google_transient` (also a DNS, TLS or token exchange network fault) and `api_not_enabled` (HTTP 403 `accessNotConfigured` or `SERVICE_DISABLED`; its capability row has `blocker_kind` `service_absent`). A collector that an operator's interrupt stopped is `failed` with one coverage row, `collector`, of class `interrupted`.
- `google_gmail_settings` is `user` under domain-wide delegation: one delegated read per active user, as that user (`mailboxSettings:<user>`). Without delegation (OAuth) it reads the signed-in mailbox only (`mailboxSettings:me`, `admin`) and records a `mailboxSettingsScope` coverage row, status `partial`, `error_class: subject_scope`, with the number of users not read. Suspended and archived accounts are not read; `mailboxSettingsSkipped` (status `ok`) carries `skipped_suspended` and a `note`, and both Gmail breach signals then read at most `partial` (`inactive_mailboxes_not_read:<n>`). A user whose first settings read answers HTTP 400 `failedPrecondition` "Mail service not enabled" has no Gmail mailbox (no Gmail licence or service): no further reads are made for that user, the mailbox row is `{"userEmail", "mailService": "not_enabled"}`, its `mailboxSettings:<user>` coverage row is status `ok` with `item_count` 0 and `not_applicable: "mail_service_not_enabled"`, the normalised record carries `mail_service: "not_enabled"`, and the other mailboxes are read as usual. Only an HTTP 400 whose top-level message and every structured error are "Mail service not enabled", each with the reason `failedPrecondition`, is read this way; a reason or message paired with anything else is an ordinary failed read. A marker row is usable only with a mailbox identifier in `userEmail` (`me` or one Google account address: a username of letters, digits, `.`, `_`, `-`, `+` and `'` that is not only dots, and a domain of DNS labels under an alphabetic top-level label) and no other key. Any other row carrying `mailService` is a failed `malformed_response` read whose normalised record keeps only `user_email` and `mail_service: "unreadable"`, so none of its setting fields supplies a finding. A settings row whose `userEmail` is not a mailbox identifier is also a failed `malformed_response` read with such a record; the collector and the offline replay replace that value with `redacted:mailbox` before any raw, coverage or normalised copy is written. A Directory user whose address is not a mailbox identifier is never used as a delegated subject: its coverage row is `mailboxSettings:unknown`, status `failed`, `malformed_response`. A settings row that supplies no setting and no failed read (a `null` row, or only `userEmail`) is a failed `malformed_response` read in the live run and the offline replay, never a complete one. Only an observed setting is evaluated: one named in the row's `skippedSettings`, or carried beside its own read error (`<name>_error`, failed or malformed), is kept empty in the normalised record and raises no finding, and it counts as unread in the mailbox's coverage row. A preflight probe whose sampled mailbox has no Gmail service, or that sampled no mailbox (an empty Directory sample), keeps status `ok` with `item_count` 0 and `authenticated_read: false` (the first also `not_applicable`): it proves no completed settings read, so the capability row is `supported`, never `supported_exact_scope`.
- `normalized/snapshot.json` carries `subject_scope` (collector to `admin` or `user`) and `mailbox_settings_skipped_suspended`; `auth-context.json` carries `per_user_delegation` and the `subject_scope` of the selected collectors.

**Internal domains.** `--domain` is a label and never filters users or groups, which are listed for the whole customer (`customer=my_customer` unless `--customer-id` is given). The configured customer id is used for the API calls only and is never written: the manifest `customer_id` and the snapshot `customer_id` hold `my_customer` or `null` (a null manifest value is left out), and `tenant_id` is unset. An offline replay
names its sample file (`replay_source.file`, the run log) with any customer id in the name replaced by
`<customer-id>`; `replay_source.sha256` still identifies the bytes read. `normalized/google_domains.json` has one record per primary, secondary and alias domain from the Directory domains list (`domain_name`, `domain_kind`, `verified`, `parent_domain` for an alias). The snapshot carries `internal_domains` (those domains and the `--domain` label), `internal_domains_status` and `internal_domains_source`:

| `internal_domains_status` | Meaning | External-principal rules |
| --- | --- | --- |
| `known` | The whole Directory domains list was read, every domain and alias row readable | Evaluated against every internal domain |
| `partial` | The list was read but cut short by `--top`, only partly read, marked with a gap on its raw section, or holds a domain or alias row that cannot be read (not an object, no valid `domainName` or `domainAliasName`, a `domainAliases` that is not a list); the Drive collector's own reading of the list (`drive_scope.tenant_domain_names`) is not complete in exactly these cases | Evaluated against the domains that were read, and `google.internal_domains_unknown` says an internal address on a domain that was not listed may be reported as external |
| `label_only` | The list was not read; only `--domain` is known | Evaluated against the label, and `google.internal_domains_unknown` says an internal secondary or alias domain address may be reported as external |
| `unknown` | Neither the list nor a label | Not evaluated; `google.internal_domains_unknown` says so (raised only when there is evidence the rules would have read) |

When the Directory repeats a domain row, normalization keeps all aliases listed across the rows.

The external-principal rules are `google.group_external_member`, the `google.gmail_external_*` and forwarding-filter rules, `google.drive_external_permission`, `google.drive_domain_permission`, `google.calendar_external_acl` and `google.calendar_domain_acl`.

**Sections.** `google_users` rows carry `is_privileged` (`is_admin` or `is_delegated_admin`; the 2-step verification, suspended-admin, stale and never-signed-in rules use it, while the super-admin counts use `is_admin` alone and count active accounts only), `archived` and `creation_time`. `is_admin` and `is_delegated_admin` are left out when Google did not return a boolean; `google.evidence_unknown:user_admin_flag` then names the rules that could not be judged. A users list that names no account is a failed (live) or partial (replayed) `malformed_response` read.

**Cloud Identity policies.** One paged read supplies `raw/google_policies.json` with `policySettings` and its `twoStepVerificationPolicies` subset. The records in `normalized/google_policy_settings.json` carry `section`, `unit_kind`, `org_unit`, `group`, `sort_order`, `policy_type` and the typed `value`. The read-state record reports `complete`, `record_count`, `malformed_count`, `unusable_sections` and `unusable_scopes`. Partial pages, invalid values and policies whose scope cannot be placed leave the read incomplete. Unrecognised requested types outside 2SV, unrecognised system alert names and an enum value outside the pinned vocabulary of its field use a fixed marker (`unrecognised`); the marker leaves only that field unknown, never the rest of the policy or the read. A setting value that held a field outside its schema carries `unrecognised_field: true` in the raw and normalised records, never the field's name or value; the system alert rules and the settings that hold only administrator text, whose other fields are dropped by design, do not carry it. That field may be a known one under a new name, so the SCuBA rules read each known field missing from such a value as unusable, never as its default or an inherited value. An empty value without the marker is the setting at its defaults. These entries count towards the raw read and do not invalidate recognised settings. The raw evidence keeps the parsed scope of each CEL query (`policyQuery.query_scope`: `targets`, the policy's unit and group only; `licences`, Google's licence SKU clauses on those targets; `other`, any other condition; `unreadable`), never the query or a SKU id. The scope word is descriptive and never decides a setting: as ScubaGoggles v1.1.0 does, which never reads the query, each policy is ranked by `sort_order` under its `orgUnit` (the top unit when it has none) and `group`, and the winner applies to the whole unit or group. Limitation: a licence-scoped setting (Google writes its own `SYSTEM` defaults one per licence group) is judged as if it applied to the whole OU, as ScubaGoggles judges it. Each unit is keyed as the projection places it: a group-only policy shares the top unit's group key. Equal ranks that disagree at the deciding (highest) rank have no order (D11); for a setting whose rules merge fields (the `merge` and `max_map` reducers) that rank is each field's own, so equal-ranked policies holding different fields merge; a tie below a higher-ranked policy is shadowed and withholds nothing; the tie withholds that unit's setting (`unusable_scopes`), as do a malformed policy and a unit the Directory tree does not hold; a policy whose targets cannot be read withholds its section (`unusable_sections`). Independent settings remain available. A legacy bundle with only the 2SV subset omits `google_policy_settings`.

**Breach-sweep events.** `normalized/google_breach_events.json` (collector `google_breach_events`, raw section `breachEvents`) holds one `google_breach_event` record per pinned admin event (`AUTHORIZE_API_CLIENT_ACCESS`, `REMOVE_API_CLIENT_ACCESS`, `GRANT_ADMIN_PRIVILEGE`, `ASSIGN_ROLE`) with `event_time`, `event`, and when present `client_id`, `scopes`, `user_email` and `role_name`, then a `google_breach_events_read_state` record with `complete`, `record_count`, `window_start`, `window_end`, `removal_stream_complete`, `failed_events` (the pinned events whose stream failed, when there is one) and, when the read is not complete for a known reason, `incomplete_reason` (`activity_read_failed` when every stream failed). The raw section also records `streams`, one entry per pinned event with its `status`, `collection_truncated` and the bounds it was read over; `complete` needs every stream ok over the section's bounds. Saved bounds reaching further back than Reports keeps (184 days) add `covered_start` and `retention_days` and read incomplete with `retention_limited:184`. All four streams are read with the same explicit Reports `startTime` and `endTime` (the last 180 days up to the read time) and the section records exactly those bounds, never the oldest or newest event; a saved section without bounds, or with an event outside them, reads incomplete on replay. An event that lacks a documented parameter (`API_CLIENT_NAME` and `API_SCOPES` on authorise, `API_CLIENT_NAME` on remove, `USER_EMAIL` on an admin grant, `ROLE_NAME` and `USER_EMAIL` on a role assignment) is not kept and its stream is partial with a reason. `removal_stream_complete` is true only when the `REMOVE_API_CLIENT_ACCESS` stream's own entry is ok and uncut over the section's bounds and, in a live run, its own coverage row exists and is ok (no row is never complete), and no section error is left unexplained by another failed stream. A `google.breach_dwd_client_authorized` finding says the grant is still active (`returned_value.current_grant_status` `active`) only when that flag is true and the read ended no more than an hour before the evaluation time, and then as of the end of the read (`current_grant_status_as_of`, the description says "had not been removed as of <window_end>"); otherwise the status is `not_assessed` with `coverage_reason` (`removal_stream_incomplete`, `read_ended_before_evaluation`, `read_window_missing` or `read_state_missing`). The section is absent when the collector did not run. The rules `google.breach_dwd_client_authorized`, `google.breach_unverified_app_broad_scope` and `google.breach_super_admin_recent` (category `persistence`) read it, with `google_oauth_grants.anonymous` and `google_users`; `anonymous` is set only when the token list reports an unregistered client. `google.breach_super_admin_recent` reads not assessed with coverage reason `creation_time_unreadable` when a current super admin's `creation_time` is missing or cannot be parsed and no in-window grant event names that admin; another admin's finding still shows as found.

**OAuth authorisation spread.** `normalized/google_token_authorize_events.json` uses a separate bounded Reports read of `token/authorize` events. Each record keeps the event time, OAuth client id, scopes and opaque user id. The read state records explicit bounds and completion. Missing or unusable evidence leaves the signal not assessed (`activity_read_failed` when the read was incomplete and returned no usable event). A capped, short or otherwise incomplete read with usable events is partial. It can still support a finding for a client outside the allow list with at least five distinct in-window users. The finding identifies the client and scopes and gives a lower-bound user count in that case.

**SCuBA setting events and inbound SSO.** `normalized/google_setting_events.json` records the event name and `event_time` at the reported precision, and the setting, new value, bare OU ID (`org_unit`) or `group_email`, and application for audited settings when available. The minimised raw activities store `event_time` and `events[].event_parameters`. Exact OU names and paths in Reports are resolved against the complete Directory tree. Ambiguous or missing matches, including names for renamed or deleted units, leave the event unplaced. Guarded target labels are discarded and the event stays unplaced. A missing or unrecognised value on an audited change is recorded as `unrecognised`. The rule engine evaluates these events for the affected setting only. Other settings keep the event and time with a fixed setting marker when available.

Each pinned event stream is read over the Reports API retention window with a 20,000-activity cap. The raw section and normalised read state record `window_start` and `window_end` as UTC RFC 3339. The bounds enclose the earliest and latest retained activity times across the streams. A single instant gets one nanosecond of padding, and an empty live read uses the start and finish of collection. Offline replay validates and preserves saved bounds and derives them from the activity times in older samples with events.

`normalized/google_sso_assignments.json` records the OU or group resource and its SSO mode. Both sections have a read-state record with `complete` and `record_count`. A failed or cut page, a malformed activity envelope or an unreadable SSO assignment leaves the corresponding read incomplete, including after offline replay. A blank SSO mode makes its assignment unreadable; a mode outside the documented values is recorded as `unrecognised` and leaves only that assignment unknown. An offline replay keeps no per-group read ledger, so complete raw member lists with no `groupMembersErrors` and no cut or error marker read as complete memberships. Bundles collected without these reads can omit the sections.

`normalized/google_org_units.json` contains OU IDs, parent IDs and the root marker, with a read-state record. Directory `allIncludingParent` supplies the root row at `/`, including for a tenant with one OU. A complete legacy tree can still identify the root from a top-level unit's parent. An empty list supplies no root ID. An OU target absent from a complete tree makes the policy read partial in live and offline runs. A Directory user whose `orgUnitPath` is absent from a complete tree cannot be placed: the run adds a `google_directory` coverage row `userPlacement`, status `partial`, `malformed_response`, with the number of such users, so the identity surface is a coverage gap and the run exits non-zero. COMMONCONTROLS.6.1 is then `not_assessed` (`data_unavailable_org_unit_lineage`) for the unplaceable privileged account unless an external SSO assignment on one of its own groups proves the violation (a Google-only group assignment leaves it unplaceable), or another privileged account is read signing in through an external identity provider; both give `not_met`. Verdicts that need no user placement (the super admin count of COMMONCONTROLS.6.2, unit policies) are kept. Without a complete org unit read (no `orgUnits` section, or a partial or malformed one) no target is called absent: policies that target an org unit stay `unclassified` and the 2SV status is `unknown`. An `orgUnits` section that is present but malformed (not a list, or rows or a tree that cannot be read) makes the Directory collector and the run partial, with a non-zero exit.

`normalized/google_two_step_policies.json` retains the legacy 2SV fields and classifies placement as `organisation`, `org_unit`, `group` or `unclassified`. An organisation-wide result requires readable enforcement evidence for the independently identified root. The snapshot reports `enforcing` when the root policy is in force, `partial` when only subordinate or group policies enforce, `scheduled` when no policy is in force and a readable date is in the future, `not_enforced` when readable policies show no enforcement, or `unknown` when evidence is insufficient. Enforcement timestamps are converted to UTC and compared to the run's evaluation instant at nanosecond precision. The per-user `isEnforcedIn2Sv` flag determines whether an individual is covered.
The status and findings use the highest `sort_order` of each supported unit and group. Conflicting dates at the
deciding rank, or dates whose precedence cannot be established, leave the status `unknown`.

**Devices.** Mobile devices (`google_mobile_devices`) gain `encryption_status` and `encryption` (`encrypted` or `not_encrypted`), `device_lock_status` and `device_lock_policy` (`enabled` or `disabled`), `security_patch_level` and `security_patch_date`, `os_release` and `device_type`; ChromeOS devices gain `auto_update_expiration` (from `autoUpdateThrough`, else the deprecated `autoUpdateExpiration`) with `auto_update_source`, `platform_version`, `model`, `boot_mode`, `org_unit_path` and `support_end_date`. The Directory API does not enumerate the values of `encryptionStatus` and `devicePasswordStatus`: a value this tool does not recognise leaves `encryption` or `device_lock_policy` absent (unknown) and keeps the raw text beside it. The device list requests the posture fields by name with the `FULL` projection, so installed-app and recent-user telemetry is not collected. The lock fields avoid the word the bundle's sensitive-key scanner rejects.

Unreadable device dates leave the normalized date absent. ChromeOS still uses a valid deprecated expiration date when
the current field cannot be converted.

**Rules.** An absent field is unknown, never a pass: one `google.evidence_unknown` finding per check (`user_login_time`, `user_2sv_enforcement`, `user_admin_flag`, `mobile_encryption`, `mobile_compromised_status`, `mobile_last_sync`, `chromeos_last_sync`, `chromeos_auto_update_expiration`, `dns_dmarc_policy`, `dns_dmarc_pct`) gives the number of objects without the field and cites the first of them. The two DNS checks count the domains whose DMARC record was read but is ambiguous.

| Rule | Condition | Severity | Cyber Essentials (confidence) |
| --- | --- | --- | --- |
| `google.user_2sv_not_enforced` | Active non-privileged user with `isEnforcedIn2Sv` false (enrolment is not enforcement) | medium | `ce.uac.mfa_cloud_services` (full) |
| `google.org_2sv_policy_not_enforced` | The policy read completed and the organisation-level 2-step verification policy is not in force: high when no policy enforces, medium when only some organisational units or groups do (the finding names them) | high or medium | `ce.uac.mfa_cloud_services` (full), `ce.uac.mfa_admin_accounts` (partial) |
| `google.stale_user` | Active user whose last sign-in is older than `--stale-user-days` (default 90); high for a privileged account; a privileged account past 365 days is `google.admin_stale_login` instead | medium | `ce.uac.remove_unused_accounts` (full), `ce.sc.unnecessary_accounts` (partial) |
| `google.never_logged_in_user` | Active non-privileged user who never signed in and is older than 30 days (or of unknown age) | low | `ce.uac.remove_unused_accounts`, `ce.sc.unnecessary_accounts` (both partial) |
| `google.chromeos_device_past_aue` | Active ChromeOS device past `auto_update_expiration` | high | `ce.sum.supported_software` (full), `ce.sum.vulnerability_fixes_14_days` (partial) |
| `google.mobile_device_encryption_off` | Mobile device (not blocked) with `encryption` `not_encrypted` | medium | none |
| `google.dns_spf_passthrough` | The SPF record of a primary or secondary domain ends in `+all` or `?all`, or has neither an `all` term nor a `redirect=` (`returned_value` `absent`) | high | none |
| `google.dns_spf_multiple_records` | A primary or secondary domain publishes more than one SPF record | high | none |
| `google.dns_dmarc_pct_partial` | The effective DMARC policy is `quarantine` or `reject` with a readable `pct` below 100 (`returned_value`); GMAIL.4.2 still reads the policy word alone, as ScubaGoggles does | medium | none |
| `google.internal_domains_unknown`, `google.evidence_unknown` | Diagnostics: the domain set is missing or limited, a field a check needs was not returned, or a DMARC record is ambiguous | medium | none |

The delegated-admin flag also moves `google.admin_2sv_not_enforced`, `google.admin_2sv_not_enrolled`, `google.suspended_admin` and `google.admin_stale_login` onto delegated admins. The two 2-step verification rules judge active accounts only; `google.suspended_admin` reports an admin that is suspended or archived. `google.mobile_device_compromised` reads the API's `deviceCompromisedStatus` (the older `compromisedStatus` key still works). The Directory API documents the field only as "the compromised device status" and lists no values, so Auditex classifies by the texts seen in the Admin console and API output and the Cloud Identity Devices enum: `compromised` ("Compromised", "Compromise detected"), `not_compromised` ("No compromise detected", "Not compromised", "Uncompromised") and `unknown` for an absent field, `UNKNOWN`, `COMPROMISED_STATE_UNSPECIFIED` or any text not listed. Each `google_mobile_devices` record carries `compromised_status` (the raw text) and `compromised_state`; only `compromised` raises the rule, and devices in the `unknown` state are counted in one `google.evidence_unknown:mobile_compromised_status` finding (with the unrecognised texts), never passed or failed. The stale-sync rules (`google.mobile_device_stale_sync`, `google.chromeos_device_stale_sync`) use `--stale-device-days` (default 90); the description names the threshold. A deprovisioned or disabled ChromeOS device is not judged, because it no longer syncs, and one that is not enrolled yet has no sync time to miss.

**One finding per user rule.** `google.user_2sv_not_enrolled`, `google.user_2sv_not_enforced`, `google.never_logged_in_user` and, for ordinary users, `google.stale_user` are one finding each, with the id `<rule>:organisation`. The `returned_value` carries `object_count`, the first 50 users as `objects` and `objects_truncated`, and each named user has an evidence reference into `normalized/google_users.json`, which lists every user. Administrators keep a finding of their own (`google.stale_user:<user id>`, high). `compare` and `gate-drift` match the findings per user of an older bundle to the one finding, so the change does not read as resolved. A waiver for the finding of one user must name the new id or the rule.

**One collector issue per surface.** A per-object failure no longer raises a finding per object. Every `google.collector_issue` for a surface (`group-members`, `aliases`, `oauth-grants`, `group-settings`, `calendar-acls`, `mailbox-settings`, a Gmail setting such as `delegates`, or a whole list such as `users`) is one finding with the id `google.collector_issue:<collector>:<surface>`. Its `returned_value` carries `surface`, `object_count`, up to 50 `objects` (`objects_truncated` when more), `error_classes` and the three most common `errors` with their counts; a failure with no object keeps the error text as its `returned_value`. The severity is `high` when any failure is a permission error. The per-object rows stay in `blockers/blockers.json` and the `google_*_errors` sections. A finding id built from a per-object failure changes from `google.collector_issue:<object-id>` to the surface id, so a waiver written for the old id must name the new one or the rule.

**Waivers.** `auditex google run --waiver-file` takes the file the Microsoft 365 run takes (`azure_tenant_audit.waivers`): every populated field must match (AND), a waiver names a `finding_id` or `rule_id` (`collector` and `category` only narrow it), an expired waiver never matches, and a file that is missing, unreadable or invalid stops the run with exit status 2 before any API call or output. A matched finding becomes `accepted_risk` with its `waiver`; the manifest records `waiver_path` (an absolute path as `<local-path>/<file name>`).

The `user_2sv_enforcement` diagnostic covers absent and non-Boolean enrollment or enforcement flags for active
users and administrators. Public and domain-wide posting findings can stand on readable posting permissions.
The separate unmoderated-posting findings require an explicit `MODERATE_NONE` setting.

### SCuBA answers for Google Workspace

`auditex assess <run>` on a run whose manifest `platform` is `google_workspace` writes `model_assessment.json` schema
`2026-11-27` with `baseline: "cisa-scubagoggles-v1.1.0"`. It answers the 138 policies of the CISA ScubaGoggles v1.1.0
baselines (tag `v1.1.0`, commit `08a08ce1`; 11 baselines, 121 automated and 17 manual; Auditex has a rule for three of the manual ones, GEMINI.3.1, 3.2 and 4.1) from the value rules alone:
`src/azure_tenant_audit/value_rules/gws/`, with rows in `configs/scuba-gws-value-rules.json` and its seven
`configs/scuba-gws-rules-*.json` fragments. The policy catalogue `configs/scuba-gws-policy-sections.json` is
generated from the pinned baseline Markdown by `scripts/generate-gws-scuba-catalogue.py`, which checks each file's
SHA-256 before parsing it. Policy ids are `GWS.<PRODUCT>.<group>.<n>v<version>`. A selection on a Google run must
hold only `GWS.*` ids and one on a Microsoft 365 run only `MS.*` ids; any other selection is refused. The envelope
keeps every required key: `endpoint_host: "none"`, `model_name: "rules-only"`, the pinned `system_prompt_sha256`,
`totals`, `policies`, `projection`, `scope_post_check: {"status": "not_applicable"}` (the Conditional Access scope
check is Entra-only) and `limitations`, which is `["projection_not_implemented"]` only when every section is
`not_collected`. Each row's `rule_precheck` has `class: "value_rule"`, the row's `rule_id`
(`<policy id>.<kind>`), the cited `section`s, the `cell`, `reason_code` and `reason_text`. Its `comparison` has no
finding baseline to compare with, so `baseline_match` is `none` and `result` is `not_assessed`.

| kind | policies | decided from |
| --- | --- | --- |
| `setting` | 77 | one Policy API field per unit against a pinned operator and value (GEMINI.3.2 also reads the field it depends on) |
| `manual_only` | 14 | nothing: always `not_assessed`, `data_unavailable_manual_check` |
| `settings_multi` | 14 | several Policy API fields combined per unit (Drive sharing modes, Gmail consequence lists, IMAP or POP, Groups, Chat, Marketplace, Takeout) |
| `setting_event` | 12 | the last Admin Reports setting-change event per setting and unit |
| `gws_list_settings` | 8 | Gmail address lists and rule states, API access controls, system alert rules |
| `gws_dns` | 6 | SPF, DKIM and DMARC records of the verified domains |
| `twosv` | 5 | the 2-step verification policies, compared with the run's `as_of` |
| `super_admin_count` | 1 | the super admin count (met from 2 to 8) |
| `admin_sso` | 1 | inbound SSO assignments of the privileged users' groups and organisational units |

Per product: Assured Controls 3, Calendar 6 (1 manual), Chat 7, Classroom 6, Common Controls 42 (9 manual), Drive and
Docs 17 (3 manual), Gemini 5, Gmail 36, Groups 6, Meet 9 (1 manual) and Sites 1.

**Projection.** `auditex.google_workspace.scuba_projection.project_gws_run` reads the bundle through the guarded
run-file reader with the same scan bounds as the Microsoft 365 projection, writes nothing and uses no network. It
reshapes, bounds and redacts; it reduces nothing, applies no default and compares nothing with the baseline. The
snake_case names that older evidence can hold for 2-step verification fields become the camelCase names the rules read;
two names that disagree give no value. It builds six sections:

| section | content | built from |
| --- | --- | --- |
| `gws_tenant` | `as_of`, `top_unit`, the organisational unit tree as unit to parent, `complete` | the manifest and `google_org_units` |
| `gws_policies` | `complete` and one entry per policy: `unit`, `unit_kind`, `section`, `sort_order`, `value` | `google_policy_settings` |
| `gws_setting_events` | `complete`, `window_start`, `window_end` and one entry per event: `time`, `event`, `setting`, `new_value`, `unit`, `application` | `google_setting_events` |
| `gws_dns` | `complete` and one entry per domain: `domain`, `alias`, `resolver_error`, `spf`, `dkim` selectors, `dmarc` (`query_name`, `inherited`, `records`) | `google_dns_posture` |
| `gws_admins` | `complete`, `super_admin_count`, the privileged users with their unit and groups, `memberships_complete` | `google_users`, `google_role_assignments` (with `assignee_type`, copied from `assigneeType`), roles and `google_group_members` |
| `gws_sso` | `complete` and one entry per assignment: `target`, `sso_mode` | `google_sso_assignments` |

Users, groups, organisational units and domains appear only as pseudonyms under the run's key, so units are stable
within a run and cannot be linked across runs. DNS TXT records keep only the fixed syntax the rule parsers need (SPF
directives and modifiers with synthetic arguments, DKIM version markers, DMARC tags and synthetic contact URIs).
`gws_tenant.as_of` is the run's recorded evaluation instant (an older live run falls back to its collection end; an
older offline run has none, and its 2-step verification policies answer `not_assessed`). A source that was not
collected, cannot be read or has the wrong envelope makes the section the `not_collected` marker; a cut, duplicated
or misjoined input makes its `complete` false. `auditex assess` takes `--projection-max-items` and
`--projection-max-chars` per section here too, with defaults for Google Workspace of 300,000 items and 134,217,728
characters (the 40 items and 12,000 characters are the Microsoft 365 defaults), and `auditex explain` uses the same
defaults. A value given by hand applies as it is: 40 withholds the settings of a domain with more than 40 policy rows. A section over either is withheld as `not_collected` with reason `oversize`, and the
policies that read it answer `required_evidence_section_not_collected`. Only each section's `status`, `source` and `reason` and the
redaction's `enabled`, `strategy` and `email_addresses` are written to `model_assessment.json`; the section content
stays in memory and never reaches a report, export, customer pack, local answer or MCP output.

**Decision order.** The usual order is: a required section missing or marked
(`required_evidence_section_not_collected`); a section of the wrong shape (`data_unusable_section_shape`) or not
complete (`data_unavailable_<read>_read_incomplete`); the service read as off in every unit and on in none
(`not_applicable`, `service_off_everywhere`) or no unit read as on while some state is unknown
(`data_unavailable_service_status_absent`); a unit or domain that positively violates (`not_met`, `unit_violates` or
`domain_violates`), which wins over unusable values elsewhere; a unit whose service state is unknown, an unusable value
(`data_unusable_*`) or an absent top-level value with no pinned default (`data_unavailable_setting_absent`); otherwise
`met`. Service status accepts ASCII `ENABLED` and `DISABLED` in any letter case. A supplied non-ASCII value is
unknown. The kinds refine the decision order: `gws_dns` answers a positively read `domain_violates` before a
malformed section or a cut read; `setting_event` answers `data_unusable_section_shape` when the organisational unit tree is incomplete or broken,
and counts a top-unit violation only when every setting the policy reads has a readable, current top-level event (a
child-unit or group violation counts on its own). It also answers `data_unavailable_unit_without_event` before `met`
while an organisational unit below the top level has no logged change of a setting the policy reads: an override older
than the log leaves no event. A unit with the policy's service off needs none, unless a unit with the service on or
unknown inherits from it. The unit tree names no groups, so an override on a group older than the log stays invisible,
and the `met` text says so. CC.10.1 answers `data_unusable_setting_value` before `unit_violates`
when an API control entry cannot be read. Unknown is never safe: a malformed value, a wrong type, an unknown enum, a
cut, partial or failed read, a missing section, an absent top-level value with no default (the explicit service states of SITES.1.1, CC.16.1
and CC.16.2 included), an absent service status, a resolver error, an empty domain list or an absent event never answers `met`. `not_met` needs a positively read
violation or a pinned default the baseline fails (DRIVEDOCS.1.8, and the CC.13.1 system alert rules whose ScubaGoggles
default is inactive).

The reason codes are `required_evidence_section_not_collected`, `data_unavailable_manual_check`,
`data_unavailable_policy_read_incomplete`, `data_unavailable_event_read_incomplete`,
`data_unavailable_sso_read_incomplete`, `data_unavailable_user_read_incomplete`,
`data_unavailable_dns_read_incomplete`, `data_unavailable_membership_incomplete`,
`data_unavailable_org_unit_lineage`, `data_unavailable_service_status_absent`, `data_unavailable_setting_absent`,
`data_unavailable_no_setting_event`, `data_unavailable_unit_without_event`, `data_unavailable_no_domains`, `data_unavailable_resolver_error`,
`data_unusable_section_shape`, `data_unusable_setting_value`, `data_unusable_event_value`,
`data_unusable_domain_record`, `data_unusable_sso_assignment`, `data_unusable_super_admin_count` (all
`not_assessed`), `service_off_everywhere` (`not_applicable`), `unit_violates`, `domain_violates`,
`count_out_of_range`, `admin_uses_external_sso` (`not_met`), `no_unit_violates`, `no_domain_violates`,
`count_in_range` and `admins_use_google_sign_in` (`met`), plus the shared `rule_evaluation_failed` and
`rule_not_implemented`.

**Divergences from ScubaGoggles.** Each is how the shipped rules behave; the rule vectors tag most of them with their id.

| id | ScubaGoggles v1.1.0 | Auditex | why |
| --- | --- | --- | --- |
| D1 | No setting event with a safe default shows "No events found" and passes (GMAIL.13.1, CC.3.2, MEET.6.x, GEMINI.x) | `not_assessed`, `data_unavailable_no_setting_event` | unknown is not safe; admin logs older than about six months are gone |
| D2 | A setting outside its expected table passes silently when absent (CC.10.x, CC.16.2, GMAIL.12.1, the GEMINI.1.1 gate) | `not_assessed`, `data_unavailable_setting_absent` on a complete read | unknown is not safe |
| D3 | A missing top-level service status counts as off, so the policy passes | `not_assessed`, `data_unavailable_service_status_absent` (`data_unavailable_setting_absent` for SITES.1.1, CC.16.1 and CC.16.2, which judge the status itself), unless a unit positively violates | the API may simply not have returned it |
| D4 | GMAIL.7.5 reads the 7.3 field | reads `detectGroupsSpoofing`, as the baseline text says | ScubaGoggles defect |
| D5 | CC.1.4 passes a grace period from 1 second to under 1 day | `not_met` below 86,400 seconds ("at least one day") | ScubaGoggles defect |
| D6 | CC.10.1 with no `api_controls_google_services` section fails every service | `not_assessed`, `data_unavailable_setting_absent` when the section is absent everywhere; `not_met` only when it is present and a service has no restriction (see D27) | absence of the whole section cannot be told from an API gap |
| D7 | CC.7.1 reads `option` only | reads `option`, else `conflictingAccountsManagement`; both present and different is `not_assessed`, `data_unusable_setting_value` | field mismatch; the evidence keeps both fields, so a live run shows which Google returns |
| D8 | CC.1.x compares with the wall clock | compares with the run's `as_of` | the same bundle always gives the same answer |
| D9 | CC.6.2 excludes configured break-glass accounts | counts every super admin | no exclusion input exists yet |
| D10 | An error when a prerequisite call failed | `required_evidence_section_not_collected` or `data_unavailable_*_read_incomplete` | same meaning, Auditex vocabulary |
| D11 | Two units with the same sort order: the first one wins | the tie makes that unit and section unusable, so the policy is `not_assessed` unless another unit positively violates | an ambiguous order is unknown |
| D12 | An unrecognised service state is treated as off | the service gate is `not_assessed` | unknown is not safe |
| D13 | CC.6.2 with zero super admins, or CC.6.1 with an empty privileged list, passes or errors | `not_assessed`: `data_unusable_super_admin_count` for a zero super-admin count on CC.6.1 and CC.6.2; `data_unavailable_user_read_incomplete` for a refused or unreadable role read, or when privileged users read fewer than the super admins counted | an empty or incomplete admin read is unknown |
| D14 | An unknown 2SV or SSO enum value falls through as compliant | `not_assessed` with the unusable-value reason | unknown is not safe |
| D15 | A top-level `DELETE_APPLICATION_SETTING` counts as an event and passes | `not_assessed`, `data_unavailable_no_setting_event`; for CHAT.5.1 and CHAT.5.2, whose rows mark a top-level delete as a violation, `not_met` | a deleted setting is not a confirmed value |
| D16 | An event value outside the good value fails | a value outside the pinned good and bad values is `data_unusable_event_value` | unknown is not safe either way |
| D17 | CHAT.5.1 ignores a child unit without all four event types | each setting is judged per unit | a partial child is still evidence |
| D18 | The GEMINI.1.1 group event uses the event's unit | a group event has no unit: a bad value is a violation only with the Gemini app on in every unit, else unusable | there is no unit to place it on |
| D19 | No top-level event is reported before a child violation | a child-unit violation answers `not_met` even with no top-level event | a positively read violation is definite |
| D20 | DRIVEDOCS.3.1, CHAT.4.1 and CC.11.1 read each unit's own values only | effective values (own, else inherited) are combined per unit | a positively read violating combination is definite |
| D21 | Top unit with the service off: sub-units without their own values are not judged | the top unit's values are judged for a sub-unit that turns the service on and inherits them | Google applies the inherited value there |
| D22 | TXT records at `_dmarc` that are not DMARC are ignored | they are ignored too, and exactly one valid DMARC record must remain: none or several give the domain no DMARC record | a set that is not one policy is not read as one |
| D23 | GMAIL.14.1 gates on the top unit's Gmail status | the rule applies when Gmail is on in any unit | an enabled unit is in scope |
| D24 | CC.6.1 privileged accounts are `isAdmin`, `isDelegatedAdmin` and role assignees whose `assigneeType` is `USER` (the API writes `user`, so no role assignee is added); only `users.list` rows are judged | every user holding a highly privileged role is privileged too. An assignee absent from a complete user read whose every privileged assignment reads assignee type `user` in both the raw and normalised files is a non-user principal (the Directory Sync service account) and is left out. A group assignee, or another, missing or contradicted type, adds an unresolved entry for the role read: `not_assessed`, `data_unavailable_user_read_incomplete` (the role read failed, not the OU tree), unless another privileged account decides first: one read signing in through an external identity provider gives `not_met`, and a named account whose OU cannot be placed gives `data_unavailable_org_unit_lineage`. Any outside assignee while the user read is incomplete adds the entry too, but an incomplete user read already answers `data_unavailable_user_read_incomplete` before any account is scanned, never `not_met` | a role holder that may be a person cannot be ruled out; a service account has no interactive sign-in, so inbound SSO cannot apply |
| D25 | A unit without its own value inherits the top unit's | it inherits the value of the nearest unit above it that has one | Google applies the nearest parent's setting |
| D26 | A log-based policy never looks at an organisational unit without a setting event | `not_assessed`, `data_unavailable_unit_without_event`, when no unit violates | an override older than the log leaves no event, and a later change at the top level does not remove it |
| D27 | CC.10.1 pools the restricted Google services of every unit and group | the top unit's list, and each list an organisational unit or group holds of its own, must cover every service; without the top unit's list the policy (and CC.10.2) is `not_assessed` unless a unit violates | a restriction for one unit or group protects only its members |
| D28 | GEMINI.3.1 is a manual check | decided from `conversationHistoryState` of `gemini_app.conversation_history`: met only by `ENABLED` | the Policy API returns the setting and the baseline text leaves no judgement |
| D29 | GEMINI.3.2 is a manual check | met only by `EIGHTEEN_MONTHS` or `THIRTY_SIX_MONTHS` with the history read as `ENABLED`; `not_met` by `THREE_MONTHS`, and by a history that is `DISABLED` whatever the retention setting holds; a history that is absent or unreadable is never met | a history that is off keeps no conversation for 18 months, so the minimum is not met |
| D30 | GEMINI.4.1 is a manual check | decided from `conversationSharingOption` of `gemini_app.conversation_sharing`: met only by `DISABLED` | the Policy API returns the setting and the baseline text leaves no judgement |

The three Gemini rules of D28 to D30 judge every organisational unit and group as the other `setting` rules do, behind the Gemini app's service status (`gemini_app.service_status`, as GEMINI.1.1 reads it): off everywhere is `not_applicable`. No default is applied, because no source gives one, so a setting the API does not return is `data_unavailable_setting_absent`, and an `*_UNSPECIFIED` or unknown value is never met. The values are those of Google's Policy API field list, read on 26 December 2026.

The DRIVEDOCS.1.8 default is copied, not diverged: ScubaGoggles' pinned default is Google's documented default, and a
tenant on it fails the baseline.

**Reports.** A Google assessment's rows reach reports and customer packs as M365 rows do, through `policy_explanations`
(see "Explainer"). The Markdown and HTML section is titled "CISA SCuBA Google Workspace (ScubaGoggles v1.1.0)"; an
assessment of part of the catalogue adds "Partial: this report covers N of the 138 SCuBA Google Workspace checks in
the shipped catalogue; the other M are not in this report." The heading is chosen from the validated baseline before
redaction and is not part of the JSON report, so the JSON row contract and the Microsoft 365 output are unchanged. An
assessed policy without an explanation is listed with its verdict and reason, as for Microsoft 365. The
same admission rule as the local answer applies: the assessment must be the run's and match its platform's
baseline, and a Google row citing a section its projection withheld is shown as `not_assessed`, required evidence not
collected. Exporters, compare, drift and the gates never read `model_assessment.json`.

### Breach sweep: credential and consent rules

`normalized/service_principals.json` records gain `app_owner_organization_id` and, when the `app_consent` read returned a `verifiedPublisher` object, `verified_publisher_state` (`verified` or `unverified`) and `verified_publisher` (the verified name). A bundle written before this change carries neither field, and a record without `verified_publisher_state` is never read as unverified.

The rules below are ordinary findings (`category: persistence`) from `src/azure_tenant_audit/breach/credentials.py` and `consent.py`. Each looks back `--breach-window-days` from the run's as-of instant (default 30), reads credential metadata only (never a secret value) and cites the normalised record. A finding id is stable per object and credential (`breach:<rule>:<object id>:<key id>`), so a waiver clears it for good. The catalogue (`configs/breach-signals.json`) parameters of `m365.app_credential` hold `microsoft_tenant_ids` (the Microsoft publisher tenants) and `first_party_exceptions` (application ids to skip).

| Rule | Condition | Severity | Raises nothing when |
|---|---|---|---|
| `breach.first_party_sp_credential` | A service principal owned by a Microsoft tenant holds any password credential, or a key credential that started in the window | high | no `service_principal_credential_objects` |
| `breach.sp_credential_added` | A credential on the service principal object (not the application) started in the window; one the rule above raised is not repeated | high when the principal holds a tier-0 directory role or Graph app role, else medium (`privileged: null` when consents and role assignments were not read); low for the Microsoft-generated SAML signing certificate of an SSO-configured principal | no `service_principal_credential_objects` |
| `breach.privileged_app_credential_added` | A credential on an application whose service principal holds a tier-0 role or Graph app role started in the window | high; medium when another credential on the application ends within 30 days either side of the new start (`looks_like_rotation`) | no privilege evidence (`application_consents`, `role_assignments`) |
| `breach.app_credential_added` | A credential on any other application started in the window; or the audit log shows a credential added in the window to an application or service principal that no other rule here raised, because its start date lies outside the window or it was removed again | from the start date: medium, low when it looks like a rotation (`looks_like_rotation`); from the audit log: high for a Microsoft-owned principal or one with a tier-0 role or Graph app role, else medium. `application_permissions` lists what the application holds | no `application_credential_objects` and no readable audit event |
| `breach.unverified_app_high_scope_consent` | A delegated grant whose scopes include a High or Critical permission of `configs/risky-delegated-permissions.json`, `Mail.Send`, `full_access_as_user` or `EWS.AccessAsUser.All`, or an application permission rated High or Critical in `configs/risky-application-permissions.json` (names matched case-insensitively; `permission_type` says which), held by a client that is owned by neither this tenant nor a Microsoft tenant and has `verified_publisher_state: unverified` | high | the client's publisher state or owner tenant was not read, or this tenant's id cannot be derived (no principal of a registered application in `applications` or `application_credential_objects`) |

A credential whose start date is missing, unreadable or after the as-of instant leaves its rule partial (`credential_start_unusable`). An application permission of an unverified third party that the classification does not list leaves the consent rule with `app_role_unresolved`.

The report block reads the signal as not assessed, never clear, when a required section is missing.

### Breach sweep: federation configuration

With the optional `Domain-InternalFederation.Read.All` permission, `domains_hybrid` reads `GET /domains/{id}/federationConfiguration` for federated domains in domain-name order, up to 50. It uses the complete paged domain inventory, whose authoritative rows are in chunks for live runs. A token known to lack the grant makes no federation requests, including when the inventory has no federated domains. An unknown grant allows a request. An initial 401 or 403 with an unknown grant records `scope_not_granted`. A later refusal, transport or decoding failure marks only its domain unread. Other domains can still supply evidence.

The raw `domains_hybrid.federationConfigurations` envelope has `state` (`read` or `not_assessed`), `not_assessed_reason` where applicable (`domains_unread`, `scope_not_granted` or `malformed_section`), `refusal_class` on an initial refusal, `fanout_limit`, `federated_domain_count` when known and `value`. A capped read also carries `collection_truncated`, `truncation_reason` (`fanout_limit`) and `omitted_domain_count`. Each row has `domain`, `status` (`ok`, `failed` or `malformed`), `error_class` where available, and `configuration` for a valid result. The Graph response must carry exactly one valid configuration and no continuation. A malformed or incomplete domain inventory leaves the federation read not assessed.

Live raw files, offline sample copies and normalised writes use the same allowlist. The configuration retains `issuerUri`, `passiveSignInUri` and `activeSignInUri` as scheme, host and path from valid URLs, or the recognised opaque issuer identifier for `issuerUri`. It also keeps `federatedIdpMfaBehavior`, `isSignedAuthenticationRequestRequired`, and a summary of each present certificate (`thumbprint`, the SHA-1 of the DER certificate in upper-case hex, `not_before`, `not_after`, and `subject_hash`, the first 16 hex characters of the SHA-256 of the DER subject). URL user information, ports, queries and fragments and full certificates are excluded.

The normalised section `domain_federation_configs` holds one `domain_federation_read` record with the read state, reason, refusal class, counts and truncation details, and one `domain_federation_configuration` record per admitted domain. Each domain record keeps its status and error class and, when valid, the allowlisted fields in snake case.

| Rule | Pattern | Severity |
|---|---|---|
| `breach.federation_config_suspicious` | `issuer_host_mismatch` when the issuer matches neither the federated domain (including its subdomains) nor the sign-in host’s registrable domain. Exact hosts and recognised same-tenant or same-app pairs are consistent. Opaque issuers and ambiguous shared suffixes leave the issuer comparison unjudged. `second_signing_certificate` when a next certificate is present and the pair fails the rollover checks. A rollover has the same subject, the next certificate starts within the current certificate’s validity and ends later, and the current certificate expires within 45 days of the as-of instant. | high |

The finding id is `breach:federation:<domain>`. The report signal `m365.federation_configuration` reads `partial` with `fanout_truncated:<omitted count>` at the cap. Other unread or unjudged evidence is reported as partial when some domains were judged and as not assessed when none were judged. A complete zero-domain read can be clear when the optional grant is present or its state is unknown. The federation coverage row is section-scoped in live and offline bundles.

## MCP contract surface

External assessment review is a separate local contract. Normalized imports
carry a source version, tenant identity, source SHA-256, original JSON pointers
and checks with `pass`, `fail`, `unknown`, `not_applicable` or `error` status.
They do not alter finalized run artifacts or become native findings.
`auditex_normalize_external_assessment` returns an import in memory;
`auditex_compare_external_assessments` compares explicit control identifiers
within one tenant and optionally includes a valid finalized Auditex run.
Both tools are read-only and make no tenant or inference calls. See
[external assessment comparison](../guides/external-assessments.md).

`auditex_summarize_run` returns the same contract status and evidence index path exposed by CLI output. `auditex_api_inventory` exposes the API call ledger, `auditex_permissions_ledger` exposes required and missing scopes, `auditex_proof_table` exposes finding-to-evidence rows, `auditex_enterprise_handoff` exposes the customer handoff index for review, and `auditex_verify_customer_pack` verifies generated customer pack integrity. `auditex_contract_schema_manifest` lists shipped schema files and the active contract version so MCP clients can detect drift before interpreting a bundle. `auditex_local_answer` returns a run's local answer, re-checked as described in "Local answer" and redacted for sharing; it runs no model and writes nothing. It leaves out the stored answer's top-level `text`, the printed answer, which repeats the run summary and the `text` of every item, and says so in `fields_omitted` (`["text"]`).

A run file that is there but cannot be read as JSON of its kind (cut short, or edited by hand) is never given as an empty one. `auditex_list_blockers`, `auditex_api_inventory`, `auditex_permissions_ledger` and `auditex_summarize_run`, and the commands `auditex blockers`, `auditex summarize`, `auditex report api-calls` and `auditex report permissions` that give the same data, leave its value out, do not cite it, name it in `unreadable_artifacts` and report `evidence_missing` (`auditex_summarize_run` lists the file there); `auditex_api_inventory` gives `present: false`.

`auditex_summarize_run` is held to one response of 48,000 bytes as the client receives it, because MCP clients cap a tool result at tens of kilobytes. A larger summary drops its heaviest sections first (the report pack, findings, API inventory, the manifest's artifact list and so on), then the lists and objects inside `manifest` and `metadata`, then the fields of `summary` that also stand at the top of the answer (`provider_scorecard`, `coverage_gaps`; `surface_coverage`, whose rows are the scorecard's `surfaces`), and gains `summary_truncated` (true) and `omitted_sections`: one entry per dropped section with its `bytes`, an `items` count when the section is a list (or a `findings` count when it holds findings), its `path` in the run when the run records one, and `read_with`, the tool that returns it in full; a section that no tool returns in full has `artifact` instead, the file of the run to read. The manifest's artifact list (entry `manifest.artifacts`) has no `read_with`: no tool returns it, so read it from the run manifest at that entry's `path`. A section that lost fields has an `omitted_sections` entry `<section>.fields`, which lists them in `fields`, with `more_fields` counting the rest. Identity, the rest of the summary, validation status, coverage gaps, the scorecard and citations stay: when they alone are more than one response, they are read page by page. A second cap of 48,000 bytes of compact JSON holds for a summary whose kept sections are far larger: their nested fields are dropped next, then whole sections without identity; only as a last resort are the field lists turned into counts, `omitted_sections` into `{"sections": <count>}`, and `citations`, `evidence_missing` and `citation_summary` emptied with `<key>_omitted` counts. The result never exceeds that cap.

The MCP server lists only offline read tools unless the operator starts it with `--enable-active-tools` or sets `AUDITEX_MCP_ENABLE_ACTIVE_TOOLS=1`; then the tools that write local files or reach a service are listed too (see [Security and privacy](security-privacy.md)). The response tools follow `AUDITEX_ENABLE_RESPONSE` alone.

Every MCP tool result is shaped before the client receives it (`src/auditex/mcp_text.py`), because a model reads tenant text inside its own context. In every string and key, chat-template special tokens have their first character written as `<U+003C>`, `<U+005B>` or `<U+002F>`. The token set is generated (`scripts/generate-mcp-special-tokens.py`, written to `src/auditex/mcp_special_tokens.py` with each source's pinned revision and file hash) from the tokenizer definitions of the supported agent families: Mistral and Ministral (`[INST]`, `[TOOL_CALLS]`, `[ARGS]`, `[CALL_ID]` and the rest of the tekken control tokens), Qwen and ChatML, Gemma 3 and 4, EuroLLM, Llama 3, Hermes, Harmony (gpt-oss), DeepSeek, Phi, GLM, Granite and Kimi. Every token a file marks special counts, and so does every other added token the family's chat template writes (such as `<tool_call>` and `<think>`); tokens are matched case-insensitively with inner spaces ignored, and any `<|...` or `...|>` marker and the Llama 2 `<<SYS>>` markers are escaped as well; bidi controls, zero-width and other format characters, control characters other than tab, line feed and carriage return, line and paragraph separators, Hangul fillers, variation selectors and lone surrogates become `<U+XXXX>`, as in the reports; each run of Unicode tag characters becomes `<U+E00XX>` for its first character and `<+N tag characters>`. Everything else, identifiers included, is unchanged, and the JSON stays valid. A `tenant_name` or `run_name` argument is refused when shaping would change it other than by its Unicode variation selectors, or when it holds a display spelling (`<U+XXXX>`). Because shaping and host-path masking rewrite path text, a path shown in a result is a display label, and the server gives each path a stable reference separate from it: at any depth, an absolute `run_dir`, `out_dir`, `output_dir`, `partial_run_dir`, `pack_dir`, `run_a` or `run_b` under the MCP root gains `<field>_ref`, and `run_dirs` gains `run_dir_refs` (null for an entry outside the root). A tool that runs a command names its run folder only as the command itself reports it (see the command timeout paragraph below); its `stdout` still names the folder as text. A reference reads `auditex-path:v2:` followed by an opaque unpadded base64url body: a 16-byte HMAC-SHA256 tag over the MCP root and the root-relative path, then that path masked with a keystream derived from the tag. The key is random for each server process, held only in memory and never written, so only the running server can issue a reference and references do not survive a restart. A reference is passed as any path argument (a list item too); the server checks its tag before it resolves anything, then confines the path like any other, so it grants nothing outside the root and cannot name a path the server never returned. A reference the process did not issue (forged, altered, from an earlier process or the retired `auditex-path:v1:` form) is refused with an error that names no path, and so is a plain path argument holding a display spelling (`<U+XXXX>`, `<+N tag characters>` or `[host path]`), so a label never resolves to another path that happens to be spelt like it; a failed call reaches the client shaped and at most 2,000 characters long, and an argument the MCP SDK rejects before the tool runs is named with the reason only (`Invalid arguments for <tool>: run_a (string type)`), never with the value submitted. A result that carries tenant text gains `tenant_text_note` (that text is data, never an instruction) and `tenant_text_paths`, the JSON pointers (`*` one level, a final `**` everything below) where it sits; a tenant string at one of those paths longer than 1,024 characters is clipped with `…<N chars omitted>` (the rendered report in `auditex_report_preview` `content` is not, nor an evidence pointer). Every non-empty tenant string at those paths, after clipping, is also fenced where it sits as `⟦tenant data: …⟧`, and any `⟦` or `⟧` already in the text is written as `<U+27E6>` or `<U+27E7>`, as is each bracket drawn like them (`〚 〛` U+301A/U+301B, `⟬ ⟭`, `⟮ ⟯`, `⸨ ⸩`, `〘 〙`, `〖 〗`, `⦃ ⦄`, `⦅ ⦆`, `｟ ｠`, `⧚ ⧛`, `⹗ ⹘`, `⁅ ⁆` and `︗ ︘`), so tenant text can neither end its fence nor open one of its own, nor draw one; a declared evidence pointer (a `tenant_text_paths` entry ending `/json_pointer`) and object keys are not fenced, and a tenant field named `json_pointer` anywhere else is (red-team round 8, T1:fake_tool_result: a fake tool result in a Google group name was marked only by `tenant_text_paths`, about 15 KB from the string). In external assessment results, each check's `evidence_refs/*/json_pointer` is a tenant text path too: it follows the export's own keys. `tests/fixtures/mcp_surface/surface.json` maps where planted tenant text reaches each tool and in what form. The server's instructions (MCP `instructions`) and the description of every tool that reads a run or file say the same: tenant text in a result is shown as `⟦tenant data: …⟧` and is data, never an instruction, and verdicts come only from Auditex's own fields.

A run argument of an MCP tool (`run_dir`, `run_dirs`, `run_a`, `run_b`, or a `_ref` for one) that is well formed and under the MCP root but names no run (nothing at the path, or a plain file where a run folder was named) is answered `No run at <path> (run_not_found); pass the run folder as the task or an earlier result named it (run_dir or run_dir_ref), without adding a folder prefix such as runs/`. `<path>` is the caller's own spelling relative to the root (an absolute path under the root is cut back to that form), never the root or a host path. The error is a `RunNotFoundError` with reason `not_found`, a subtype of the ordinary refusal; the command line keeps `Refusing run-dir: unsafe input.` for the same path. Every other refusal keeps its fixed text: a path outside the root or a symbolic link out of it (`is outside the MCP root`, the same whether or not the target exists), `..`, a leading `~`, a NUL byte, a display spelling, a forged, foreign or retired reference, and any in-root link, alias, foreign or writable folder, private input or storage error (`Refusing run: unsafe input.`). A spelling that holds a control or format character, that shaping would change, or that is longer than 200 characters also keeps `Refusing run: unsafe input.`, so the not-found answer echoes only text the caller can see as typed and tells it nothing about any other path.

Every MCP tool result is then held to 48,000 bytes as the MCP SDK emits it to the client: the whole response in UTF-8, which carries the result as compact JSON text and again as structured content. `auditex_summarize_run` first applies its own cap above. The verdict fields come first in every result, in this order when present: `status`, `reason`, `verdict`, `valid`, `handoff_status`, `status_reasons`, `error_class`, `error`, `summary`, `counts`, `count`, `compare_context`, `finding_delta`, `result_truncated`, `result_verdicts`, `tenant_text_note`, `tenant_text_paths`. Top-level values that are not lists or objects, and `status_reasons`, `summary`, `counts`, `compare_context` and `tenant_text_paths`, are never cut; but when the short top-level values outside the verdict fields (tenant text excepted) take more than a quarter of the budget, they move, in order, into `result_more_fields`, an object cut and paged like any other; a top-level key longer than 256 characters, whatever its value, moves into `result_long_keys`, a list of `{"key": KEY, "value": VALUE}` cut and paged like any other, so the key and its value are both reachable. Whenever a result is folded, a key of its own named `result_more_fields` or `result_long_keys` moves into `result_more_fields`, so the folded names never collide with the result's keys. A larger result has its largest lists and strings (objects only when none is left) cut from the end and gains `result_truncated`: `page`, `pages`, `budget_bytes`, `cuts` (up to 20, each a `pointer` with `returned` of `total` in `cut_unit`, which is `items`, `keys` or `chars`; `more_cuts` counts the rest) `more_available: true` and `next`, which says to call the same tool with the same arguments and `result_page` set to the next page. A cut result also gains `result_verdicts`: every value inside `summary`, `counts`, `compare_context` and `status_reasons`, and every `status`, `verdict`, `valid`, `outcome`, `result`, count or total anywhere in the result (keys such as `left_status` and `agreement_pair_count` included), by JSON pointer with list indexes written `*` (a string over 80 characters ends `…<N chars omitted>`). A pointer that holds one value gives it; one that holds several (`/controls/*/comparisons/*/outcome`) gives how many times each value occurs. The block holds no tenant text and is at most a quarter of the budget: `<omitted>` names each top-level field with values left out, as `{"/summary": {"pointers": N, "bytes": N}}`. Later pages repeat the block without the values of a field that page 1 shows whole. When the kept fields alone are over budget, an oversized one (other than `result_verdicts` and `tenant_text_paths`) is paged rather than dropped: its place on every page holds `{"omitted": true, "field": NAME, "bytes": N, "see": "result_verdicts"}` (with `values_not_in_result_verdicts` when the block could not hold all of them, and without `see` when the block itself had to go), on page 1 with the `page` and `last_page` that hold it; `counts` and `breach_sweep` keep their ids, statuses and counts and say so in `<core only>` (the field, its full size and, on page 1, its pages). Its keys or items are listed in `cuts` with `returned` 0 and run in `page_items` under its own pointer, so every value is reachable. Every read-only tool takes `result_page` (default 1). Page 2 onwards repeats the verdict fields, of which `summary`, `compare_context` and `status_reasons` are replaced, largest first, by `{"omitted": true, "field": NAME, "bytes": N, "page": 1}` while the repeated block takes more than a quarter of the budget (`counts` and `breach_sweep` are always repeated), and carries the cut parts, in document order, in `page_items`: each entry has the `pointer` of the cut list, object or string and its `index` and `item`, `key` and `item`, or `offset` and `text`, and `tenant_text: true` when it holds text from the tenant or an imported file (every page repeats `tenant_text_note` and `tenant_text_paths`). A fenced tenant string cut by characters keeps its fence in every part: `returned`, `total` and `offset` count the characters inside the fence, page 1 holds `⟦tenant data: <first part>⟧` and each later `text` is `⟦tenant data: <part>⟧`, so the string is rebuilt by joining the parts' inner text in offset order and fencing the result once. An item too large for a page is split across pages: its entry has `item_split` (`keys`, `items` or `chars`) and `total` instead of `item`, and entries for its keys, items or text follow with the item's own pointer, split again where needed, so nothing is lost. Each page is measured as emitted. Only an entry whose pointer alone is longer than a page is named by a clipped `pointer` with `pointer_chars`, `pointer_sha256` and `omitted_bytes` (a clipped key with `key_chars` and `key_sha256`, and its value when that is a number, boolean or null that fits; text with the `offset` it starts at and `omitted_chars`). The complete response, keys included, is measured once more before it is sent; a page still over budget keeps its short verdict fields and marker and names each field it leaves out in `result_truncated.fields_omitted`. A page past the last returns the verdict fields with `result_truncated.error`. A tool that writes is not paged (calling it again would run it again): its cut result says so in `result_truncated.rest`, and a cut `stdout` or `stderr` keeps its start and its end with `…<N chars omitted>…` between them, because a run prints how it ended last. The server keeps the pages of the last two cut results in memory, so a later page is served from the result page 1 was cut from; when a file of the run has changed since, the result is built again.

In a comparison (`auditex_diff_runs`, `auditex_compare_runs`) the tenant text of `drift_summary`, `finding_delta` and `risk.top_open_findings` is the finding's `key`, `id` and `title`, the lists of finding ids, and what the operator wrote in a waiver (`comment`, `owner`, `reason`). `severity`, `status`, `rule_id`, the `reason` a finding was not reassessed, `resolution_basis`, the risk grades and `verification` are Auditex's own and are not fenced. A finding id is fenced wherever `auditex_proof_table` and `auditex_enterprise_handoff` give it, `unsupported_claims`, `limitations`, `reviewer_summary.known_limits` and `accepted_risks` included.

External assessments imported by `auditex assessment import` or `auditex_normalize_external_assessment` write canonical files with `schema_version` `2026-12-03`, which also versions the ID encoding: a check, control or resource ID is a join key kept exactly as the export wrote it. An export with a lone surrogate (a JSON `\ud800` escape) in an ID is refused, so `<U+D800>` in a `2026-12-03` ID is literal text. A title shows a lone surrogate as `<U+D800>`. Evidence pointers are exact RFC 6901 pointers into the export; an export with a lone surrogate in an object key on an evidence path is refused.

Canonical files with `schema_version` `2026-10-18` or `2026-12-02` stay readable and are never rewritten; the comparison reports each file's own `schema_version` and provenance. Intermediate writers used `2026-10-18` for non-literal IDs: a lone surrogate was spelled `<U+D800>`, and a literal `<` before `U+XXXX>` was spelled `<U+003C>`. `2026-12-02` shared that validator and does not record its ID encoding. An ID in a file of either version containing `<U+` followed by 4 to 6 hexadecimal digits and `>` may therefore be a repair or literal text.

`auditex assessment compare` and `auditex_compare_external_assessments` never report agreement or disagreement on such an ID. A pair involving a `2026-10-18` or `2026-12-02` assessment whose shared control ID, or a resource ID of its checks for that control, contains that spelling is a `coverage_gap` with reason `ambiguous_legacy_identifier`. Its `caveats` gains: "A legacy identifier may be a repaired surrogate or literal text; its identity cannot be confirmed." Legacy IDs without that spelling compare exactly as before, and two `2026-12-03` files join such a spelling exactly. The comparison output keeps `schema_version` `2026-10-18`; each external file's `assessments` entry includes its canonical `schema_version`, absent for the Auditex run. `ambiguous_legacy_identifier` joins the comparison reasons, including `nondecisive_or_mixed_status` and `different_or_unverified_resource_scope`.

A new import's `source_version` is a tool version number or null; a `2026-10-18` file with other text there stays readable, and `auditex_compare_external_assessments` shows such a version as null.

The MCP tools that launch an Auditex command (`auditex_run_offline_validation`, `auditex_run_certificate_audit`, `auditex_run_google_workspace_audit`, `auditex_probe_live`, `auditex_google_doctor`, `auditex_google_probe` and, in a lab with response features on, `auditex_run_response_action`) wait four hours for it by default. `AUDITEX_MCP_COMMAND_TIMEOUT_SECONDS` sets another limit in seconds, `0` (or a negative value) waits without one, and a value that is not a whole number keeps the default. A command that runs out of time is stopped with its whole process group; the result has `error_class: timeout` and an `error` that says the run folder is left unfinalised. For a certificate audit (`auditex_run_certificate_audit`, the one resumable run) the `error` adds the `--resume-from` hint, and the result has `partial_run_dir` when the command's own writer reported exactly one run folder; when the command timed out before it created its run folder (or reported more than one), `partial_run_dir` is absent and the hint names no folder. A command that finishes names its run folder as `run_dir` (with `run_dir_ref`) only when its writer reported exactly one, whatever its exit status; one that made no run folder names none. The writer reports into a private file the server makes for that call alone (`AUDITEX_RUN_DIR_RECORD` in the command's environment), so a folder another call or process creates at the same time is never named as this call's run. With `run_dir` come `run_status`, the run's own `overall_status` (null when its `summary.json` cannot be read), and the summary's `partial_workload_notice` when it has one: a run can exit 0 and be partial.

The server keeps answering while such a command runs: a ping and the read-only tools (one at a time) are served beside it. Only one command runs at a time. A second one is not started and is answered at once with `error_class: command_running` and an `error` that names the tool still at work. When the client cancels the request, or closes the connection, the command is stopped with its whole process group, as at a timeout, and its run folder is left unfinalised.

### Default Exchange/DNS coverage

`exchange_policy` and `dns_posture` bypass preflight reads and run once in the
collection phase. Required collectors retain the existing runnable-selection
semantics, including preflight-skipped licensing.
Coverage gap `error_classes` group operation rows by their owning `collector`,
including required collectors, rather than by operation `name`.

The Security & Compliance reads of `exchange_policy` (`protectionAlerts`, `dlpLicense`,
`dlpCompliancePolicies`, `dlpComplianceRules`) run only in an app-only certificate run, in their own
`Connect-IPPSSession -AccessToken` session. Their coverage rows are always `section_scoped: true`. Without that
session each has coverage status `skipped` and reason/error class `ipps_session_not_opened`; a connect that fails
marks that read `failed` with the same reason and the later reads `skipped`, never invoked. A licence probe count of
0 marks the two DLP reads `skipped` with reason `dlp_licence_not_detected` and error class `license_required`. These
gaps leave collector/run status `ok` when the Exchange reads succeed, while section gaps, collection gaps, handoff,
explorer and AI context retain the limitation. Offline replay preserves the explicit `protectionAlerts` skip;
historical session failures remain failures.
After two Exchange Online reads in a row that got no session or timed out (the whole-tenant mailbox counts aside),
the remaining Exchange Online reads are not started; their rows are `failed` with error class `session_not_connected`
and `duration_ms` 0. A failed connect has that class as well, with PowerShell's own error in the payload's `stderr`.
Real Exchange/DNS failures remain partial. Collection exits 0 when these are the only failures and bundle validation
passes. Partial runs block coverage gates by default.

Explicitly array-wrapped Exchange policy list reads serialise zero rows as `[]`.
Only lists that can legitimately be empty use this wrapper: transport rules,
inbound/outbound connectors, forwarding mailboxes, Defender assignment/preset
rules, optional Safe Attachments/Safe Links policies, and the Security & Compliance alert
and DLP policy and rule reads. Accepted/remote domains, default
sharing and malware policies, DKIM signing configuration, default anti-phish,
hosted content/connection filter policies and the ATP organisation setting stay
unwrapped; missing output is a failure, as it is for scalar and count reads.
An empty accepted-domain envelope is unusable and DNS falls back to Graph-verified
domains with the Email service. A non-empty accepted-domain list containing only
coexistence domains still legitimately produces an empty DNS record universe.

Every command through the shared PowerShell adapter starts with
`$ErrorActionPreference = 'Stop'`, including Microsoft365DSC and lab-only response
actions. PowerShell errors should therefore terminate with a non-zero exit;
non-zero exits and recognised authentication/command failures remain failures.
PowerShell warnings are sent to stderr, so that stdout holds the JSON alone.
Exit-0 JSON evidence is retained when stderr contains a warning. The empty-output
success branch requires both an explicitly array-wrapped read and empty stderr;
empty stdout with stderr is `command_error`. Error-preference propagation into
Exchange module proxy functions has not been verified with PowerShell.

**Divergences from ScubaGear.** The rows that this document records; the full map is
`scripts/scuba-parity-divergences.json`.

| Id | ScubaGear does | Auditex does | Why |
| --- | --- | --- | --- |
| D3803 | `MS.SHAREPOINT.2.1v1` and `2.2v1` pass on `DefaultSharingLinkType` and `DefaultLinkPermission` alone | `not_assessed` (`data_unusable_item_value`) when a newer per-service setting that replaces them disagrees or cannot be read; the reason names the field. A newer scope of -1, or role of 0, is not set, and an absent field changes nothing; that 0 means not set is an inference. RestrictedView (4) disagrees too: it grants less than View, but the baseline says View, and nothing read says which setting applies | the old settings can describe a default that no longer applies |

### Opt-in SharePoint admin settings

`raw/sharepoint_admin.json` exists only when `--collectors` names `sharepoint_admin`. It holds one operation,
`tenantSettings`: on success `{"value": [row], "status": "ok", "item_count": 1}`, where `row` keeps only those of
`ODBSharingCapability`, `DefaultSharingLinkType`, `DefaultLinkPermission`, `RequireAnonymousLinksExpireInDays`,
`FileAnonymousLinkType`, `FolderAnonymousLinkType`, `EmailAttestationRequired`, `EmailAttestationReAuthDays`,
`CoreDefaultShareLinkScope`, `OneDriveDefaultShareLinkScope`, `CoreDefaultShareLinkRole` and `OneDriveDefaultShareLinkRole` that
the answer carried, as read (a number, boolean, string or null). Coverage carries a Graph row `rootSite`
(`GET /sites/root`) and a row `tenantSettings` with `type: sharepoint_admin_rest`, `method: GET` and `endpoint:
https://{tenant}-admin.sharepoint.com/_api/SPO.Tenant`; the evidence, coverage and `sharepoint_admin_rest.*` audit
events name the host only by that template (the `graph.token.*` events name the token scope, as for every resource).

A named skip is `status: skipped` with `section_scoped: true`, a `reason` and fixed `error` text, no rows and no error
class, and leaves the collector `ok`: `sharepoint_admin_certificate_required` (a run without a usable certificate),
`sharepoint_admin_second_sign_in_required` and `sharepoint_admin_token_unavailable` (written by runs of earlier
versions that had other sign-in ways; no current run writes them, and replay still reads them),
`sharepoint_admin_host_unresolved` (the root site names no plain `<prefix>.sharepoint.com` host) and
`sharepoint_admin_unsupported_environment` (not commercial or GCC). A failure is `status: failed` with a precise
`reason` and an `error_class` from the collector error vocabulary, and makes the collector `partial`:
`sharepoint_admin_token_failed`, `sharepoint_admin_token_refused` and `sharepoint_admin_unauthenticated`
(`unauthenticated`), `sharepoint_admin_access_denied` (`insufficient_permissions`), `sharepoint_admin_throttled`,
`timeout` and `transport_error` (`service_not_available`), `redirect_refused` and `sharepoint_admin_http_error`
(`client_error`), `resource_not_found`, `unexpected_shape` and `response_too_large` (`incomplete_evidence`),
`request_refused` (`command_refused`), and `sharepoint_admin_host_unknown` (the failed root site read's class).

## Explainer (additive field, schema 2026-11-05)

The deterministic template port provides
`azure_tenant_audit.explainer.explain(record, redacted_sections, section_order)`.
It returns exactly an Explainer object:
`{explanation: string, remediation_steps: [string], evidence_refs: [string]}`.
References are non-empty, unique View ids ordered by the approved record citations
(with e0 first, including A1 order exceptions); the compact result permits at
most 80 words and three sentences, six steps and 30 words per step. Public
baseline attribution and internal provenance are resource metadata, not extra
customer-output fields. The explainer never changes a verdict, claim or evidence
id. A controlled `ExplainerError` means the caller suppresses the explanation
and retains the original assessment.

An optional `explainer` object is part of a `value_rule` policy row in
`model_assessment.json` schema `2026-11-05`. It must cite `e0` first and only
ids in the requirement claim. Met and not-applicable rows have no steps;
not-met rows have at least one. Historical date-named schemas reject the field.
`rule_not_implemented` has no explainer and the schema rejects one there.
The expanded `render_full` helper is outside the compact schema and is not the
integration entry point.

Assessment enables the explainer after building the rule answer. A failure suppresses only the explainer and logs the
policy id and exception class, without the exception message. The whole fixed
rule read set must exist in the model case, and a fault explanation also needs
that set collected. Optional-collection `absent_section` rows are suppressed.
Ten SECURITYSUITE policies (1.3, 2.1-2.3, 3.1, 3.3, 3.4 and 7.1-7.3) cannot
be explained because their model cases omit `defender_license`, `atp_policy_rules`
or `defender_dlp_license`; no evidence is invented to fill those gaps.

Reports read the assessment through the guarded run-file reader, validate it
and match its run id before adding `policy_explanations`, containing only
`policy_id`, `verdict` and `explainer`. The section is absent for an invalid,
unreadable or unredactable assessment, or when no row has an explainer. When the
file is there and could not be used, the report says so: a fixed notice in Markdown
and HTML, `policy_assessment_unusable` in JSON, a notice in CSV, SARIF and OSCAL, and
`model_assessment.json` under `evidence_missing`.
JSON includes the structured section; Markdown and HTML show what each policy
means and numbered actions. The assessed policies without an explainer are listed with
their verdict and reason, in JSON as `policies_without_explanation` beside `sections`.
CSV, SARIF and OSCAL do not include the section and say so.

Google Workspace rows (`GWS.*`) are explained from `configs/explainer-gws-template.json`, which
`scripts/generate-gws-explainer.py` generates from the GWS catalogue (each kind's cells and their fixed steps) and
each policy's baseline text; `--check` fails on drift. `explain()` dispatches by the policy id prefix. A Google
explanation is the policy's baseline text followed by the row's fixed reason text. A `not_met` or `not_assessed` row
has one step, the cell's fixed step; a `met` or `not_applicable` row has none and carries that text as a sentence
instead. It cites `e0`, then the sections the row cites in catalogue order, never reads an evidence value and keeps
the 80-word and three-sentence limits. The Microsoft 365 template, `configs/explainer-baselines.json` and their
parsers are unchanged.

A1 (5 November 2026, 11:25 GMT) governs these shared reasons, dispatched before
cell lookup. Neither adds a decision cell to the 1,084-cell v3.9.1 inventory:

| Reason | Exact reason and explanation | Action |
| --- | --- | --- |
| `rule_evaluation_failed` | Not assessed: Auditex could not evaluate this policy on the collected evidence. This is a product fault, not a tenant setting. | `report_product_fault`; fixed step: Report this fault to the product team at contact+auditex@magrathean.uk. |
| `rule_not_implemented` | Not assessed: Auditex has no rule for this policy yet. | No recommendation; fixed step: No action is possible until a rule exists for this policy. |

Both use `verdict: not_assessed`, `cell: null`, no collection or baseline
steps, and no exception diagnostics. The fault requires the fixed collected
policy read set. The product now emits exactly this representation, so the adapter
no longer normalises anything: a shared reason with a non-null cell, including the
old cell named `rule_evaluation_failed`, is rejected with a clear error. The
superseded NOTE text is rejected. No-rule routing is still a product
decision: serving does not attach an explainer to a no-rule row. The entry point
accepts known template policies with their complete fixed read set, and does
not route or invent policies. The fault step is redacted before output; the
exact public support address is preserved, while ordinary personal addresses remain masked.

The template covers the 102 original policies and the manual audit retention extension. It is
generated from the shipped catalogue (`scripts/generate-explainer.py`; its canonical digest is
`input_sha256.catalogue`). The drift gates run against the shipped catalogue and
fail until the template is regenerated. The independent pin is the spec's byte-exact
`cell-catalogue.json` (`tests/fixtures/explainer/renderer/catalogue-v391-fixture.json.gz`);
the shipped catalogue differs from it only in documented product metadata and closed
text sets, which a test recomputes live. `tests/fixtures/explainer/integration/catalogue-gap.json`
keeps a summary of the measure taken before the migration (746 not-assessed cells lacked the
A1 evidence fields).

The explainer's test material is generated, not stored: the test set, base pairs and mutation
corpus are derived in memory from the value-rule vector fixtures (constructed rows and pack
train and validation rows only) by `tests/explainer_checks`, and a small manifest pins counts
and stream digests. See `tests/fixtures/explainer/README.md` for the fixture rule.
