# AI assessment

`auditex assess <run-dir>` writes an optional rule-only assessment against the CISA SCuBA baselines from a finished
Microsoft 365 or Google Workspace run's local evidence. Despite the page name, no AI model takes part. It is Auditex's own reading of
the published baselines: it is not a CISA or ScubaGear result and CISA has not reviewed or endorsed it. It writes private `model_assessment.json` (the file name is kept for
compatibility). Nothing is sent anywhere: the assessment is computed locally from the run bundle.

Findings and scores do not change, but what you share afterwards does. Once the file is in the run, each validated
answer that has an explanation is added, with its verdict, to the JSON, Markdown and HTML reports and exports and to
the report in a customer pack; CSV, SARIF and OSCAL leave these rows out. To keep them out of a report or export, add
`--exclude-section policy_explanations`. A customer pack has no such option: write the pack before you run
`auditex assess`.

## Entra evidence boundaries

Microsoft states that enabled Security Defaults block device-code flow, with this protection for new Entra tenants
from 1 July 2026. Inspect the collected `identitySecurityDefaultsEnforcementPolicy.isEnabled`: enabled indicates that
protection, disabled does not, and an unavailable or unreadable setting leaves it unknown. Tenant age alone is not
evidence. The separate MS.AAD.3.9 assessment checks for a qualifying Conditional Access policy; Security Defaults do
not substitute for that policy in the assessment. See [Microsoft Security Defaults](https://learn.microsoft.com/en-us/entra/fundamentals/security-defaults#block-device-code-flow)
and the [tagged CISA rule](https://github.com/cisagov/ScubaGear/blob/v2.0.0/PowerShell/ScubaGear/Rego/AADConfig.rego).

The authentication methods policy describes tenant configuration; the registration report describes user
registration. Microsoft ended legacy MFA and SSPR policy method management on 30 September 2025. Security questions are an exception: they are still managed in the legacy password reset policy, which Auditex does not read, and Microsoft [retires them](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-security-questions) for password reset in March 2027.
Its migration guide
covers tenant settings, not individual user settings. See [policy management](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-methods-manage)
and the [migration guide](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-methods-manage).

Directory-role PIM evidence projects expiration, notification and approval rules, not activation authentication
context or enablement controls. PIM for Groups and directory role schedule requests are separate surfaces outside this
projection. See [role settings](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings),
[Groups settings](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/groups-role-settings)
and [schedule requests](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignmentschedulerequests?view=graph-rest-1.0).

During sign-in, Microsoft Entra evaluates the rules of Conditional Access policy plans (preview) beside the policies, and
access needs every applicable policy and rule to be satisfied. Auditex reads whether a rule is enabled and does not judge
what it requires. A rule adds requirements only, so a met answer stands. A not met answer of the ten Conditional Access
policies reads not assessed when a rule is enabled or the plans could not be read in full: review the enabled rules by hand.
`auditex gate` does not pass a run on such an answer (see the output contract, "Withheld answers and the gates").
A run from before the plans were read, a tenant that Graph does not offer them to and a ScubaGear export are answered on
the policies alone. See [policy plans](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-policy-plans).

Token Protection is a Conditional Access session control with platform, client and resource restrictions; named
locations supply location-condition inputs. Auditex reads Conditional Access and named locations but does not score
Token Protection as a dedicated SCuBA policy. See [Token Protection](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-token-protection)
and [network assignments](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network).
Workload identity Conditional Access requires direct service-principal assignments and excludes managed identities;
workload continuous access evaluation has supported principal, resource and client limitations. Auditex has no
dedicated posture assessment for these; AAD 9.1 addresses the distinct risky-agent case. See
[workload identity Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/workload-identity),
[workload continuous access evaluation](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation-workload)
and the [CISA baseline](https://github.com/cisagov/ScubaGear/blob/v2.0.0/PowerShell/ScubaGear/baselines/aad.md).

## What decides each answer

All 102 catalogue policies have value rules across Entra ID, Exchange Online, Power BI, Power Platform,
Defender, SharePoint and Teams. Rule availability does not guarantee a verdict: available evidence, the adapter
and permissions determine whether a policy can be assessed. A catalogue policy without a rule reports not assessed with
`reason: "rule_not_implemented"` and the constant text:

> Not assessed: Auditex has no rule for this policy yet.

On such a row both claims are unknown, with null values and empty evidence IDs. Limitations and recommendations are
empty; attempts and latency are zero; prompt and response hashes are null; thinking flags are false.
IDs outside the catalogue are skipped as `policy_not_in_catalogue`.

For covered policies, a closed applicability gate wins, then missing sections, then the value predicate.
Rules read a private in-memory view captured before the projection's frozen shape gate, budgets and
redaction. Source, ledger, collector-error, qualifier and scan checks still apply. A rule's met, not met,
not assessed or not applicable result carries its cell, reason code and constant text. Missing evidence
uses `section_not_collected`; collected but unusable evidence uses `evidence_unusable` and the relevant
reason. Optional Power BI or Power Platform collection not enabled retains
`optional_collection_not_enabled`. A rule fault reports `rule_evaluation_failed` (a shared reason with a null cell, not a catalogue cell) with
`report_product_fault`. Teams 2.2v2, 2.3v2 and 4.1v1 record a closed applicability gate as class
`value_rule`, cell `closed_gate`. The scope envelope is still collected for review. Row-level scope marking has been removed;
`totals.scope_narrowed` stays zero. Historical model-row metadata remains readable.
See the [output contract](../reference/output-contract.md) for exact fields and policy coverage.

For SS 2.1, supply `--sensitive-users <file>` during collection (or set
`AUDITEX_SENSITIVE_USERS_FILE`). Assessment verifies the saved private list,
count and HMAC before passing bare lower-case addresses to that rule in memory.
With the other required evidence, SS 2.1 can now decide; an absent or unusable
list retains the existing not-assessed outcome. A copied bundle replays the
same way. Addresses never enter assessment outputs.
SS 2.3 uses the separate `--partner-domains <file>` input (or
`AUDITEX_PARTNER_DOMAINS_FILE`); its verified snapshot reaches only that rule's
private in-memory view, independently of SensitiveUsers.
The ScubaGear export configuration path is unchanged.

Collection replaces the transient `TargetedUsersToProtect` list with a bound
`TargetedUsersCoverage` summary before saving evidence or diagnostics. SS 2.1
can establish met from usable membership and the remaining policy conditions.
Invalid, absent or mismatched summaries never fall back to literal targets;
explicit non-compliant flags or actions can still establish not met.
Missing verified private input reports `section_not_collected`.
`config_list_empty` applies only to a direct ScubaGear configuration with no
usable SensitiveUsers entries. A supplied list alone does not establish
compliance. The summary, binding and operator count/HMAC stay out of assessment
outputs, shareable exports and customer packs. See
[TargetedUsersCoverage v1](../reference/output-contract.md#targeteduserscoverage-v1)
for limits, replay and resume behaviour.

## Run and read the result

```sh
auditex assess <run-dir>
auditex assess <run-dir> --policies MS.AAD.3.4v1,MS.POWERBI.1.1v1
```

Assessment needs no endpoint, model name or network access. `--policies` takes a comma-separated list of
policy IDs; the `--projection-max-items`, `--projection-max-chars` and `--projection-scan-*` options set the
projection budgets and scan bounds (`auditex assess --help` lists the defaults). The file is private (0600) and
outside the original bundle seal; a sealed output cannot be replaced. Treat it as confidential evidence.

`auditex assess` has no dry-run, endpoint, model or redaction options, and no `AUDITEX_MODEL_*` or
`AUDITEX_DISABLE_VALUE_RULES` setting is read. The old `model` command is removed: it
exits 2 as an unknown command, and so does any of the removed options (`--endpoint`, `--model`, `--dry-run`, `--no-redaction`,
`--shadow-model-on-precheck`). Redaction is always on.

The envelope keeps historical field names: `endpoint_host` is `none`, `model_name` is `rules-only`, and
there is no `serving` object. `totals.rule_answered` counts rule rows including abstentions;
`totals.unknown` includes all not-assessed rows, including any `rule_not_implemented` row. Confirmed rule
verdicts can agree or disagree with baseline pass/fail statuses; not-assessed rows compare as `not_assessed`.

## Rule pre-checks

A value rule uses the shared closed gate first (the rule's `closed_gate` cell, rendered by
`value_rules/gates.py`), then its own ordered section list, then its kind. The rule engine and catalogue follow
spec v3.9.1 with addenda A1 and A2 (the catalogue's `spec_version` is `v3.9.1`); the cell inventory and reason
codes are checked by the assessment validator, which applies the same rules to `2026-11-22` (current; it adds only the optional projection `rule_view`) and `2026-11-05` files, except the earlier Safe Links citation for MS.SECURITYSUITE 7.1-7.3 (including its `no_rules_configured` cell), accepted only in `2026-11-05` files. The [output contract](../reference/output-contract.md)
lists the policy ids each rule covers. A rule that raises answers the catalogued `rule_evaluation_failed` reason
with the `report_product_fault` recommendation, and logs only the rule id and the exception class.

`configs/scuba-rule-precheck.json` is the shared authority for the gate, field and list rules. For a policy with a
value rule, `precheck_policy` (`scuba_precheck.py`) calls `value_rules.assess` first, and that result is the answer.
`assess` applies, in order:

1. The shared closed gate (`value_rules/gates.py`, which calls `check_gate`): a present, usable gate section and
   field whose typed value is closed. The row is not applicable: requirement `inferred` true, limitations exactly
   `["policy_not_applicable"]`, no recommendations. It wins even when another dependent section is missing or
   marked `not_collected`.
2. The rule's own section list: a missing or `not_collected` section gives an unknown answer naming the
   unavailable sections. A `not_collected` marker is unusable, including a gate section marker.
3. The rule kind, which always answers (a kind with no implementation raises, and the row then answers
   `rule_evaluation_failed`).

The `absent_field` and `empty_required_list` classes (`check_fields`, `check_lists`, the `field_rules` and
`list_rules` entries) and the stand-alone `absent_section` check are compatibility shims. They run only when no
value rule answered, that is for a policy without a catalogue row or when `value_rules` is off, and they still
render the historical `rule_precheck` classes (`closed_gate`, `absent_section`, `absent_field`,
`empty_required_list`) in `model_assessment.json`. With every catalogue policy ruled they do not decide a current
product row. Their behaviour:

- `absent_field`: a field the policy's Rego reads is missing inside a collected section and a registered
  `field_rules` entry covers it (a missing key in the single tenant object, an empty singleton list, or no entry
  whose `settingName` equals the policy's Power BI setting). The answer is unknown, citing the one section.
- `empty_required_list`: a registered `list_rules` entry whose collected list is exactly `[]` for a policy that
  passes only when some entry satisfies it (Conditional Access policies for ten Entra ID policies). The answer is
  confirmed not met, with the one recommendation `review_policy_against_baseline_text`. A list with entries,
  null, an object or a marker is left to the earlier classes. Some entries carry an `unless` condition (for
  example MS.AAD.9.1v1 in the `gcchigh` and `dod` clouds) that leaves the row to the value rule.

| Policies | Decisive field | Closed values |
| --- | --- | --- |
| MS.SHAREPOINT.3.1v1, 3.2v1 | `SPO_tenant.SharingCapability` | `0`, `1`, `3` |
| MS.SHAREPOINT.3.3v2 | `SPO_tenant.SharingCapability` | `0` |
| MS.SHAREPOINT.1.3v1 | `SPO_tenant.SharingCapability` | `0`; doc-sourced |
| MS.TEAMS.2.2v2, 2.3v2, 4.1v1 | `scuba_config.M365Environment` (synthesised; see below) | `gcc`, `gcchigh`, `dod` |
| MS.AAD.3.3v2 | `authentication_method.authentication_method_feature_settings[Id=MicrosoftAuthenticator].State` | `disabled` |

Sharing values mean `0` organisation only, `1` new and existing guests, `2` anyone, `3` existing guests. Real
integers and integral floats are accepted; booleans, numeric strings, fractional and out-of-range values cannot
close a gate. String gates use exact exported values. Singleton object arrays and objects are supported;
empty or ambiguous objects and missing, null or invalid gate fields give unknown. Policies without a registered
value rule report `rule_not_implemented`.

`scuba_config` is ScubaGear's operator configuration, not tenant evidence, so assessment synthesises it (output
contract, `scuba_config` row): ScubaGear's default configuration, the tenant's cloud and the run's
`--break-glass-accounts` list, per policy family. Its projection report entry says so (`synthesis.source`
`synthesised:default-config`, with the cloud and its evidence, the emergency-access counts and each reading
policy's outcome). The cloud comes from the `dns_posture` OpenID discovery when the run has it, else from US
Government licence SKUs, else it is taken as `commercial`.

**DNS evidence for EXO 2.2, 3.1 and 4.1 to 4.4.** The `dns_posture` collector saves `spf_records`,
`dkim_records` and `dmarc_records` for tenant Exchange accepted domains (coexistence excluded) when complete
same-run `acceptedDomains` evidence is available; otherwise it uses Graph-verified domains with the Email service
(a missing or non-list `supportedServices` field is kept). Records include resolver logs, which the private rule
view keeps and the projection drops before its shape and budget checks. Failed or truncated reads withhold the
dependent sections. `dns_posture` is selected by default in the `auto`, `global-reader` and `app-readonly-full`
profiles and the `full` preset; `--exclude dns_posture` omits it (see
[default Exchange and public DNS collection](setup-guide.md#default-exchange-and-public-dns-collection)). Its public
lookups and OpenID discovery are described in the [privacy model](../reference/security-privacy.md).

The value-rule test vectors live in `tests/fixtures/value-rules/` (constructed rows with vector ids and origins;
see [provenance](../provenance/provenance.md)). `make value-rule-acceptance` replays the pinned Microsoft 365 kit,
including recorded ScubaGear labels for fresh synthetic exports. The [runbook](../development/runbook.md#acceptance-replays)
gives commands for saving the kit and reproducing those labels with pinned offline Rego.

## The retired model layer

The parked verdict model and its tooling were removed in 1.4.0 (see the changelog): the old `model` command and its
subcommands, the model client, the training, evaluation and benchmark tools and the model training extra are gone, and
`auditex assess <run-dir>` replaced `model assess`. Historical model-answered assessment files still validate against
their recorded schema. No product answer ever came from a model; none of the trained models shipped. A deterministic template explainer ships and is wired
into reports; it describes rule results and never changes a verdict. The optional [local answer](local-answer.md) is
not that layer: a local model there only selects prepared sentences, and the rules decide every verdict.
