# Breach sweep: was this tenant already compromised?

The breach sweep reports each compromise signal as found, clear, partial or not assessed. It makes read-only calls
for audit events and configuration metadata. The federation configuration check uses the optional read-only
`Domain-InternalFederation.Read.All` permission on Microsoft 365.

## Run it

```sh
auditex run --collector-preset breach-sweep --breach-window-days 30
auditex google run --collector-preset breach-sweep --breach-window-days 30
```

The preset selects the smallest set of collectors that answers every signal. The window (1 to 3650 days, default 30)
is judged against the run's as-of instant and is recorded in the manifest as `rule_parameters.breach_window_days`, so
`compare` and `gate-drift` know when a later run used a shorter, laxer window. The sweep also runs on any other run whose
evidence supports it, and on an offline replay of an older bundle.

## What a run says

The report pack gains an optional `breach_sweep` block (JSON, Markdown and HTML reports, and the MCP run summary).
Each signal has a `status`:

| Status | Meaning |
|---|---|
| `found` | A breach rule of the signal raised a finding, listed in `finding_ids`. A waived finding does not count. |
| `clear` | Everything the signal reads was collected completely and nothing is open. When a finding was raised and waived, the row says so: `accepted_finding_count` and the limit `waived_findings:<n>`. |
| `partial` | The signal was judged on less than was asked: a window longer than the log keeps, a missing or failed audit stream, a read cut at its cap, a collector that finished partially, or a mapped check of the mail signal that could not be judged. `reason` says what. This is never "clear". |
| `not_assessed` | The signal could not be judged: the collector did not run, was blocked or failed, the evidence or audit window is absent, or a required audit read was too short. `reason` says what. |

Each status comes from what the run recorded: the coverage ledger, the per-rule gaps and partials of the breach rules,
and for Google Workspace the `google_breach_events` and `google_token_authorize_events` read states. A signal reads `clear` only when every section and
audit stream it needs was read in full for the window.

Reasons: `collector_not_run`, `collector_blocked:<collector>`, `collector_failed:<collector>`,
`collector_partial:<collector>`, `section_absent`, `activity_streams_absent`, `activity_read_failed`,
`activity_read_partial`, `activity_stream_missing`, `malformed_rows:<n>` (rows with no time, activity or target were
counted, not used), `audit_read_partial`, `malformed_value` and `malformed_section` (the saved audit section could
not be read), `retention_limited:<days>` (the log keeps fewer days than the window, or saved Google bounds reach back
further than Reports keeps), `audit_span_short:<days>` (the read did not cover the whole window up to the run's as-of
instant: short, stale or disjoint; the number is the days of the window it did cover), `collection_truncated`, `invalid_window`, `hide_state_unknown`, `inbox_rule_state_not_read`, `inbox_rule_recipient_not_read`, `modified_time_unavailable`,
`own_tenant_unknown`, `client_state_unknown`, `app_role_unresolved` (an unverified third-party app holds an application
permission that the shipped classification does not know), `credential_start_unusable` (a credential whose start date is
missing, unreadable or in the future), `events_read_incomplete` and `window_unreadable` (Google Workspace), `oauth_grants_unreadable`,
`apps_script_not_assessed` (the Apps Script part of the Google OAuth signal, see below), `subject_scoped` (Gmail
settings were read for one mailbox, not the domain) and the Google Workspace codes in the table below. `activity_read_failed`
on Google Workspace means that every event
stream the signal is decided by failed, or that the token read returned nothing usable; when all admin event streams
failed, `audit_span` is null, because nothing was read. On Google Workspace `malformed_section` means the saved breach-event read is not exactly what the collector
writes (a missing, extra or repeated stream, a status that is not one of `ok`, `partial` or `failed`, a truncation flag
that is not a real boolean); such a read is `not_assessed`, never partial evidence or clear.

The mail signal also stands for checks of the main report, such as forwarding to outside addresses. When one of them could not be
judged, `limits` names it with its own reason, for example `mailbox_forwarding.hide_from_user:inbox_rule_folder_not_read:1`. The
last number counts the inbox rules concerned: `inbox_rule_folder_not_read:<n>` (the name of the folder a rule moves mail to was
not read, which needs the optional `Mail.ReadBasic.All`), `inbox_rule_recipient_not_read:<n>` (whom a rule forwards to cannot
be judged) and `inbox_rule_state_not_read:<n>` (it is not known whether a rule is on). The Exchange checks have reasons of
their own, such as `transport_rule_recipients_not_returned`. The [output contract](../reference/output-contract.md) lists them.

| Google Workspace code | Meaning |
|---|---|
| `inactive_mailboxes_not_read:<n>` | `<n>` suspended or archived mailboxes were not read, because delegation does not act as an inactive account. Both Gmail signals read `partial`. An attacker's filter is still there when the account is restored, so check these mailboxes separately. |
| `internal_domains_unknown` | A mailbox forwards mail, but the run knew none of the tenant's own domains, so whether the address is outside was not judged. Collect the Directory domains list or give `--domain`. |
| `no_mailbox_read` | The run holds no mailbox settings at all. |
| `gmail_security_filter_unreadable` | A filter or a mailbox's filter list could not be read. |
| `creation_time_unreadable`, `admin_flag_unreadable` | A super admin's creation time, or whether an account is a super admin, was not returned. |
| `grant_target_not_current_admin` | Super admin was granted in the window to an address that is no current super admin's (renamed, demoted or deleted). `context_rows` points to each such record. |
| `token_authorise_window_short`, `token_authorise_read_incomplete` | The OAuth authorisation read did not cover the whole window, or was cut or partly unreadable. |

A found signal keeps any gap in `limits`, so you see what the run could not read. Findings from existing hygiene rules
that the catalogue maps to a signal appear as `supporting_finding_ids`; they do not make the signal `found`, except for
a signal with no breach rule of its own (the Gmail forwarding filter) and the external forwarding rules on the mail
signal (the signal's `found` parameter in the catalogue): an inbox rule that forwards outside, even when it hides
nothing, Exchange mailbox forwarding and a transport redirect. When Gmail was read for
the signed-in mailbox only, both Gmail signals read `not_assessed` with `subject_scoped`. A forwarding hit there
appears in `supporting_finding_ids`.

A run that never collected any breach evidence carries no block.

## What is and is not checked

- **Inbox rules** are read through Microsoft Graph as rule metadata only. Rules hidden through MAPI are not visible to
  Graph, so a clear mail signal cannot rule them out.
  An enabled rule that deletes or hides mail has an obscure name when it contains no visible letter or number.
  The check ignores Hangul fillers, Braille blank, whitespace, format characters and combining marks.
  Punctuation-only and emoji-only names also qualify.
- **Security-sender suppression** in Gmail filters and Exchange inbox rules requires a positive sender condition
  matching a known security sender. Gmail domain and partial sender terms match against the candidate addresses.
  Gmail sender alternatives can use `OR`, `|` or braces. Parentheses can group a sender or its alternatives,
  including after `from:` in a query. If the sender expression cannot be read, the filter leaves a
  `gmail_security_filter_unreadable` gap.
  The checks use only sender criteria and the rule action. Keyword-only and catch-all rules or filters without a
  positive sender condition are outside this check, including filters with only sender exclusions.
- **Exchange forwarding** (mailbox `ForwardingSmtpAddress` or `ForwardingAddress`, and transport rules that redirect,
  copy or blind-copy outside the accepted domains) comes from the `exchange_policy` collector. It runs only in app-only
  certificate mode with `Exchange.ManageAsApp` and Global Reader on the reader app, `pwsh` and the
  `ExchangeOnlineManagement` module (see the admin permission guide). Without it the mail signal reads `not_assessed`
  (`collector_not_run`); with it, an open forwarding finding makes the signal `found`.
- **OAuth apps (Google)**: wave 1 checks unregistered (anonymous) OAuth clients only. Apps Script projects holding
  broad scopes are not checked yet, so the OAuth signal never reads `clear`: with nothing found it reads `partial` with
  `apps_script_not_assessed`, and a found signal lists that limit.
- **OAuth token spread (Google)** raises a finding when five distinct users authorised a client outside the allow list
  within the breach window.
  The Reports read covers the window plus an hour, up to 180 days and 20,000 activities. A capped read, one shorter
  than the window or one with unreadable events can still establish a finding once a client reaches the threshold.
  The count is a lower bound and the signal records incomplete coverage. When no client reaches the threshold, the incomplete read stays partial.
- **Super admins (Google)** are the accounts that hold the role when the run reads the Directory. A grant in the
  window to an account that was renamed, demoted or deleted since is not a finding: the signal reads `partial`, and
  its `context_rows` points to the event, which names the account.
- **Replay bounds** for Google admin breach events are compared exactly against the window ending at the run's as-of
  instant. Short or retention-limited bounds read `partial`. A live admin-event read allows up to an hour between
  the end of its read and the report. The separate token authorisation check uses that hour of end-time tolerance
  for both live and offline runs.
- **Audit retention** bounds the history. The directory audit log keeps 7 days on Entra ID Free and 30 days on P1 and P2.
  An unknown Entra licence uses the 7-day `default`. A short partner-addition read gives `not_assessed` with
  `audit_span_short:<days>`, or `found` with that limit when an addition was observed. The recent consent and
  federated credential rules also record `audit_span_short:<days>` when their read is too short. The domain-change
  signal uses `retention_limited:<days>` if the window exceeds Entra retention and `audit_span_short:<days>` for
  a shorter read within retention. The Google Reports API keeps about 6 months. Google reports `audit_span_short:<days>`
  for an incomplete span and `retention_limited:<days>` when saved bounds reach further back than Reports keeps.
- **Delegation still active (Google)** is claimed only as of the end of the audit read ("not removed as of
  <time>"), and only when the removal stream itself was read in full to within an hour of the run.
- **Domain-wide delegation (Google)**: no Admin SDK endpoint lists delegated clients. The sweep reads the authorise and
  remove events, so a grant older than the retention is invisible, and the block names the span read. Per client the
  latest event up to the as-of decides: a removal ends it, and the latest authorisation is the grant in force, judged on
  its own scopes only, so a removed or replaced broad grant never raises a later narrow one. Events after the as-of are
  ignored, so replaying the same bundle at the same as-of always gives the same answer.
- **Conditional Access exclusions** raise a medium finding when a recently edited enforced policy, or a new
  one never edited since, has a current non-emergency exclusion. The finding rises to high when a complete audit read
  confirms a successful in-window update added a principal or guest type the policy still excludes. Emergency access accounts are those given with
  `--break-glass-accounts` or, without that list, those whose name says so. The exclusion of any other Global
  Administrator, of the whole role or of guests is reported.
- **Secrets and certificates (Microsoft 365)** are judged from two sources. A credential whose start date lies in the
  window raises a finding on any service principal or application: high with known tier-0 privileges, medium otherwise,
  and lower when another credential on the application ends within 30 days of the new start, which looks like a rotation. A
  start date is not the day a credential was added, so the directory audit log is read as well. An addition it records
  in the window is reported whatever the start date, also when the credential has since been removed. Without a full
  audit read the signal is never `clear`.
- **High-risk permissions of unverified apps** covers delegated scopes and application permissions. Graph names an
  application permission by id only; the id is looked up in the shipped classification.
- **Application consent and federated credentials (Microsoft 365)** use directory audit changes. Recent successful
  consents are high for high-risk permissions and medium for other permissions. Recent federated credential
  additions are high for principals with known tier-0 privileges and medium otherwise. When the audit log was cut or
  its window was shorter than asked, the changes that were read are still reported and the signal is never `clear`.
- **Partner relationships** raise a high finding for a successful `Add partner to company` event inside the window.
  A short audit read without an observed addition leaves the signal `not_assessed`. Saved service-provider
  configurations appear as context. An active GDAP or DAP grant requires separate confirmation.
- **Inbound cross-tenant sync** raises a medium finding when a partner policy allows inbound user synchronisation.
  A successful in-window `Add a partner to cross-tenant access setting` event raises it to high. Audit gaps affecting
  that escalation appear in `limits`. The sweep uses `Policy.Read.All` to read the paged partner list with
  `$expand=identitySynchronization`. A null or absent policy in a complete list counts as disabled. An unreadable
  policy prevents a clear result.
- **Federation configuration** raises a high finding when the issuer is foreign to the domain and its sign-in
  service, or a second signing certificate falls outside the expected same-subject rollover. Ambiguous issuer
  comparisons leave a coverage gap. The read covers up to 50 federated domains, with `partial` coverage above
  that limit. A known missing grant, or a first request refused when the grant is unknown, gives `scope_not_granted`.
  Other request failures affect the individual domains.
- Two existing grants are worth knowing: `admin.directory.user.security` is write-capable and the product calls only
  `tokens.list`; `MailboxSettings.Read` gives rule metadata, and keywords are reduced to counts before anything is written.

## Waivers

Breach findings use stable ids, so a waiver can accept a legitimate case (a planned credential rotation, an expected
backup tool, a new IT administrator). The report uses the remaining open findings and the recorded coverage to
determine the signal's status, and counts the waived findings on the signal. A waiver by rule id also covers findings
that nobody has looked at yet, so prefer the finding id.

## Synthetic proof

`scripts/breach-proof.py` replays a generated synthetic corpus offline and scores each tenant against the generator's
labels. A gap variant passes only when the named signal row exists in the sweep block and reads the labelled status
and reason (`partial` or `not_assessed`); a missing row, `clear`, `found` or a different status or reason fails the
proof as a gap mismatch. A clean tenant must read `clear` on every signal (apart from the Apps Script part, which no
rule checks), and a rule the sweep could not judge must not
pass a framework table in the same report. The scorer also checks the severity and affected object where the label specifies them.
For example, a recent edit to a Conditional Access policy with an old exclusion must still produce the medium
finding. The earlier "236/236" figure (236 of 236 planted signals found, 109 gap reads reading partial or not assessed)
is a historical result from a scorer that accepted a missing gap row.

## Robustness rounds

`scripts/breach-adversarial.py` mutates the synthetic corpus the way an attacker or an odd tenant would (renamed and
re-cased values, invisible and blank-rendering characters, reordered and grouped mail filters, extra benign noise) and
replays every variant through the same rules. A planted case that reads `clear` or `not_assessed` after a mutation is
an evasion; a benign variant that produces a finding is a false alarm. A round uses a fixed seed, so it reproduces.

```sh
python scripts/breach-adversarial.py build --spec scripts/synth_tenants/specs/breach-full.json \
  --seed 7001 --max-per-tenant 6 --out outputs/breach-round
```

Results at seed 7001, at most six variants per tenant (6 December 2026):

- Before the wave-2 hardening, the round found 21 Microsoft 365 plants and 6 Google Workspace plants that read clear,
  and 21 Google Workspace plants that read not assessed.
- After it: Microsoft 365 found 675 of 675 targeted plants across 449 effective variants; Google Workspace found 333
  of 333 across 378. Both had 0 clear evasions, 0 unassessed evasions, 0 broken labels and 0 benign false alarms.
  56 benign Microsoft 365 variants read partial or not assessed (Conditional Access and cross-tenant sync coverage),
  never clear.

Round S2 (6 December 2026) replayed operators proposed by two open-weight models (Mistral and Qwen) at seed 7002,
breach-full spec, at most six variants per tenant. Proposals that raised a proposal error on any base tenant
(ambiguous selector, missing field, bad list index) were dropped first: Mistral 514 of 706 replayable, Qwen 372 of 623.

- Mistral: Microsoft 365 found 348 of 373 targeted plants across 605 effective variants (8 unassessed evasions,
  17 found at a lower severity); Google Workspace found 243 of 252 across 357 (9 clear evasions). 0 false alarms.
- Qwen: Microsoft 365 found 247 of 267 across 308 (20 clear evasions); Google Workspace found 152 of 163 across 220
  (11 unassessed evasions). 0 false alarms.
- Triage found no clear evasion in a shape the APIs return: each depends on a value Microsoft Graph or the Google
  Admin SDK does not produce (a lower-case `z` time suffix, a grant block with no controls, a duplicated event
  parameter, a partner row whose tenant id disagrees with its key). A federation issuer URI with a doubled scheme
  reads not assessed; whether Entra accepts such an issuer is not documented. That finding is fixed: a Google
  super admin whose `creationTime` is missing or cannot be parsed, with no grant event in the window, now reads
  not assessed (`creation_time_unreadable`) instead of clear, a lower-case `z` suffix is read as UTC, and the
  breach-full corpus has a trap for it (`unreadable_admin_creation_time`, appended to the Google Workspace variants,
  so the variant cycle, and the base tenants behind the S2 reproduction indexes, shift).

The 346 proposals that changed at least one variant are kept in `scripts/synth_tenants/proposals_s2.json`; replay
them with `--operators scripts/synth_tenants/proposals_s2.json` on the breach-full spec.
