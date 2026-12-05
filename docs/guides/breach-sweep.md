# Breach sweep: was this tenant already compromised?

The breach sweep answers one question per known compromise signal: found, clear, or not assessed. It is read-only. It
adds no write to a tenant, reads no message body and no file content, and needs no scope the product does not already
request.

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
| `found` | A breach rule of the signal raised a finding, listed in `finding_ids`. A waived finding no longer counts. |
| `clear` | Everything the signal reads was collected completely and nothing was raised. |
| `partial` | The signal was judged on less than was asked: a window longer than the log keeps, a missing or failed audit stream, a read cut at its cap, a collector that finished partially. `reason` says what. This is never "clear". |
| `not_assessed` | The signal could not be judged: the collector did not run, was blocked or failed, the section or audit window is absent, the partner audit read was too short, or a rule could not tell (hidden inbox-rule state, no Conditional Access modified time, no own tenant for consents). `reason` says what. This is never "clear". |

Each status comes from what the run recorded: the coverage ledger, the per-rule gaps and partials of the breach rules,
and for Google Workspace the `google_breach_events` read state. A signal reads `clear` only when every section and
audit stream it needs was read in full for the window.

Reasons: `collector_not_run`, `collector_blocked:<collector>`, `collector_failed:<collector>`,
`collector_partial:<collector>`, `section_absent`, `activity_streams_absent`, `activity_read_failed`,
`activity_read_partial`, `activity_stream_missing`, `malformed_rows:<n>` (rows with no time, activity or target were
counted, not used), `audit_read_partial`, `malformed_value` and `malformed_section` (the saved audit section could
not be read), `retention_limited:<days>` (the log keeps fewer days than the window, or saved Google bounds reach back
further than Reports keeps), `audit_span_short:<days>` (the read did not cover the whole window up to the run's as-of
instant: short, stale or disjoint; the number is the days of the window it did cover), `collection_truncated`, `invalid_window`, `hide_state_unknown`, `modified_time_unavailable`,
`own_tenant_unknown`, `events_read_incomplete` and `window_unreadable` (Google Workspace), `oauth_grants_unreadable`,
`apps_script_not_assessed` (the Apps Script part of the Google OAuth signal, see below), `subject_scoped` (Gmail
settings were read for one mailbox, not the domain) and `wave_2_planned` (the signal is catalogued but its rule is not
built yet). On Google Workspace `malformed_section` means the saved breach-event read is not exactly what the collector
writes (a missing, extra or repeated stream, a status that is not one of `ok`, `partial` or `failed`, a truncation flag
that is not a real boolean); such a read is `not_assessed`, never partial evidence or clear.
A found signal keeps any gap in `limits`, so you see what the run could not read. Findings from existing hygiene rules
that the catalogue maps to a signal appear as `supporting_finding_ids`; they do not make the signal `found`, except for
a signal with no breach rule of its own (the Gmail forwarding filter) and the Exchange mailbox-forwarding and
transport-redirect rules on the mail signal (the signal's `found` parameter in the catalogue). When Gmail was read for
the signed-in mailbox only, a hit there stays in `supporting_finding_ids` and the signal reads `not_assessed` with
`subject_scoped`: one mailbox says nothing about the rest of the domain.

A run that never collected any breach evidence carries no block.

## What is and is not checked

- **Inbox rules** are read through Microsoft Graph as rule metadata only. Rules hidden through MAPI are not visible to
  Graph, so a clear mail signal cannot rule them out.
- **Exchange forwarding** (mailbox `ForwardingSmtpAddress` or `ForwardingAddress`, and transport rules that redirect,
  copy or blind-copy outside the accepted domains) comes from the `exchange_policy` collector. It runs only in app-only
  certificate mode with `Exchange.ManageAsApp` and Global Reader on the reader app, `pwsh` and the
  `ExchangeOnlineManagement` module (see the admin permission guide). Without it the mail signal reads `not_assessed`
  (`collector_not_run`); with it, an open forwarding finding makes the signal `found`.
- **OAuth apps (Google)**: wave 1 checks unregistered (anonymous) OAuth clients only. Apps Script projects holding
  broad scopes are not checked yet, so the OAuth signal never reads `clear`: with nothing found it reads `partial` with
  `apps_script_not_assessed`, and a found signal lists that limit.
- **Replay bounds** are compared exactly against the window ending at the run's as-of instant. A replayed Google read
  that ends even a minute before the as-of, starts a minute inside the window, or reaches a minute past what Reports
  keeps reads `partial`. Only a live run allows up to an hour between the end of its read and the report.
- **Audit retention** bounds the history. The directory audit log keeps 7 days on Entra ID Free and 30 days on P1 and P2.
  The Google Reports API keeps about 6 months. When a window is longer than what was read, the block says
  `retention_limited` (Microsoft 365) or `audit_span_short` (Google Workspace) with the span actually read; it never
  reports the unread days as clear. An unknown Entra licence is judged on 7 days and labelled `default`, not `licence`.
- **Delegation still active (Google)** is claimed only as of the end of the audit read ("not removed as of
  <time>"), and only when the removal stream itself was read in full to within an hour of the run.
- **Domain-wide delegation (Google)**: no Admin SDK endpoint lists delegated clients. The sweep reads the authorise and
  remove events, so a grant older than the retention is invisible, and the block names the span read. Per client the
  latest event up to the as-of decides: a removal ends it, and the latest authorisation is the grant in force, judged on
  its own scopes only, so a removed or replaced broad grant never raises a later narrow one. Events after the as-of are
  ignored, so replaying the same bundle at the same as-of always gives the same answer.
- **Conditional Access exclusions** raise a medium finding when a recently edited enforced policy has a current
  non-emergency exclusion. The finding rises to high when a complete audit read confirms a successful in-window
  update added a principal the policy still excludes.
- **Application consent and federated credentials (Microsoft 365)** use directory audit changes. Recent successful
  consents are high for high-risk permissions and medium for other permissions. Recent federated credential
  additions are high for principals with known tier-0 privileges and medium otherwise.
- **Partner relationships** raise a high finding for a successful `Add partner to company` event inside the window.
  A short audit read without an observed addition leaves the signal `not_assessed`. Saved service-provider
  configurations appear as context. An active GDAP or DAP grant requires separate confirmation.
- **Cross-tenant sync** remains planned and reads `not_assessed` with `wave_2_planned`.
- Two existing grants are worth knowing: `admin.directory.user.security` is write-capable and the product calls only
  `tokens.list`; `MailboxSettings.Read` gives rule metadata, and keywords are reduced to counts before anything is written.

## Waivers

Breach findings use stable ids, so a waiver can accept a legitimate case (a planned credential rotation, an expected
backup tool, a new IT administrator). The report uses the remaining open findings and the recorded coverage to
determine the signal's status.

## Synthetic proof

`scripts/breach-proof.py` replays a generated synthetic corpus offline and scores each tenant against the generator's
labels. A gap variant passes only when the named signal row exists in the sweep block and reads the labelled status
and reason (`partial` or `not_assessed`); a missing row, `clear`, `found` or a different status or reason fails the
proof as a gap mismatch. The scorer also checks the severity and affected object where the label specifies them.
For example, a recent edit to a Conditional Access policy with an old exclusion must still produce the medium
finding. The earlier "236/236" figure (236 of 236 planted signals found, 109 gap reads reading partial or not assessed)
is a historical result from a scorer that accepted a missing gap row.
