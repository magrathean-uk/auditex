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
| `not_assessed` | The signal could not be judged: the collector did not run, was blocked or failed, the section or audit window is absent, or a rule could not tell (hidden inbox-rule state, no Conditional Access modified time, no own tenant for consents). `reason` says what. This is never "clear". |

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
`subject_scoped` (Gmail settings were read for one mailbox, not the domain) and `wave_2_planned` (the signal is
catalogued but its rule is not built yet).
A found signal keeps any gap in `limits`, so you see what the run could not read. Findings from existing hygiene rules
that the catalogue maps to a signal appear as `supporting_finding_ids`; they do not make the signal `found`, except for
a signal with no breach rule of its own (the Gmail forwarding filter).

A run that never collected any breach evidence carries no block.

## What is and is not checked

- **Inbox rules** are read through Microsoft Graph as rule metadata only. Rules hidden through MAPI are not visible to
  Graph, so a clear mail signal cannot rule them out.
- **Audit retention** bounds the history. The directory audit log keeps 7 days on Entra ID Free and 30 days on P1 and P2.
  The Google Reports API keeps about 6 months. When a window is longer than what was read, the block says
  `retention_limited` (Microsoft 365) or `audit_span_short` (Google Workspace) with the span actually read; it never
  reports the unread days as clear. An unknown Entra licence is judged on 7 days and labelled `default`, not `licence`.
- **Delegation still active (Google)** is claimed only as of the end of the audit read ("not removed as of
  <time>"), and only when the removal stream itself was read in full to within an hour of the run.
- **Domain-wide delegation (Google)**: no Admin SDK endpoint lists delegated clients. The sweep reads the authorise and
  remove events, so a grant older than the retention is invisible, and the block names the span read.
- **Conditional Access exclusions** are judged from `modifiedDateTime` in wave 1: any edit to a policy moves it, so a
  recent edit with an old exclusion matches. That is why it is a medium finding.
- **Planned signals** (partner relationships, cross-tenant sync) read `not_assessed` with `wave_2_planned`.
- Two existing grants are worth knowing: `admin.directory.user.security` is write-capable and the product calls only
  `tokens.list`; `MailboxSettings.Read` gives rule metadata, and keywords are reduced to counts before anything is written.

## Waivers

Breach findings use stable ids, so a waiver clears a legitimate case for good (a planned credential rotation, an expected
backup tool, a new IT administrator). The signal then reads `clear` or `found` on the remaining findings.
