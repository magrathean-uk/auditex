# Auditex Customer Handoff Guide

Use this guide when preparing audit evidence for an enterprise customer, legal reviewer, or internal assurance review.

## Handoff Rule

Create each pack in a fresh directory. Review its contents and send it through the customer's approved evidence channel only after integrity verification. The verifier does not prove that every file is safe to disclose or that the audit is complete. Do not send local auth material or credential material of any kind.

Say what the pack is when you hand it over: evidence from an automated, read-only run on the date shown, limited to what the run could read. It is not a certificate, an assurance opinion or legal advice, and the recorded coverage gaps are part of the result.

The pack holds personal data about the tenant's users. Send it only to people the tenant owner has agreed may see it, keep it no longer than the engagement needs, and delete your own copies when the customer asks or the engagement ends.

A pack is tied to the run it was built from, so `customer-pack` first checks that the run directory still matches the hashes recorded when the run was finalized (`bundle-hashes.json`) and that it validates as it stands now, whatever its `validation.json` says. If a file changed or is missing, or the bundle no longer validates, it refuses to build the pack (see "If The Run Directory Changed").

## Create The Pack

```bash
auditex report customer-pack <run-dir> --output-dir customer-pack
auditex report verify-pack customer-pack
```

`--output-dir` must be a new or empty folder, or a folder that holds only a pack written earlier. Rebuilding into an earlier pack replaces or removes only that pack's own files, each checked against the digest it had when the folder was checked. A file saved into the folder while the rebuild runs is never deleted: one at a path the new pack does not write stays where it is, and one at a path the new pack writes, or an earlier pack file edited meanwhile, stops the rebuild with status 2 and is left as it is. If the folder holds anything the earlier pack's `pack-manifest.json` or `checksums.sha256` does not list (a note you added at the top level or under `source-artifacts/`, an extra folder, a link), `customer-pack` refuses before changing anything, names the first such item relative to the pack and exits with status 2. Your files stay exactly as they were. Choose a new, empty output folder, or move the item out first. A folder that holds other files and no pack is refused the same way.

The verifier must return:

```json
{
  "valid": true,
  "issue_count": 0
}
```

If verification fails, recreate the pack from the run directory. Do not edit generated pack files by hand.

### If The Run Directory Changed

`auditex report customer-pack` exits with status 2 and writes nothing when the run directory no longer matches its hash manifest, or does not validate when checked again:

```text
auditex report customer-pack: refusing to create a customer pack from <run-dir>: 1 artifact(s) changed and 0 are missing since the run was finalized.
auditex report customer-pack: refusing to create a customer pack from <run-dir>: The bundle does not validate as it stands (2 error(s)).
```

Run `auditex report handoff <run-dir> --format json`. `handoff_status` is `unusable` and `status_reasons` says why:

- `bundle_integrity_mismatch`: `integrity.modified_paths` and `integrity.missing_paths` name the files that changed or are gone. A SQLite sidecar planted beside `index/evidence.sqlite` (`index/evidence.sqlite-wal`) counts: SQLite would replay it over the hashed index, so `integrity.unexpected_paths` names it and no consumer reads it.
- `bundle_integrity_invalid`: `bundle-hashes.json` is unreadable, or it was deleted. A run that lost it is never read as "from before the manifest existed": the run manifest still lists it, or says the run was finalized under contract `2026-10-22` or later, which writes it (`integrity.manifest_missing` is true and the summary says the file is missing).
- `recomputed_validation_failed`: `contract.recomputed` shows the validation as it stands now, and `issue_codes` which checks failed. A bundle can pass the hash check and still fail this one if someone rewrote the hash manifest to match an edit.
- `legacy_unresolved_refs`: every failure is a `legacy_unresolved_ref`, an evidence reference written by a version before references had to resolve. That is an old bundle, not a sign of editing; the pack is still refused, and the explorer says "Legacy evidence references do not resolve". Rerun the audit with the current version.

For a changed run, restore the files from the original run, or rerun the audit and hand off the new run. Do not regenerate `bundle-hashes.json` to make the check pass: that discards the one record of what the run produced. `handoff` and `report explorer` still work on a changed run and say so (a `bundle_integrity` or `contract_validation` limitation, a banner on the explorer page), so you can see what changed before deciding.

A run finalized before the hash manifest existed (contract older than `2026-10-22`) has `integrity.status: absent`. The pack is still built if the run validates, and records that the run could not be checked.

Reports written into the run after it was finalized (`reports/explorer.html`, `reports/rendered-report.*`, `reports/handoff.md` and the other named outputs) are not hashed and are never copied into a pack. The handoff lists them as a limitation (`unhashed_outputs`, so `ready_with_limitations`); regenerate them from the run before relying on one.

## Pack Contents

The pack includes:

- `README.md` lists the checks, the audit outcome and the file to open for each question.
- `handoff.md` and `handoff.json` - audit status, contract status (including the validation recomputed when the handoff was built), bundle integrity, safety, quality gate, blockers, and review commands.
- Accepted-risk review is part of handoff. Expired accepted risks are treated as stale and should block sharing until re-approved or removed.
- `report.md` opens with the [run summary](#reading-the-report) and up to three priorities.
- `reports/report-pack.json` inside `source-artifacts/` now carries both raw `citations` and typed `citation_summary`. Pack verify checks that those stay aligned with proof rows.
- `reports/report-pack.json` also carries `reviewer_index` with `start_here`, `prove_this`, and `known_limits` for the review guide, evidence to check and known limits.
- Generated helper JSON files like `handoff.json`, `api-calls.json`, `permissions.json`, and `proof-table.json` also keep `citations` and `citation_summary`. Pack verify checks those too.
- `api-calls.md` and `api-calls.json` - API call ledger: the declared calls and, for runs with a transport ledger, every Graph, Teams REST and SharePoint admin REST request and every command the audit log recorded and any call outside the declared set. For Google Workspace it says the list is declared, not observed. For an offline replay (the demo, a saved sample) it says the evidence was replayed from the named file with no tenant contact, and never that the flags were observed in a transport log.
- `permissions.md` and `permissions.json` - required, observed, and missing permission ledger. A total of missing permissions stands alone only when every collector's permissions were checked. Otherwise the line says how many collectors were not checked, and a missing permission can still be found there.
- `proof-table.md` and `proof-table.json` - finding-to-evidence proof rows.
- `ce-plus-practice.md` and `ce-plus-practice.json` - the CE+ practice run (`auditex report ce-plus`), present when the run carries a Cyber Essentials section: evidence observed, what is unknown or outside tenant evidence, the next proof to gather and what the CE+ assessor must witness. It is not an assessment. It has no as-of date, so its evidence age reads "age not established" and a re-written pack is identical.
- `source-artifacts/` - selected customer-safe source artifacts copied from the run, including `bundle-hashes.json`, the SHA-256 of every artifact of the run as it was finalized. `verify-pack` checks its SHA-256 against `integrity.manifest_sha256`, whatever integrity status the pack's own manifest claims, and that every other source artifact is listed in it. Those other copies are not the run's own bytes: `source-artifacts/run-manifest.json` has local paths made pack-relative (the run folder name, `<local-path>/<file name>`; `transformed: pack_relative_paths`), and every other JSON file is redacted (`transformed: customer_pack_redaction`). The row of each in `pack-manifest.json` carries `source_sha256`, the hash of the run's own file, so `bundle-hashes.json` names the run's file and does not cover the copy.
- `checksums.sha256` - SHA-256 list of the pack's files. It is stored inside the pack and is not signed, so `verify-pack` detects corruption and edits that were not also re-hashed; it does not authenticate who produced the pack. When origin matters, send the SHA-256 of this file and the SHA-256 of `bundle-hashes.json` (the handoff's `integrity.manifest_sha256`) to the customer through a separate channel; `verify-pack` prints both as `digests` and takes the values received back with `--expect-checksums-sha256` and `--expect-manifest-sha256`; `expected_digests` in the result shows which values were compared. An empty or malformed value stops the command with status 2, so a missing variable in a script never passes as a check. Without them it can only say the pack agrees with itself; the manifest digest shows which run the pack came from, and the checksums digest is the one that covers the copies: a pack whose report or findings were rewritten and re-hashed passes with the manifest digest alone. Always send the checksums digest; `notices` in the result says when the copies were not covered by a value received separately.
- `pack-manifest.json` - pack manifest with generated and source artifact hashes, plus figures copied from `handoff.json` and `permissions.json`. It is written last, so `checksums.sha256` has no line for it. `verify-pack` checks that every file it lists has such a line and that every copied figure equals its source. To cover the manifest itself, send its SHA-256 too and pass it back with `--expect-pack-manifest-sha256`.

In `handoff.md`, **Original SHA-256** identifies the file in the auditor’s run. In `README.md`, **SHA-256 in this pack**
identifies the copy you received. Masking can change the file and its hash. Use `checksums.sha256` to check the copy.

## Review order

1. Run `auditex report verify-pack <pack-dir>` and check that it reports no issues, including `unexpected_file`.
   To check the source of the pack, compare the printed digests with values received through a separate channel.
2. Open `handoff.md` for the run status, limitations, blockers and stale accepted risks.
3. Check the contract status in `source-artifacts/validation.json` and the bundle integrity in the README and
   `handoff.json`. Look for `verified`.
4. Check the read-only and content-read statements in `source-artifacts/data-handling.json`.
5. Open `report.md` for the run summary, priorities and findings.
6. Match findings to their evidence in `proof-table.md`.
7. Compare the declared calls in `api-calls.md` with the requests and commands in the audit log, where available.
   Google Workspace runs list declared calls only.
8. Check `permissions.md` for missing scopes, roles or licences and the number of collectors left unchecked.

## Reading the report

The Markdown run summary and the top of the HTML report identify the tenant, provider, run and handling profile.
**Evidence as of** gives the recorded evidence date. Otherwise **Run created** and, where available, **Resumed**
show when the run took place. A missing date reads “not recorded in this bundle”.

Check the **Result** before reading the findings. If an integrity warning appears, establish why files changed,
went missing or could not be checked before relying on the report.

| Result | What the run establishes |
| --- | --- |
| Complete | Run status is `ok` and the run read every recorded surface in full. |
| Complete for the selected collectors | The result applies to those collectors only. **Not selected** lists the others, including opt-in collectors. |
| Complete for what was read | The bundle records coverage by surface but leaves the collector selection unknown. |
| All planned reads finished | A **Sampled list** gives the row count and limit. Records past that limit remain unchecked. The report also flags any Power BI or Power Platform policies that still need `auditex assess`. |
| Incomplete | Some reads failed, stopped early or were skipped. A check without enough evidence stays `not_assessed`. |
| Unknown | The run status is missing, or an `ok` run lacks coverage by surface. Treat the results as incomplete. |
| Access check only | A probe tested access. It judged no rules. |

A count of zero requires a recorded count or a readable, empty findings section. If the report cannot read
the findings file, it identifies any count taken from the summary. An incomplete run with zero findings
gives no assurance about the missing evidence. If the count is unknown, the report says so.

Coverage comes from the summary or, if omitted there, the run manifest. **Unavailable source** names up to five
collectors with their surfaces and error classes and counts any others. A collector that finished on the same
surface only appears here when an older bundle cannot distinguish it from the ones that failed. **Next action**
links to the recorded gap or blocker in HTML when available. Expand **Not selected** to see the collectors
outside the run. The print view includes the list. Check the affected reads before rerunning the audit.

**Priorities** follows the order of Next Actions, falling back to Action Plan when there are no next actions.
Where titles repeat, the report shows the affected account or object if that distinguishes the actions.
In HTML, select a title to reach the full action. **Evidence for priority 1** points to a supported reference
that resolves to a record for that finding. If there is no verified match, the report labels the reference
as general coverage evidence. The original records stay with the auditor.

Findings are ordered by severity, then title. Each shows the affected objects, impact, remediation and full
identifiers where recorded. A waiver shows its expiry date. An expired waiver reads
`accepted_risk (waiver expired <date>)` and the finding counts as open. **Baseline Alignment** counts controls
by status and gives the recorded reasons for those left unassessed.

The [output contract](../reference/output-contract.md) describes which evidence can support a result.

## Explaining Partial Runs

A partial run is acceptable only when limitations are explicit. `handoff.md` and the pack `README.md` print the run
status, and a run whose status is not `ok` is never `ready`: `handoff_status` is at best `ready_with_limitations`, with
a `run_status` limitation. The pack must show:

- which collectors ran,
- which collectors were blocked,
- why each blocked surface failed,
- whether the blocker is permission, role, license, service absence, tenant policy, local tool, runtime, or unverified,
- which findings are proven and which claims are unsupported.

Do not remove blockers from the pack. They are part of the audit result.

## Explaining Read-Only Behavior

Point reviewers to:

- `data-handling.json`,
- `api-inventory.json`,
- `audit-plan.json`,
- `validation.json`,
- `api-calls.md`.

These artifacts show whether Auditex attempted writes or body/file content reads. Audit-plane validation fails if recorded tenant writes or content reads are present.

## Evidence Proof Rules

Every finding should have:

- finding ID,
- rule ID,
- severity and status,
- affected object,
- evidence reference,
- artifact path,
- artifact kind,
- collector,
- record key,
- optional JSON pointer or endpoint.

If a finding has no proof row, treat it as unsupported until fixed.

A proof row is `supported` only when its evidence reference resolved: the artifact is a file inside the run, and the record (or JSON pointer) it names is in that file. A row that did not resolve is `unsupported` and carries `unresolved_reason`. Each row also carries `content_hash` (the SHA-256 of the artifact it cites, which matches the entry in `bundle-hashes.json`) and `collected_at`, so a reviewer who holds the run folder can open the cited record and confirm they are looking at the file the finding was built from. The pack does not contain the cited records: `normalized/` stays with the original run, and the pack's `README.md`, `handoff.md`, `report.md` and `proof-table.md` say so. A pack reader asks the auditor for a record and compares its SHA-256 with the pack's copy of `bundle-hashes.json`. A finding's `confidence` is `high` only when every one of its references resolved; treat `medium` and `low` as needing a human to find the evidence. `report_qa.unsupported_claims` lists the findings with no resolved reference; none should remain before handoff.

## Customer Questions

### Did Auditex read emails or files?

No audit path should read Gmail bodies, Drive file content, Exchange mailbox bodies, SharePoint file content, or OneDrive file content. Confirm through `data-handling.json` and `api-inventory.json`.

### Did Auditex change the tenant?

No audit, probe, report, export, MCP audit, or pack verification path should mutate a production tenant. Confirm through `api-inventory.json` and validation.

### Why are broad scopes listed?

Some provider APIs expose read settings behind broad OAuth scopes. Auditex records this as scope risk and still uses read calls only.

### Can the customer reproduce the report?

Yes, from the same run directory: the reports are rendered again from the stored evidence, without contacting the tenant. A report rendered from a run folder that changed after it was finalized says so in its first lines. A new run against the tenant can differ, because the tenant changes. Keep the run directory and pack together. Use `auditex report render`, `auditex report api-calls`, `auditex report permissions`, and `auditex report proof-table` against the run directory.

## Handoff Checklist

- Inspect the actual run's `validation.json` and contract status. An unrelated offline contract smoke does not validate this customer run.
- Generate the customer pack.
- Run `auditex report verify-pack`. This now also checks that the copied `report-pack.json` still carries citation rows.
- Confirm `pack-manifest.json` and `handoff.json` agree on validation summary and reviewer summary.
- If pack verify reports `stale_accepted_risk` (it compares each waiver's end date with today, not with the day the pack was written), stop handoff and refresh the acceptance decision before sharing.
- Confirm `data-handling.json` says read-only and no content reads.
- Confirm the actual run's `validation.json` is valid and coverage limitations are explained.
- Confirm no local auth files are inside the pack.
- Confirm customer-safe source artifacts are present.
- Confirm every high or critical finding has proof-table evidence, with every row `supported`.
- Confirm `handoff.json` shows `handoff_status` other than `unusable`, `integrity.status` `verified` and `contract.recomputed.valid` true with `matches_validation_json` true. A pack cannot be built from a run that no longer matches its hash manifest or no longer validates.
- Send through the approved evidence channel.
