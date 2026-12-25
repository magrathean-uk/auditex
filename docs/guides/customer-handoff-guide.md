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

- `README.md` - reviewer start point.
- `handoff.md` and `handoff.json` - audit status, contract status (including the validation recomputed when the handoff was built), bundle integrity, safety, quality gate, blockers, and review commands.
- Accepted-risk review is part of handoff. Expired accepted risks are treated as stale and should block sharing until re-approved or removed.
- `report.md` - report for customer review. It opens with "Read this first" (see "What The First Reader Sees").
- `reports/report-pack.json` inside `source-artifacts/` now carries both raw `citations` and typed `citation_summary`. Pack verify checks that those stay aligned with proof rows.
- `reports/report-pack.json` also carries `reviewer_index` with `start_here`, `prove_this`, and `known_limits` so customer reviewers can jump from posture to proof fast.
- Generated helper JSON files like `handoff.json`, `api-calls.json`, `permissions.json`, and `proof-table.json` also keep `citations` and `citation_summary`. Pack verify checks those too.
- `api-calls.md` and `api-calls.json` - API call ledger: the declared calls and, for runs with a transport ledger, every Graph, Teams REST and SharePoint admin REST request and every command the audit log recorded and any call outside the declared set. For Google Workspace it says the list is declared, not observed. For an offline replay (the demo, a saved sample) it says the evidence was replayed from the named file with no tenant contact, and never that the flags were observed in a transport log.
- `permissions.md` and `permissions.json` - required, observed, and missing permission ledger. A total of missing permissions stands alone only when every collector's permissions were checked. Otherwise the line says how many collectors were not checked, and a missing permission can still be found there.
- `proof-table.md` and `proof-table.json` - finding-to-evidence proof rows.
- `ce-plus-practice.md` and `ce-plus-practice.json` - the CE+ practice run (`auditex report ce-plus`), present when the run carries a Cyber Essentials section: evidence observed, what is unknown or outside tenant evidence, the next proof to gather and what the CE+ assessor must witness. It is not an assessment. It has no as-of date, so its evidence age reads "age not established" and a re-written pack is identical.
- `source-artifacts/` - selected customer-safe source artifacts copied from the run, including `bundle-hashes.json`, the SHA-256 of every artifact of the run as it was finalized. `verify-pack` checks its SHA-256 against `integrity.manifest_sha256`, whatever integrity status the pack's own manifest claims, and that every other source artifact is listed in it. Those other copies are not the run's own bytes: `source-artifacts/run-manifest.json` has local paths made pack-relative (the run folder name, `<local-path>/<file name>`; `transformed: pack_relative_paths`), and every other JSON file is redacted (`transformed: customer_pack_redaction`). The row of each in `pack-manifest.json` carries `source_sha256`, the hash of the run's own file, so `bundle-hashes.json` names the run's file and does not cover the copy.
- `checksums.sha256` - SHA-256 list of the pack's files. It is stored inside the pack and is not signed, so `verify-pack` detects corruption and edits that were not also re-hashed; it does not authenticate who produced the pack. When origin matters, send the SHA-256 of this file and the SHA-256 of `bundle-hashes.json` (the handoff's `integrity.manifest_sha256`) to the customer through a separate channel; `verify-pack` prints both as `digests` and takes the values received back with `--expect-checksums-sha256` and `--expect-manifest-sha256`; `expected_digests` in the result shows which values were compared. An empty or malformed value stops the command with status 2, so a missing variable in a script never passes as a check. Without them it can only say the pack agrees with itself; the manifest digest shows which run the pack came from, and the checksums digest is the one that covers the copies: a pack whose report or findings were rewritten and re-hashed passes with the manifest digest alone. Always send the checksums digest; `notices` in the result says when the copies were not covered by a value received separately.
- `pack-manifest.json` - pack manifest with generated and source artifact hashes, plus figures copied from `handoff.json` and `permissions.json`. It is written last, so `checksums.sha256` has no line for it. `verify-pack` checks that every file it lists has such a line and that every copied figure equals its source. To cover the manifest itself, send its SHA-256 too and pass it back with `--expect-pack-manifest-sha256`.

## Reviewer Order

1. Read `handoff.md`.
2. Check `source-artifacts/validation.json` and contract status, and that the README and `handoff.json` show bundle integrity `verified`.
3. Read `source-artifacts/data-handling.json` to confirm read-only and no-content-read assertions.
4. Read `report.md`: "Read this first" at the top, then the reviewer index and executive summary.
5. Read `proof-table.md` for evidence behind each finding.
6. Read `api-calls.md`: the declared calls, then the calls the audit log recorded (and any outside the declared set). Google Workspace runs are declared, not observed.
7. Read `permissions.md` to see missing scopes, roles, or licenses, and for how many collectors they were not checked.
8. Use `checksums.sha256` or `auditex report verify-pack` to verify integrity, and check that `verify-pack` reports no `unexpected_file`.

## What The First Reader Sees

`report.md`, and the HTML report rendered from the same run, open with a "Read this first" block, above the summary
figures and any finding or remediation text. In the HTML report the block is followed by four labelled figures and
then the findings register. The Markdown and HTML say the same thing in the same words:

- **Integrity**: only when the run folder fails its integrity check: a file changed or is gone since the run was
  finalized, or its hash manifest cannot be read. Do not rely on such a report before the cause is known.
- **Result**: `complete` (the run status is `ok`, coverage per surface is recorded and every surface was read in
  full), `complete, no findings` (an empty result from complete reads, not a skipped check), `complete for the selected
  collectors` (the same, but the run selected only some of the collectors, which a **Not selected** line names; the
  report is no clear result for the rest of the tenant), `complete for what was read` (the bundle does not record which
  collectors were selected), `access check only` (a probe, which judges no rule), `all planned reads
  finished, but some lists were read only up to a row limit` (each such list is named in a **Sampled list** line with
  the rows read and the limit; records past the limit were not read), `all planned reads finished, but some policies
  were not judged` (the run read Power Platform or Power BI, whose SCuBA policies only `auditex assess` judges; the
  limitations name them too), `incomplete` (some reads
  were blocked or skipped; every rule that could not be judged from complete data is reported as `not_assessed`, never
  as a pass) or `unknown` (the bundle records no run status, or records `ok` without coverage per surface, as older
  bundles do; treat every result as incomplete). Coverage is read from the summary, else from the run manifest, so
  excluding the summary section does not turn a partial run into a complete one. "No findings" is said only from a
  recorded finding count or an included, empty findings section. An incomplete or unknown run with no findings says
  that this is not a clear result.
- **Scope**: the platform, tenant, run id and, when recorded, whether it was a live or offline run.
- **Date**: the evidence date for Google Workspace (`as_of`), otherwise when the run was created; "not recorded in
  this bundle" when neither is there.
- **Coverage**: how many surfaces were read in full, and each one that was not, with its status.
- **Unavailable source**: on an incomplete run, each collector that could not be read in full, by its exact id (for
  example `google_gmail_settings`), with its surface and error class. A collector of the same surface that finished is
  not named, unless an older bundle does not record which ones finished. The first five are named; the rest are counted
  and listed further down the report.
- **Next action**: on an incomplete run, restore those reads and run the audit again; until then the rules that
  depend on them stay `not_assessed`. It names the section of that report that gives the reason for each: Coverage
  Gaps in Markdown, Summary (`coverage_gaps`) in HTML, or Blockers; no section is named when the report has none.
- **Evidence**: one place to start checking, the first proof-table artifact and record, else the reviewer index's
  first artifact, else `summary.json`.

Under "Baseline Alignment", both formats count the controls of each framework by status and list the controls that were
not assessed, with the recorded reason. A finding accepted under a waiver shows the date on which the waiver ends; one
whose waiver has ended reads `accepted_risk (waiver expired <date>)` and counts as open.

These states follow the evidence-eligibility table in `docs/reference/output-contract.md`. The block is rendered
text only: it adds no key to any JSON artefact and changes no evidence hash, so `checksums.sha256` and
`verify-pack` work as before.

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
