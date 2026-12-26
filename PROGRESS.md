# Progress

Where development stands on 25 December 2026, for whoever picks it up next. A ticked item is on `main`. What changed for users is
in [CHANGELOG.md](CHANGELOG.md) under "Unreleased", and the output contract holds what changed for tools that read a run.

Nothing after `2026.12.1` is released.

## Done since 24 December 2026

### Reports and what is shared

- [x] Results page laid out for working through a run (#289)
- [x] The report and `auditex assess` give the same answer on mail records (#290)
- [x] The domain of a DNS read is masked in everything that is shared (#291)
- [x] People that the shared output still named are masked (#295)
- [x] MS.TEAMS.5.1 to 5.3 point to the org-wide app settings in the Teams admin center (#307)

### Answers that were not true

- [x] A run is partial when a read was never made (#292)
- [x] Five identity rules no longer pass on what they did not see (#294)
- [x] A run is complete only for what it set out to read (#296)
- [x] CIS 5.1.5.4 is judged by the application password policy (#297)
- [x] An unread mail folder holds open only what it touches (#298)
- [x] An iPhone on iOS 17 is past end of life; iOS 15, iOS 16 and macOS 14 are unknown (#302, closes #306)

- [x] Conditional Access policy plans are read, no answer ignores an enabled rule there, and the gates do not pass on a withheld
  answer (closes #309)
- [x] Rules for the three Google Gemini policies, documented as differences from ScubaGoggles (closes #304)
- [x] The newer SharePoint and OneDrive default link settings withhold a pass that rests on the replaced ones (closes #305)

### Permissions, presets and guides

- [x] Run-bundle contract `2026-12-25` (#293)
- [x] The `full` preset reads everything that its permission plan grants (#297)
- [x] `guided-run`, `probe live` and the MCP tools take a collector preset, and a probe stays small in a large tenant (#301)
- [x] Texts and reads follow what Microsoft, Apple, CIS, MITRE and Google changed (#302)
- [x] The end-of-life table is checked against the vendors' pages, row by row (#302)
- [x] Notices for the vendored skill (#300)

### Last round, in the pull request that adds this file

- [x] MS.TEAMS.5.1 to 5.3 no longer pass or fail on app permission policies after a certificate sign-in
- [x] CIS 2.1.10 asks for a DMARC failure report address, as version 7.0.0 does, and excuses a domain that sends no mail
- [x] Warnings for what depends on Microsoft's own SMS and voice MFA before it ends on 1 February 2027
- [x] The Dependabot rule that keeps `atheris` 3.1 out works (#302), and #299 is closed

## Open, each with an issue

- [ ] Map CIS Microsoft 365 Foundations 8.0.0 beside 7.0.0 (#303). Needs a full list of its numbers first: the CIS PDF, or published
  audit files. Several 7.0.0 numbers mean something else in 8.0.0, so nothing can be carried over unchecked.

## For the owner

- [ ] Decide on a release. Pushing a calendar tag publishes to PyPI and cannot be undone; the runbook has the steps.
- [ ] Turn the review rule on signed commits back on in the Greptile dashboard. It was switched off by mistake on 25 December.
- [ ] Rebuild customer packs that were made before #295: they can name people.
- [ ] On a lab tenant, look at how `SPO.Tenant` answers the four newer default link settings, and whether role 0 means not
  set (#305). Microsoft publishes no example answer. Until then an unexpected form reads `not_assessed`, never a pass.
- [ ] Take a new `gate-drift` baseline once, as the changelog says.
- [ ] Give the reader app `AuditLog.Read.All` where it was granted only the permissions of `auth_methods` (#302).

## Dates to keep in mind

| Date | What happens | Effect on Auditex |
| --- | --- | --- |
| End of January 2027 | Microsoft starts to switch Basic authentication for SMTP AUTH off by default | The manual says so (#302) |
| 1 February 2027 | Microsoft retires its own SMS and voice delivery for MFA; 1 July for Global Administrators and external users | Policies and accounts that depend on it get low findings now. After the date, check whether Microsoft's `isMfaCapable` still counts phone-only accounts |
| 31 March 2027 | Microsoft plans to enforce newer Exchange module versions | `auditex doctor` advises 3.10.1 |
| 23 June 2027 | The end-of-life table is 180 days old | Releases without an end date read unknown until it is checked again |

## Never run here

- A live tenant. Every test uses synthetic data.
- The PowerShell tests, so `Get-MessageTraceV2` is checked as a command line only.
- OPA, ScubaGear and ScubaGoggles parity.
- Two tests that need a user that is not root: the `[read-only]` cases in `tests/test_index_unproved_storage.py` and
  `tests/test_composed_guard_regressions.py`.
