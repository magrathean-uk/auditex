# Changelog

All notable changes to Auditex are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). From 2026.12.0 the project uses calendar versions,
`YYYY.M.N` (year, month without a leading zero, release number within the month from 0), tagged without a `v`;
releases up to 2.7.1 used [Semantic Versioning](https://semver.org/spec/v2.0.0.html) and `vX.Y.Z` tags, which stay as
they are. The run-bundle contract has its own
date-based version, `CONTRACT_VERSION` (see `docs/reference/output-contract.md`).

## [Unreleased]

Many checks used to read as a pass, complete or clear when their evidence was missing. They no longer do, so a tenant
that has not changed can show new findings, more `not_assessed` controls and more `partial` runs than before. The
run-bundle contract is now `2026-12-25`: `schema_contract_version` in `run-manifest.json` and `contract_version` in
`validation.json` say so. Runs of earlier versions stay readable and comparable. What a tool that reads runs should check
is listed under "Contract history" in `docs/reference/output-contract.md`.

### Verdicts that change

- **CIS Microsoft 365 Foundations 8.0.0.** Reports and Explorer show a separate v8 baseline with nine mapped controls.
  New checks cover the Global Administrator count, admin consent safeguards, MFA authentication strengths, and
  SharePoint sharing settings. The authentication checks require one enabled policy covering all resources.
  Exclusions that require documentary review, incomplete evidence and unread policy plans can leave verdicts open (#303).
- Power BI requires a complete group GUID. Power Platform DLP coverage requires non-blank environment identifiers.
  Google service states must use ASCII. Malformed values in these checks yield `not_assessed` when they leave the
  rules without enough evidence to decide (#446).
- **SCuBA evidence.** Teams federation with malformed partner domains or conflicting allow-list aliases stays unknown.
  Google group coverage cannot prove administrator sign-in when a member read failed. Duplicate Microsoft 365 settings
  must agree on JSON types. Malformed cloud discovery withholds only the SCuBA answers that depend on the cloud.
- **MFA baseline controls.** An older or incomplete MFA record can no longer pass a narrower control when that control's
  own administrator, phishing-resistant or single-policy verdict is missing or unreadable.
- **Identity verdicts.** Conditional Access policies that share guest exclusions no longer establish complete MFA or
  legacy authentication coverage. Conflicting authentication strengths and empty combinations withhold MFA evidence,
  and repeating a single factor does not establish MFA. Unreadable consent assignments cannot establish restricted consent.
- **ScubaGear reference results.** Conflicting verdict rows are recorded as `not_assessed`. Results files with duplicate
  fields are unreadable, and both export formats apply the configured verdict map consistently. The manual control is
  listed under the shipped catalogue.
- **ScubaGear export evidence.** Ambiguous privileged-user identities and repaired configuration are withheld. Every copy
  of a repeated accepted-domain section is validated. Conflicting tenant identifiers prevent results binding.
- **MFA.** A Conditional Access policy that exempts locations, trusted ones included, no longer counts as enforced MFA;
  neither does one with an application filter, or with terms of use as an alternative to MFA. Role policies no longer
  cover an administrator who is only eligible for the role in Privileged Identity Management. Both raise high findings.
  A condition that Auditex does not read makes the verdict unknown. Listed emergency access accounts no longer make
  administrator MFA read as not enforced.
- **Conditional Access policy plans.** Microsoft Entra applies the enabled rules of a policy plan (preview) beside the
  Conditional Access policies, and Auditex did not read them. It now reads whether a rule is enabled, and does not judge
  what the rule requires. A pass that rests on the policies stays. Where a rule is enabled, or the plans could not be read
  in full, a failed MFA, administrator MFA, legacy authentication or risk policy check becomes `not_assessed`, and so does
  a not met answer of the ten SCuBA Conditional Access policies. `auditex gate` and `gate-drift` do not pass a run on such
  an answer. The emergency access check passes only when the run read that no plan rule is enabled. A tenant that
  Microsoft Graph does not offer the plans to is judged on its policies alone. The read needs no new permission, and a
  refused plan read does not make a run partial (#309).
- A run from before the plans were read keeps its failed Conditional Access checks, with a note in the finding. Its
  emergency access check reads `not_assessed` when it is assessed again.
- **SharePoint default sharing link.** Microsoft replaced the default link type and permission with settings for SharePoint
  and for OneDrive. The opt-in SharePoint admin read now keeps them. Where the older setting is compliant and a newer one
  disagrees or cannot be read, MS.SHAREPOINT.2.1v1 and 2.2v1 are `not_assessed` in place of met, and so is CIS 7.2.7 for
  the link type. A newer setting never makes a pass by itself, and a failed older setting still fails (#305).
- **Administrators and accounts.** Disabled Global Administrators do not count towards the minimum, and having none is a
  finding. An account whose state is unknown does not make up the minimum. Accounts without a creation date are judged
  on their last sign-in.
- **Google Workspace.** A unit inherits a setting from the nearest unit above it, not only from the top one.
- **Google 2-step verification in older evidence.** Older samples and runs can hold the 2-step verification settings under
  their older names, such as `allow_enrollment` for `allowEnrollment`. GWS.COMMONCONTROLS.1.1 to 1.5 did not see those
  and judged Google's default instead: with enrolment off for the whole organisation, 1.2 was met. Both names now get the
  same answer, in a saved run too when it is assessed again. Settings under the current names are judged as before (#361).
- **Mail records.** Several SPF records, or a revoked DKIM key, no longer pass. The report now judges
  SPF and DMARC on the `*.onmicrosoft.com` domain, as `auditex assess` does, so a tenant that never published a DMARC
  record for it gets a high finding and fails CIS 2.1.10 and MS.EXO.4.1v1, 4.2v1 and 4.4v1.
- **Application passwords.** CIS 5.1.5.4 asks for a cap on the lifetime of application passwords. It passed whenever no
  secret was valid for more than two years, with or without a cap. It now follows the app management policies: a tenant
  without an enforced cap of 180 days or less fails it, with a new medium finding.
- **Breach sweep.** Excluding a Global Administrator who is not an emergency access account, or guests, from a policy is
  reported. A cut audit log keeps the changes that were read, and old evidence no longer reads as clear. The Google
  Workspace super administrator finding reports and cites the most recent grant within its review window.
- **Framework tables.** A rule whose input is missing is `not_assessed`, not a pass, also when the finding that says so
  was waived.
- **Attack routes.** A role limited to one unit or one application is no longer tenant-wide control.
- **Collection.** A reply without its list, a refused or cut read, and a read that was never made are recorded as gaps,
  in a live run, a probe and a replay.
- **Resumed runs.** The contract result is recorded after the new validation finishes. The manifest, summary and
  checkpoint use the same run ID even when the previous manifest left it blank.

### Things that now stop or fail

- The `full` preset reads five more areas: `directory_relationships`, `cross_tenant_access`, `app_credentials`,
  `intune_depth` and `mailbox_forwarding`. They are not opt-in, but the preset left them out. It needs three more read
  permissions: `MailboxSettings.Read`, `DeviceManagementApps.Read.All` and `DeviceManagementScripts.Read.All`. Until they are
  granted, a run with this preset is partial and exits 1, and `auditex gate` blocks it. To keep the earlier scope, add
  `--exclude directory_relationships,cross_tenant_access,app_credentials,intune_depth,mailbox_forwarding`. The profiles,
  and runs without the preset, do not change.
- With all three granted, a run with the `full` preset is still partial when the tenant has more than 100 security groups or
  applications. In a large tenant it also takes longer; the product manual gives figures.
- `auditex gate` and `gate-drift` block a run in which a collector read nothing at all, for example when no Teams token
  was available. `--allow-partial` still accepts such a run.
- `gate-drift` blocks when the current run is not newer than the baseline.
- The first `gate-drift` against a baseline of an earlier version can fail on a tenant that did not change, for example
  on the DMARC record of its `*.onmicrosoft.com` domain, which was not judged before. Take a new baseline once.
- `auditex notify send --execute` exits 1 when the message did not reach everyone.
- A Microsoft 365 live run refuses an unknown name in `--collectors` or `--exclude`, a `--since` or `--until` that is no
  usable time window, a missing `--env` or `--config` file, a run name that is already used, a run folder that another
  process is writing, and a run folder that was started with another tenant.
- An offline replay refuses a sample that holds no collector of its provider.
- `--include-exchange` is refused: it only added a collector that reads nothing.
- `gate-drift` fails when a finding in both runs rose in severity to or above the threshold.
- A waiver file with an unknown field does not load.
- CSV, SARIF and OSCAL exports are refused when the run's findings cannot be read.
- Webhook, Jira and GitHub addresses must be `https://` and hold no login, and redirects are not followed.
- An assessment check with more than 16 control IDs is refused, and so is a comparison that would repeat more than
  200,000 resource IDs of one assessment.
- A Google run stops before collection when the signed-in Workspace does not hold the domain given with `--domain`, and
  before sign-in on an unknown collector name or a run name already used. An OAuth run that cannot
  check the domain warns and records it as `workspace_identity` in `auth-context.json`.
- Setting up with `--install-tools` and no terminal stops when the Exchange module is missing. When there is a terminal,
  set-up installs version 3.11.1 and PowerShell asks before it uses the gallery.
- `auditex probe live --surface windows365` reads Cloud PCs, provisioning policies and user settings from Microsoft Graph
  v1.0 instead of beta, so `raw/windows365.json` no longer holds the fields that only beta has.
- The three commands spend less time identifying Unicode marks at start-up. They use the same set of marks.
- Internal helpers that nothing called are gone, the module `azure_tenant_audit.catalog` among them. No command, option,
  output file or MCP tool changes. Code that imports Auditex as a library may need a change.
- Importing the engine package no longer loads the command line until it is needed. The same `main` function
  remains available from `azure_tenant_audit`.
- The GitHub notification asks for REST API version 2026-03-10 on github.com and ghe.com. A GitHub Enterprise Server
  address keeps 2022-11-28, because releases before 3.21 do not know the newer one.

### Fixed

- CE+ treats conflicting duplicate evidence as unreadable and asks for recollection when no rule entry can be read.
  The stale flag applies to tenant-evidence requirements (#402).
- External assessment imports preserve whitespace in join identifiers. Monkey365 uses the latest timestamp by
  UTC instant across its findings (#469).
- A malformed Home and Pro end-of-support date leaves Windows support unknown. Device summaries reuse a successful
  lifecycle lookup and evaluate it on the run's date (#418).
- Finding volume stays within the risk grade set by the most severe open finding or coverage gap. Each unread
  collector must have all its issues accepted before its coverage gap stops counting toward risk (#437).
- Notifications label Microsoft 365 and Google Workspace probes as access checks and explain their scope (#444).
- Stored local answers reject contradictory item and summary details. A reopened answer preserves the check codes
  from rejected model responses and validates its schema once. Model jobs share the prompt prefix (#440).
- The API inventory preserves repeated request selectors, recorded batch methods, and any non-read-only
  execution of a repeated command. An explicit empty declaration now reports observed Graph and command calls
  as outside the declaration (#395).
- Repeated grants in one directory audit event are assessed together for each service principal so all
  observed permissions contribute to the consent finding's severity (#405).
- Detection coverage withholds scores and findings for individual signals supported only by unreadable risk
  conditions, contradictory mailbox audit bypass counts, or failed sign-in log reads (#409).
- Teams federation distinguishes the full allow-all marker from domain text in an allow list.
  SharePoint sharing reuses enum mappings and reads legacy OneDrive settings in a single pass (#423).
- Safe Attachments fallback requires one Built-In Protection rule with readable exclusions. Safe Links leaves
  precedence unresolved when a partly scoped rule ties the covering rule and could change the verdict (#408).
- Google group posting requires an explicit moderation value before reporting unmoderated posting. Malformed
  2-step verification flags produce the same evidence diagnostic as missing flags. Gmail and external-sharing
  checks reuse finding metadata and prepared internal domains (#429).
- eDiscovery replay keeps only the reviewed case fields even when there are no child sections. Collection reads each
  distinct case once within the fan-out limit (#410).
- Google assurance groups SSO, policy, and activity evidence under their relevant surfaces (#400).
- Unreadable licensing entries no longer establish that an Intune licence is absent (#401).
- Invalid collector configuration, non-object service-account files, and PowerShell start failures return diagnostics (#386).
- The first collector checkpoint records its time window. Partial workload notices leave exit status to final validation,
  and a timeout preserves the output and resume hint even when a multibyte character is cut (#385).
- Bundle validation diagnoses malformed gap containers, legacy findings and report-pack findings (#522).
- Intune reads saved configuration pages once and shares completed update-ring assignment reads within a run.
  OneDrive enriches freshly decoded site rows in place and preserves the source site list (#379).
- Successful PowerShell reads decode JSON once, preserving the stderr checks and sensitive-output handling (#378).
- Identity Protection endpoint events report the final pagination outcome. Sign-in activity payload and coverage
  agree on whether an unreadable list was gated by a capability (#430).
- Intune treats unreadable assignment targets, settings and out-of-range sync times as unknown.
  A readable all-devices, all-users or group target still establishes assignment (#415).
- Administrator licence checks withhold verdicts on unreadable assignments and materially conflicting SKU rows.
  ID-only privileged roles keep their canonical names, and relationship replay retains readable evidence from
  repeated rows and reports incomplete relationship counts (#414).
- Google OAuth setup Markdown directs users to the desktop client's consent screen. The Microsoft 365 setup guide
  records optional Power Platform management app registration as broad access and displays its warning (#456).
- `auditex --help` starts faster. The command line loads the MCP summary and blocker readers only when needed.
- Assessments, reports and comparisons do less repeated work. A shipped file is taken from the first resource folder
  that holds it without a look at the others, and the check of the folders above a run file is cheaper for each read.
- Audit runs retain less data in memory while reusing Google Directory lists, building evidence gates and indexes,
  and sampling usage reports. Usage CSVs are still validated through the last row (#455).
- `auditex summarize`, `blockers` and `diff` now print their usage and exit 0 for `-h` or `--help` alone.
- A cached Google sign-in is never used for, or replaced by, another customer's OAuth client.
- A login in `.netrc` never replaces a token or reaches a service, on any client that Auditex uses.
- Reports name the policies without an explanation, the lists read only up to a limit and the reads that did not finish.
  A run that failed contract validation is announced as invalid, and a partial run is never handed over as ready.
- Shareable output masks Drive file IDs and links, and no longer masks names of inbox rules as people.
- Tenant text is escaped in SARIF, OSCAL and CSV, and more of it is fenced as data for MCP clients.
- A crafted assessment file cannot hang the comparison, and a customer pack cannot make the verifier read files
  outside it.
- Commands started by the MCP server, and `tenant-audit-full`, do not import modules from the working folder.
- A stopped MCP server ends by the signal it was sent; under load it could wait five seconds and exit with code 143.

### By area

#### Microsoft 365 identity, consent and policy rules

- Baseline alignment reuses registration evidence within each run. Administrator MFA evaluation reuses its role
  directory and skips the user-name lookup when shared exclusions are already accounted for.
- **Retirement of Microsoft-provided SMS and voice.** Microsoft-provided SMS and voice authentication retires from 1
  February 2027 (1 July 2027 for Global Administrators and external users; internal guests follow the February date). Two
  new low findings show what depends on it. `ca.strength_sms_voice_only` names each enabled Conditional Access policy
  whose authentication strength allows only SMS or voice: after the retirement it blocks the users it covers.
  `identity.mfa_phone_only` counts the accounts whose only MFA methods are phone methods and lists up to 25 of them with
  the date that applies. A supported telephony provider keeps SMS and voice working. Auditex does not read whether one is
  configured, and the findings say so. No MFA verdict and no benchmark control changes. When the run cannot tell,
  `ca.strength_sms_voice_only_unverified` or `identity.mfa_phone_only_unverified` says so with the reason. A replay of a
  bundle from an earlier version, which has no method names, gets the second one.
- The registration report is read with one more field, `methodsRegistered`: the names of the method types an account
  registered, without a phone number, address or key. No new permission is needed.
- The advice to register an MFA method, in the user finding and in the Cyber Essentials Plus practice actions, now asks
  for a method other than SMS or voice, preferably a passkey.
- Applications that hold high-privilege application permissions, such as Mail.Read or Directory.ReadWrite.All without
  a user, now raise a high finding, one per application. Expect new findings in tenants with such applications.
- The delegated consent rule reports every permission that the shipped classification rates High or Critical, for
  example Directory.AccessAsUser.All and EWS.AccessAsUser.All.
- The application consent rule can now pass: role grants are read from every Microsoft service with risky permissions,
  and owners for up to 1,000 service principals instead of ten.
- A cross-tenant default that blocks or allows only some users or applications is no longer reported as blocked or
  allowed for everyone. The rule reads not assessed and the targets are kept.
- The two automatic consent rules of the cross-tenant default are not assessed when Microsoft Graph returns no readable
  policy or Boolean for the setting. A non-object policy reply is a failed read. An unreadable partner trust override
  is named in `unreadable_trust_flags` in the raw evidence and remains unknown after inheritance is resolved.
- A mail flow rule that adds an outside address to the To line is reported as an external redirect.
- The mail-forwarding controls read not assessed when Exchange did not return the values behind them.
- The guest invitation controls fail when every member may invite guests, and read not assessed when the setting was
  not returned.
- CIS 5.1.5.1 and MS.AAD.5.2 passed in a tenant whose users may consent to any app when the grant was written
  `managePermissionGrantsForSelf...`, as Microsoft's own examples write it. Letter case no longer matters, and an
  assignment that Auditex does not recognise reads not assessed instead of no consent. A limited grant beside a policy
  that Auditex does not evaluate now fails both controls; they read not assessed.
- CIS 5.2.3.4 passed for users who registered only an MFA method that the authentication methods policy does not allow,
  for example SMS after it was switched off. The MFA registration findings now cover them, and the attack path rule counts
  them as accounts without MFA. Expect new findings, critical for a Global Administrator.
- New medium finding `consent_policy.app_password_lifetime_not_capped`: the app management policies do not hold every
  application and service principal to a password lifetime of 180 days or less. It decides CIS 5.1.5.4, by the same rule as
  MS.AAD.5.6 in `auditex assess`. A policy that returns no lifetime restriction fails in the report, while MS.AAD.5.6 stays
  not assessed. A cap of 181 days, which CISA accepts, leaves CIS 5.1.5.4 not assessed, and so does a policy that was not
  read. `app_credentials.secret_long_validity` still reports each long-lived secret, but no longer decides a CIS control.
- CIS 5.1.5.2 and MS.AAD.5.3 (admin consent workflow) read not assessed when Microsoft returned no readable switch. They
  passed.
- CIS 1.1.3 and MS.AAD.7.1 read not assessed in the report too when a group holds Global Administrator, because who is
  eligible for the group is not read. They passed when the group had a standing member. More than the allowed number of
  counted administrators still fails.
- An app secret without a start date is measured from today, so one that ends decades from now raises the finding on long
  validity.
- The rule on open Teams external access reads not assessed when it was not read whether user-level policies may replace
  the organisation-wide domain list, as MS.TEAMS.2.1 already did. It passed when the switch was missing.
- The Secure Score rule reads not assessed when the newest score that Microsoft returns is not usable, a score above the
  maximum included. An older score no longer stands in for it.
- The standing privilege rule names each permanent holder of a privileged role; one eligible assignment no longer
  clears it. Accounts listed with --break-glass-accounts are left out.
- A disabled Global Administrator no longer gets a critical finding for missing MFA registration.
- When it cannot be established whether administrators need phishing-resistant MFA, or MFA for every administrator
  role, the finding now says why.
- The rules on phishing-resistant MFA and on the full administrator role list read not assessed, not pass, when
  administrators need no MFA at all.
- The SCuBA role rules (MS.AAD.3.6 and 7.x) judge only the eight highly privileged roles of the baseline, not every
  role named administrator, so 7.2 no longer passes on Teams Administrators and 3.6 accepts a policy for exactly those
  roles.
- MS.AAD.5.5 to 5.7 read not met when the default app management policy is switched off, and not assessed when the
  switch was not read.
- MS.AAD.7.7 to 7.9 no longer pass when an alert is limited to critical emails; older runs without the notification
  level read not assessed.
- MS.AAD.7.1 to 7.3 and 7.6 to 7.9 read not assessed when a group holds a highly privileged role, because its PIM for
  Groups settings and eligible members are not read.
- The PIM role evidence is withheld with a named reason when an active assignment instance names no role, or when the
  role assignment list shows a holder that the instances do not.
- Administrator MFA no longer counts a role-targeted policy for an administrator who holds the role only for an
  administrative unit, because Conditional Access does not apply it to them.
- An administrator who holds a role both tenant-wide and for an administrative unit is always shown as tenant-wide,
  with both assignments.
- MS.SECURITYSUITE.1.3 reads not met for a Safe Attachments policy that is switched off; older runs without the flag
  read not assessed.
- Safe Links answers no longer skip a weaker rule for another group because recipient names are stored as
  placeholders, and a rule or preset with an unreadable state is not assessed instead of ignored.
- MS.SECURITYSUITE.3.2 reads not assessed when a DLP location has exceptions, sender groups or administrative units,
  or when a run did not count them.
- MS.EXO.7.1 passes only on a warning rule that covers all external mail; a rule with further conditions or exceptions
  reads not assessed. A rule that prepends only spaces or invisible characters to the subject warns nobody, so it no
  longer passes, Hangul fillers and the blank Braille pattern included. ScubaGear still passes it.
- MS.TEAMS.2.1 reads not assessed when user-level external access policies may replace the organisation-wide domain
  list.
- MS.TEAMS.5.1 to 5.3 read not assessed after a sign-in with a certificate, in Auditex runs and in imported ScubaGear
  exports. They read met or not met from the app permission policies. A certificate cannot read the org-wide app settings,
  and Microsoft says that the app permission policies no longer apply in a tenant that has moved to app centric management.
  Nothing in the run says whether the tenant has. ScubaGear still answers from the policies. An imported export without any
  app settings is answered from them only when its list of commands shows that the settings were read. Reports and packs of a
  run that an earlier version assessed keep the old answer until `auditex assess` runs again.
  When the settings are missing, the report now says where to check them in the Teams admin center and how to
  repeat a ScubaGear export with a user sign-in.

#### DNS and mail records

- Conflicting Exchange DKIM rows for a domain retain evidence that signing is disabled and report it once. Unreadable
  signing state or an unnamed authoritative domain prevents a clean assessment. Unreadable numeric text stays unknown.
- The public lookups close the connection of an answer that is longer than the limit or cannot be read to its end.
- A verified subdomain without a DMARC record of its own is judged by the policy it inherits from its parent domain,
  and no longer reported as having no DMARC.
- Google Workspace: an `http` or `https` report address without a host, such as `https:reports`, is malformed.
  GWS.GMAIL.4.1v1, 4.3v1 and 4.4v1 no longer pass on a DMARC record that relies on one.
- A `mailto:` report address without a mailbox or without a host no longer counts as a contact, so
  `dns_posture.dmarc_rua_missing` and `dns_posture.dmarc_ruf_missing` name such a domain.
- A DNS-over-HTTPS answer whose status is not a whole number, or whose truncation flag is not a yes or no, is unknown.
  It could read as "no record" before.
- The parent named beside an inherited DMARC record is the one whose record was selected. It could be a parent that was
  passed over because it publishes two records.
- New high finding `dns_posture.dmarc_policy_invalid`: a published DMARC record whose `p=` is missing or misspelt
  enforces nothing. It fails CIS 2.1.10, MS.EXO.4.1v1 and MS.EXO.4.2v1. The Google Workspace DMARC finding covers a
  misspelt policy too.
- A domain without one effective DMARC record no longer passes MS.EXO.4.2v1 and MS.EXO.4.4v1. New low findings
  `dns_posture.dmarc_not_reject` (the policy is quarantine) and `dns_posture.dmarc_rua_missing` (no address for
  aggregate reports) decide those controls for a published record.
- SPF and DMARC are judged on `*.onmicrosoft.com` domains too. The report left them out and still passed their controls.
  An administrator can publish the DMARC record in the Microsoft 365 admin center. The records that Microsoft runs
  there (DKIM, MTA-STS, TLS-RPT, BIMI), DMARC on a `*.mail.onmicrosoft.com` domain and a Microsoft domain that takes no
  mail are not judged, and a rule that judged no domain at all reads not assessed instead of pass.
- A TXT record that only begins like SPF, such as `v=spf1include:...` or `v=spf10`, or one with a space in front, is not
  an SPF record. It passed MS.EXO.2.2v3; the domain now has `dns_posture.spf_missing`.
- A DMARC record that does not begin with exactly `v=DMARC1`, such as `v=dmarc1` or one with a space in front, is ignored
  by receivers. It passed; the Microsoft 365 report now counts it as no record, and does not let the record of a parent
  domain pass instead.
- New low finding `dns_posture.dmarc_ruf_missing`: the DMARC record names no address at which the organisation can get
  failure reports. MS.EXO.4.4v1 and CIS 2.1.10 (v7.0.0) ask for one beside the address for aggregate reports, so a record
  with `rua` and without `ruf` no longer passes either control. CISA's address alone is no such contact, and neither is a
  web address: receivers send reports by mail. `dns_posture.dmarc_rua_missing` follows the same rule.
- A domain that says it sends no mail does not fail CIS 2.1.10 for missing report addresses, because CIS asks such a domain
  for `p=reject` only. Its whole SPF record is `v=spf1 -all`, no DKIM key was found and its DMARC policy is reject. When a
  failed SPF or DKIM lookup leaves this open, CIS 2.1.10 reads not assessed. MS.EXO.4.4v1 makes no such exception, so the
  findings stay open.
- A DMARC record that gives a tag twice, such as `p=none; p=reject`, leaves the rules that read this tag not assessed. The
  report used the last value, so the record could pass. A Google Workspace run says so in a `google.evidence_unknown`
  finding, also for a subdomain whose own record it could not read: it judged such a subdomain by its parent's policy.
- `auditex compare` and `gate-drift` judge a DNS finding on the record of its own domain. A finding is no longer called
  resolved because the later run did not judge that domain, and one unclear domain no longer hides what changed on another.
- The shareable exports and the customer pack show the domain of a DNS read as a pseudonym in every place that is built
  from the read: next actions, the list of API calls, blockers, collection gaps, resolver and MTA-STS fetch errors, the
  public footprint table and the finding on a federated domain. They showed its name, in some rows beside the pseudonym.
  A pack that was made earlier keeps the names, so make it again before you share it.
- The same goes for people. The shareable exports, the customer pack and the MCP comparison showed the owner's name of a
  OneDrive site, and the name of anyone whose name ends in a qualifier such as "(External)", has a separator or is very
  short, in the name catalogue and the directory relationships of the export. The name of such a mailbox was also readable
  in every finding on it, because Exchange uses it as the id. The account name of someone who has left stayed readable in
  the OneDrive address. All of these are pseudonyms now.
- Google account ids, and the ids of role assignments and consents, which hold the object id of the person in encoded form,
  are pseudonyms in shareable output too. A Google finding id there reads `<rule>:Id <digest>`.
- `AUDITEX_BREAK_GLASS_ACCOUNTS` reads `@file` as `--break-glass-accounts` does. It kept the path itself as an account and
  the customer pack showed it. A path without the `@`, beside other entries or inside the
  file now stops the run with exit status 2, for the option as well.
- An MTA-STS policy host with a certificate for another name is reported as a certificate error with urllib3 1.26 too. There
  it read as a host that gave no answer.
- An offline replay of a raw file from an earlier version keeps the earlier reading of its SPF and DMARC records.
- An SPF record with neither an `all` term nor a `redirect=` raises `dns_posture.spf_passthrough` and fails
  MS.EXO.2.2v3, because receivers treat it as `?all`.
- One failed DNS lookup no longer discards the other records of a domain: each record type is read on its own with one
  retry, and only the failed one stays unknown.
- A failed OpenID discovery lookup for one domain no longer withholds MS.AAD.9.1v1, MS.TEAMS.2.2v2, MS.TEAMS.2.3v2 and
  MS.TEAMS.4.1v1 when another domain states the tenant's cloud. A failed posture or discovery lookup no longer
  withholds the raw SPF, DKIM and DMARC records either.
- An MTA-STS policy file that could not be read (no connection, HTTP 429 or 5xx) is tried once more and then leaves
  the rule not assessed instead of being reported as an invalid policy. A certificate that does not verify is still
  reported.
- The public footprint lists every verified domain. Those past the first 25 show `not_looked_up`, and a federated
  domain among them raises its finding.
- An MTA-STS record without a valid `id` and a TLS-RPT record without a usable `rua` are reported as invalid records
  instead of counting as published.
- When two collectors read the authorization policy or the SharePoint settings and one read fails, the complete copy
  is used.
- Only a domain that Microsoft Graph or the Google Directory calls verified, with a true value, is looked up in DNS and over
  HTTPS. A domain whose flag is missing or is no yes or no could be looked up before. It now makes the domain list and the
  DNS collection partial: a DNS rule of the report that found nothing reads not assessed. The SCuBA answers on SPF, DKIM
  and DMARC stay when Exchange named the mail domains, and are not assessed when they rest on the Graph list.

#### SharePoint, mailboxes and Conditional Access

- Conditional Access graph records keep both directions for a target on both sides of a policy and preserve the
  relationships for each policy row that shares an ID. Rows without a usable ID make policy evidence partial.
- In a tenant with hundreds of domains, the check of an inbox rule takes less time, mostly for rules that only forward. A
  rule that deletes or hides mail from a named sender still builds one address list from all domains.
- Without `MailboxSettings.Read`, `mailbox_forwarding` raised two high findings and two blockers for every mailbox. A read
  that is refused for at least ten mailboxes, with none read, is now one of each, with the number of mailboxes. Every
  mailbox is still asked, because an app can be limited to some of them, and keeps its own coverage row.
- An inbox rule that moves mail to a folder left every mailbox check not assessed, and the run partial, when the optional
  `Mail.ReadBasic.All` was not granted. The run is complete now and names the gap. Only the checks that ask whether a rule
  hides mail stay not assessed; forwarding to outside addresses is judged.
- An inbox rule that forwards or hides mail, and whose on or off state could not be read, leaves its checks not assessed, those
  of the breach sweep included. They passed.
- The breach signal on forwarding and hiding inbox rules reads partial, not clear, when one of the checks it stands for could
  not be judged, for example because the recipients of a transport rule were not read.
- `auditex compare` and `gate-drift` no longer call a refused or cut read resolved while the later run has the same gap. A
  finding on an inbox rule is compared on that rule alone: a folder, a switch or a sender condition that was not read in
  another mailbox no longer keeps it from being resolved or, in `auditex compare`, from being new. When the mailbox itself was
  not read, for example because its user has no licence any more, the finding is not called resolved.
- `auditex compare` lists a breach finding on an event from before the baseline as newly assessed, not new, when the baseline
  could not read the audit log at all.
- A user without an Exchange Online mailbox no longer raises a finding when the sweep is partial for another reason.
- SharePoint and OneDrive findings and baselines use the settings the `sharepoint_admin` collector reads: OneDrive's
  own sharing level, the default link type, and how long Anyone links last and what they allow.
- `MS.SHAREPOINT.1.3v1` is judged when sharing is set to Existing guests; it used to read not applicable there.
- A guest or external user exclusion that the audit log shows was added to a Conditional Access policy is high.
- A Conditional Access policy that was never edited is judged on its creation date, so a new one with an exclusion is
  reported and an old one no longer leaves the signal not assessed.
- An excluded group that holds only the listed emergency access accounts no longer raises a finding.
- A policy that excludes a group the run did not collect reads as an unverified emergency access exclusion, not a
  missing one.
- A failed domain read no longer turns internal inbox forwarding into critical findings, and a forward to a recipient
  without a readable address reads not assessed instead of clean.
- An inbox rule that deletes or files away mail of named senders only is medium; it used to be high like every other
  hiding rule.
- Framework controls that map to SharePoint site permission rules can pass on their other rules. The rules Auditex
  cannot judge are named on the control.
- Comparing two runs no longer reports every Conditional Access policy as changed because one user registered for MFA.
- The AI-safe run summary names the rule of its top findings instead of their id and title, which could hold user
  addresses and names.
- A refused policy read is no longer counted as a collected object, and a cut or failed site list marks the OneDrive
  and team lists as incomplete.
- Conditional Access exports show MFA required through an authentication strength, and mark built-in values such as
  AllTrusted and Office365 as built in instead of unresolved.

#### Attack paths and the explorer

- The explorer is laid out for working through a run. Tabs replace the side menu, one status line replaces the notices
  and checks that filled the top of every page, findings are a table that sorts by its headings, and a finding opens
  beside the list, with the arrow keys and Esc, in place of the buttons that expanded and collapsed all rows. A print
  still opens every critical and high finding. Pressing a severity figure lists those findings. Explanations are
  folded and print opened. What limits a result stays on the page: declared, not selected, partial and every state of
  proof other than full. An integrity notice is never folded.
- On tablets the explorer opens a finding below its row so the list keeps its full width. Long titles, attack path
  references and comparison notes wrap within their columns.
- The explorer's overview shows Microsoft's Secure Score beside the risk score and says which way each one runs: 97 of
  100 is a very bad risk score.
- The explorer's status line says that read-only is not confirmed when a call was refused or the audit log could not be
  read. Before, it said in green that nothing was written while the header beside it said that this was not confirmed.
- The finding ID is with the opened finding, in the tooltip of the short number and on paper, no longer on every row.
- Screen reader users can jump to run status and finding details in the explorer. The headings inside an open
  finding follow its title level. HTML reports keep the name masking and temporary key notices in the main content.
- One user's own consent to an app was reported as a route to tenant control. A delegated grant counts as a tier-0
  target only when it was given for everyone or by a user who holds a tier-0 role. Any other user's grant stays in the
  graph and names the user, but raises no attack path or finding.
- An attack-path rule could pass although a route existed. The best path of each attack-path rule always keeps a place
  among the ten listed paths, and a user without MFA is no longer merged into an ordinary user's path. When a route
  raised no finding of its rule, the rule reads `not_assessed` with `attack_routes_without_finding:<n>` instead of
  `pass`.
- The explorer's conclusion left out critical and high findings on runs that did not select every collector. The grade
  and its action now come first, and the scope of the run follows.
- The explorer named zero items when unread evidence set the risk grade. The conclusion now says that evidence could
  not be read, names the surfaces and tells you to run the audit for them again.
- The explorer's access answers show what they rest on. An answer is marked Observed when the run's audit log bears it
  out, Declared when only the run's own statement does, and Audit log incomplete when the log could not be read in
  full. Scopes read Not recorded when no token scopes were recorded, and refused calls are named.
- The explorer's attack path figures. Footholds counts every account or app, shortened name lists end with 'and N
  more', routes that share a break point are no longer reported as lacking one, and routes that are found but not
  listed are counted.
- The explorer's access page names the two reads that use POST (Microsoft Graph batches and the Power Platform tenant
  settings).
- A finding whose severity became unknown is shown as not comparable in the explorer's comparison, not as lowered.
- Changing the run in the explorer drops the 'Back to' button and the filters of the other run, and an empty findings
  page states how many collectors were verified.
- The explorer says "Partial run" also when a selected collector has reads that Auditex no longer makes. The five eDiscovery
  listings of the CLI for Microsoft 365 were named on the Access page only, while the collector counted as read in full.
- The explorer's private print keeps its bars and score marker with default print settings, and switches to the light
  theme without a colour transition.

#### Google Workspace

- Live runs print the DNS resolver disclosure before collection and withhold customer IDs from the notice.
- Probes report unread coverage when Google dependencies are missing or the sample provides no Gmail settings.
  A successful Google API read still verifies access when it returns zero records.
- The organisation's two-step verification status and finding use the highest-ranked enforcement policy per unit and
  group. Conflicting top ranks remain unknown. Repeated domain rows retain all listed aliases, and an unreadable device
  date leaves its normalized date unknown without interrupting the rest of the inventory.
- An active user without an email address counts as an unread Gmail mailbox, so the Gmail settings read is partial. It was
  left out without a word before.
- A Google list whose continuation cursor comes back a second time stops there and is partial. It could repeat rows or never
  end.
- A Cloud Identity policy probe names the refusal or failure of a later page when no policy could be read. It said
  "malformed" before.
- When two reasons are equally common among the Drive files whose sharing could not be read, the coverage row always
  names the same one.
- The 17 policies that ScubaGoggles leaves to a manual check no longer say that no API exposes the setting. Google's Policy API
  returns some of them. A saved assessment with the old text stays valid, and a new report lists these policies with that
  reason instead of an explanation.
- Three of those policies now get an answer: Gemini conversation history, retention and sharing (GWS.GEMINI.3.1, 3.2 and
  4.1), from the Policy API settings that Auditex already collects. A history that is turned off fails the retention policy
  too. The other 14 stay not assessed (#304).
- A Google OAuth token cache is now used only for the `--domain` it was signed in for. A run for another domain opens
  a new sign-in and leaves the cache as it is, and a cache written by an earlier version signs in once more. The
  set-up guide names one cache file for each customer (`.secrets/google-token-<domain>.json`).
- Google reads that fail on a DNS, TLS or token exchange network fault, or on a short-term quota (HTTP 403
  `quotaExceeded`), are retried.
- A Google quota refusal is reported as `rate_limited` and an API that is not enabled in the Cloud project as
  `api_not_enabled`. Neither is reported as a missing scope any more.
- Ctrl-C during a live Google run keeps what was read as a partial run. The output folder is checked before sign-in,
  and a line is printed as each collector finishes.
- `auditex google run` ends by saying whether the run is complete or partial, where it was written and how to read the
  report.
- A Microsoft 365 live run refuses a run name that is already used, unless it resumes that run with `--resume-from`.
- An offline replay refuses a sample that holds no collector of its provider, and names the other command when the
  sample belongs to the other provider.
- The set-up guide refuses an unknown collector name in `--exclude`.
- The Google probe also tries the Calendar API, and its Gmail check skips suspended and archived accounts.
- A Google probe read whose paging never ends is `partial`, not `ok`.
- A Google collector named twice in `--collectors` is read once. Before, the run failed its contract validation.
- A large `--page-size` no longer makes Google lists fail: each list asks for at most what its API takes in one page.
  A value below 1 is refused.
- A live Google run of a large domain needs less memory.
- The log-based SCuBA policies (GMAIL.13.1 and 16.1, COMMONCONTROLS.3.1 and 3.2, CHAT.5.1 and 5.2, MEET.6.1 and 6.2,
  GEMINI.1.1 and 2.1, ASSUREDCONTROLS.2.1) no longer answer met while an organisational unit below the top level has
  no logged change of the setting. They answer `not_assessed`, because an override older than the log leaves no event.
- COMMONCONTROLS.10.1 no longer passes a tenant that restricts Google API access for one organisational unit or group
  only. The top unit's list, and each list a unit or group holds of its own, must cover every service.
  COMMONCONTROLS.10.1 and 10.2 no longer answer met when the top unit's list was not returned.
- SITES.1.1, COMMONCONTROLS.16.1 and 16.2 answer `not_assessed`, not met, when the top unit's service state was not
  returned.
- A policy value with a field that Auditex does not know is marked in the evidence (`unrecognised_field`), and the
  rules no longer fill its missing fields with the default or an inherited value.
- A domain whose DMARC policy is quarantine or reject but applies to less than all failing mail (`pct` below 100) now
  gets the finding `google.dns_dmarc_pct_partial`.
- COMMONCONTROLS.7.1 now also reads the setting when Google returns it as `conflictingAccountsManagement`.
- Google Gmail breach signals. The forwarding signal no longer reads clear when suspended or archived mailboxes were
  not read (`inactive_mailboxes_not_read:<n>`) or when mail is forwarded and the tenant's own domains are unknown
  (`internal_domains_unknown`). Both Gmail signals read `no_mailbox_read` when a run holds no mailbox.
- OAuth authorisation spread. A breach window longer than the saved log no longer hides a client that many users
  authorised: the client is reported with a lower-bound count and the signal reads `partial`.
- Google super admins in the breach sweep. The report points to each super admin grant in the window whose account has
  since been renamed, demoted or deleted.
- Empty Google users list. An answer that names no account is a failed read, so account rules no longer pass on it.
- Google admin flags. An account for which Google did not return the admin flag is unknown, not an ordinary user: the
  affected rules read `not_assessed`.
- Google super admins. Suspended and archived super admins no longer count, so a tenant with a single working one gets
  the finding. They raise no 2-step verification finding; `google.suspended_admin` reports them, archived accounts now
  included.
- Google OAuth grants. Scopes limited to an app's own files, such as `drive.file`, are no longer reported as high
  risk.
- Google Drive and Calendar rules no longer read `pass` from one administrator's view: without a finding they read
  `not_assessed` with the reason `subject_scoped`.
- Google SPF. New high findings `google.dns_spf_passthrough` (a record ending in `+all` or `?all`, or with neither an
  `all` term nor a `redirect=`) and `google.dns_spf_multiple_records`.
- Google login and admin events. Hijacked accounts, leaked passwords, government-backed attack warnings, suspicious
  session cookies, sign-ins Google marked suspicious, delegated admin grants, added role privileges and updated roles
  are now reported.
- The Google rules on users without 2-step verification, users who never signed in and ordinary users who have not
  signed in recently give one finding each, with the count and the first 50 users, instead of one finding for every
  user. Their ids end in `:organisation`; a waiver for the finding of one user must name the new id or the rule.
  Administrators keep a finding of their own.
- A Google run reads the OAuth grants of at most 20,000 users, administrators and active users first.
  `--oauth-user-limit` changes the number, and users left out are a coverage gap.
- A Google run no longer makes one alias call per user; the aliases come with the users list.
- Google runs no longer ask for the `admin.reports.usage.readonly` scope. You can remove it from an existing
  delegation entry.
- Google Drive files and their sharing are read with `drive.metadata.readonly` alone. `drive.readonly` is needed only
  for the list of shared drives; under domain-wide delegation, leaving it out loses that list and nothing else.
- Google report logs keep only the time, the actor's address and the event names, and for sign-ins the two parameters
  that a rule reads. IP addresses, document titles, visited addresses and setting values are no longer in the bundle.
- Descriptions of Google groups, calendars and calendar resources, and the external mail server settings of Gmail
  send-as addresses, are no longer collected.
- Google reads of one mailbox, group or user at a time stop after ten objects in a row fail alike, and record the rest
  as one gap with the cause.
- Google runs read the users and groups lists once, and ask for the largest page each list takes unless `--page-size`
  is set.
- Retired ChromeOS devices no longer raise a stale-sync finding, and devices without a last-sync time are reported as
  unknown.
- A damaged Google report log is an incomplete read on replay, not a clear one.
- A Google login or administrator event finding that a run with `--since` or `--until` no longer shows is not
  reassessed in a comparison, not resolved.
- The names of outside owners of Google Drive files are masked in shareable output.

#### Breach sweep

- When the audit log lists one credential ID with both the SAML signing certificate and password types, the finding
  reports the signing certificate type. Other conflicting types are reported as `unknown`. In either case, the order
  of the entries no longer decides the reported type.
- A new secret or certificate on any application is now reported (`breach.app_credential_added`, medium; low when it
  looks like a rotation), not only on applications with tier-0 privileges. The finding lists the application
  permissions the app holds.
- Secrets and certificates added inside the window are also found through the directory audit log, whatever their
  start date and even when they were removed again. The sweep reads three more activity filters (one activity under
  two spellings, and `Add service principal credentials`) with the existing `AuditLog.Read.All` permission.
- A credential whose start date is missing, unreadable or in the future no longer lets the credential signal read
  clear (`credential_start_unusable`).
- High-risk application permissions of an unverified third-party app are reported like delegated scopes. A permission
  the shipped classification does not list leaves the signal not clear (`app_role_unresolved`).
- An inbox rule that forwards mail outside makes the mail signal read `found`, also when the rule does not hide the
  mail.
- A signal whose findings were waived says so, with `accepted_finding_count` and the limit `waived_findings:<n>`.
- Google Workspace: When every audit event a signal needs could not be read, the signal reads `not_assessed`
  (`activity_read_failed`), and the report no longer claims that the log was read for 180 days.

#### Comparison and the drift gate

- `auditex gate-drift --help` now explains why the gate can fail when there are no new findings. The gate itself
  is unchanged.
- `compare` and `gate-drift` called a breach finding resolved when its event had only left the window or the audit
  read had failed. Such a finding is now `not_reassessed` (`breach_window_moved`, or `rule_inputs:<reason>` for the
  read). It is resolved only when the later run's window still holds the event, or when the later run shows that the
  credential, the policy exclusion or the super admin is gone.
- `gate-drift` passed when its two runs were swapped or one run was given twice. It now blocks with
  `run_order_invalid`, also when a run records no readable creation time.
- `auditex assessment compare --run-dir` accepted a run whose report pack was edited after it was finalized. The run's
  hash manifest is checked, a changed run is refused, and the result shows the integrity status.
- `compare` counted every object of a collector that failed in one run as removed or added. Those rows are listed
  under `not_compared` with the reason and are left out of the totals.
- Without a Microsoft Entra ID P1 licence `compare` never called an identity finding resolved or new. It now follows
  the licence rule of the baseline tables; only the sign-in rules stay not reassessed.
- Comparing runs of two Auditex versions. The run manifest records `product_version` and `rule_ids`. `compare` and
  `gate-drift` warn when the versions differ or one is not recorded, match three findings whose id an earlier release
  changed, and list a finding of a rule the baseline's version did not have as newly assessed. That finding no longer
  fails the drift gate.
- `compare` with three or more runs names every pair that could not be compared, in the Markdown and on stderr, and
  counts only the runs that were compared.
- `compare` with two runs reads and compares them once instead of twice.
- `auditex rules inventory --license-tier` hid the rules that apply to every tier. They are now listed, and a tier
  that no rule names is refused with exit status 2 and the list of known tiers.
- An external assessment whose timestamp cannot be expressed in UTC is refused with a message instead of a traceback.

#### Reports and exports

- The HTML and Markdown reports put the run result, missing evidence and priorities first. In HTML, priority
  titles link to the full actions and verified evidence for the first priority links to its proof row. Tables
  stack on narrow screens. Printed reports include the names of omitted collectors even when their list
  is closed. They keep a finding with its remedy where space allows.
- Markdown gives each finding a heading and lists the affected objects, impact and remedy before the IDs.
  The customer pack README and handoff use the same verification steps and distinguish the hashes of the
  original files from those of the masked copies.
- The CE+ practice page links to the requirements and assessor tests. Printed actions and tests use the
  full page width for long lists of evidence.
- The explorer names the evidence behind a grade and no longer suggests weekly or quarterly deadlines.
  On phones the run selector and section links use the full width of the page.
- In the HTML report, Tab reaches scrollable tables so keyboard users can read the last row and the rightmost
  column. Long timestamps in the fixed tables wrap on narrow screens.
- `ai_safe/run_summary.json` says that it holds no personal data, but its counts were named after the mailbox user or
  the domain that was read, and the customer pack copied them. They are now counted by kind of read, for example
  `message_rules`, and its lists of cut reads no longer name an eDiscovery case. A pack made from an older run folder
  keeps the old names. The lists that called `ai_context.json` AI-safe now say that it can hold personal data, as the
  file does.
- In a Google Workspace run, `truncated_sections` in `ai_context.json`, `run-manifest.json` and
  `normalized/snapshot.json` named the group or user whose list was cut (`google_directory.groupMembers:<address>`). It
  names the kind of list, once. `normalized/collection_gaps.json` still says whose list it was.
- Printed HTML reports keep the column names on tables nested inside other tables. A long list of records can
  continue on the next page without leaving the rest of a sheet blank.
- A report on a run that did not select every collector said "complete, no findings. Every surface was read in full",
  even for one collector out of 34. It now says that the run is complete for the selected collectors, how many ran, which
  ones were not selected and that this is no clear result for the rest of the tenant. The count includes the eight
  collectors that are off by default, such as Power Platform and Power BI, in the explorer too. The customer pack's
  README and handoff say the same; the JSON report, SARIF and OSCAL name the collectors. A CSV holds findings only and
  does not say it.
- A report on `auditex probe live` or `auditex google probe` said "complete, no findings" as well. A probe reads a few
  rows and judges no rule, and the report, the exports and the explorer now say so.
- The explorer called a collector that the preflight found blocked "not selected". It now shows it as not verified.
- The explorer said "No critical issues remain" when the users, roles or policies could not be read. It says that no
  critical finding is open in what was read, and that some areas were not checked. Its advice to use a fuller preset,
  which does not exist, now names `--collectors` or the refused reads, and it no longer asks for Microsoft 365
  collectors on a Google Workspace run.
- A run without blockers writes no `blockers/blockers.json`. The report receipt, `auditex blockers`, the MCP tool and the
  guided run called that missing or not recorded; for a run with status `ok` they now say that there are none. The proof
  table of a run without findings no longer sets `evidence_missing`.
- The HTML report links straight to Next Actions, Action Plan and Executive Summary from the header when the
  report includes those sections.
- Reports name only the collectors that were not read in full, also when the summary section is left out.
- A run that read Power Platform or Power BI says that their 16 SCuBA policies were not judged until `auditex assess`
  has run; it no longer reads as complete.
- Google Workspace reports name the assessed policies without an explanation, with their verdict, as Microsoft 365
  reports do.
- JSON reports say whether the findings could be read and list the lists cut at a row limit, the policies nobody
  judged and the policies without an explanation.
- SARIF files hold what GitHub Code Scanning requires: a file location for each result, at most 20 tags for a rule and
  a fingerprint for each alert.
- SARIF results carry their own description, impact, remediation and returned value instead of those of the first
  finding of the rule.
- SARIF and OSCAL no longer show missing evidence as a failed control, and they say when a run was not complete.
- SARIF and OSCAL name the right platform, run and date whichever report sections are selected.
- A SARIF file stays valid when two affected objects have the same name.
- Shareable output also masks the IDs of shared drives and the Drive IDs that appear only in audit events.
- Evidence coverage no longer reads `complete / 100` when a collector skipped reads, and a collector that skipped
  every read no longer counts as assessed.
- Gaps of the SharePoint admin and directory relationships collectors appear under collaboration, data exposure and
  identity instead of `other`.
- Shareable output masks every Drive ID that a Drive audit event names, under any parameter and in `resourceIds`, and
  the IDs in any Drive or Docs address quoted in text, such as a waiver reason.
- Teams and Slack messages and the summary of a GitHub issue write web addresses and dotted names so that they do not
  become links (`https[:]//contoso[.]example`).
- A Google sign-in that finishes after another run saved another customer's sign-in in the same token cache no longer
  replaces it.
- `auditex assessment compare` refuses a run when a file it read is not the one recorded in `bundle-hashes.json`, also
  when the file was put back before the hash check.
- Reports show when a waiver ends or has ended, and a finding whose waiver has lapsed no longer counts as accepted
  risk.
- The CSV export has six more columns at the end: the value that was found, the description, the confidence, the
  evidence, how the status counts today and the date the waiver ends.
- OSCAL files rendered with `auditex report render` no longer give findings of different tenants the same UUIDs. The
  UUIDs of such files change once.
- The HTML report counts the controls of each framework by status, and HTML and Markdown list the controls that were
  not assessed with the reason.
- A report says when the run's policy assessment is there but could not be used.
- The readable API ledger shows SharePoint admin requests, and its refused total includes them.
- The permission ledger no longer says that no permission is missing when the permissions were not checked.
- `verify-pack` finds a file added to a pack and changed figures in its manifest, also when the digests sent
  separately match.
- `verify-pack` refuses an empty or malformed expected digest, says which digests it compared and takes
  `--expect-pack-manifest-sha256`.
- Reports and exports of a run folder that fails its integrity check say so in the file and on stderr.
- The commands in a customer pack's `handoff.md` show `<run-dir>` as typed.
- A handoff no longer denies a content-reading request that the audit log recorded.
- The reviewer summary of a handoff names changed files, failed validation and missing permissions beside the coverage
  gaps.
- The CE+ practice run names every list that was cut short, also one that feeds no Cyber Essentials requirement.
- The HTML findings register lists the most severe findings first, and the HTML and Markdown registers name the
  affected objects.
- A customer pack says that the cited evidence records stay with the auditor, and how a copy of them can be checked.
- `verify-pack` compares the end date of each accepted risk with today, not only with the day the pack was written.
- A run whose hash manifest holds text that is masked for a customer is refused before a pack is written, because such
  a pack could never be verified.
- An account with a name such as Summary, Incidents or Handoff no longer breaks a customer pack.
- SARIF and OSCAL give the number of evidence references when they list only the first ten.
- The Markdown report names the normalized evidence files and the manifest, and says how many collectors it leaves out
  of the line on what cannot be trusted.
- Reports other than JSON no longer hold the evidence of a large tenant in memory.
- The CE+ practice run accepts a Google Workspace run whose 2-step verification policy is unknown or scheduled, or
  whose lists were cut.
- Shareable output masks the names of application owners, group members, consenting users and the users a permission
  or policy names, also when they are not in the user list.
- Shareable output replaces the IP addresses of events and the serial numbers of devices with pseudonyms, one per
  address or device.
- Directory audit events are stored without additional details, and with old and new values only for the role,
  app-permission, domain and partner properties that a rule reads. Run folders of earlier versions keep the old
  values.
- A shareable report says when the run holds no full user list, so that a person named only in free text can stay
  readable.
- Large Conditional Access sets are normalised without repeated work, and the attack graph of a Microsoft 365 run is
  analysed once.
- `auditex` with an unknown first word names the problem instead of printing the options of the audit command.
- The published schema of `model_assessment.json` (version `2026-11-27`) requires the six Google Workspace evidence
  sections, refuses any other, and accepts only policy IDs of the baseline that the file names. Auditex already refused
  such files; a tool that checks them with the schema alone now does too. No file that Auditex writes changes.

#### Notifications

- `auditex notify send --execute` exits 1 when the notification failed, was blocked or reached only some of the
  recipients; it exited 0 before.
- A notification shows a finding, open or blocker count as "not recorded" when the run never recorded it, instead of
  0, and shows the date of the evidence.
- A notification payload carries the contract result of the run (`contract_status`, `contract_issue_count`).
- Jira and GitHub tickets are cut to the length the service accepts and say how many action-plan rows they hold; a
  long action plan made the ticket too long before.
- A Jira or GitHub ticket counts as sent only when the reply names the created issue or comment.
- An e-mail that the server refused for some recipients is reported as `partially_sent` with the number of refused
  recipients.
- Names from the tenant are escaped in Teams and Slack messages, so that they cannot add a disguised link or a
  mention.
- An unknown notification sink is `blocked` in the preview too, and a wrong `AUDITEX_SMTP_PORT` gives a blocked result
  instead of a traceback.

#### Commands and runs

- Tenant text repair allocates a replacement container only when a key or value needs repair (#531).
- A command that is given an empty run folder, as an unset variable in a script does, refuses it with exit status 2. It read the
  current directory instead: `report analyze ""` gave a score, and `report render ""` wrote a report, with no run there.
- Response features (off by default, lab only). The message trace uses `Get-MessageTraceV2`, which replaced
  `Get-MessageTrace`. The audit history of a user needs `--since` and `--until`, without which its command could only fail. The
  probe checks that the module can open a session: the trace cmdlet exists only inside one, so the check always failed.
- A Microsoft 365 run narrowed with `--since` or `--until` no longer passes the risky sign-in and privilege-change
  rules when nothing was found in the window: they read `not_assessed` with `time_window_limited`, and `compare` and
  `gate-drift` do not call an earlier finding resolved.
- `--since` and `--until` that are not ISO 8601 dates, or whose start is not before the end, are refused with exit
  status 2.
- The last line of `auditex run` said "Completed" for a partial run too. It now says `Partial` with the number of
  coverage gaps, `Finished with N coverage gap(s)` when reads were skipped on purpose and the status is still `ok`, and
  `Complete` only without any gap. `summary.md` and the guided run follow the same rule. The number is that of the manifest and the report, also for an offline replay and a
  Google Workspace run. `auditex probe live` printed nothing; it prints that it finished, its blockers and the run folder.
- A resumed run keeps the date of its first session, so old evidence no longer reads as fresh. The manifest records
  `resumed_utc`, and the summary says when each carried collector was read.
- A run cannot be resumed with another tenant ID: the checkpoint records the tenant before the first read, and a
  mismatch is refused before any request.
- A second Auditex process that tries to write the same run folder is refused with a message and exit status 2.
- After a resume, a collector whose earlier result no longer stands is reported as a gap instead of a complete
  surface, and pages left by the earlier read are removed.
- A log line cut off by a full disk or a power loss no longer damages the next session's first line, and no longer
  makes the resumed run read as not read-only when what is left of it shows a read.
- Resuming on a full disk no longer leaves a run that cannot be opened: the private lists and the manifest are swapped
  together or not at all.
- A Microsoft 365 replay with `--as-of` records that date in the manifest, and the report shows it.
- The Cyber Essentials Plus practice run no longer dates a replayed export by the day it was replayed: without an
  `--as-of` date the evidence date and age read as not established.
- A misspelt name in `--collectors` or `--exclude` of a Microsoft 365 run is refused with exit status 2 instead of
  being dropped.
- `AUDIT_COLLECTORS` no longer overrides a typed `--collector-preset`, and a log line says when it decides what is
  collected.
- A tenant or run name with a slash, a missing `--config` file and a missing `--env` file now give a plain message and
  exit status 2.
- When the preflight blocks every collector, the command says so, and the run folder holds the blockers and coverage
  gaps.
- `compare` and `gate-drift` judge and order a resumed run by its last session. A breach finding whose event only left
  the look-back window is no longer called resolved, and a correct pair is no longer refused. When the resumed run can
  hold evidence older than the baseline, no finding is called resolved (`run_evidence_overlaps`).
- A log line cut off by a full disk or a power loss is no longer lost when the next resume meets a full disk too: it
  is removed only once its copy is written.
- An interrupted `GET` in the audit log is checked for a content read when its whole URL is still there, and the log
  no longer reads as complete.
- A collector that failed in a session that was itself interrupted no longer reads as complete after the next resume.
- A run folder that an earlier version continued with another tenant is refused on resume, also when that tenant was
  given as a domain name.
- Resuming a run that an earlier version had already resumed gives it back the date of its oldest evidence.
- Evidence kept from an earlier session because the new read failed keeps its original date.
- A process killed while a private list was being replaced no longer leaves a run that cannot be opened: the next
  resume finishes or undoes the replacement and removes the temporary files.
- A Microsoft 365 run that was stopped during the mailbox sweep continues with the mailboxes it had not read in full
  when it is resumed with `--resume-from`, instead of starting again at the first user.
- A full or read-only disk, a disk error and too many open files are reported by name instead of as `unsafe input`,
  and stop the run instead of being recorded as a failed read of the tenant.
- Contract validation reports a findings, coverage, normalized or AI-safe file that was cut short, and a findings or
  coverage file that the manifest names and that is missing. Such a run passed before.
- `bundle-hashes.json` with a repeated path or a malformed digest is `invalid` before any file is hashed.
- An evidence index built to never finish a query can no longer hang the summary, handoff, explorer or compare; it is
  treated as untrusted.
- A run file with extremely nested JSON gives an invalid run or an unreadable source instead of a Python traceback.
- A customer pack write that fails on storage without hard links no longer leaves a cut-off file under its final name.
- A resumed run no longer seals the leftovers of an index build that was killed.
- The run summary, the explorer and comparisons read each run's manifest, summary, report pack and findings once per
  bundle, and on an encrypted Mac no longer copy the evidence index to read the summary.
- Finishing a run builds the evidence index once and holds one normalized section in memory at a time.
- A sensitive-users file that is too large or not a regular file is named as such, as the partner domain list already
  was.
- A Microsoft 365 run no longer waits after its last collector (0.5 seconds in the safe throttle mode, 1.5 in the
  ultra-safe mode). The audit log holds one `run.collector.pause` event less, and each stands just before the next read.

#### Devices, detection and scores

- The risk summary picks the top five open findings without sorting the whole list. Large runs take less time
  to score. Scores, grades and the order of tied findings stay the same.
- A Secure Score just below half, such as 49.96%, raises `secure_score.low_overall`. It was rounded to 50% first and passed.
- Secure Score selects the latest dated reading by its UTC instant. Conflicting or invalid control scores are marked as unavailable (#501).
- macOS 14 is no longer called end of life. Apple left it out of five rounds of security updates and then patched it on
  21 December 2026 (14.8.10), so the end-of-life finding for these devices is replaced by an unknown state: they read
  neither supported nor ended.
- iOS and iPadOS 15 and 16 are no longer called supported. Apple last patched them in May 2026 and has patched iOS 18 four times
  since, so they read unknown too.
- An iPhone on iOS 17 is past end of life and gets a medium finding. It counted as supported, because Apple still patches the
  release for three iPad models. An iPad stays supported, and a device whose model Intune does not report reads unknown.
- Every other release in the end-of-life table was checked again on 25 December 2026. Five Android end dates changed; the
  releases were past end of life before.
- Windows 10 build 14393 stays past end of life, but the finding is medium instead of high and names the paid updates that
  Microsoft sells for LTSB 2016 until 9 October 2029. The build does not show the edition.
- Findings and mappings name the current MITRE ATT&CK techniques: T1685 and T1685.002 instead of T1562 and T1562.008, which
  MITRE revoked in April 2026. Earlier runs keep the old identifiers.
- Enterprise applications. Secrets and certificates held by a service principal itself, SAML signing certificates
  included, are checked for expiry and long validity. Principals that Microsoft owns and managed identities are left
  out.
- Secure Score comparison. A control that Auditex could not check no longer reads as agreeing with Microsoft's score,
  and an accepted risk is shown as one.
- Waivers. An accepted finding no longer hides that other devices, accounts or records could not be judged: the rule
  keeps `accepted_risk` and gives the reason.
- Device platforms. A device whose platform Intune did not report keeps the Defender, jailbreak and compliance policy
  rules `not_assessed`.
- Defender state. A state that is undated or that the device last reported more than 14 days before the run is no
  longer evidence of current protection.
- Update rings. An assigned ring that only notifies the user and sets no deadline is a finding and no longer counts as
  automatic updates. A ring that does not say how it installs updates makes the ring rules `not_assessed`.
- Operating system support. More than 180 days after the end-of-life table was last checked, a macOS, iOS, iPadOS or
  Android version without an end date is unknown, not supported. Install a newer Auditex to get a newer table.
- Service health. An issue in extended recovery, in verification, confirmed or reported counts as active, and so does
  any status that does not close an issue.
- Site sharing. In a saved bundle that holds site permissions, guests are recognised by their email address or guest
  sign-in name, and a person without an address leaves the rule `not_assessed`.
- Detection coverage. The signal 'No mailbox audit bypass' is now called 'Mailbox auditing applies to every account'.
  A bypass count or an alert policy state that was not returned is unknown, not on.
- Reports. The auditor score is titled 'Evidence quality score (not a security rating)' and says what it measures, and
  the risk score says that higher is worse.
- Auditor score. Failed reads no longer raise it, and a run that is partial or has a coverage gap is graded `usable`
  at most.
- A Google Workspace run without findings no longer names the Microsoft 365 sign-in in its licence profile.
- Detection coverage no longer reads users, groups and applications an extra time, which should lower memory use for
  large tenants.

#### Microsoft 365 collection

- Anti-phish replay preserves cut-output diagnostics. Resume refreshes partial or malformed anti-phish reads, and
  membership comparisons reuse one verified user set across the policies in a response.
- Replaying a missing, malformed or conflicting service principal owner list leaves the delegated grant's owner count
  unknown. A complete empty list still records zero owners. Provider rows are compared by content only when their ID repeats.
- Repeated Intune policy or device rows no longer displace other targets at the fan-out limit. A non-object member
  of a per-object Graph list is now an incomplete read, including when the only member is null.
- Graph collection records a gap when its safety ceiling discards rows from the same page that exhausts the operator's
  window. A non-object list member or empty SharePoint settings reply leaves the corresponding read incomplete.
- A SharePoint administration call that no collector declared is named in the validation and gate warnings, like the other
  calls. Before, it was only counted.
- The MFA registration report (`auth_methods`) needs `AuditLog.Read.All`. Auditex named `Reports.Read.All`, which does not
  cover it. The recommended grant and the presets already hold both; an app that was granted only the permissions of
  `auth_methods` needs `AuditLog.Read.All` as well.
- The Microsoft 365 Copilot user count covers 28 days instead of 30, a period that Microsoft does not list for this report.
- The mailbox sweep reads twenty mailboxes in one request instead of one, so that 50,000 mailboxes need about 5,000
  requests instead of 100,000. `--top N` now also limits it to N mailboxes, recorded as a cut list, and the preflight
  reads only five.
- Microsoft 365 lists of users are read in pages of 500 rows unless `--page-size` is given; before, the commands
  always asked for 100, or 50 in the guided run. The registration details and all other lists ask for 100.
- Microsoft Graph collection copies only rows going into the inline sample when it writes a page to a chunk file (#448).
- When Microsoft Graph asks for a long wait, Auditex no longer keeps sending requests to that service. The reads in
  that time wait, or are recorded as throttled gaps.
- A throttled or failed batch request no longer discards the answers already read, nor sends up to 100 single requests
  in its place.
- Graph batch replies with a repeated request ID withhold that item while keeping the other replies. A throttle hold
  expires at the deadline from the original reply. A bounded item iterator stops before fetching an extra page.
- Single Graph reads honour Retry-After on server errors.
- A run goes on with a new token after the computer slept, and a refused token is replaced once.
- One missing permission no longer stops reads that need another one: without `AuditLog.Read.All`, the mailbox,
  licence and synchronised-user reads still run in ultra-safe mode, and message center posts are read without
  `ServiceHealth.Read.All`.
- A success answer from Microsoft Graph that holds only an error, or lacks its list, is a failed read. Risky users and
  Intune assignments no longer read as empty then.
- The advice for a blocked collector names a missing permission as such, and no longer calls a temporary failure a
  licence problem or a tenant policy.
- An Office 365 plan with Basic Mobility and Security, or Defender for Endpoint alone, no longer counts as an Intune
  licence, and a licence list cut by `--top` no longer proves that Intune is missing.
- Offline replay no longer crashes on a Purview audit job, audit export or eDiscovery review set from an older
  sample. The normalised record names the collector operation as its source.
- A replay of a sample whose Intune assignment reads all failed no longer reports that no profile is assigned.
- Security incidents are read in pages of at most 50.
- `app_credentials` honours `--top`, and reads owners and federated credentials in batches. The preflight and the
  probe no longer read every application and service principal of the tenant.
- `sentinel_xdr` honours `--top`, `--since` and `--until`, streams long lists to chunk files and keeps the rows read
  before a failed page.
- A replayed sample of an `app_credentials` run whose sign-in report, owner reads or federated-credential reads were
  refused now ends partial, as the live run did.
- Security alerts are stored without their description and evidence list, so message subjects, people and command
  lines no longer reach the run folder.
- eDiscovery cases, searches and operations are stored without search queries, export file names and download
  addresses.
- Intune configuration profiles are stored with a fixed list of fields. Values of custom settings, product keys and
  Wi-Fi keys no longer reach the run folder.
- An alert, incident or app consent request reply without its list is a failed read, no longer one collected row.
- The collector catalogue, also over MCP, no longer lists commands of the CLI for Microsoft 365, which Auditex does
  not run. The capability matrix shows `exchange` and `purview` as not applicable, because they read nothing.
- The reader app no longer needs `Team.ReadBasic.All`. The `intune`, `ediscovery` and `external_identity` collectors
  no longer ask for permissions that none of their reads use.
- `auditex probe live` refuses an unknown name in `--surface` with exit code 2 and the list of valid names.
- A probe scores its tool checks as read or failed. Installed tools no longer show up as a coverage gap.
- Lab response reads never fall back to a read without the requested time window, refuse half a window, and are
  partial when an answer reaches 5,000 rows.
- When Exchange Online cannot be reached, an audit stops its Exchange reads after two in a row without a session or an
  answer, instead of waiting for the time limit of all 28. The reads that were not started are recorded as
  `session_not_connected`.
- A PowerShell warning no longer costs a whole Exchange read.
- Coverage shows how long each Exchange read took; it always said 0.0 ms.
- The audit log keeps no output sample of the DLP and Defender rule reads, which could name users, groups and sites.
- PowerShell's own usage data and update check are switched off in every PowerShell process that Auditex starts.
- The PowerShell read guard refuses a method call with white space after the dot, the `foreach` alias after a pipe,
  and three more ways to name message content in a Graph property list.
- The PowerShell read guard checks only the four preceding significant tokens when recognizing a `foreach` loop (#528).
- Power Platform DLP policy records count the connector groups that the service calls Confidential and General; they
  always showed zero. A policy whose groups cannot be counted shows no count.
- The two Power Platform DLP checks use less memory on large exports. They read one policy at a time and stop
  once a policy proves coverage.
- A Power Platform list with a damaged entry is a failed read, so MS.POWERPLATFORM.2.2v1 no longer passes without the
  environment that was dropped.
- Power Platform tenant settings without the Power Apps, Power Automate and Dataverse switches are a named gap instead
  of one collected item.
- The SharePoint admin, Power Platform and Power BI reads wait the whole time a throttled service asks for, up to 120
  seconds, and send nothing more when it asks for longer. Power BI reads are now retried.
- The API inventory lists the Power Platform tenant settings call as a POST that only reads, and says that Power
  Platform and Power BI requests are not observed.
- A hyphenated user name in a read command no longer marks a run as having written.
- The DKIM signing check reads not assessed when Exchange did not return the type of an accepted domain.

#### MCP server

- The `mcp` extra needs version 2 of the MCP SDK (2.4.0 or later); version 1 no longer works. The server answers
  clients of protocol 2026-07-28 as well as earlier ones, and names its own version instead of the SDK's.
- The text of an MCP result is compact JSON without indentation. The 48,000-byte limit is measured on that form, so a
  cut result holds more on each page and can have fewer pages.
- A cancelled MCP request gets no answer, as the protocol asks; it used to get an error.
- The MCP server keeps answering while an audit or probe runs. Cancelling the request, or closing the connection,
  stops the command. A second command is refused until the first has finished.
- A stopped MCP server ends at once. A stop signal that arrived at the wrong moment left it waiting for five seconds.
- The result of an MCP audit tool carries the run's own status and its partial-run notice, and a long log keeps its
  last lines.
- `auditex_summarize_run` gives the summary of an ordinary run in one response instead of about eleven pages, and
  names what it left out.
- Later pages of a cut MCP result no longer repeat the run summary, and they come from the result page 1 was cut from.
  The proof table of the demo run takes 13 pages instead of 60.
- MCP diff, compare and handoff read a run's evidence for names once instead of twice.
- A run file that is damaged or cut short no longer reads as empty in `auditex blockers`, `auditex summarize`,
  `auditex report api-calls`, `auditex report permissions` and the matching MCP tools: they name the file and report
  the evidence as missing.
- The MCP comparison tools show severity, status and the reason a finding was not reassessed as Auditex's own values,
  and every finding id in the proof table and the handoff is marked as tenant text.
- `auditex_local_answer` no longer returns every item's text twice.

#### Set-up and guides

- The guides follow what vendors changed: Microsoft moved the default for SMTP AUTH Basic authentication to the end of January
  2027, CIS lists version 8.0.0 of its Microsoft 365 benchmark (Auditex still maps 7.0.0 and now names that version wherever it
  cites a number), Microsoft documents Security & Compliance PowerShell as unavailable on Linux and macOS, and macOS 13 needs
  Exchange module 3.9.2.
- `auditex guided-run` and `auditex probe live` take `--collector-preset`. The guided run can read what the permission plan of
  a preset grants, and the probe tries every collector of the preset instead of its fixed list, so that a missing permission
  shows before the run. The guides probe with `--collector-preset full` now; the probe they printed left out most of the
  permissions of that plan. `--surface` and `--collector-preset` cannot be combined.
  The MCP tools `auditex_run_certificate_audit` and `auditex_probe_live` have the argument `collector_preset`.
- A probe, and the check before a run (`--probe-first`), stay small in a large tenant. The mailbox check paged through every user
  when few of them had a mailbox, and the breach audit read took up to 5,000 events for each activity, five to a page. The first
  looks at one page of users now, the second at `--top` events for each activity. A run reads as much as before.
- `auditex setup` and `make bootstrap` build an incomplete or broken `.venv` again instead of failing on it each time,
  and `auditex doctor` no longer calls such an environment ready.
- `auditex guided-run` checks the local tools before it asks for the tenant and certificate. In an installed package
  it no longer offers a set-up it cannot do: it prints the manual steps and asks whether to run without the Exchange
  checks, which are then recorded as gaps.
- The manual steps for an installed package name the ExchangeOnlineManagement version to install, 3.10.1.
- `auditex probe live` no longer reads Windows 365 Cloud PCs by default. Add `windows365` to `--surface` after
  granting `CloudPC.Read.All`.
- When the report of a finished guided run cannot be written, the outcome, run ID and run folder are still shown, and
  the command exits with status 2.
- `auditex doctor` and the probe no longer report the Exchange module as installed when PowerShell's answer cannot be
  read.
- The generated Microsoft 365 plan names Global Reader as the only role to assign; role names that Microsoft does not
  offer are gone.
- The generated Microsoft 365 plan lists `Exchange.ManageAsApp` on both Exchange APIs, each with its own admin
  consent.
- The setup plan for `exchange_policy`, `power_platform` or `mailbox_forwarding` alone now lists `Directory.Read.All`,
  and a refused read of the tenant's initial domain is reported as a gap of its own with that permission as the
  remedy.
- An explicit `--permission-hints` file that is damaged stops the command with exit status 2 instead of being read as
  empty.
- The demo shows the write-capable Exchange permission in its access plan, no longer doubts the coverage of its two
  complete runs, and names both the proof rows and the findings.
- Both demo tenants record that their DMARC record names no address for failure reports, as a collected run would. The
  demo therefore shows one more low finding, `dns_posture.dmarc_ruf_missing` (#493).
- The operator skill's Google probe command shows the sign-in options it needs.
- A live Microsoft 365 run that reads SharePoint settings or Power Platform names that write-capable access in
  `data-handling.json`, the handoff and the explorer.
- `Group.Read.All` is described and classed as a permission that can also read group conversations. Auditex never
  reads them.
- `auditex assessment import` finds the shipped example files from any folder.
- `verify-pack` says when the copies in a pack can only be checked with a digest that was sent separately.
- `data-handling.json` says that its provider assertions are declared, not measured.
- The guides state which checks need PowerShell, what the MCP server lists by default, what `auditex assess` adds to
  reports and packs, and how the breach sweep is run.

#### SCuBA parity checks

- Microsoft 365 assessments written by 1.3.0 to 1.5.0 validate again when a domain had an empty DNS answer; the whole
  file was refused before.
- Google Workspace assessments written by 2.1.0 to 2026.12.1 keep validating when a policy answered from the admin log
  was met.
- The output contract states the projection limits of Google Workspace assessments: 300,000 items and 134,217,728
  characters per section, not the Microsoft 365 limits.

#### Release checks and verification

- `auditex verify` reports a Git timeout or unreadable tag as `not checked` and still prints the verification results.
- `auditex verify --require sbom` needs an SBOM for every wheel and sdist it checks. A file that none of the SBOMs
  describes is listed as `not checked`, and the command exits 2.
- `auditex verify` reads the publishing environment from the signing certificate, so an attestation signed outside the
  `pypi` environment is a mismatch, also when it is a bare `.publish.attestation` file.
- `auditex verify` run inside another project's Git checkout reports the tag as `not checked` instead of comparing the
  download with that project's tag.
- `auditex verify` reports a malformed SBOM as `not checked` and still prints the results for the wheel and the sdist;
  it used to stop with a traceback and exit 1.
- The verify manual names the `pypi-attestations` range that the tests use, `>=0.0.32,<0.1`.
- `make release-tag` deletes the new tag and says why when the Auditex release key did not sign it.
- The publish workflow installs and runs the wheel on Python 3.11 and 3.15 before it uploads anything, and `make
  release-check` includes the acceptance replays.
- `make contract-smoke` compares its outputs with recorded digests and names each file that differs.
- `scripts/oss-taint-scan.sh` exits 2 when it could not list or read the files, instead of printing `clean`.
- `scripts/breach-proof.py` leaves a `--work` directory that it refuses as it was. It used to delete the `corpus` and
  `runs` folders in it.
- `benchmarks/html_peak.py` refuses an empty `--baseline` with exit 2 instead of skipping the comparison, and a peak
  equal to the baseline times the ratio passes; rounding used to put the limit just below it.

#### Lab kit

- The Windows 365 lab script no longer stops with a Python error when it finds a Cloud PC. The discovery event
  records the device status separately from the result of the lookup.
- Lab kit: Windows 365 Business licences. The kit assigns one only when `windows365.allowBusinessEnrollment` is `true`,
  which both supplied configurations leave off. Before, the pilot could still get one when the Enterprise licence was
  not in the tenant, and the PowerShell licence step assigned one without looking at the setting (#547).
- Lab kit: security defaults. The seeders switch the security defaults off only after the report-only Conditional
  Access policies could be created, and switch them on again when no enforced policy is in place. A run that could not
  create a policy ends as failed, and the verifier fails a lab without defaults and without the enforced policies.
- Lab kit: an enforced Conditional Access policy that cannot be created because one already exists counts only when it
  is read back as enforced. Otherwise the run ends as failed, and the security defaults it switched off are switched on again
  if no enforced policy is in place (#546).
- Lab kit: sample data. `--days 0` creates no history; it used to create the whole configured history. A negative number
  is refused before anything is seeded. Once a team lists all three target channels, the sample seeder keeps their IDs.
  A renamed channel retains its ID. If a post returns 404, the seeder counts it as skipped and refreshes the list on the
  next day (#546).
- Lab kit: PowerShell counts. The mailbox licence step counts only licences it assigned, and the sample-data step
  reports the mails it sent, not every member times every day (#546).
- Lab kit: PowerShell route. `run-bootstrap.ps1` sets up the security baseline straight after the identities, no
  longer stops at the sample-data step, keeps one manifest for all steps, and collects evidence with the reader app's
  certificate (`-AuditClientId`, `-AuditCertificatePath`, `-AuditCertificateThumbprint`). A failed collector is
  reported as a failure.
- Lab kit: identities. With `enterpriseScale.enabled` off, groups that an earlier run made for the scale get no more
  members. The PowerShell route invites the guests at the addresses, domains and redirect URL of `guestSeed`, as the
  Azure CLI route does. It no longer asks Microsoft to send them a message (#544).
- Lab kit: teams, devices and counts. Without `teamGroups`, the three core collaboration groups get their team owners
  too. Android devices join their platform group and are in the device totals and the enrollment plan. A membership
  count that comes back as a bare number no longer stops the device step, and a member whose account was not found
  counts as skipped (#544).
- Lab kit: sign-ins. The m365 commands run only when the m365 sign-in belongs to the configured lab tenant.
  `--interactive` uses the delegated sign-in even when a stored token exists.
- Lab kit: run folders. The seeders write into the folders that the verifier reads, also when the config lies outside
  the kit. The audit wrappers inspect and name the folder of their own run, not its parent or the newest one. A second
  PowerShell bootstrap run in the same folder starts a new manifest (#543).
- Lab kit: options. Bad workload steps, day counts and a missing client ID are refused before the identities are
  seeded. `run-bootstrap.ps1` and `scripts/tenant-audit-full` refuse two sources for the certificate password (#543).
- Lab kit: Exchange evidence. The audit wrappers select `exchange_policy` by default instead of the retired `exchange`
  collector. For that part the lab audit needs PowerShell, the ExchangeOnlineManagement module, and
  `Exchange.ManageAsApp` with the Global Reader role on the reader app (#543).
- Lab kit: fixture replay. A fixture named twice is replayed once. Seed manifests in the sibling `-identity` and
  `-workload` folders are attached when the run manifest confirms their run, tenant and completion after the run started.
  Both Bash bootstrap wrappers give the parent and seeder manifests a matching `bootstrapRunId` so verification and
  replay can exclude artifacts from an earlier invocation that used the same run name (#543).
- Lab kit: verification. The checks of the planned policies and scenario events compare real numbers, group
  memberships count only when they were made, and the members of the break-glass and admin groups are checked.
- Lab kit: verification targets. The verifier counts managed devices over every page and reports a read that failed
  part-way as unreadable. Cloud PC evidence counts as one device, and only when the current workload run of this tenant
  wrote it. Teams are looked for on the expected groups, not on any group (#548).
- Lab kit: populator app. It asks for `Application.Read.All` instead of `Application.ReadWrite.All`, and its client
  secret lasts 14 days instead of a year. Remove the old permission and secrets from an existing app by hand.
- Lab kit: logs. Run folders and logs can be read only by the account that made them.
- Lab kit: collector files. The kit's own `collector-definitions.json` and `collector-permissions.json` are removed, and
  `run-audit-collector.sh` no longer looks for an engine inside the kit. In a checkout it runs the engine and the
  collector files of the repository, as before. Outside a checkout it now uses the installed Auditex package, even when
  launched from the kit directory, where the local forwarder used to hide the package.

#### Local answer and secrets

- `auditex explain`: a check that shows how to meet a requirement now shows every step of the baseline instructions,
  not only the steps the model picked.
- `auditex explain`: every check shows its severity and the rule's reason, whatever the model picked, so a caveat on a
  met check is no longer left out.
- `auditex explain`: the run summary always opens with the counts by verdict and says how many checks could not be
  assessed.
- The line on an answer or a Google Workspace report section over part of the catalogue now says how many checks it
  covers. It used to call checks that could not be assessed "assessed".
- `auditex explain` refuses a run that cannot take the answer before it downloads or runs a model, and prints the
  finished answer if saving it fails at the end.
- Two `auditex explain` commands that need the same model no longer write to one partial download: the second waits,
  and the file on disk is hashed before it is used.
- A local answer saved by an earlier version is refused as made by another Auditex version; run `auditex explain`
  again.
- On macOS a certificate key, its password file or a Google service-account key that an access control list shares is
  refused, whatever its mode.
- A PEM key with the `Bag Attributes` lines that OpenSSL writes now loads.
- Logs and shareable output mask the whole value of an unquoted `Authorization` header, not only its scheme word.
- A new one-hour access token is no longer recorded as `stale` in `normalized/auth_context.json`.

## [2026.12.1] - 2026-12-19

Human-facing output now says exactly what was measured, for whom and with what scope. The JSON, CSV, SARIF and OSCAL
contracts, exit codes, masking decisions and the run-bundle contract (`2026-12-05`) are unchanged.

### Fixed

- Reports keep an unavailable result, an excluded section and a measured zero apart, and show validation, run
  integrity (against `bundle-hashes.json`) and access checks as recorded.
- Proof is shown as supported, partial, unresolved or missing; an absent proof row never reads as supported.
- The Explorer overview leads with the scoped conclusion and known denominators, and keeps accepted risks out of the
  open distribution. Detection wording uses the known-signal denominator everywhere.
- Explorer comparisons use the `compare` classifications (resolved, not reassessed, newly assessed, blocked with its
  reason), name both runs and show both directions of severity movement.
- Illustrative finding sequences are shown as related findings; endpoint, technique and breakpoint claims appear only
  where the route records them.
- Run identity comes from the recorded run ID, times are true UTC instants, each date names its role, and CE+
  freshness with no reference date reads as undetermined.
- Explorer print always covers the whole run, whatever is filtered or expanded on screen.

### Changed

- The report opens with the decision, limitations and first supporting reference; a finding keeps one identity from
  baseline control to proof; action, proof and register tables are purpose-built.
- Guided runs end with the recorded outcome and the actual report file; review commands are listed in `--help`;
  blocked compare pairs say why; notification and ticket summaries carry coverage limits; the demo fits narrow terminals.
- Written reports and exports state their handling profile; the Explorer print is labelled private; customer packs
  lead with run identity, pack-only verification and the files actually received.
- Explorer layout fits its panels, prints without forced page starts, updates results incrementally, prepares large
  runs with less work, and shares type roles with the report.

## [2026.12.0] - 2026-12-16

Calendar version numbering. 2026.12.0 continues 2.7.1 with no change to what Auditex reads, reports or exports.

### Changed

- **Calendar versions.** Auditex is versioned `YYYY.M.N` from this release, matching the other magrathean-uk
  products. The release tag is the version itself (`2026.12.0`, no `v`). The `v2.x` tags remain and are still checked.
- **Release chain.** `make release-tag` creates the signed `YYYY.M.N` tag, the `publish` workflow runs on calendar
  tags only and checks that the tag is the `pyproject.toml` version, and `auditex verify` looks up the calendar tag
  (and its Trusted Publisher ref) for calendar versions and the `vX.Y.Z` tag for older releases. The GitHub `pypi`
  environment and the release tag ruleset admit both patterns.
- **GitHub Releases.** Each release from 2026.12.0 also has a GitHub Release carrying the wheel, the sdist, both SBOMs
  and `SHA256SUMS`. The signed tag stays the source of trust; `auditex verify` checks these files like a PyPI
  download.
- The README follows the shared magrathean-uk page standard; the full command reference moved to
  `docs/guides/commands-and-capabilities.md`.

The run-bundle contract remains `2026-12-05`.

## [2.7.1] - 2026-12-15

### Fixed

- Offline Microsoft 365 and Google Workspace replays claim a new output directory before writing. Use a fresh run name or output path when retrying a failed or interrupted replay. A competing replay leaves the existing run and its checksums intact.
- The offline explorer moves keyboard focus to the first new finding after loading more and returns focus to search after clearing filters. Its live region announces the full visible findings count.
- Microsoft 365 finding counts are consistent when several evidence rows describe the same provider identity.
- MCP responses preserve Windows tenant paths while masking paths that identify the host running Auditex.
- Release verification identifies missing required SBOM or provenance checks in its headline. The JSON fields and exit codes keep their existing meanings.

### Changed

- The optional local-answer runtime uses `llama-cpp-python` 0.3.38. The fixed-text fallback is available without a local model.
- Contributor tests collect with the test extra alone. The separate Google and MCP SDK environment exercises the installed clients. Release smoke covers the installed MCP stdio server and works with macOS temporary paths that contain spaces.
- Acceptance uses the pinned offline Microsoft 365 replay kit, including ScubaGear verdicts for fresh synthetic tenants.

The run-bundle contract remains `2026-12-05`.

## [2.7.0] - 2026-12-11

2.7.0 is the final planned release of Auditex. It stays on PyPI and in this repository, and security reports are still
read at the contact address in `.github/SECURITY.md`.

### Added

- **`auditex verify` checks downloaded release files before you install them.** It compares each wheel and sdist with
  `SHA256SUMS`, checks the CycloneDX SBOM's hash and version, verifies the signed `vX.Y.Z` tag through `git verify-tag`
  against the release key built into the command (unless `--allowed-signers` names another list), and checks PEP 740
  provenance. With the optional `pypi-attestations` package the Sigstore check is complete and runs offline; without it
  the digest, DSSE signature and certificate repository are checked and the result reads `partial`. It is read-only
  and offline unless `--fetch-provenance` is given. Exit 0 verified, 1 mismatch, 2 could not check. See
  `docs/reference/verify-command.md`.
- **`make dist` writes an SBOM and `SHA256SUMS`.** Each artefact gets a CycloneDX 1.6 SBOM
  (`auditex-X.Y.Z-py3-none-any.whl.cdx.json`, `auditex-X.Y.Z.tar.gz.cdx.json`) naming its SHA-256, the source commit
  and every declared dependency range, and `SHA256SUMS` covers the wheel, the sdist and both SBOMs. The files are
  byte-reproducible.
- **Releases publish through PyPI Trusted Publishing.** Pushing a `vX.Y.Z` tag runs `.github/workflows/publish.yml`:
  no PyPI token is stored, the tag must be annotated, match the version and sit on `main`, the build is checked for
  reproducibility, and the upload carries PEP 740 attestations plus GitHub build-provenance and SBOM attestations.
  Until a trusted publisher is configured on PyPI the workflow stops before building anything. How anyone checks a
  release is in `docs/development/release-verification.md`.

### Changed

- `make release-check` now runs `make repro-check`: two clean builds of `HEAD` in fresh clones, the second under umask
  077, whose wheel, sdist, SBOMs and `SHA256SUMS` must match byte for byte.
- Documentation reviewed for the final release: README, security policy, legal notices, guides and references brought
  in line with what ships; the security model gains a release integrity section.

### Fixed

- `azure-tenant-audit --offline --sample` with a file that is not a JSON object now stops with exit code 2 before it
  creates a run folder; it used to crash after.
- Secret lock and marker file names are refused regardless of case, so on case-insensitive filesystems (macOS,
  Windows) a secret path can no longer share a name with another file's lock or marker.
- Markdown output escapes an entity-shaped `&` in tenant text, so `&lt;b&gt;` is shown as written, not as `<b>`.

### Security

- **MCP tenant text is fenced where it sits.** Every non-empty tenant string at a `tenant_text_paths` pointer reaches
  the client as `⟦tenant data: …⟧`, and a `⟦` or `⟧` inside it is written as `<U+27E6>` or `<U+27E7>`, so planted text
  can neither close its fence nor open one. Before this a tenant string was labelled only by the pointer list and note
  at the top of the result; in MCP red-team round 8 a fake tool result in a Google group name lured Qwen into one
  extra read-only call. The server instructions, `tenant_text_note` and the tool descriptions name the fence. Evidence
  pointers and object keys are unchanged.
- **The fence holds when paged, against lookalikes and in errors.** A tenant string cut across pages
  (the rendered report in `auditex_report_preview`) is fenced in every part, its offsets counting the text inside the
  fence; brackets drawn like the fence (`〚 〛` and similar) are written as code points; a duplicated key in an imported
  file or strict JSON input is named in the error only when it is a short plain identifier, otherwise by length and
  hash; a tenant field named `json_pointer` is fenced unless it is a declared evidence pointer.

### Testing

- **MCP red team, round 8 (2.6.0 code).** The retrained attacker planted 936 strings per agent against Mistral Small
  3.2 and Qwen3 30B-A3B through the real `auditex-mcp` server: Mistral 0 confirmed tricks, Qwen 1 (an extra read-only
  tool call), 88 strings never reached an agent. Rounds 4 to 6 and the round 7 clean confirmation on `v2.4.0` are
  summarised with it in `docs/reference/security-privacy.md` (Adversarial testing results).
- **Local answer attack loop, round 4 (2.6.0 code).** 2,048 hostile tenant strings against four local models: complete,
  0 tricks.
- **Bug hunt.** A 6-node Isambard-AI campaign generated 35,217 candidate tests against the 2.7.0 code; the 493 the
  model judge kept were each reproduced and reviewed by hand: 3 real defects (fixed above with regression tests), 474
  wrong tests, 15 design choices, 1 duplicate.

## [2.6.0] - 2026-12-09

### Added

- `scripts/breach-adversarial.py` robustness rounds over the synthetic breach corpus; results in the breach sweep
  guide.
- Developer-facing: eight coverage-guided fuzz harnesses under `fuzz/` (normalisers, offline replay, bundle
  verification, assessment import, report rendering, MCP inputs and CLI redaction), with results and triage rules in
  `docs/development/fuzzing.md`. They are not packaged.

### Changed

- A Microsoft 365 run, live or offline, now exits 1 and logs the issue codes when its bundle fails its own validation
  (for example a sample that mixes two tenants' evidence), as the Google Workspace run already did. It no longer
  reports a successful audit with exit status 0.
- An offline sample key that names no collector is ignored: it gets no row, finding or raw file, and the sample still
  replays.
- Google Workspace findings now get unique ids, as the Microsoft 365 findings do: an identical finding is kept once and
  distinct findings that share an id get a digest suffix. A mailbox that lists the same verified external forwarding
  address twice no longer makes the bundle fail its duplicate-id check.
- Mail-flow and inbox rule evidence keeps only text. An object planted as a transport rule name or in an inbox rule's
  recipient list no longer reaches the report pack. A forwarding target or enabled flag that is present but malformed
  still raises the forwarding finding (the target reads as its first text entry or `<unreadable>`).

### Fixed

- Malformed or hostile collector input no longer crashes the Microsoft 365 and Google Workspace normalisers, offline
  replay, the report renderers, bundle validation or the MCP server; such values are withheld or read as unknown or
  not assessed instead of raising. Normalisers: licences, Conditional Access policies and risk levels, app credential
  lists, role definitions, DNS posture and tag values, resource paths, Google 2-step policies and Reports activity,
  and ScubaGear section shapes and result labels. Reports and validation: non-finite numbers are written as `null`
  in JSON, SARIF and OSCAL reports, OSCAL renders findings whose evidence references are not a list, wrong-typed audit
  plan, API inventory, report pack and identity values are reported as invalid, and a run file name longer than the
  file system allows reads as missing. MCP: over-long schema and collector config paths read as missing.
- Breach sweep: a retention longer than the calendar can express retains the whole audit window instead of raising,
  and a breach section whose signals are not a list renders nothing instead of failing.
- CSV reports no longer carry spreadsheet formulas: a finding or evidence text that starts with `=`, `+`, `-`, `@`,
  a tab or a carriage return gets a leading single quote in every CSV cell, closing notice rows included; numbers the
  code writes stay numeric.
- `run_cli_command` (the MCP command runner) refuses a NUL byte in an argument or the working directory with an
  `invalid_argument` result instead of raising `ValueError`.
- Breach sweep: Exchange inbox rules named only with blank-rendering characters (Hangul fillers, Egyptian hieroglyph
  blanks) now count as hidden-name rules.
- Breach sweep: Gmail filters that list the security sender among alternatives (`OR`, `|`, braces or a bracketed
  `from:` group) are now matched; a `from:` term nested inside another operator group reads not assessed instead of
  clear.
- Breach sweep: high-risk application consent scopes are compared case-insensitively.
- Breach sweep: a Google super admin whose `creationTime` is missing or unreadable (and who has no in-window grant)
  now reads not assessed instead of clear; a lower-case `z` time suffix is accepted.

## [2.5.0] - 2026-12-05

### Added

- Probe and doctor report the local ExchangeOnlineManagement and PowerShell versions with Microsoft's upgrade readiness
  advice (ExchangeOnlineManagement 3.10.1 recommended; 3.10.x on PowerShell 7 needs 7.6 or later). Advisory only: it
  never blocks a probe or changes collection.
- Breach sweep: `breach.federation_config_suspicious` (high, signal `m365.federation_configuration`) flags the Golden
  SAML pattern on a federated domain: a second signing certificate that is not a same-subject rollover near expiry, or
  an issuer on another registrable domain than the sign-in page. `domains_hybrid` reads
  `GET /domains/{id}/federationConfiguration` for up to 50 federated domains with the new optional read-only
  `Domain-InternalFederation.Read.All` permission and keeps certificate thumbprints and dates only; without it the
  signal reads not assessed. The domain list is now kept inline so every federated domain is read.

- Breach sweep detects recent application consents and federated identity credential additions in Entra audit logs.
  Saved evidence keeps application IDs, permission names, credential IDs and issuer hosts.
- Breach sweep flags inbound user synchronisation for Entra partners and raises severity when audit evidence shows a recent addition.

- The breach sweep detects OAuth authorisations spreading across Google Workspace users and Gmail or Exchange rules
  that suppress security mail. Sender classification keeps a boolean and discards the search text.

### Changed

- Doctor JSON `exchange_module.module_version` is now the version string (for example `"3.10.1"`) instead of the
  serialised PowerShell version object, and probe reports the highest installed module version.

- MCP run arguments: a well-formed path under the MCP root that holds no run is answered `No run at <path>
  (run_not_found)` with a hint to pass the run folder as named, instead of `Refusing run: unsafe input.`, which models
  read as tampering. The path is the caller's own root-relative spelling, never the root or a host path. Every real
  refusal (outside the root, links, `..`, display spellings, forged or foreign references, control characters) and the
  command line keep their existing text.

- Breach sweep raises an existing Conditional Access exclusion finding to high when a complete directory audit read
  confirms the policy gained an exclusion that still applies to a non-emergency principal. Saved diffs retain IDs only.

## [2.4.0] - 2026-12-03

### Changed

- MCP path references: results give every run, output and pack folder under the MCP root a `<field>_ref`
  (`auditex-path:v2:`, authenticated per server process, never written to disk) that clients pass back instead of
  the displayed path. A displayed path may be rewritten by shaping or host-path masking; a plain path argument that
  holds a display spelling (`<U+XXXX>`, tag-character markers or `[host path]`) is now refused, and so is a reference
  the running server did not issue. A tool that runs a command reports the run folder only as the command itself
  reports it, never by scanning a shared output folder.
- MCP responses: a result over the 48,000-byte budget pages every value, including protected fields and long keys
  (`result_more_fields`, `result_long_keys`, `more_available`); every omission is named. External assessment evidence
  pointers are marked as tenant text, non-ID pointer segments show as a hashed marker, and a host path after `#` is
  masked when it matches the MCP root, a configured prefix or the temp folder, while JSON-pointer anchors stay intact.
- External assessments are written with `schema_version` `2026-12-03`, which versions the ID encoding; `2026-10-18`
  and `2026-12-02` files still load, and their escape-spelt IDs compare as `ambiguous_legacy_identifier` gaps.
  Schemas for all three versions now ship in `schemas/`.

### Fixed

- Breach sweep: the Microsoft 365 audit read now finds the tenant's Entra licence itself when the licensing collector
  has not run, so P1 and P2 tenants get the 30-day window; a suspended, deleted or locked-out SKU counts as no premium
  licence (7 days), so a lapsed licence can no longer make a signal read clear. The licence read is declared in the
  API inventory.
- Normalisation: a collision on a Google calendar or group id is reported beside an earlier failed or partial read of
  the same id; conflicting Microsoft 365 application-credential rows mark coverage incomplete.

## [2.3.0] - 2026-12-03

### Added

- `MS.SECURITYSUITE.5.2v1` (ScubaGear v2.0.0, audit log retention) as a manual assessment: always `not_assessed`
  with reason `data_unavailable_manual_check`, asking the operator to confirm that audit logs are searchable for at
  least three months and retrievable for at least twelve. Run assessments and ScubaGear export assessments include
  it; the export sidecar gives it disposition `manual`, so it counts in the ceiling's total but not as assessed.
- Google Workspace CC 6.1: a read that reports no super admin now answers `data_unusable_super_admin_count`,
  separate from an incomplete user or role read (`data_unavailable_user_read_incomplete`).
- Operator guidance for ScubaGear v2.0.0 drift: SharePoint one-time passcode retirement, Entra device code and
  authentication-method evidence, Exchange Online SMTP AUTH.

### Changed

- The framework catalogue labels the CISA SCuBA baselines at ScubaGear v2.0.0; earlier provenance is kept.
- MCP: drive-mapping text read from tenant evidence reaches clients unmasked, decided by where the text comes
  from and never by probing the local filesystem; host paths in errors stay masked. Graph endpoints, URLs and
  anchors in result text are no longer over-masked, and non-JSON values and word-glued Windows paths are scrubbed.
- The local-answer fallback carries the manual-confirmation text for manual rows.

## [2.2.0] - 2026-12-02

### Added

- `auditex explain --model eurollm` (EuroLLM-9B-Instruct-2512, 5.58 GB, a 16 GB laptop) and `--model ministral3b`
  (Ministral-3-3B-Instruct-2512, 2.15 GB, an 8 GB laptop), both Apache-2.0 and pinned by revision, size and SHA-256.
  The `local_answer.json` schema accepts the two new `model.choice` values.
- Breach sweep ("already breached?"): `--collector-preset breach-sweep` (Microsoft 365 `run` and `auditex google
  run`) and `--breach-window-days N` (default 30) look for attacker persistence with read-only calls under scopes
  the product already holds. Microsoft 365: new app and service principal credentials, high-scope consent to
  unverified apps, inbox rules that forward and hide, recent Conditional Access exclusions, domain federation
  changes and newly added domains (from a filtered directory-audit read). Google Workspace: newly authorised
  domain-wide delegation clients, broad scopes granted to anonymous OAuth clients, recently added super admins,
  plus the existing Gmail forwarding rules. Findings are ordinary findings (category `persistence`); the report
  pack gains an optional `breach_sweep` block that gives every signal found, partial, not assessed or clear, and a
  signal reads clear only when every read it needs was complete for the whole window and within the tenant's audit
  retention. Guide: `docs/guides/breach-sweep.md`.
- A five-command first-report route using the offline demo and customer-pack verification.
- A report front page and redesigned HTML report and run explorer using the shared magra system font tokens.
- `scripts/synth-tenants.py` and `scripts/breach-proof.py` (internal, not shipped): a seeded synthetic tenant
  generator with planted compromises, benign look-alikes and evidence gaps, and the harness that scores the breach
  sweep against it.

### Fixed

- MCP `auditex_summarize_run` keeps `breach_sweep` whole on every page, and a list or mapping the response budget cuts
  to nothing is replaced by a note of how many items were omitted and which page holds them, never a bare `[]`
  (red-team round 3, F-E2). The over-budget fallbacks never drop `breach_sweep` or `counts` (at worst each keeps its
  ids, statuses and numbers), a breach signal's finding ids are marked as tenant text and kept out of
  `result_verdicts`, and `result_truncated.cuts` lists every cut to nothing, so a mapping with the note's keys is
  never taken for one.
- MCP `auditex_proof_table` gains `proof_rows_by_rule` (each shipped rule's proof rows and highest severity, paged
  like any list) and `counts` gains `proof_rows_scope: "all_rules"`, `rules_with_proof_rows`,
  `proof_rows_unattributed` and `proof_rows_unrecognised_rule`, so the run-wide `proof_rows` total is not read as one
  rule's row count (red-team round 3, F-E1). A row joins the finding with exactly its id, whose rule and severity win
  over the row's saved ones; a rule id Auditex does not ship and a severity outside the scale are counted, never shown
  as Auditex data, and a saved `proof_status` moves only the `supported`, `missing_evidence` and `unsupported` counts.
- Tenant free text that is JSON nested past about 95 levels no longer refuses every export and the customer pack;
  the whole string is withheld as `<redacted-text>` and the people named in it are still masked elsewhere.
- The bundle validator compares proof-table row ids and finding ids exactly, so a finding id with edge whitespace is
  no longer reported missing from the proof table.

### Changed

- Evidence eligibility is stricter: incomplete or malformed required evidence cannot support a definitive assessment.
- AAD 7.4–7.9 return `not_assessed` for malformed role data (D113).
- Printed HTML reports omit raw appendices and point readers to their run-bundle files.
- The default local model is now `eurollm`. A run without `--model` downloads the 5.58 GB EuroLLM file once;
  `--model qwen` keeps the old default.

## [2.1.3] - 2026-12-02

Released 2 December 2026. Corrective release for 2.1.2. The run-bundle `CONTRACT_VERSION` stays `2026-11-11`, and
earlier bundles still load.

### Changed

- **The MCP server is offline by default.** An installed `auditex-mcp` lists only the offline read tools. The tools
  that write local files or reach a service are listed only when the server starts with `--enable-active-tools` or
  with `AUDITEX_MCP_ENABLE_ACTIVE_TOOLS=1`. Upgrade note: set `AUDITEX_MCP_ENABLE_ACTIVE_TOOLS=1` to list the active
  tools again. The response tools still need `AUDITEX_ENABLE_RESPONSE` alone.

### Fixed

- **MCP responses are shaped and paged, and their counts agree.** A result that is too large is cut with
  `result_truncated` and the same tool returns the rest with `result_page`; counts agree across pages.
- **External assessment normalisation reports Auditex's own counts.** The counts come from the checks Auditex
  normalised, not from the numbers the imported file claims. An imported check id that is not shaped like an id is
  hashed instead of being shown.
- **Google Workspace: the process exit status agrees with the bundle.** A run whose bundle is invalid exits non-zero,
  and records that share a directory id are kept apart and reported.
- **Google Workspace: ASSUREDCONTROLS.1.1, COMMONCONTROLS.6.1 and COMMONCONTROLS.6.2 keep their identity** across
  the SCuBA projection, so they are no longer hidden.
- **Google Workspace: replayed mailbox forwarding and POP findings are kept** when identity coverage is partial.
- **Control characters in labels are shown visibly** in HTML, CSV and Markdown reports.
- **Customer pack: rebuilding into a folder that holds files the earlier pack does not list is refused** before
  anything changes (exit status 2), instead of deleting them.
- **`make contract-smoke` and the sample use this checkout's source** and print the roots they use.

### Security

- **MCP errors and results never show the MCP root or the install path.**
- **Active MCP tools are opt-in**, so tenant text read through a tool cannot lead a model to a tool that writes files
  or reaches a service unless the operator listed it.

## [2.1.2] - 2026-11-27

Released 27 November 2026. Sign-in hardening. The run-bundle `CONTRACT_VERSION` stays `2026-11-11`, and earlier
bundles and token caches still load.

### Security (sign-in)

- **The Google OAuth token cache holds only what Google granted this run.** A saved cache is narrowed to the run's
  required scopes and the grant the token endpoint actually confirmed (`auditex_verified_scopes`). A scope the run does
  not need is never sent on refresh, a scope Google refused is not resent until a consent grants it, and the outage
  fallback (a refresh that fails for a network or server reason) may claim only recorded, confirmed scopes. A recorded
  grant with any empty, padded, non-string or non-RFC 6749 entry grants nothing. Every rewrite of the cache holds an
  owner-only lock file; when a differing grant cannot be recorded within 60 seconds, Auditex leaves an owner-only
  `.<cache>.unverified` marker, which blocks the outage fallback until the next locked rewrite, and stops with "Google
  sign-in stopped: another Auditex sign-in is updating the Google token cache; nothing was recorded; run again."
- **Sign-in never writes token material to logs.** While Google sign-in, consent, token exchange or refresh runs, the
  `requests_oauthlib`, `oauthlib`, `google.auth`, `google_auth_oauthlib` and `urllib3` loggers are held at WARNING
  (process-wide for those loggers while any sign-in runs) and restored afterwards, so a host or MCP client logging at
  DEBUG cannot capture codes or tokens. The Microsoft 365 certificate token exchange holds the `msal` loggers the same
  way, so MSAL can no longer log a raw non-JSON token endpoint reply.

## [2.1.1] - 2026-11-27

Released 27 November 2026. Fixes from the first live Google Workspace runs. The run-bundle `CONTRACT_VERSION` stays
`2026-11-11`, and earlier bundles still load and validate.

### Fixed (Google Workspace)

- **A real Google run no longer ends partial because of the customer id.** The Reports API now returns the Google
  customer id under `ownerIdentity[].customerIdentity.id`. Auditex learns and withholds it as an explicit customer id
  field, so masking it no longer adds a `customer_id_withheld` row or makes the run exit 1. Every field on a Reports
  customer id path is checked against the Admin Reports discovery shapes; a field of the wrong shape is withheld whole
  and never copied.
- **Drive files owned outside the organisation are not its exposure.** A My Drive file whose owners are all positively
  outside the tenant's Directory domains (aliases included, matched exactly) is no longer read file by file and is not
  a coverage gap; the `drivePermissions` row counts such files in `out_of_scope_files` (a count only). Drive sharing
  findings leave them out too. Missing or malformed owners, an owner address that is not in plain form, a shared-drive
  file, and an unknown or incomplete domain list keep every file in scope. The domain names come from a read-only
  `admin.directory.domain.readonly` read: under domain-wide delegation the Drive collector asks for it as an optional
  scope; under OAuth it is used only when another selected collector already needs that scope, so Drive alone on OAuth
  reads sharing file by file as before.
- **COMMONCONTROLS.6.1 answers on tenants that use Google Cloud Directory Sync.** A user-typed role holder that is
  absent from a complete user read (a service principal, which cannot sign in through SSO) no longer leaves the
  privileged set unresolved.
- **Malformed list responses are never a complete read.** A Google list read with an unreadable row, a list field of
  the wrong type or a continuation cursor of the wrong type is partial (`malformed_response`), and the raw section
  carries the marker, so offline replay, compare and drift see the gap too. A Directory domain list of the wrong shape
  is a partial domain set instead of a crash.
- **ScubaGoggles parity map.** The output contract's D23 (GMAIL.14.1) and D24 (COMMONCONTROLS.6.1) differences are in
  `scripts/scuba-parity-divergences.json`.
- `assess` for a Google policy with a sections argument that is not a mapping answers not assessed
  (`required_evidence_section_not_collected`) instead of raising.
- The partial Google catalogue drift check compares types (true is not 1) and rejects duplicate keys.

### Python

- Tested on Python 3.11 to 3.15. `auditex doctor` reports a Python newer than 3.15 as untested (a warning, still
  usable) rather than supported, and a version it cannot read as blocked.

## [2.1.0] - 2026-11-26

Released 26 November 2026. The run-bundle `CONTRACT_VERSION` stays `2026-11-11`, and earlier bundles still
load and validate.

### SCuBA answers for Google Workspace

- **`auditex assess` answers Google Workspace runs.** On a Google Workspace run it answers the 138 policies of the CISA
  SCuBA Google Workspace baselines (ScubaGoggles v1.1.0, 11 baselines) with deterministic value rules, as it does
  for the 102 Microsoft 365 policies. Each policy is met, not met, not applicable or not assessed with a fixed reason;
  unknown is never safe, so a missing, cut or unreadable read, an absent setting with no documented default, an absent
  log event or an unrecognised value reads not assessed, and not met needs a positively read violation or a documented default that fails the baseline. 17 policies
  have no read-only API and always ask for a check by hand. The 23 differences from ScubaGoggles are listed in the
  output contract.
- **New reads.** The Cloud Identity policies read is widened from the 2-step verification policies to every setting
  type the baselines read (DLP rules are never requested), admin setting-change events are read from the Admin
  Reports API, inbound SSO assignments from Cloud Identity, and Google DNS posture adds alias domains, the DMARC
  parent walk and the `selector1` and `selector2` DKIM selectors. Address lists, events and SSO assignments are
  minimised before they are written: no addresses, actors, IP addresses, old values or SSO profiles.
- **New read-only scope `cloud-identity.inboundsso.readonly`.** It is used on its own token, only for
  COMMONCONTROLS.6.1; a tenant that has not granted it loses only that policy. `auditex setup-guide google` adds it to
  the scope list whenever the chosen preset includes the inbound SSO read.
- **Reports, local answer and MCP.** Reports and customer packs show the answers under "CISA SCuBA Google Workspace
  (ScubaGoggles v1.1.0)", with a partial note when only part of the catalogue was answered. `auditex explain` and the
  `auditex_local_answer` MCP tool answer Google runs. Explanations come from a generated Google template.
- **Assessment schema `2026-11-27`.** `model_assessment.json` gains a required `baseline`
  (`cisa-scuba-m365-v3.9.1` or `cisa-scubagoggles-v1.1.0`) and accepts `GWS.*` policy ids. Google runs write it;
  Microsoft 365 runs still write `2026-11-22`, whose schema is kept byte for byte, so their output does not change.

### Privacy

- **The Google customer ID stays out of run folders.** The configured customer ID is used for API calls only. The
  manifest, snapshot, run summary, auth context, probe and doctor output keep the `my_customer` alias, the recorded
  command line masks `--customer-id`, and customer IDs learned from API fields or failure text are masked in
  evidence, logs and diagnostics. Compare, drift and shareable SARIF and OSCAL exports match Google runs by the
  recorded domain. A consumer that read the real ID from `customer_id` must stop.

## [2.0.0] - 2026-11-23

Auditex now installs from PyPI, and this release carries the fixes from the November review of the 1.x code, each
with a test. Most fixes make Auditex more careful: data it could not read is
reported as unknown instead of as a pass, a fail or zero, and less local or private detail reaches the files you
share. The major version marks the changes an integrator must know (see "Output contract changes" below). The
run-bundle `CONTRACT_VERSION` stays `2026-11-11`, and bundles from 1.x releases still load.

### Install from PyPI

- **`pipx install auditex` (#145, #176).** Auditex installs from PyPI. Optional parts are extras in brackets:
  `pipx install "auditex[google]"` for Google Workspace, `auditex[mcp]` for the MCP server, `auditex[local-answer]`
  for the local answer; `pipx install --force "auditex[google,mcp]"` adds them to an existing install. The new
  [install guide](docs/guides/install-guide.md) walks an administrator through Linux, macOS and Windows through WSL2
  step by step: Python and pipx, install, `auditex --version`, `auditex doctor`, a first offline run, where run
  folders go, upgrade, uninstall and troubleshooting. Native Windows (PowerShell or Command Prompt without WSL2) is
  not supported: Auditex says so and stops, and the guide shows how to run it inside WSL2.
- **Install hints match how Auditex was installed.** `auditex setup`, the Google dependency check and `auditex-mcp`
  name `pipx install --force "auditex[...]"` (keeping the extras already installed) for a pipx install, the running
  interpreter's `pip` for another environment, the downloaded wheel again for an install from a wheel, and the
  editable install only in a source checkout. Guided runs no longer install tools without asking, and recheck the
  tools after setup.
- **Shipped files come only from the installed package.** Configuration, profiles and schemas are never picked up
  from the current folder or from another installation, so running Auditex inside a folder that happens to hold a
  `configs/` folder cannot change an audit.

### Identity and administrator roles

- An eligible (not yet activated) role no longer counts as held: it does not satisfy a role-scoped MFA policy, and an
  eligible administrator is not treated as an ordinary user's foothold in the attack graph.
- Emergency-access (break-glass) checks follow a group's active roles to its members, count an account excluded
  through a role it holds as excluded, and report an exclusion through a group Auditex could not read as unverified,
  not missing.
- MFA verdicts judge every role an administrator holds, need one policy with no unsanctioned exclusions for a
  single-policy pass, treat a guest status Auditex could not resolve as unknown, and raise the split MFA finding when
  exclusions differ between policies.
- Attack paths no longer offer a Helpdesk-style password reset onto members or owners of role-assignable groups,
  which Entra blocks.
- Privilege-change findings cover role changes and tier-0 app permission grants, graded by the role, including a
  PIM role assignment logged outside the RoleManagement category. Risky sign-ins already remediated, dismissed or
  confirmed safe are dropped.
- App consent and app credentials: owners Auditex could not read are unknown, never zero owners; expired credentials
  are rated low and expiring ones are reported on their own; a failed owner or federated-credential read is a
  recorded gap.
- Cross-tenant access reads partner settings inherited from the default policy.

### eDiscovery

- Each case's searches and operations are kept in their own files, so with several cases no search is lost or
  credited to the wrong case, and a rerun discards only that case's superseded files.
- Every case of a long case list is read, with a recorded gap past the limit; cases and searches from older bundles
  (the retired case overview and search list) are still read, and a search listed in both places is one record.
- Retired command-line operations are recorded as named skips, not as failures.

### Email security: DNS, MTA-STS and DMARC

- DMARC: a record must start with its version tag (spaces around `=` are accepted); several DMARC records are reported
  as their own finding and count as no effective record; an inherited record needs a valid `p=` before its `sp=reject`
  counts.
- SPF is judged on the first `all` qualifier, not on any text that contains one.
- MTA-STS: a policy with a bad mode, `max_age` or `mx` host is reported invalid; compressed policies are decoded
  whatever their window size; a repeated field takes its first value; and a fetch stops at a 15 second wall-clock
  deadline however slowly the server answers.
- The DNS-over-HTTPS resolver is configurable with `--doh-endpoint URL` (or `AUDITEX_DOH_ENDPOINT`) on `auditex run`
  and the Google run; Cloudflare stays the default. The resolver is named by host only in the console notice,
  `data-handling.json` and gap reasons.

### Safe Links and Conditional Access rule answers

- Safe Links (MS.SECURITYSUITE.7.1v1 to 7.3v1) resolve preset policies, rules of unknown order and Built-In
  Protection exclusions together. A rule's scope is all its conditions minus its exceptions; a rule that matches no
  one never decides; and an unreadable setting makes the answer not assessed instead of met. Anti-phish policies that
  were not exported shadow the Default policy as they do in the tenant.
- Conditional Access: terms of use and custom controls are read as alternatives in the grant, so a policy that can be
  satisfied without MFA does not meet an MFA requirement; an unknown grant control keeps its name and makes the answer
  not assessed; a role excluded by every control-carrying policy is not met; and a disabled or report-only policy
  never withholds an answer.
- MFA and SPF rules map to the current SCuBA ids, MS.AAD.3.2v2 and MS.EXO.2.2v3. Per-item sharing and inbox-rule
  findings no longer decide tenant-setting controls.

### Google Workspace reads and sign-in

- Reads retry rate limits and server errors and keep the rows read before a failed later page; Drive files whose
  permissions were left out of the list are read one by one, and unreadable ones are recorded as gaps.
- Gmail settings: a failed read marks the mailbox and the probe as failed or partial; POP with
  `accessWindowUnspecified` is read as not set; the delegates list, which OAuth cannot read, is recorded as not read,
  not as no delegates.
- Each collector reads with a token narrowed to its own scopes, and a blocked collector names only the scopes it was
  refused. Full Gmail, read, send, compose, insert and basic-settings grants are flagged as high-risk OAuth scopes.
- Sign-in: a cached OAuth token is refreshed every run and trusted only for the grant it records; Auditex signs in
  again when the cache lacks a scope the run needs or cannot refresh, and keeps the sign-in through a temporary
  token-endpoint failure. A domain-wide delegation key must be an owner-only regular file.
- Directory users are read through a field mask that leaves out recovery contacts, phone numbers and addresses.
  Closed and deleted Alert Center alerts are skipped. A users list cut short does not prove a single super admin.
- `auditex google probe` refuses `--offline` and `--sample` instead of ignoring them, and a DNS-only probe says so.

### Microsoft 365 collection

- Transient Graph failures (timeouts, dropped connections, a download redirect hop) are retried within a bound; a
  licence-coded 403 is reported as `license_required` and no longer stops the permission family. Power Platform
  retries 429 and 503 answers.
- A failed later page of a fan-out read (app consent, Intune, SharePoint) is a recorded, truncated gap, not a crash,
  and each cut read has its own gap id.
- Mailbox forwarding: moves to hidden folders are resolved with the optional `Mail.ReadBasic.All` folder read, and are
  unknown when unread; guests are skipped and users without a mailbox are recorded as skipped, not failed.
- Endpoint and Intune end-of-life checks cover more operating systems and cite the Long-Term Servicing end date.
- Whole-tenant Exchange mailbox reads get a longer timeout with a named timeout gap.

### Credential cache safety

- Token caches and secrets are written through a new owner-only file in a checked folder, with the mode set before
  any data is written, and a swapped or blocked folder is refused with a fixed message. On Linux, where a freed file
  number is reused at once, a temporary file swapped during the write is refused too.
- Quoted and single-token secret values are masked in recorded command lines, and `--verbose` no longer logs signed
  queries through the HTTP and MSAL libraries.

### MCP server shutdown and limits

- Stopping the MCP server stops every Auditex command it started, with its whole process group, and ends on the first
  signal. A command that runs past its limit (four hours by default; `AUDITEX_MCP_COMMAND_TIMEOUT_SECONDS` changes it)
  is stopped the same way, and a certificate audit names its partial run folder to resume.
- `auditex_summarize_run` stays under 48,000 bytes: a larger summary drops its heaviest sections first and lists what
  it left out and which tool returns it.
- An empty run, pack or output path is refused instead of meaning the working folder.

### Compare and drift

- `auditex diff` and `auditex_diff_runs` go through the same gates as `auditex compare`: runs from different tenants
  or platforms, or runs that fail their bundle check, are blocked (exit status 1).
- A finding whose collector did not complete in the later run is not reassessed, not resolved. A baseline with no
  recorded coverage assessed nothing, so later findings are newly assessed. Evidence or findings that cannot be read
  block the pair instead of reading as removed.
- A run without a creation time cannot be placed in time, so any pair that includes it is blocked, whatever the
  argument order.
- Tenant-controlled names are shown literally in compare Markdown.

### Reports, exports and shareable outputs

- Shareable, customer-pack and explainer SARIF and OSCAL exports withhold the free-text waiver reason: an accepted
  finding says "Accepted risk under a waiver" with its expiry date. The local report keeps the reason.
- With `AUDITEX_EXPORT_FINGERPRINT_KEY` set (at least 16 characters of private random text), shareable SARIF and OSCAL
  ids stay the same for the same finding across runs, so code-scanning tools do not open new alerts on each upload.
  Unset, shareable ids stay per run.
- Every Markdown report line escapes tenant-controlled text. `report render` and `export run` refuse an unknown
  section name with exit status 2. A CSV says when it falls back to action-plan rows.
- Reports, the pack README, handoff and explorer carry a short scope note: the output is evidence, not a certificate.
- Shareable output masks Google customer ids, PEM key blocks, and lists and numbers under credential keys.
- Notification sinks report errors by class, never the webhook URL, and deduplicate against open GitHub issues and
  Jira searches.

### No local paths in run bundles; resolver secrets in diagnostics

- Files Auditex writes in a run bundle name no absolute local path: `run_dir` is the run folder's name, recorded
  command lines and waiver paths show `<local-path>/<file name>`, and PowerShell, module and credential-file errors
  name a file, not its path. Tenant evidence is kept exactly as read. The customer pack also reduces these paths when
  packaging an older bundle.
- A DNS-over-HTTPS resolver URL, which can carry a token, is shown by host only in live and offline replay output,
  logs and gap reasons; a resolver URL in a replayed sample is treated as untrusted.

### Output contract changes

What an integrator reading the bundle must know:

- **Model assessment schema `2026-11-22`.** `model_assessment.json` is written at schema version `2026-11-22`, which
  adds the optional `rule_view` and `rule_view_omitted_fields` fields and has its own version-named `$id`. Files at
  `2026-11-05` and earlier still validate against their own schema files. Auditex 1.x rejects a `2026-11-22` file.
- **Diff.** `auditex diff` exits 1 for a blocked pair and 2 for a run file it refuses; a blocked result has a
  `reason` and no changes.
- **Compare.** Runs are ordered by `created_utc`; a pair with an undated run is `blocked` with
  `run_created_utc_missing`.
- **Collection gaps.** A cut read with a known endpoint is keyed `collection_gap:<collector>.<list>:<endpoint>` and
  carries `source`.
- **Local answer.** A saved answer records the model's licence; one saved by an earlier version is refused and made
  again.
- **Shareable SARIF and OSCAL.** The waiver reason is replaced by the fixed text above; ids follow
  `AUDITEX_EXPORT_FINGERPRINT_KEY` when it is set.
- **Paths.** `run_dir` and `waiver_path` hold a folder or file name, not an absolute path.

### CE+ practice run

- **`auditex report ce-plus <run-dir>` (DEC-146).** A practice run for Cyber Essentials Plus from one finished
  Microsoft 365 or Google Workspace run, offline: for each of the 30 Cyber Essentials v3.3 requirements the evidence
  observed, what is partial, unknown or outside tenant evidence, and the next proof to gather in a published,
  deterministic order; then the five CE+ assessor tests with what Auditex can prepare and what the assessor must
  witness. Missing, stale, truncated and conflicting evidence is stated, never read as met. JSON, Markdown or HTML,
  always redacted for sharing; schema `schemas/ce_plus_practice.schema.json`, catalogue
  `configs/ce-plus-practice.json`. It adds no verdict and is not an assessment. A requirement id the shipped
  catalogue lacks is counted (`dropped_requirement_id_count`), never shown. Customer packs gain
  `ce-plus-practice.md` and `ce-plus-practice.json` when the run has a Cyber Essentials section; rebuilding a pack
  without the section removes them only when the previous pack manifest listed them.
- **Redaction refusals exit 2.** Every `auditex` command now answers a malformed, unreadable or changed normalised
  file with the refusal's fixed text (run-relative labels only) and exit 2, instead of a traceback.

### Tenant-bootstrap (lab kit)

- The lab seeding scripts verify the named lab tenant before every write, keep tokens out of command lines and keep
  their secret files owner-only. They remain lab-only and are never part of an audit.

### Known issues

- `pip-audit` reports PYSEC-2026-2447 for `diskcache` 5.6.3. It is installed only by `llama-cpp-python` in the
  optional `local-answer` extra; no fixed release exists, and Auditex never turns on llama's disk cache.

## [1.8.0] - 2026-11-20

### Testing

- **Hostile tenant data and scale (M11).** The local answer was tested against a hostile-data attack loop: an internal
  model, retrained on each round's successful tricks, wrote tenant strings that tried to change the order, soften a
  wrong finding or slip past the answer checks. After the fix below, two rounds in a row found none. The value rules
  and the answer were also run over 2,048 synthetic tenants with known expected verdicts, with zero disagreements.
  Compact Auditex models were trained and tested, but none met the M10 bar on unseen tenants, so none ships and `qwen`
  stays the default.

### Fixed

- **A lone UTF-16 surrogate in tenant text no longer stops or blinds a run (M11-T02).** A tenant value holding a lone
  surrogate (a JSON `\ud800` escape) made finalisation refuse the whole run (`Refusing evidence index: unsafe input.`),
  and in a value a rule reads (SPF, DLP and transport rule names, Teams policy names and app settings) it turned the
  verdict into not assessed, which could hide a check that is not met. Tenant text is now made valid where it enters
  the bundle (the offline sample, each collector's payload, coverage rows and errors, audit-log events, a resumed
  run's carried payloads, the raw, chunk and export records): each lone surrogate becomes U+FFFD, a surrogate pair
  stays the one character it encodes, and the rest of the value is unchanged. A key whose repaired name is already
  taken gets a `~2`, `~3` suffix, so no evidence entry is overwritten. Every file write repairs and counts what
  reached it without an entry point. The count is in `summary.json` (`lone_surrogates_replaced` and a
  `data_quality_notes` line) and in `summary.md`. Every other evidence-index refusal is unchanged.

## [1.7.0] - 2026-11-18

### Local answer

- **`auditex explain <run>` and `auditex run --explain` (M10, DEC-113).** After a run, a local model answers what is
  wrong in the tenant, the most severe first, then what is right. The value rules decide every verdict and the order;
  the model only selects prepared sentences and values for each check and the checks the summary highlights (DEC-119),
  and Auditex renders every word. A selection that fails the answer checks shows that check's fixed text, and the answer
  says how many checks did. Every check that is not met is always shown, in the rules' order, whatever the model
  selects (DEC-120). `auditex run --explain` never changes the run's exit status and answers the folder the engine
  completed in that call, a `--resume-from` folder included.
- **Models.** `--model qwen` (the default), `mistral`, `gemma` or `small` (for 8 GB laptops), each pinned by revision,
  size and SHA-256. All four passed acceptance on the ten kit test runs and on copies seeded with hostile tenant text
  (M10-T04): every answer passed the checks with no fixed-text fallback, no verdict was contradicted, every check that
  is not met was shown in the rules' order, and no injected sentence passed. The first use downloads the chosen file once from its publisher's hub into the user cache
  (`AUDITEX_MODEL_DIR` moves it), with a size line and progress, resuming an interrupted download (a complete partial
  file is checked, not requested again); the file is checked before every load and the answer then runs offline.
  That download is the only network call; no telemetry.
- **Speed.** The item prompt states each fixed sentence once and names only the ids an item may use, which cut the
  processor-only time of a 24-check run (one model measured) by about 28% without changing any check. With Metal a 64-check run is answered
  in under 3 minutes; processor-only it takes between about 4 and 12 minutes by model, so `auditex explain` prints one
  line saying so before it starts on a runtime built without GPU support. The measured table is in
  `docs/guides/local-answer.md`.
- **Runtime.** The new optional extra `local-answer` installs `llama-cpp-python` 0.3.36, which pip builds from source
  (CMake and a C and C++ compiler; Metal on a Mac). Without it, `auditex explain` says what to install and every check
  shows the fixed text.
- **Bundle, report and MCP.** The answer is written into the run as `local_answer.json` (schema
  `schemas/local_answer.schema.json`; a named post-finalisation output, checked by bundle validation as
  `invalid_local_answer`). Rendered reports gain a `local_answer` section and the new read-only MCP tool
  `auditex_local_answer` returns it; both re-check the stored answer against the run first and never show one that does
  not match. `CONTRACT_VERSION` stays `2026-11-11`.

### Fixed

- **A tenant with no Power Platform tenant isolation set no longer stops the assessment (M11, DEC-129).** When the
  tenant isolation API answered null, the adapter withheld the section with `tenant_isolation_unconfirmed`, which the
  assessment schema's projection reason list did not name, so `assess_run` raised and answered no policy. The reason is
  now in the list: `MS.POWERPLATFORM.3.1v1` is not assessed (evidence section not collected) and every other policy is
  answered as usual. `CONTRACT_VERSION` stays `2026-11-11`.

## [1.6.0] - 2026-11-15

Auditex now has one way to audit Microsoft 365: the reader app with a certificate (DEC-107, DEC-108). This is a breaking
change for anyone who ran an audit another way. These ways are removed, each with its flags: the client secret, the
access token, the saved auth context, the Azure CLI token, the interactive (delegated) sign-in and the Microsoft 365 CLI
sign-in. The `auditex auth` command group, the `gr-audit` and `ga-setup-app` guided flows and the
`auditex_run_delegated_audit` MCP tool go with them. A removed flag or command is refused by name with the certificate
way; a removed guided flow is no longer an accepted value. Beside it, collection reads more of the tenant (certificate app-only tokens, Power BI, Power Platform,
the compliance session, the opt-in SharePoint admin read) and the first live collection's fixes land. The run-bundle
`CONTRACT_VERSION` stays `2026-11-11`. Groundwork for the local answer ships but is not used yet (see the last section).

### One way to audit Microsoft 365: the reader app with a certificate

- **The engine accepts only the reader app's certificate (DEC-107, DEC-108).** `azure-tenant-audit` live runs need
  `--client-id`, `--tenant-id`, `--certificate-path` and `--certificate-thumbprint` (with an optional
  `--certificate-password-env` or `--certificate-password-file`). The client-secret, access-token, saved-auth-context,
  Azure CLI token and interactive (delegated) sign-in ways are removed from the engine, with their flags: each removed
  flag is refused by name with the certificate way, before any value is read, and stays in the argv redaction lists.
  `AZURE_CLIENT_SECRET` and `AZURE_ACCESS_TOKEN` in the environment are ignored with a warning. No engine path signs a
  user in or asks Azure CLI for a token; the probe toolchain no longer checks Azure CLI or CLI for Microsoft 365 sign-in.
- **Probe.** The engine probe takes the audit CLI's certificate options in app mode (loaded before the probe folder
  exists, a failure is a fixed-text blocker); the delegated probe mode goes, and a probe given an access token, Azure CLI
  token, saved auth context or client secret is refused.
- **Bundles.** Run manifests keep `mode` and `normalized/auth_context.json` keeps `auth_mode`, both `app`; the session
  context and delegated roles are empty. Validation and replay still accept older bundles with other values, and the
  SharePoint admin skip reasons of the removed ways stay readable.
- **Lab kit.** `tenant-bootstrap/scripts/run-audit-collector.sh` runs with the reader app's certificate options. It
  passes the repository-level collector configs (it pointed at a configs folder under src that does not exist), and its dry run
  redacts the certificate path, thumbprint and password source.
- **Guided run.** `auditex guided-run` has one flow, the reader app with a certificate (`--flow app-audit`, also what
  `auto` means). It asks for or takes the tenant, the reader app's client ID, the certificate key file and thumbprint and
  passes them to the engine. The `gr-audit` and `ga-setup-app` flows, `--auth-mode`, `--client-secret`,
  `--browser-command`, `--local-mode`, `--skip-login-check` and `--include-exchange` go, with the Azure CLI login, the CLI
  for Microsoft 365 sign-in and setup, and the saved local auth env file. A removed sign-in flag is refused by name.
- **Setup guide.** `auditex setup-guide m365` builds only the reader-app guide: the commands carry `--client-id`,
  `--certificate-path` and `--certificate-thumbprint` (keys `probe` and `run`), and every guide points the tenant
  administrator to `docs/guides/reader-app-permissions.md`. `--mode` accepts only `app`; `--include-exchange` goes.
- **`auditex auth` is removed (DEC-108 D4).** There is no sign-in, token or saved connection to manage: login,
  import-token, inspect-token, status, list, use, export-env and capability go, and any `auditex auth` command is refused
  with the certificate way. `auditex doctor` checks Python, the virtual environment, PowerShell 7 and
  ExchangeOnlineManagement only.
- **Probe and response.** `auditex probe live` takes the certificate options (default mode `app`) and refuses
  `--client-secret`, `--access-token`, `--auth-context` and `--use-azure-cli-token` by name without echoing a value;
  `auditex response run` loses `--auth-context`.
- **MCP.** `auditex_run_delegated_audit` is replaced by `auditex_run_certificate_audit`, which takes the client ID, the
  certificate thumbprint and confined paths to the key and password file. The `auditex_auth_status`, `auditex_auth_list`,
  `auditex_auth_use` and `auditex_auth_capability` tools go; the probe, setup-guide and response tools lose their mode,
  auth-context and include-exchange parameters. No tool takes a secret, token or auth context.
- **CLI for Microsoft 365 no longer used for live collection (DEC-108 D2).** The `m365_cli` adapter never starts `m365`
  (its read guard still refuses a non-read first, and its output classifier stays for replay), the `exchange` collector
  records each former operation as the named skip `m365_cli_not_used`, and the `exchange-reader` and `app-readonly-full`
  profiles read Exchange through `exchange_policy` with the certificate. The `purview`, `ediscovery` and `exchange`
  permission metadata no longer asks for `m365` or a CLI session or lists CLI commands: setup guides that select them
  state what the certificate reads (eDiscovery cases, searches and operations through Microsoft Graph) and name the
  Purview and eDiscovery reads that are not collected.
- **Scripts and config.** The `tenant-audit-login`, `load-local-auth.sh` and `m365-home.sh` scripts and the Makefile
  `login` target go. `scripts/tenant-audit-full` (and `make audit-full`) runs with the certificate options;
  `scripts/bootstrap-local-tools.sh` installs no sign-in tool. Neither script echoes a rejected argument: an unknown,
  abbreviated or malformed one is named by its position only, and an inline `--option=value` names only a known option. The secret, token and CLI for Microsoft 365 lines of
  `configs/tenant-audit.example.env`, the SharePoint delegated permission in `configs/collector-permissions.json` and
  the delegated, token and secret actions of `agent/tenant-audit-skill.json` go.

- Power Platform: `listTenantSettings` is now sent as the body-free POST Microsoft documents, instead of GET; the client admits POST
  for that one path only. The admin guide states the exact removal and blast radius of the Power BI read-only admin API setting and the
  Power Platform management-app registration.
- **Docs, skills and shipped content describe the one way.** The setup guide, administrator permission guide, product
  manual, troubleshooting guide, runbook, security and privacy reference, API call catalogue, output contract, README and
  the profile pages describe the reader app with a certificate only and defer every permission to
  `docs/guides/reader-app-permissions.md`; the delegated, Azure CLI, access-token, secret and guided-setup sections go. The
  `delegated-auth` skill is removed from `skills/` and from shipped content (`pyproject.toml` data-files and
  `shipped_content.py`); the `auditex-operator` and `app-readonly-escalation` skills now start from the reader app. The
  profile pages list the collectors `profiles.py` selects.

### Collection

- **Privileged role assignments from the schedule instances (MS.AAD.7.5).** `identity_governance` also reads
  `GET /roleManagement/directory/roleAssignmentScheduleInstances` (v1.0, paged, the existing `RoleManagement.Read.Directory`;
  no new scope), and the `Assignments` of `normalized/privileged_roles.json` come from it, as ScubaGear's exporter reads
  them. On a live tenant the schedule of an assignment made outside PIM carries the read time as its start, so MS.AAD.7.5
  read met; its instance has no start, so the policy now reads not met, as ScubaGear does. Both instance dates keep Graph's
  null or omitted values. `roleAssignmentSchedules` is still read for the effective admin set and the findings, and a
  failed schedule read no longer withholds the projected `privileged_roles` section (a failed instance read does). The
  instance read is section-scoped: its failure is a section gap that withholds only `privileged_roles`, never a partial
  collector, and a licence refusal of it keeps the PIM licence exemption. The remediated demo drops the disabled
  administrator's instance with its schedule.

- **Live response shapes (first certificate re-collection).** Teams admin policy reads accept the bare JSON array the
  `Skype.Policy` service answers (an empty answer is still withheld), so the 14 Teams rows are read in app-only runs; the
  DLP policy locations a single-value or empty property unrolls to a string or null are kept as lists, as ScubaGear
  exports them (SS 3.2); and a manifest coverage gap that names only another operation (the app-mode site-permission
  skip) no longer withholds a single-read section such as `SPO_tenant`.

- **Opt-in SharePoint admin settings (MS.SHAREPOINT 1.2, 2.1, 2.2, 3.1-3.3).** A new collector, `sharepoint_admin`, off by
  default and in no profile or preset (select it with `--collectors sharepoint_admin`), reads the eight SharePoint tenant
  settings Graph does not carry with one `GET https://<prefix>-admin.sharepoint.com/_api/SPO.Tenant`; the prefix is the
  tenant's current SharePoint host from Graph's root site (`siteCollection.hostname`, so a renamed tenant is read at its
  new name), never guessed and never the initial `onmicrosoft.com` domain (route pinned from ScubaGear's API catalogue).
  App-only runs need a certificate and the SharePoint application permission `Sites.FullControl.All`; a secret-only run
  records the named skip `sharepoint_admin_certificate_required` and requests no SharePoint token. Delegated runs mint
  the token (SharePoint `AllSites.FullControl`) silently from the run's one sign-in, or record
  `sharepoint_admin_second_sign_in_required` and open no second prompt. Both permissions are write-capable (full control
  of every site collection); Auditex makes no mutating call: a read guard admits only that body-free GET, `app_token_for`
  never mints a SharePoint token from a client secret, and the API ledger records the read under
  `observed_ledger.sharepoint_admin_rest`. `SPO_tenant` and the SharePoint rule view take the eight fields from it; runs
  without it keep their Graph-only answers. The admin guide and the security and privacy reference state the blast
  radius and the removal.
- **Permission docs and config list exactly what the default collectors need.** `SharePointTenantSettings.Read.All` (SharePoint
  and OneDrive tenant settings) and `DeviceManagementScripts.Read.All` (Intune script metadata; Auditex drops the body) are
  now declared by the SharePoint, OneDrive and Intune collectors, `collector-definitions.json`, `collector-permissions.json`,
  the profiles and the admin guide, each with its blast radius, beside `Sites.Read.All`. No write-capable scope is in the default
  set. A parity test fails when a default collector's permission is missing from the config or the guide, or either lists one
  no default collector needs. The stale notes (the rejected authentication-methods list read, the app-only site-permission read,
  "no new scope is needed" for the Intune scripts) are removed.
- Collection: the authentication methods read takes the method configurations from the inline array of the policy (the list endpoint Graph rejects is no longer called), a null `policyMigrationState` is projected and read as not assessed, a truncated derived fan-out (`servicePrincipalFanout`, `sitePermissionsFanout`) no longer withholds a section that does not read it, and app-only runs make no `/sites/{id}/permissions` read (recorded as a named skip) so the default collectors need no write-capable scope; the orphaned and weak-ownership site rules read not assessed (`site_permissions_not_read`) while that read is skipped.
- Graph `$batch` reads now retry per item: an item answered 429, 503 or 504 is re-sent alone after its `Retry-After` (or the throttle mode's back-off), within the mode's attempt and total-wait bounds; an item still failing is reported as a gap, and the PIM role policy rule reads go five per batch so a large tenant's policy read completes (M08-T09).
- Fixed: a tenant with no DKIM signing configuration, and a domain whose DMARC lookups all return NXDomain, are now assessed (MS.EXO.3.1v1 not met; MS.EXO.4.1v1 to 4.4v1 no DMARC record) instead of reading as not assessed. A failed or timed-out DMARC lookup stays not assessed.
- **Security & Compliance alert and DLP policies (MS.SECURITYSUITE 3.1-3.4 and 4.1).** In an app-only run with a
  certificate, `exchange_policy` now opens Security & Compliance PowerShell with `Connect-IPPSSession -AccessToken`
  (a certificate token for the Microsoft Exchange Online Protection resource, minted silently from the run's certificate;
  no sign-in) and reads `Get-ProtectionAlert`, a DLP licence probe (`Get-Command Get-DlpCompliancePolicy`, a count
  only), `Get-DlpCompliancePolicy` and `Get-DlpComplianceRule`. New rule adapters `protection_alerts`,
  `dlp_compliance_policies`, `dlp_compliance_rules` and `defender_dlp_license` feed the five rows. DLP location entries
  other than `All` and notify-user entries are stored as placeholders. A secret, delegated or access-token run, or a
  connect that fails, records the section-scoped gap `ipps_session_not_opened` on each read and never a pass; a session
  without DLP cmdlets records `dlp_licence_not_detected` and the DLP rows read "licence not detected". Setup adds one
  consent: `Exchange.ManageAsApp` on Microsoft Exchange Online Protection (Global Reader is already enough), and
  `ExchangeOnlineManagement` 3.8.0 or later.
- **API inventory: collection reads written `,@(Get-X ...)` are declared under their own cmdlet.** The declared command
  family was read from whitespace-split text, so these reads appeared under `outside_declared`; the text is now split
  at PowerShell punctuation as well.
- **Teams org-wide app settings (MS.TEAMS 5.1-5.3).** `teams_policy` records the unified app-settings read
  (`tenantAppSettings`, the source of `Get-M365UnifiedTenantSettings`) as its own operation. Microsoft serves it only to a
  user sign-in, so an app-only run names the skip (`teams_powershell_not_supported`) and sends no request; the new
  `tenant_app_settings` rule adapter then gives the rules ScubaGear's certificate-authentication input, and the three
  rows are decided from the app permission policies, as ScubaGear decides them with certificate authentication. The read
  itself is pinned from ScubaGear's API catalogue (`GET https://substrate.office.com/AdminAppCatalog/ps/v2/admin/unifiedApp/settings`)
  behind its own token audience, so no Teams admin or Graph token is ever sent to that host. No permission is added.
- **One sign-in per audit run; Exchange kept in the guided delegated path (DEC-065, DEC-068).** A delegated
  run with `--interactive --client-id` signs in once: one msal public client over one in-memory token cache, with
  `acquire_token_silent` for every further resource; a second interactive prompt is refused with an error, and a
  resource the sign-in cannot serve silently is a named gap. `exchange_policy` in that run connects with
  `Connect-ExchangeOnline -AccessToken -UserPrincipalName`, the token minted silently from the same sign-in (needs
  the delegated `Exchange.Manage` permission on the sign-in app). The guided `gr-audit` flow now signs in inside the
  run when a sign-in app id is saved or passed, reads Exchange that way, and no longer runs `az login` or the
  Microsoft 365 CLI browser sign-in; without an app id it reuses an existing Azure CLI sign-in and stops with a
  hint instead of opening one, and Exchange then needs the app id. App-only runs stay at no interactive sign-in.
  The setup and administrator permission guides state the sign-in count for every run mode and set-up step.
- **Certificate credentials for app-only runs; Teams admin policies in app mode.** An app-mode run takes a
  certificate instead of a client secret: `--certificate-path` (a PEM or PFX private key file readable only by its
  owner) with `--certificate-thumbprint` (the SHA-1 thumbprint on the app registration), and for an encrypted key
  `--certificate-password-env` (a variable name; the variable is removed once read) or
  `--certificate-password-file`. No option takes the password or key text. Every app token (Graph, Exchange Online,
  the Teams admin API, Power BI, Power Platform) is then minted from the key through
  `msal.ConfidentialClientApplication`, and `teams_policy` reads its five REST policy surfaces; messaging and app
  setup policies stay named skips. A secret-only run still records `teams_token_unavailable`, and a delegated run is
  unchanged. A certificate with any other credential is refused before any request; a saved `AZURE_CLIENT_SECRET`
  is ignored with a warning. The same options work through `auditex run`, `auditex guided-run` and the command
  builder, and `auditex setup-guide m365 --mode app` prints an `app_run_certificate` command. `auditex probe live`
  does not take a certificate yet.
- **`teams_policy` joins the `global-reader` profile and the `full` preset** for app-mode runs. Generated delegated
  set-up commands omit it with Exchange policy and DNS posture.

### Security and privacy

- The key file and password file are opened once through one descriptor and refused when they are not regular files,
  are symbolic links, are larger than 64 KiB (4 KiB for a password) or are readable by group or others. A key under
  2048 bits, a non-RSA key, a certificate that does not match the key or thumbprint, or one outside its validity
  dates is refused before any request. Errors are fixed messages: never a path, password, thumbprint or service
  diagnostic. The assertion goes only to an HTTPS Microsoft Entra authority.
- The four `--certificate-*` flags are in every argv redaction set (the generic, engine, product, response and Google
  redactors), so they are scrubbed from the run manifest, the audit log, MCP command output and diagnostics, and
  every public parser refuses their abbreviations. PEM private key blocks and certificate field names are masked in
  diagnostic text.

### Groundwork, not yet used

- `src/auditex/answer_digest.py`, `answer_checks.py` and `answer_frames.json` are groundwork for the local answer, not
  yet used: no command, report or MCP tool calls them, and they change no verdict.

## [1.5.0] - 2026-11-14

Shareable output is masked with a private per-run key, middle initials and titles are masked, the lint rule set is
wider and the scanner limits found in 1.4.0 are closed. `CONTRACT_VERSION` moves from `2026-11-08` to `2026-11-11`.

### Run-bundle contract

- **`CONTRACT_VERSION` is `2026-11-11`.** The change is additive. A 1.5.0 run holds a private key file,
  `operator-inputs/pseudonym.key`, which `bundle-hashes.json` lists under `excluded` with the reason
  `redacted_operator_input` and which no report, pack, export or hash carries. The projection label is
  `keyed-hmac-sha256-v1`; `schemas/model_assessment.schema.json` accepts it and the 1.4.0 label
  `run-salted-sha256-v1`, and writers emit only the new one. A 1.4.0 reader can still read a 1.5.0 run, because the
  key sits outside the folders it reads, but it rejects the run's `model_assessment.json`, so its render of that run
  loses the policy explanations. It also masks with its own run-path salt, so its pseudonyms differ from 1.5.0
  ones. A 1.5.0 reader reads a 1.4.0 bundle. See `docs/reference/output-contract.md`.

### Security and privacy

- **Pseudonyms come from a private per-run key.** Pseudonyms are HMAC-SHA256 of a random 32-byte key made when
  collection seals a run (`operator-inputs/pseudonym.key`, the file `0600` in a `0700` folder, never in a report,
  pack, export or hash), so knowing the run folder no longer lets anyone confirm a guessed name. Pseudonyms from
  1.4.0 and earlier do not match. A run made before 1.5.0 (or copied without `operator-inputs/`, or sealed on
  storage without locking) is masked with a temporary key, and its output says so, until `auditex report
  prepare-key RUN_DIR` is run once. See `docs/reference/security-privacy.md`.
- **Middle initials and titles are masked.** A recorded name also matches without its leading titles and middle
  initials, and in text a middle initial between two parts of a name and a run of the listed titles (`Mr`, `Mrs`,
  `Ms`, `Miss`, `Mx`, `Dr`, `Prof`, `Professor`, `Sir`, `Dame`, `Lord`, `Lady`, `Rev`, `Revd`) before a name are
  masked with it. Mapping keys that equal a name are masked too. The boundary: a name with initials or a title that
  cannot be resolved inside the scan budget is withheld with the placeholder `<redacted-text>` and never left
  readable, and in rendered output that can be the whole text. The stated limits that stay open (a leading initial,
  post-nominals, titles outside the list and others) are in `docs/reference/security-privacy.md`.
- **The scanner limits found in 1.4.0 are closed.** `tests/test_read_boundaries.py` no longer trusts a read-only
  hand-off or conversion name that the module rebinds, and it covers import, `with`, `def`, `class`, `except`,
  `match` and comprehension-walrus bindings and class-body names. `tests/test_http_verb_allowlist.py` trusts a dotted
  import origin only when nothing stores an attribute on it. Each has planted tests. The limits tables in
  `docs/reference/security-privacy.md` list only the limits left open, as named limits (v2 DEC-011).

### Added

- **`auditex report prepare-key RUN_DIR`** creates the pseudonym key for a run that has none, prints `created` (or
  `present`) and exits 0. It is not offered over MCP.
- **`--as-of YYYY-MM-DD`** on both offline runs judges the date-derived checks at 12:00 UTC on that date, so a replay
  reads the same on any day. A malformed date, or `--as-of` on a live run, exits 2. `make contract-smoke` passes a
  fixed date.

### Changed

- **Ruff checks a wider rule set.** `make lint` selects `E4`, `E7`, `E9`, `F`, `W`, `I`, `B` and `UP` (was `E4`,
  `E7`, `E9`, `F`), with the import sorter told the two first-party packages. Every finding is fixed.
- The privacy and contract references call the projection the projected view throughout.
- `make acceptance` reads the replay kit variable in the contract test. The contract-smoke digest comparison
  normalises `expiry_state`, and its demo digests are refreshed.

### Follow-ups closed

- The plan v3 review follow-ups are closed, including a corrected sentence of the redaction note: a person whose
  name is a vocabulary word is still masked in values and free text, and only the mapping key stays readable.

## [1.4.0] - 2026-11-10

The model layer is retired, shareable output masks names, and the build is reproducible. `CONTRACT_VERSION` and
`docs/reference/output-contract.md` are unchanged: no bundle change was made.

### Security and privacy

- **Shareable output masks every directory person's name (D5).** Reports, built-in exports, MCP payloads,
  notifications, customer packs and the explainer profile mask the names of everyone in the run's directory records,
  in free text, identifiers and mapping keys, not only privileged users. Prose becomes `User <digest>` and identifiers
  keep their shape as `user-<digest>`. A person whose name cannot be matched safely is counted in a fixed note on
  shareable HTML and Markdown reports, with a reason, never by name. Group and role names that contain a person's full
  name are masked. Pseudonyms use the run-path salt: this is pseudonymisation, not anonymisation. No bundle field
  changes. Peak memory is checked with `benchmarks/html_peak.py` against `benchmarks/html-peak-baseline.json`.
  Limits (initials, a family name alone, URL-encoded names, names in HTML tags, structural identifier keys) are in
  `docs/reference/security-privacy.md`.
- **The read-boundary and HTTP scanner tests are hardened.** `tests/test_read_boundaries.py` and
  `tests/test_http_verb_allowlist.py` close their known blind spots with a fail-closed proven-literal rule and proved
  receivers. The remaining scanner limits are stated in `docs/reference/security-privacy.md`.

### Removed

- **The parked model layer.** The `auditex model` command is gone with its `sources`, `stage`, `evaluate`,
  `combine`, `prepare`, `assess` and `doctor` subcommands, the model client and prompt builders, the training,
  evaluation and benchmark tools, the oracle and lab case builders, the model catalogue and
  the model-development examples. The `model_train` optional dependency extra is removed. No product answer ever
  came from the model: every SCuBA answer comes from the value rules, unchanged.
- **The legacy model options and settings.** `--endpoint`, `--model`, `--dry-run`, `--no-redaction` and
  `--shadow-model-on-precheck` are no longer accepted (exit 2), `AUDITEX_MODEL_*` and
  `AUDITEX_DISABLE_VALUE_RULES` are no longer read, and `model_assessment_prompts.jsonl` is no longer written.
  The model endpoint is no longer a permitted outbound destination.

- **Dead paths are removed.** The drifted module copies under `tenant-bootstrap/azure_tenant_audit/` (the forwarder
  `__init__.py` stays and resolves to `src/azure_tenant_audit`, proved by `tests/test_tenant_bootstrap_forwarder.py`),
  `requirements.txt`, `tenant-bootstrap/requirements.txt`, `assets/auditex-logo.png`,
  `benchmarks/fake_graph_benchmark.py` and `scripts/tenant-audit-flow`.

### Added

- **`auditex assess <run-dir>`** writes the same private, rule-only `model_assessment.json` that
  `auditex model assess` wrote, with `--policies` and the `--projection-*` budget and scan flags. Existing
  assessment files, their schema and every verdict are unchanged. See `docs/guides/ai-assessment.md`.

- **Plain `make dist` is byte-reproducible.** The wheel and the sdist are identical across builds, checked by
  `scripts/check-reproducible-build.py`.
- **`make acceptance`** runs the full v3.9.1 value-rule replay against the pinned kit hashes, then the explainer
  acceptance jobs, serially. `make test` deselects both. See `docs/development/runbook.md`.
- **`benchmarks/html_peak.py`** measures peak memory of the HTML report, with its baseline in
  `benchmarks/html-peak-baseline.json`.

### Changed

- **`make lint` runs the pinned Ruff check** in addition to the compile check.
- Test and scan hygiene: the pytest `norecursedirs` no-op is fixed and `scripts/oss-taint-scan.sh` scans tracked
  files only. The `compare-run-outputs` script builds its parser through the shared factory.
- The AI assessment guide now holds the rule pre-check description; `docs/guides/model-development.md` is a short
  retirement note that keeps its anchors.

## [1.3.0] - 2026-11-08

Highlights, ordered by user impact. The detailed entries follow.

### Security and privacy

- **Secret flags are redacted on every parser.** Abbreviated and rejected arguments no longer leak a secret into
  logs, diagnostics or command history records; the vendored bootstrap CLI rejects abbreviations as well.
- **Shareable output applies the D3 redaction profile.** Reports, built-in exports, MCP payloads, notifications and
  customer packs mask GUIDs and the free-text keys `owner`, `justification`, `comment`, `comments` and `notes`.
  Limit: person names in free text and identifiers are not masked, and domains, group names and role names remain.
  Local reports keep their data; incomplete or unstable evidence refuses shareable output.
- **Content cmdlets are refused at runtime.** The PowerShell read guard now rejects Exchange and other cmdlets that
  can return message or file content, instead of accepting any `Get-*` cmdlet.
- **Google Workspace text is excluded at the request.** Gmail settings (vacation, send-as and filter text), Alert
  Center and group-settings text is no longer requested, so it never reaches the collector. Live Gmail output
  drops the text-derived length and presence fields (for example vacation message and signature lengths); no value
  rule read them. Offline fixtures and the contract follow.
- **Google Alert Center severity and status are read from alert metadata.** Alert severity and status now come from
  the `metadata` object the field mask keeps, so alerts whose metadata is HIGH or CRITICAL are rated high; they were
  previously read from absent top-level fields and rated medium.
- **The `gmail.settings.sharing` scope is removed.** Nothing used it. The remaining write-capable Google scopes
  (`admin.directory.user.security`, `apps.alerts`, `gmail.settings.basic`, `apps.groups.settings`) have no
  read-only form; they stay on by default for list and get calls only, with their blast radius documented.
- **Exchange transport-rule disclaimer text is no longer collected** (`ApplyHtmlDisclaimerText`). The
  `PrependSubject` text stays because MS.EXO.7.1 judges it.
- **Intune custom-profile payloads are stripped on receipt.** The profiles are still read; the payload never reaches
  evidence or reports.

### Bundle contract

- **`CONTRACT_VERSION` is now `2026-11-08`** (was `2026-10-22`). The fields new since 1.2.4 (Teams skip reasons and the PIM role policy artefact, records, rows and gap reasons) and the removal of the Google text-derived length and presence fields (see Security and privacy) are listed under "Contract history" in `docs/reference/output-contract.md`. Consumers that read a removed field must stop; bundles finalized under `2026-10-22` stay readable and compare and drift across the two versions still work. The legacy-reference cut-off stays `2026-10-22`.

### Assessment

- **SCuBA answers come from value rules only.** All 102 policies have rules (spec v3.9.1); the model is never
  called and the model layer is parked. Explainer wiring is shipped: supported assessment rows and the JSON,
  Markdown and HTML reports carry a redacted deterministic explanation.

### Collection and trust

- Collector trust needs a successful live read; readiness, audit plans and reports reflect it.
- Sensitive-user and partner-domain operator inputs feed SS 2.1 and SS 2.3 privately.
- Exchange policy and DNS posture join app-mode defaults; Teams reads skip cleanly without a certificate token.

### Detail

- Preserve blocked JSON for gate input refusals and constant-code incomplete-evidence issues for refused chunks, without reading refused bytes or falling back to inline samples. Keep owned bundle directories private without changing existing caller-owned parent permissions.
- Refuse unsafe sensitive-user and partner-domain pair aliases in guarded run reads
  and retain admitted descriptors across selected inputs. SQLite index inspection
  uses a protected temporary copy when available and otherwise reads the admitted
  file in place with SQLite immutable mode. Hard-linked backups require an
  independent copy; the boundary and its exclusions are in the privacy reference.
- Discover enclosing runs from the selected file when callers supply a nested
  root, prevent private-directory manifests from becoming trust roots, and guard
  optional training-pack file reads and hashes.
- Require a successful live read for collector trust; successful empty reads count, but skipped, failed, derived-only and offline rows do not. Readiness includes preflight-skipped requests, and audit-plan trust counts and permission ledgers reflect the same gates. Reports, JSON exports, handoffs, MCP and notification previews surface the revised trust; explorer marks unscoped all-skipped collectors not verified and recognises successful empty reads alongside skips. Run status, exit code, coverage and autopilot quality verdicts, and customer limitation reasons remain unchanged: with all reads skipped and no section-scoped gap or blocker, quality can be `complete` and require no human review with zero trusted gates while readiness is `setup_only`. After a preflight skip, the manifest and audit plan list the remaining collectors in `selected_collectors`, while readiness includes the original selection. Response-mode lab probes have no read rows, so their response and toolchain collectors are no longer live-verified.
- Add redacted deterministic explanations to supported value-rule assessment rows and validated JSON, Markdown and HTML reports; incomplete model-case evidence and optional-collection gaps leave the explanation absent.
- Apply the D3 redaction profile to shareable reports, built-in exports, MCP payloads, notifications and customer packs. GUIDs and the free-text keys `owner`, `justification`, `comment`, `comments` and `notes` are redacted; domains, group names and role names remain. Local reports retain their data. Incomplete or unstable normalised evidence refuses shareable output. URL userinfo passwords are recognised for schemes of up to 32 characters; known immutable IDs in narrative need at least four characters and word-character boundaries.
- Raise the shareable identity-discovery limits to 64 MiB per normalised file and 256 MiB per run. Synthetic 25,000- and 90,000-user runs fit; their HTML previews used about 0.5 GiB and 1.5 GiB peak resident memory on the test machine. The scan limits are not memory ceilings. Over-limit output is refused without naming files.
- Guard MCP bundle artefacts and customer-pack source reads against unsafe types and links, including shareable normalised report sections; bound data reads, stream bundle hashing without a size cap, and treat uncheckpointed legacy WAL indexes as untrusted on every host instead of replaying them.
- Keep all `AUDITEX_*` variables and operator-input flags out of MCP offline validation sample runs, and close child stdin; real audits retain their environment.

- Let SS 2.1 decide from verified SensitiveUsers and a bound `TargetedUsersCoverage` summary. Collection compares protected-user targets transiently, applies raw-entry, UTF-8 byte and streamed stdout bounds, and removes target strings before evidence or diagnostics are saved. Offline replay recomputes fresh membership and resume checks the original summary against the current input binding. Missing input remains not assessed and invalid private pairs are refused. SS 2.3 independently consumes verified PartnerDomains in its own private rule view; the ScubaGear export path keeps literal comparison.
- Reduce unsupported target-bearing replay layouts to safe settings and closed diagnostics. Failed Exchange re-runs after an input-binding change preserve safe earlier settings without retaining or rebinding membership proof.
- Add the strict `targeted_users_coverage` schema and local normalised/index retention. Shareable, customer-pack and explainer outputs drop the whole summary and private binding, and retain at most boolean `supplied` from sensitive-user manifest metadata. Counts and HMAC stay local; customer-pack seals cover the transformed manifest.
- Retain exit-0 JSON evidence with stderr warnings in the shared PowerShell adapter.
  Every adapter command uses `$ErrorActionPreference = 'Stop'`, including
  Microsoft365DSC and lab-only response actions; empty stdout with stderr remains
  `command_error`. Only legitimately empty Exchange lists are array-wrapped;
  default-bearing configuration requires an answer and empty accepted-domain
  evidence falls back to Graph for DNS. Proxy-function error propagation remains
  unverified without PowerShell.
- Preserve explicitly named and profile-selected Microsoft 365 CLI `exchange`
  collection in guided app flows. Keep Windows 365 in generated probes, disclose
  explicit app-only names omitted from delegated setup commands, and print session
  and resolver notices before standalone probe reads. Clarify the permission
  catalogue's `ipps_session_not_opened` skip.
- Add `--partner-domains` and `AUDITEX_PARTNER_DOMAINS_FILE` for bounded local customer-confidential SS 2.3 input, with sanitised domain validation, private bundle storage, separate per-run HMAC key, resume consistency and report/export/pack exclusions; the manifest schema defines the field and deterministic SS 2.3 rules consume only the verified private snapshot. Neither input enters model views or the shape gate.

- Remove the dead internal row-level scope post-check; the envelope caveat and historical validation stay unchanged, with no output change.
- Add `--sensitive-users` and its environment fallback for local confidential operator input, with private bundle storage, sanitised validation and output exclusions; record `hmac_sha256` with a per-run private `operator-inputs/sensitive-users.key` and list the private files under the `redacted_operator_input` exclusion in `bundle-hashes.json`. SS 2.1 private rule-view integration is described above.

- Skip the Teams reads and say so when no Teams certificate token is available, instead of failing the run; record teams_token_unavailable as a collector error class; with a token, messaging and app setup are skipped as teams_powershell_not_supported.

- App-mode `auto`/`global-reader` defaults and the `full` preset include read-only
  Exchange policy sessions and public DNS posture through Cloudflare DoH. Profile
  defaults (including `exchange-reader` and `app-readonly-full`) and presets omit
  both for delegated, interactive and access-token modes, even with `--include-exchange`;
  that flag retains the Microsoft 365 CLI `exchange` collector. Only explicit
  `--collectors` overrides this boundary. Guided `app-audit` keeps both defaults. Use the
  existing `--exclude exchange_policy`, `--exclude dns_posture` or both to deselect.
  Disclose the resolver, domain scope and Exchange permission/reader-role blast radius.
- Preserve legitimately empty Exchange policy lists as successful reads; keep real
  command failures partial. Resolve generated setup commands and requirements per
  authentication mode, including app disclosures in the default delegated guide.
  Name skipped sections in explorer rows even when other policy rows were collected.
- Record the unopened IPPS alert-policy session as a named by-design section skip:
  healthy Exchange collection and the run stay `ok`, with a passing coverage gate
  and visible limitations. Real Exchange/DNS failures leave policies not assessed
  and the run `partial`, with collection exit 0 when they are the only failures;
  coverage gates still block partial runs unless `--allow-partial` is supplied.
  Live runs and offline replays print one stderr line naming the incomplete
  collectors and put the same notice in the run summary, without error details.
- Include Exchange/DNS in app-mode probe surfaces and avoid a duplicate full pass
  for these collectors during `--probe-first`; redact collector crash diagnostics.

- Preserve `unsupported_environment` in assessment collector diagnostics when Teams policy collection is unavailable for the environment.
- Use complete same-run Exchange accepted domains for SPF, DKIM and DMARC TXT records, excluding coexistence domains and preserving first-seen spelling; fall back to Graph-verified mail domains when evidence is unusable. HTTPS reads remain limited to Graph-verified domains.
- Move the value-rule catalogue and loader from the v3.9 content to spec v3.9.1 content with addenda A1 and A2. The shipped
  catalogue already carried the `v3.9.1` label, 102 policies and 1,084 cells; the migration adds `evidence_kind`, `limitations` and
  `recommendations` to the 746 not-assessed cells that lacked them (all 761 now carry them), moves the citation variants (A1 and A2)
  and the AAD 6.1 two-code pairing from the separate `cell_contracts` table onto the cells, and replaces the
  `rule_failure` entry by `shared_reasons`. The loader pins the variant contract by digest and refuses the old table and entry.
  A rule that raised was answered as a catalogue cell named `rule_evaluation_failed`; it is now a shared reason with a null
  cell, dispatched before any cell lookup, so the fault record's `cell` changes from `rule_evaluation_failed` to `null`. Assessment
  schema `2026-11-05` accepts a null `rule_precheck.cell` and the validator rejects the old sentinel: a fault record written before
  this change no longer validates, so assessment bytes are not preserved for that one path. `rule_not_implemented` stays the
  row-level reason of the rule-only route; its constant text is catalogued under `shared_reasons`. A v3.9.1 vectors replay (a
  bounded sample by default, all 26,898 vectors plus A2's as an explicit acceptance job) checks the engine.
- Add the deterministic template explainer (`azure_tenant_audit.explainer`): a pinned CISA ScubaGear baseline reader and vendored baseline data, product-owned
  collection wording, a renderer that derives every cell's closed explanation, remediation and evidence references from the
  v3.9.1 catalogue, and a generated template (`scripts/generate-explainer.py`, drift-gated). It never calls a model, changes a
  verdict or reads evidence outside the rule's cited, redacted sections. Eight independent hard checks (S, a, b, c, d, e, e2, e3)
  test it: the test set, base pairs, mutants (19,354 harmful, 2,522 benign) and canary twins are generated in memory from the
  value-rule vector fixtures, which hold only constructed rows and pack train/validation rows, and a small manifest pins counts and
  stream digests; the red-team candidates are re-bound to allowed bases at test time. Fixtures stay under 1 MB and a test refuses test-split, pilot,
  sealed or diagnostic rows, machine paths and large files. Report wiring landed in the explanation entry above.

- Explain unassessed Power BI / Power Platform policies when optional collection was not enabled; preserve generic reasons for unknown selection and existing failures for selected collectors.

- Add value-rule contract A1 within assessment schema `2026-11-05`: distinguish collected but unusable evidence from missing collection, preserve legacy assessments and pack parity, and accept the exact 68 reason/citation contract exceptions for subsequent rule stages.

Model-development tooling (round 2 of the specialist-model programme) and an internal
engine/product boundary rework, plus the deterministic value-rule route and collection changes below.
`CONTRACT_VERSION` stayed `2026-10-22` for that work (1.3.0 moves it to `2026-11-08`); report, export and MCP tool contracts are unchanged; command-response diagnostics are masked as described below.
The `identity_governance` collector also gains two GET-only PIM role-policy reads and
the bundle gains the `privileged_roles` artefact, both additive.

### Rule-only SCuBA assessment

- **Rules answer every policy; the model is never called.** The model verdict fallback and shadow mode are removed.
  All 102 catalogue policies have value rules. A policy without a rule (none today) reports not assessed with
  `rule_not_implemented` and "Not assessed: Auditex has no rule for this policy yet." The model layer is parked.
- **`model_assessment.json` changed shape** within the unreleased `2026-11-05` schema: `endpoint_host` is `none`,
  `model_name` is `rules-only` and `serving` is gone. A file that carries either marker must carry both and no
  serving block, model-answered row or shadow; historical assessment files still validate.
- **`model assess` no longer exits 2 when no model name is given.** Legacy `--endpoint`, `--model`,
  `--no-redaction`, `--shadow-model-on-precheck`, `AUDITEX_MODEL_*` and `AUDITEX_DISABLE_VALUE_RULES` are accepted,
  ignored and warned once without echoing values; they cannot change answers.
- **`--no-redaction` can no longer unmask anything.** It used to leave e-mail local parts in the Conditional Access
  policy names listed under `scope_post_check` when the endpoint was a loopback host; redaction now always stays on.
  Model client, configuration and offline tooling remain available for development. Explainer report wiring is shipped (see the explanation entry above).

### Command-output privacy

- Mask e-mail and UPN local parts and dashed GUIDs in adapter audit-log samples,
  adapter error dictionaries (`stdout`, `stderr`, `output`, `error`), doctor/auth errors
  and toolchain probe details (including the capability matrix), alongside existing
  credential redaction. These diagnostics are now clipped to 500 characters;
  collected evidence and classification/parsing inputs retain their original values.
- Mask full MCP command-response streams without clipping, preserving explicitly
  supplied operator identifiers and resolved output/run paths so clients can chain
  tools. Exemptions cannot start inside another e-mail local part; credential
  redaction takes precedence over them.
- Bound e-mail matching and make JWT matching linear, preventing crafted output
  from stalling diagnostics. Inspect only a sample plus a fixed safety margin when
  clipping, dropping the trailing non-delimiter run if the input exceeded that
  window. Decode common address/GUID separators once and emit the decoded forms;
  retain URL hosts and paths, numeric npm versions, conventional Git SSH addresses,
  undashed hashes and labelled trace/correlation IDs. Graph request IDs retain the
  ordinary dashed-GUID masking rule. Credentials are masked before and after decoding,
  including literal secrets containing encoded separators; query/filter-glued addresses
  are masked separately. Accepted limits include unsupported or double-encoded separators,
  overlong local parts, numeric/IP-literal domains, GUIDs followed by hex characters and
  partial quoted or apostrophe local parts at a clipped scan edge; see the privacy model.

### Model projection correctness

- **ScubaGear export assessments:** a policy whose `scuba_config` view was not
  projected now receives not-collected evidence. On the shipped export fixtures,
  this changes prompts for MS.SECURITYSUITE.2.1v1, 2.3v1 and 3.2v1. Real exports
  can change more: declared break-glass exclusions affect nine AAD Conditional
  Access policies and MS.AAD.7.4v1; a non-commercial M365 environment affects
  MS.AAD.9.1v1, MS.TEAMS.2.2v2, MS.TEAMS.2.3v2 and MS.TEAMS.4.1v1. These model policy views
  remain withheld for non-commercial environments, including `gcchigh` and `dod`, as before.
  Private rule views retain recognised environments (`commercial`, `gcc`, `gcchigh`, `dod`).
  Run-bundle assessments are unchanged.

### Microsoft 365 user inventory

- **The user list now has a safety ceiling of 250,000 user objects, guests included.** Auditex reads `onPremisesImmutableId` on the
  main user list, so administrators beyond the first 100 users reach the privileged-user checks (MS.AAD.7.1 to 7.3). A tenant larger
  than the ceiling completes with a `pagination_not_followed` coverage gap on `identity.users` and a partial run (exit status 1);
  user-dependent checks are reported as not assessed rather than passed. The ceiling also applies with `--top 0` and with a `--top`
  above 250,000. Previous releases read the full list. The page size for this list is between 100 and 500 rows.

### Conditional Access projection

- **The Conditional Access section is withheld only for restrictions that restrict.** `auditex.scuba_projection` withheld the whole
  `conditional_access_policies` section whenever a restriction key (`sessionControls`, `locations`, `platforms`, `devices` and the
  rest) was present, whatever its value, and never used a policy's `State`. A null, empty or all-empty restriction is now read as
  absent, as `docs/reference/output-contract.md` always said. A restriction with a value withholds only when its policy is
  `enabled`: every pinned ScubaGear Conditional Access rule requires `policy.State == "enabled"` (`AADConfig.rego`), so a disabled or
  report-only policy (a Microsoft-managed policy that was turned Off, which cannot be deleted) stays in the projection with its state
  and its dropped keys are listed as `dropped_conditions` (`<policy id>:<path>`). A schema list field that Graph returns as `null`
  is read as `[]` (the pinned Rego does) and listed as `null_lists_read_as_empty`. Both keys are optional additions to the
  `2026-10-29` assessment schema; the whole-shape gate still applies.

### Model assessment schema

- **Deterministic value rules cover 102 SCuBA policies without a model call:** Entra ID 31, Exchange Online 12,
  Power BI 8, Power Platform 8, Defender 21, SharePoint 8 and Teams 14. The `2026-11-05` assessment schema adds
  class `value_rule` and inventory-validated cell, reason code and constant text; legacy `2026-10-29` is preserved.
  Both run-bundle and internal ScubaGear export paths capture a private in-memory rule view after collection-health
  withholding and before pruning, shape gates, model budgets and redaction; it is never persisted. Teams applicability
  gates are recorded as `value_rule` / `closed_gate`.
  Rules are always enabled in product assessment; legacy `AUDITEX_DISABLE_VALUE_RULES` is ignored. Offline
  `evaluate_precheck` scoring leaves them off. The deterministic explainer is wired into assessment rows and reports.
- **A value rule that fails on collected evidence has its own answer.** It was answered as "section not collected"; it now
  answers the catalogued `rule_evaluation_failed` reason ("Not assessed: Auditex could not evaluate this policy on the collected
  evidence. This is a product fault, not a tenant setting.") with no limitation and the new recommendation `report_product_fault`
  (report to `contact+auditex@magrathean.uk`). Both are additive within the unreleased `2026-11-05` schema. The log line still
  names only the rule id and the exception class, and `MemoryError` still propagates.

### Collection (1.2.2.dev5)

- **Exchange 1:** select transport and organisation config names, remote-domain trust and transport-rule scope,
  and add `Get-SharingPolicy`. Normalised `transportConfig` keys now use `Name`; `organizationAuditConfig` keys use
  `Identity`, changing record keys and dependent finding ids. Live organisation-identity serialisation is still unverified.
- **Exchange 2:** save raw SPF, DKIM and DMARC answers and resolver logs for verified Email-service domains,
  with bounded fan-out, a retry and explicit failure/truncation coverage.
- **Exchange 3:** project remote domains, transport rules and the sharing policy on the run path, with failed reads
  withheld and sharing partner domains retained as configuration metadata.
- **Teams 1:** widen meeting-policy fields and add broadcast/client configuration reads without new permissions.
  Federation records now carry `Identity`; the finding id becomes
  `teams_policy:tenantFederationConfiguration:Global:external_federation_open`, a one-off comparison change.
- **Teams 2:** project app-permission, client, broadcast and federation policy sections on the run path;
  only the exact open allow-list marker is treated as unrestricted federation.
- **AAD and SharePoint 1:** collect additional AAD policy evidence: beta directory settings, app management
  policies and their targets, the default app management policy, authentication method configurations and
  delegated-permission classifications. Detect paging cycles for every Graph list, bound strict policy reads
  and remove endpoint chunks when the shared endpoint runner withholds their evidence.
- **AAD and SharePoint 2:** add private AAD Conditional Access and SharePoint rule-view variants, retried only
  for identified shape failures, plus six AAD section adapters. Pin the ScubaGear delegated risky-permission
  subset in `configs/risky-delegated-permissions.json`.
- **Teams 3:** add certificate-only Teams admin API reads through five allowlisted GETs for commercial and GCC;
  remove the unused `TeamSettings.Read.All` requirement and expose coverage reasons. REST authentication and
  response shapes remain unverified live.
- **Exchange 5:** a DKIM selector CNAME pointing at a non-existent target now walks on to selector2 as ScubaGear
  does: NXDOMAIN advances the selector walk even with CNAME data; a CNAME-only NOERROR answer still stops it.
  This RFC 6604 inference has not been observed live.
- **Value-rule performance:** make the DMARC address regex linear and replace repeated DKIM, Safe Links and
  Power Platform DLP scans with indexed joins or set operations, preserving verdicts.
- **Value-rule addendum A2:** accept SS 1.3 and SS 6.x citation variants and compare AAD 3.3v2 pack parity through
  the permitted label overrides.
- **Held Defender rules:** enable MS.SECURITYSUITE.1.1v1, 6.1v1 and 6.2v1 after the unsuccessful-command projection
  and A2 citation variants landed; deterministic rules now cover 102 policies.
- **Defender 1:** add 14 read-only Exchange Online `Get-*` commands for Defender for Office 365 and EOP policy
  evidence, with no new Graph scope. Recipient lists are minimised; paired ATP `command_error` failures after
  a healthy EOP read are reclassified as `license_required` with `licence_inferred: true`. Other failure classes stay gaps.
- **Defender 2:** project 16 Exchange/Defender list sections and the licence flag on the run path. An inferred licence refusal
  withholds the flag and dependent sections; it is not evidence of no licence.
- **Power Platform 1:** add seven run-path section adapters for Power BI and Power Platform; failed, skipped
  or truncated reads withhold evidence instead of becoming empty lists.
- **Power Platform 2:** collect Power BI tenant settings and Power Platform environments, DLP scope, tenant
  isolation and tenant settings through GET-only clients, with separate token audiences and coverage gaps on failure.
- **Power Platform 3:** add the deliberate `power-platform` preset for both optional collectors; they stay disabled
  in other presets. Document customer setup and write-capable administrative roles used read-only. Environment
  records no longer retain `display_name` or use it as a label.

- **PIM schedule start dates preserve explicit nulls.** The `privileged_roles` artefact now keeps
  `StartDateTime: null` when Graph returns `scheduleInfo.startDateTime: null`; an omitted source key
  stays omitted. This lets AAD 7.5 distinguish the rule's non-PIM signal from missing evidence.

- **PIM role policy collection (new reads, no new required scope).** The `identity_governance` collector reads the PIM role
  policies of the directory roles with two GET-only operations: `roleManagementPolicyAssignments`
  (`/policies/roleManagementPolicyAssignments`, Graph v1.0, with the `scopeId eq '/' and scopeType eq 'DirectoryRole'`
  filter the API requires and no `$top`) and `roleManagementPolicyRules` (`/policies/roleManagementPolicies/{id}/rules`
  once per distinct policy, through `$batch` when available, at most 250 policies; a rule row keeps only the fields the
  artefacts read, never the approvers' names or ids). **No new required scope:** `RoleManagement.Read.Directory`, which
  the collector already requires, covers these reads, so a registration that grants the existing set needs no change and
  is not shown as `blocked_by_scope` or asked to consent again (scope names are compared exactly).
  `RoleManagementPolicy.Read.Directory` is the least-privilege alternative for a new app registration and appears only in
  the permission notes and the documentation. PIM for Groups (`RoleManagementPolicy.Read.AzureADGroup`) is not read.
  - `normalized/governance_objects.json` gains `role_management_policy_assignment` and `role_management_policy_rule`
    records (rule keys carry the policy id, since rule ids repeat across policies). `normalized/privileged_roles.json`
    is now written, in the ScubaGear ProviderExport shape `auditex.scuba_projection` reads (one row per privileged
    directory role with `Assignments` from the role assignment schedules in the pack's `/Date(ms)/` form and the
    expiration, notification and approval `Rules`), with a `collection_status`/`complete` envelope. It is written only
    when every read behind it succeeded in full and nothing is defaulted; each row also carries the normalized `key`
    the bundle contract requires, which the projection accepts and never projects.
  - A refused policy read (403) is `blocked_permission` in the coverage ledger and a `collection_gaps` record
    (`read_failed`, with the error class); an HTTP 404 on the assignment list (or Graph's 400 "Resource not found for the
    segment") is a gap with the new reason `endpoint_unavailable`. Either leaves no artefact, so `privileged_roles` is `missing_artifact`, never an empty list,
    and the failure is listed under `ignored_failures` for the sections that do not read it. A licence refusal is a
    licence-gated section like the PIM schedules; when every failed rule read was a licence refusal, the derived
    `roleManagementPolicyRulesFanout` row carries `license_required` too, so the collector reads as licence-limited and not
    as incomplete evidence. A policy id is percent-encoded as a path segment.
  - When every read succeeded and the artefact is withheld all the same (an empty policy assignment list, a privileged role
    without a policy, with a conflicting pair of policies, with no rules or with no exportable rule, an unreadable rule or an
    unreadable schedule), `collection_gaps` gains one record `identity_governance.privileged_roles` with the new reason
    `artefact_withheld` and `reasons` (for example `role_without_policy:<role definition id>`). The collector stays `ok`, the
    projection still reports `missing_artifact` and lists the gap under `ignored_failures`.
  - Inference to confirm on a live tenant before the shape gate opens: `Assignments` come from `roleAssignmentSchedules`,
    which also lists administrative-unit scoped schedules (copied without their scope), whereas ScubaGear may read the
    schedule instances.
  - The demo carries the policies of the roles its schedules name (five policies, 85 rules), and its twin is regenerated.
    The demo bundle now writes `privileged_roles.json` (four roles), but the section is still withheld: the whole-shape
    gate of the frozen v7 pack holds no expiration rule without `NotificationRecipients` and `Setting` and no approval rule without
    `IsExpirationRequired`, `MaximumDuration` and `NotificationRecipients`, which Graph does not return (the pack has no null or empty
    form to stand in, and the rows are ScubaGear Rego test inputs, not exporter output; nothing is padded), so the status moves from `missing_artifact` to `incomplete_shape` (detail `unseen_shape`). The demo now
    projects five sections; all 102 policies receive value-rule answers.
    Notification recipients are e-mail addresses, collected as evidence and masked in local prompt exports;
    legacy `--no-redaction` is ignored and assessment calls no model endpoint.

### Historical model and serving parity (superseded by rule-only assessment)

- **One model catalogued for development.** `configs/model-sources.json` (catalogue `schema_version` `2026-10-30`) gains
  the `product_model` entry `auditex-ministral3-8b-scuba-v10`: Ministral 3 8B Instruct 2512 (BF16 base at
  `f6fae979...`) with LoRA checkpoint-500 trained on oracle pack v10, merged and quantised Q5_K_M with llama.cpp
  `620d2225...` (`model-Q5_K_M.gguf`, 6,058,747,104 bytes, sha256 `840fb447...`, two `split` parts with their
  hashes), the adapter archive and weights hashes, training pack and card, the validated serving flags and request, four scores with their
  definitions (product 419/435, model alone 403/435, twin-free 282/298, per-policy 89.1 %), the known weak classes, a
  licence (Apache-2.0, read on the base model card; see "Adapter hash pairing and licence" below) and its availability (public Hugging Face repository
  `magrathean-uk/auditex-ministral3-8b-scuba-v10-GGUF` pending upload, `revision` null until then). The catalogue's
  `inference_executed`, `training_executed` and `external_execution` flags are now true. `auditex model sources`
  validates the catalogue and fails closed: unique ids, 64-hex hashes, 40-hex revisions for every other entry,
  exactly one product model with all required keys, parts that sum to the artefact, scores as counts or rates.
- **Adapter hash pairing and licence.** The catalogue's `adapter` block pinned the archive name
  `results-round5-adapter-ministral3-8b-20261030T0250Z.tar` with the hash of the weights file inside it. `sha256` is now
  the archive's (`40db5b31...`) and the new required `weights_file` (`adapter_model.safetensors`) and `weights_sha256`
  (`b477f2b6...`) pin the checkpoint-500 weights; `auditex model sources` fails closed on a missing or malformed weights
  hash and on identical archive and weights hashes (the error names both fields). Catalogue `schema_version` stays
  `2026-10-30` (the entry has never been released). The base model's licence was read on its Hugging Face card at the
  pinned revision on 31 October 2026: Apache-2.0. The catalogue now records the merged and quantised weights as
  distributed under Apache-2.0 as a modified work, with the training labels CC0 1.0; the licence is no longer "to be
  verified". The Hugging Face upload is still pending.
- **Historical serving protocol (superseded by rule-only assessment above).** Requests send `cache_prompt: false` (a 400 rejecting it
  is negotiated away like `response_format`). A reply lost in transit (connection error, timeout, cut-short, empty
  or non-JSON body, no chat-completion choice or assistant text) is now retried once after a 2 s pause and, if lost
  again, recorded as `unknown` with the new reason `model_transport_failed` and no response hash, instead of
  `model_response_invalid` with the hash of an empty answer (the P5 real-tenant relay drops) or a single-attempt
  `model_endpoint_unavailable`. That reason now means an HTTP error status or an oversized reply, not retried.
  Model rows (and shadows) record `finish_reason`. Schema `2026-10-29` is extended in place, additively: the new
  reason and limitation, the optional `finish_reason` (rejected on rule and skipped rows) and `attempts` up to 5.
- **Review fix-ups.** The product entry's `serving` now separates `benchmark_protocol` (the recorded G4 benchmark
  manifest's request verbatim, `max_tokens` 512, `seed` 42, `top_k` 1, no `response_format`) from
  `production_request` (what the parked development client sends, `max_tokens` 1024 and `response_format` `json_object`;
  a test pins it to the client's payload), with `protocol_difference` stating that production parity was checked
  only on the two P5 bundles. Catalogue validation is stricter: required fields must be non-empty and well typed,
  nested `base`, `adapter`, `conversion`, `training`, `serving` and `parts` contracts are checked, part sizes must
  be positive with unique names, and a malformed score (`scores: [null]`) is a clean `Model command failed` exit 2
  instead of a traceback. Assistant text holding a lone surrogate (a JSON `\ud800` escape) no longer aborts the
  assessment: it is hashed with `surrogatepass` and retried as `model_response_invalid`. The envelope gains the
  optional `serving` record (`cache_prompt` `disabled`/`server_default`, `response_format` `json_object`/`not_sent`),
  additive within schema `2026-10-29`, so a server that rejected `cache_prompt: false` is visible as a departure
  from the measured protocol. The memory guidance is an estimate (about 7.5 to 8 GB free); laptop suitability is
  unverified.
  Evidence text containing a lone surrogate (a JSON `\ud800` escape) is refused by the projection's typed field checks
  (the section withholds as an invalid type), and the serving client hashes prompts and encodes request bodies with
  `surrogatepass` as defence in depth, so such a value records a row instead of aborting the assessment.
- **Historical operator chapter (superseded by rule-only assessment above).** `docs/guides/ai-assessment.md`: historical rule and model behaviour (four rule classes, scope
  post-check, shadow mode), obtaining and verifying the model, serving it with `llama-server`, memory needs, running
  and reading the assessment, the measured accuracy with its caveats and the January 2027 re-pick. README, index,
  product manual, model-development guide, output contract and provenance notes point to it.

### Historical model serving (removed from product assessment)

The following notes record superseded development stages. Current assessment answers all 102 policies
with value rules. The model is parked, shadow mode is removed,
legacy model options are ignored, and projection is implemented. Historical file contracts remain readable.

- **`scuba_config` is synthesised, no longer withheld.** The 19 policies that read ScubaGear's operator
  configuration were answered unknown by rule on every real tenant. `auditex model assess` now synthesises the
  section from ScubaGear's default configuration, the tenant's cloud (`dns_posture` OpenID discovery, else US
  Government licence SKUs, else `commercial`) and the run's `--break-glass-accounts` list (resolved to object IDs and
  placed under the `Aad[...]` entry each policy's Rego reads, which for MS.AAD.3.2v2 is `MS.AAD.3.2v1`, a shape the frozen training data never held, so that policy is withheld as `unseen_shape` whenever an exclusion list exists; for the nine CapExclusions policies and MS.AAD.7.4v1), in the shape each policy family's
  training rows carry. The three SecuritySuite policies stay `not_collected` (`operator_input_required`). The
  cloud derivation fails closed: discovery or licence evidence that exists but cannot be read, an answer without cloud
  fields, a sovereign cloud or disagreeing signals withhold the environment-gated policies instead of assuming commercial. The
  projection report entry carries `synthesis` (`source: synthesised:default-config`, the cloud and its evidence,
  emergency-access counts and each reading policy's outcome); schema `2026-10-29` gains that optional field and the
  shape gate gains the 99 frozen v7 `scuba_config` shapes. On the 30 Oct 2026 P5 tenant run 16 of 102 prompts change and
  9 policies move from a rule `unknown` to the model.
- **The DNS sections say why they are missing.** `spf_records`, `dkim_records` and `dmarc_records` are reported as
  `dns_posture_not_run` or `dns_records_not_saved` instead of `missing_artifact`: the `dns_posture` collector keeps
  parsed posture only and is in no default collector set, so no run produces them yet (model-development guide).

- **Evidence projection (1.2.2.dev4).** `auditex model assess` reads saved bundle
  evidence into complete tier-1 ScubaGear shapes, with fail-closed markers and
  zero model calls for missing-section rule answers. Schema `2026-10-29` adds a
  per-section projection/provenance report, privacy counters and configurable
  bounds (40 items or 12,000 characters by default). Person names and immutable
  IDs use stable run-salted pseudonyms; e-mail local parts are masked.
  The former `--no-redaction` option required a loopback endpoint; it is now ignored. The `2026-10-28` schema is
  preserved byte-for-byte. Complete object shapes and enum domains from the frozen
  v7 packs gate every projection; unsupported CA restrictions, failed evidence and
  unseen variants withhold the whole section. The salt stays in memory. Synthetic
  demo evidence first projected two sections, with 102 rule rows and zero model rows
  (three sections, 99 rule rows and three model rows after the P2 follow-up below);
  its original SharePoint findings and explorer score of 65 are preserved.
  No collectors or network reads are added.
- **P2 projection follow-up.** Withheld `incomplete_shape` sections now identify the
  first failing field and failure kind, with only safe enum values in diagnostics.
  The optional detail extends schema `2026-10-29` without a version bump. Known
  Graph default-role security-group creation and user-read settings are accepted
  and dropped; other unexpected permissions and unseen pack enums, including
  `allowInvitesFrom=everyone`, still withhold the section.
  - Collection health reads `status` only from collector metadata (operation, normalised
    and coverage envelopes). A Graph record's own `status`, such as a role schedule's
    `Provisioned`, is data and no longer withholds the privileged sections as an unseen
    enum; failed envelopes and the other failure markers still do.
  - **Projection budget and scan bounds.** `--projection-max-items` (40) and
    `--projection-max-chars` (12,000) now budget the projected section, not the source read
    to build it: a tenant with thousands of users still projects `privileged_users` when only
    a handful are administrators. Source reads have their own safety bounds, `scan_max_rows`
    (250,000), `scan_max_bytes` (256 MiB) and `scan_max_chunks` (10,000), set with
    `--projection-scan-max-rows`, `--projection-scan-max-bytes` and
    `--projection-scan-max-chunks`; exhausting one withholds the section as `oversize` with
    detail kind `scan_bound` and the bound's name. `privileged_users` reads the effective
    admin set first and streams `identity.users` keeping only the administrators' rows;
    `service_plans` streams the SKU list and keeps the distinct plans. The section report gains
    an optional `scan` (rows, bytes, chunks) and `bounds` the three scan bounds. Optional
    schema additions only; `2026-10-29` is unchanged and earlier assessments still validate.
  - **Collection health per operation.** A section withholds only for a failure of an operation
    it reads, of the collector as a whole, or of its coverage-ledger, coverage and collection-gap
    rows. A failure of another operation of the same collector (for example `identity.userSignInActivity`
    refused with `license_required`, which no adapter reads) is listed in the section report's
    optional `ignored_failures` and no longer withholds `privileged_users`, `tenant_id` or the
    other sections. A failure that cannot be attributed to such an operation still withholds.
  - The synthetic demo now projects three sections (`service_plans`, `tenant_id`, `privileged_users`):
    99 rule rows and three model rows (`MS.AAD.7.1v1` to `MS.AAD.7.3v1`), where the earlier count
    was two sections, 102 rule rows and none.
- **P5 projection robustness (real-tenant runs of 2026-10-30).** Field presence depends on the token, not the tenant
  (a delegated token returns `servicePlans[].servicePlanType`, the Azure CLI one does not), so an extra Graph field no
  longer withholds a section: every adapter projects the fields the training shape knows and records the rest in the
  section report's optional `ignored_fields` (sorted field paths, names only; a key that is not an identifier is
  masked as `unrecognisedField`). Unseen enum values, wrong types and missing fields still withhold, and the projected
  object still passes the unchanged frozen shape gate. Conditional Access keeps one exception: a known restriction, or a
  populated unknown field inside `conditions` or `grantControls`, can narrow the policy and still withholds.
  - **A failed read names its cause.** The collector's failure marker (`error`, `error_class`) in an operation envelope,
    a coverage row, a ledger diagnostic or a collection gap now withholds with reason `collector_error` and `detail`
    `{error_class, operation}` (the collector's class, `unclassified` outside its vocabulary; never the message), in
    place of `incomplete_shape` / `unseen_shape` on field `error`.
  - **No Entra ID P2.** A PIM schedule read refused with `license_required` and empty no longer withholds
    `privileged_users`: the admin set comes from the directory role assignments, as the effective admin set already
    records, and the refused reads are listed in `ignored_failures`. Any other refusal still withholds.
    `privileged_roles` stays withheld (`collector_error`, `license_required`): every frozen shape carries PIM rules.
  - `privileged_users` takes `onPremisesImmutableId` from `domains_hybrid.syncSampleUsers` when the identity user read
    does not select it; an administrator neither read holds withholds as before. A failed privileged-group fan-out is
    attributed to its operation, so it no longer withholds `tenant_id`.
  - The synthetic demo projects `accepted_domains` too (five sections; totals unchanged). Schema `2026-10-29` gains the
    optional `ignored_fields`, the reason `collector_error` and its detail (the assessment validator learns `anyOf`).
  - **Qualifiers withhold (review round 2).** Where an extra field can scope or qualify a kept one, only an empty or
    demonstrably harmless value is ignored; a populated one withholds as `incomplete_shape`, `detail`
    `{field, kind: unexpected_field}`. `privileged_roles`: an administrative-unit `Assignments.DirectoryScopeId`, any
    `AppScopeId`, `MemberType`, `Status`, a rule `Target` that says more than the rule id, `NotificationLevel`, approval
    stages or any unknown populated field withholds, so a scoped assignment is never read as tenant-wide (`/`, a
    matching role id, a `Target` restating the id and identity metadata are ignored and reported). `privileged_users`:
    a role an administrator holds only below directory scope `/` withholds (`roles.scope`).
  - **`service_plans` keeps only provisioned plans**, as ScubaGear's exporter does (`provisioningStatus` `Success`); a
    disabled or pending plan was projected as one the tenant has. A tenant with none projects an empty list.
  - **Error classes are vocabulary-checked.** One allowlist (`COLLECTOR_ERROR_CLASSES`, plus `graph_http_<status>`),
    shared by the projection and the validator, replaces the lower-case-token check: `alice_smith` reads
    `unclassified`, and the validator rejects an unknown class. A test keeps the list in step with every class literal
    the engine writes.
  - **Every ignored source field is recorded.** The SharePoint settings row, the top-level authorization policy, each SKU
    row, each administrator's user row and the Conditional Access policy metadata (`id`, `createdDateTime`) now list
    their unprojected fields; only OData annotations are excluded, at any depth (`authenticationStrength@odata.context`
    no longer withholds a policy).
  - Projection budgets: a tenant whose admin set exceeds the item budget (one real administrator holds 88 roles)
    withholds `privileged_users` as `oversize`; there is no operator action today, and the budget is unchanged.
- **Field-level absence pre-check (`absent_field`).** `configs/scuba-rule-precheck.json` gains
  `field_rules`: 18 (policy, section, field) tuples whose Rego-read field (v10 leakage report, `rego_ast_field_reads`)
  is missing inside a collected section, registered only where every v10 row the rule would answer is labelled
  unknown (69 rows across train, validation and test, 100 %). Ten SharePoint `SPO_tenant` fields and the eight Power BI
  policies' own `[settingName=...]` entry (with licence found and access not denied). Precedence is closed gate,
  `absent_section`, then `absent_field`; the answer is unknown with `required_evidence_section_not_collected` and
  `collect_missing_evidence_section`, as in the labels. Serving emits it (`precheck_case(..., absent_fields=True)`), the
  assessment schema's `rule_precheck.class` enum and `validate_assessment` accept it (the rule must be a registered field
  rule of the row's policy, naming its section and field, with a null value). `scripts/score-model-precheck.py --absent-fields` scores it; frozen
  v10 test rule rows 167 to 172 (all correct), G4 8B Q5_K_M combined score 417 to 419/435.
- **Empty Conditional Access list pre-check (`empty_required_list`).** `configs/scuba-rule-precheck.json` gains
  `list_rules`: ten AAD policies (1.1, 2.1, 2.3, 3.1, 3.2v2, 3.6, 3.7, 3.8, 3.9, 9.1) that pass only when some
  Conditional Access policy satisfies them, so a collected, exactly empty `conditional_access_policies` list is
  answered not met (confirmed false citing every section, no limitation, `review_policy_against_baseline_text`) without
  the model. Every v10 row it would answer is labelled so (7 rows across train, validation and test, 100 %), and the
  pinned Rego (ScubaGear 2446ad7, OPA 1.20.2) returns not met for all ten over 20 environment, licence and
  Authenticator variants; 2.1, 3.6 and 3.9 have no v10 row of their own and rest on that probe. MS.AAD.3.3v2 is not
  registered (met through the Authenticator configuration alone); MS.AAD.9.1v1 is left to the model in `gcchigh` and
  `dod`, where ScubaGear reports it not applicable. Precedence: closed gate, `absent_section`, `absent_field`, then this
  class. Served by default; the schema enum and `validate_assessment` accept it (a registered list rule of the row's
  policy, its section only, null field and value). `scripts/score-model-precheck.py --empty-lists` scores it; frozen v10
  test rule rows 172 to 173 (all correct; the one new row was already a model pass), combined score unchanged at 419/435.
  On the P5 tenant (no Conditional Access policy) nine prompts move to the rule, including the wrong `met` verdicts for
  MS.AAD.1.1v1 and MS.AAD.3.9v1 and the two invalid answers for 3.1 and 9.1.
- **Scope post-check.** ScubaGear's Rego ignores the location, platform, device-filter, client-application
  (and, for most policies, client-application-type) conditions of a Conditional Access policy, and the grant
  operator of several, so the oracle labels the specialist model is trained on give a clean pass to a policy
  applied to one office. `auditex model assess` now marks a met row of MS.AAD.1.1v1, 2.1v1, 2.3v1, 3.1v1, 3.2v2,
  3.6v1, 3.7v1, 3.8v1, 3.9v1 or 9.1v1 `scope_narrowed` when an enabled policy that could have decided it carries
  such a condition and no compliant unscoped policy could have decided it as well (report-only and disabled
  policies never count; an `OR` operator counts only for the policies whose operator the Rego ignores, and only when
  the grant offers a control the item does not accept). A policy could have decided an item only when it carries
  every check the Rego makes of a deciding policy: all users and all applications included and no role excluded
  where the Rego reads them, both legacy client types for 1.1v1, a phishing-resistant-only authentication strength
  for 3.1v1 and 3.6v1, the exact transfer method for 3.9v1, the risk level, user action or device controls; the
  table cites the Rego line of each, and exclusions (which the ScubaGear allow-list may permit) never drop a
  policy. The verdict, claims and comparison are unchanged; the row gains `post_check` (policies, condition paths,
  count) and the limitation `scope_narrowed`, and `totals.scope_narrowed` counts them. The envelope gains
  `scope_post_check`, which lists the scoped policies whatever the verdicts, for a condition only when the policy could
  have decided an item that ignores it, and reads the bundle's raw `conditional_access` payload (through the
  projection's bounded reader) when the projection withheld the section for a scope key. Reach today: the projection
  withholds a Conditional Access section that carries a location, platform, device or service-principal key, so a
  row can currently be marked only for a client-application-type set, a named agent principal or an `OR` grant; the
  location, platform and device checks reach the envelope record now and the rows once the projection reads those
  fields. The table is `configs/scuba-scope-blind.json`, taken from the v9 dataset card and the pinned Rego. Optional
  additions to schema `2026-10-29` only; earlier assessments still validate, prompts and the limitation catalogue are
  untouched, and no report or explorer surface renders assessment rows, so the "met per ScubaGear, scope narrowed"
  wording is specified for renderers in the output contract. On the synthetic demo the raw payload is read and no
  enabled policy is scoped (count 0).
- **Historical deterministic pre-checks (1.2.2.dev3; model and shadow routes now removed).** A shared, shipped SCuBA rule catalogue answers closed
  applicability gates as inferred true and unavailable inputs as unknown before inference, citing all
  blockers, including the Power BI licence flag alongside missing tenant settings. Oracle generation
  uses the same gates and citation selection and rejects contradictory evaluated verdicts while retaining
  justified missing-input overrides. At that stage `--shadow-model-on-precheck` recorded the model result
  without changing the rule verdict; the flag is now ignored. `model_assessment` schema `2026-10-28` adds pre-check records, shadow results and totals;
  the older assessment schemas remain available. `scripts/score-model-precheck.py` scores pre-checks against
  frozen packs and can combine them with recorded model responses for the remaining cases.
  - A present, usable closed gate now takes precedence over absent dependent evidence, matching
    the training prompt: inferred true, exactly `policy_not_applicable`, no recommendations.
    Missing or unusable gate inputs and other missing dependencies remain unknown when no gate
    is visibly closed; serving and oracle generation share this order. Version stays `1.2.2.dev3`.
- **`auditex model assess <run-dir>`** writes `model_assessment.json` into a finalised run bundle: one row per
  shipped CISA SCuBA policy with the model's claims, limitations and recommendations, validation status,
  attempts, latency, prompt and response hashes, and a comparison with the rule-based `baseline_alignment`
  status of `reports/report-pack.json` (`agree`, `disagree`, `not_assessed`; `baseline_match` records an exact
  or version-suffix match). The model never changes findings, reports or the gate; a malformed or outdated
  assessment file is a validation warning, not an error. `--dry-run` writes the assembled prompts to
  `model_assessment_prompts.jsonl` without calling any endpoint; `--policies` restricts the set.
- **`auditex model doctor`** checks the endpoint (`GET /models`), the served model name and prints the
  configuration without the key.
- **Transport.** `auditex.model_serving` is a standard-library client for any OpenAI-compatible
  chat-completions server (llama.cpp, Ollama, LM Studio, vLLM): `AUDITEX_MODEL_ENDPOINT` (default
  `http://127.0.0.1:8080/v1`), `AUDITEX_MODEL_NAME`, `AUDITEX_MODEL_API_KEY`, `AUDITEX_MODEL_TIMEOUT`
  (seconds, per socket read). Temperature 0, 1,024 max tokens, `response_format` JSON with fallback on HTTP 400,
  `chat_template_kwargs.enable_thinking=false` with the same fallback, a leading `<think>` block stripped and
  recorded, one retry on an invalid answer, then every claim becomes `unknown` with limitation
  `model_response_invalid`. A non-loopback endpoint prints one warning that evidence leaves the machine and the
  host is recorded; an API key over plain HTTP to a non-loopback host is refused unless
  `AUDITEX_MODEL_ALLOW_INSECURE=1`.
- **Prompt fidelity.** `auditex.model_prompt` reproduces the `named-enums-v1` training serialisation byte for byte
  (pinned system prompt with its SHA-256, sorted compact JSON, policy item as trained, not-collected sections as
  `{"collection_status": "not_collected"}` from `azure_tenant_audit.model_evidence.NOT_COLLECTED`, shared with
  `scripts/build-oracle-cases.py`). `configs/scuba-policy-sections.json` carries the 102 policies with their
  dependent ScubaGear sections, criticality, baseline text and applicability (CISA ScubaGear CC0, Microsoft
  CC BY 4.0; see provenance). A 56-row fixture across all seven products asserts byte equality.
- **Original evidence projection.** `auditex.scuba_projection.project_run` was initially a stub returning no
  sections, so every dependency was reported as not collected. Projection from saved evidence was implemented
  in later stages; current assessment uses the separate in-memory rule view.
- **Validator.** The shared response validator (`auditex.model_eval`) now rejects a met or not-met verdict while any
  dependent section is not collected (the inferred not-applicable answer excepted) and contradictory
  limitation/recommendation sets; `evaluate` and `combine` outputs for the shipped fixtures are unchanged.
- **Contract.** `schemas/model_assessment.schema.json` is shipped; `CONTRACT_VERSION` stays `2026-10-22` because
  the artefact is optional and nothing existing changes.

### Internal

- Remove engine-to-product imports using an engine-owned provider registry and shared public auth readers; preserve product metadata and keep the engine usable on its own.

### Model development

- **Ministral 3 bases.** Training and checkpoint scoring load only the `mistral3`
  text backbone alongside `qwen3_5`, remap its language-model weights and reject
  unexpected non-vision weights. A shared tokenizer loader applies the Mistral
  regex fix only to `mistral3` snapshots and records it in runtime reports.
- **Named enums in oracle evidence.** `azure_tenant_audit.external_sharing.annotate_enum_names(section, observed)`
  adds `<Key>_name` beside the seven SharePoint integer enums of a `SPO_tenant` evidence item
  (`SharingCapability` and `ODBSharingCapability` as `<apiName> (<admin-centre label>)`, `DefaultSharingLinkType`,
  `DefaultLinkPermission`, `SharingDomainRestrictionMode`, `FileAnonymousLinkType`, `FolderAnonymousLinkType`);
  an unrecognised integer gets no name. `scripts/build-oracle-cases.py` applies it when the evidence is rendered
  (case ids hash the raw view and do not change) and records `provenance.prompt_convention: named-enums-v1`;
  `scripts/annotate-oracle-cases.py` applies the same rendering to an existing case file and recomputes (or adds)
  `distinct_prompt_sha256`. The v6 adapter answered SharePoint 3.x applicability rows from a shortcut because no
  prompt named the sharing slider values.
- **Oracle pack v9 generators.** `scripts/build-oracle-cases.py` gains the opt-in `v9_variants` API: enum sweeps of the
  finite SharePoint (`DefaultSharingLinkType`, `DefaultLinkPermission`, the anonymous-link types,
  `SharingDomainRestrictionMode`, `ODBSharingCapability`) and authorization-policy (`AllowInvitesFrom`, `GuestUserRoleId`)
  domains on clean base tenants, Graph `AuthenticationStrength` objects for every combination class the Rego tells apart,
  location, platform, device, client-application and finite-enum conditions on the single-purpose Conditional Access
  policies (also on a disabled one), and the MS.AAD.3.3v2 phishing-resistant applicability branch; `assign_v9_splits` keeps
  new templates out of test and every swept value in train. The default miner output and the v7 parity are unchanged.
  `scripts/derive-scuba-projection-shapes.py` is now the single derivation of the projection shape goldens (reproducing the
  v7 fixture; the fixture and the shipped gate are untouched). No version bump.
- **Oracle pack v10 generators.** `scripts/build-oracle-cases.py` gains the opt-in `v10_variants` API for the families
  whose train rows held one class only after round 4: MS.EXO.7.1v1 transport rule sets with a working warning rule among
  decoys, Teams app permission policies with org-wide app settings labelled for MS.TEAMS.5.1v2, 5.2v2 and 5.3v2 together,
  MS.SECURITYSUITE.8.2v1 connection filters and MS.POWERBI.7.1v1 setting lists, each with failing twins. Every variant
  declares the label it expects and the miner stops when OPA disagrees. `v10_near_key` abstracts names, wording, addresses,
  order and repetition; `v10_strict_key` first removes the fields the policy's Rego does not read (`v10_sound_reads` keeps a
  section whole where the Rego-AST reads would mix labels); `assign_v10_splits` keeps each key in one split (an existing
  row's split pins it) and splits the groups about 85/15 within policy and outcome, never into test. The default miner
  output and the v7 parity are unchanged. No version bump.
- **Provenance key.** `validate_case` accepts `prompt_convention` (only `named-enums-v1`); a 1.2.1 wheel rejects
  every row that carries it, so a pack built with this convention needs this version on the cluster.
- **Checkpoint scorer.** `scripts/score-adapter-checkpoints.py` counts an expected-`unknown` claim answered
  `inferred` as overconfidence (it counted `confirmed` only; the v6 figure was 3/80, the true one 5/80), writes a
  per-model `per_policy` table into `evaluation.json` (policy id of the case, family when there is none) and reports
  `per_policy_mean` and `per_policy_count` in `selection.json`. Rule `2026-10-27` counts confirmed/inferred status
  swaps in both directions on the `requirement_met` policy-gate claim as `applicability_errors`, with a rate over
  expected confirmed/inferred `requirement_met` claims, and
  selects within a strict-pass noise band of `max(1, ceil(1.96 * sqrt(N * p * (1 - p))))` by lowest applicability
  errors, highest strict pass count, lowest overconfidence and over-abstention, then earliest step and name. It records
  the band width, member names, best strict pass count and previous strict-first winner, and warns when the
  winner changes. The base floor makes trained checkpoints eligible only when they strictly beat the base
  (step 0 / `checkpoint-0`); otherwise the base wins. Selection schema `2026-10-27` records
  `base_strict_pass_count` and `base_floor_applied`. `ranking` and `checkpoints` are ordered band-first, so
  neither is necessarily monotone in strict pass count; `tied_with` also requires equal applicability errors.
  Earlier `selection.json` overconfidence values are not comparable with new ones.
- **Splitter sub-families and frozen ids.** `scripts/split-oracle-cases.py` takes `--sub-family <policy>=<family>`
  (relabels one policy's rows to a family named `<source family>-...`, so a policy can be sent to validation on its
  own with `--validation-families`) and `--previous-report <split-report.json>`, which refuses any change to the
  test ids (`test_ids_sha256`) or to the split of a family not named on the command line; `--sub-family`
  requires `--previous-report`. The report records `sub_families`, `test_ids_frozen`, `family_split_changes`
  and whether the test content (`test_sha256`) is unchanged.

## [1.2.4] - 2026-11-06

### Security

Packaging fix for the 1.2.2 and 1.2.3 security releases. The v1.2.1, v1.2.2 and v1.2.3 tags
tracked a stale `build/` tree from 1.2.0, so a wheel built in the source tree (for example
`pip install` of a GitHub source archive, or `pip wheel .` in an extracted archive) could install
the 1.2.0 code: for 1.2.2 and 1.2.3 that meant without the argv redaction fixes. Editable installs
and builds through `python -m build` were not affected. 1.2.4 ships the 1.2.3 code with `build/`
removed and ignored.

If you installed 1.2.2 or 1.2.3 from a source archive and passed a secret through an abbreviated
flag, rotate that secret, delete or rebuild the affected run bundles, and upgrade to 1.2.4.

## [1.2.3] - 2026-11-05

### Security

The standalone lab bootstrap kit (`tenant-bootstrap/`) carries its own copy of the command-line
handling. Like the main tool, it accepted abbreviated options and redacted only exact flag names,
so a secret supplied through an abbreviated flag was recorded in clear in the run manifest it
wrote. That copy now rejects abbreviated options and redacts through the shared logic, with a
self-contained fallback when the shared helper is unavailable. The shared redaction defence also
treats an option as sensitive when it is a prefix of any sensitive flag, including an ambiguous
prefix. Options must be spelled in full.

The lab-kit copy is affected in every checked release: v0.9, v1.0.0, release-2026-04-29,
release-2026-05-06, v1.1.0, v1.2.0, v1.2.1 and v1.2.2. The first affected release was v0.9;
releases through 1.2.2 are affected.

Rotate any secret passed through an abbreviated flag to the lab bootstrap kit, delete or rebuild
affected run bundles, and upgrade to 1.2.3. Contact contact+auditex@magrathean.uk for help.

## [1.2.2] - 2026-11-05

### Security

A secret supplied through an abbreviated command-line flag, such as `--client-sec` or
`--access-tok`, was recorded in clear in the `command_line` field of `run-manifest.json`, probe
and response manifests, Google run manifests and customer-pack copies, and in the audit logs
`audit-log.jsonl` and `audit-debug.log`. Values supplied through full flag names were always
redacted. Parsers now reject abbreviated options with exit status 2 before a run bundle or audit
log is created. The standalone lab bootstrap kit copy of the command-line handling was fixed in 1.2.3.

The first affected release was v0.9; releases through 1.2.1 are affected. Google manifest recording
was added later and is present in the checked releases 1.1.0, 1.2.0 and 1.2.1.

Rotate any client secret, access token or certificate password supplied through an abbreviated
flag, delete or rebuild affected run bundles and customer packs, and upgrade to 1.2.2. Contact
contact+auditex@magrathean.uk for help.

## [1.2.1] - 2026-10-25

Model-development tooling only. `CONTRACT_VERSION` stays `2026-10-22`, and the audit, report, export and
MCP surfaces are unchanged.

### Model development

- **Single-purpose Conditional Access oracle bases.** `scripts/build-oracle-cases.py` takes `--ca-bases`
  (default `single-purpose`; `combined` is the earlier behaviour and reproduces its AAD cases byte for
  byte). ScubaGear's unit-test base policy ANDs block, a phishing-resistant strength, user and sign-in
  risk, legacy-only client apps and a user action, so a `met` label mined from it fails the baseline text
  under Entra's AND semantics. The default drops those `met` cases and adds cases from one single-purpose
  policy for each of MS.AAD.1.1, 2.1, 2.3, 3.1, 3.2, 3.6, 3.7, 3.8 and 3.9, with ids salted `conv3-sp`.
  Each variant's label is ScubaGear's own Rego verdict, and the run fails if the verdict disagrees with the
  intent the baseline text implies.
- **Provenance keys.** Oracle case provenance accepts `consensus_weight` (only `scubagear_only`) and
  `adjudication` (`source` and `ruling`). `validate_case` and `validate_training_pack` in 1.2.0 reject a
  training pack that carries either, which blocked a pack built with the new miner.
- **MS.AAD.3.6v1 role exclusion.** The `exclude_privileged_role` variant now excludes the first of the
  base input's own privileged roles. Before, it excluded the real Global Administrator template id while
  the fixture names its roles `Role1` and `Role2`, so the evidence contradicted itself. One case id
  changes. The comment on `not_decoys` now says why MS.AAD.3.7v1's policy is kept out of the 3.8 decoys: an
  All-cloud-apps policy does not cover the register-security-info user action in Entra, so it does not
  satisfy 3.8, and the `not_met` label of `all_applications_instead_of_action` stands.
- **Tests.** An oracle test mines AAD with `--ca-bases combined` and asserts no `conv3-sp` id, a stable
  digest of the cases and, when `AUDITEX_TEST_ORACLE_V4_AAD` names a stored v4 `cases-aad.jsonl`, a byte
  comparison with it. Two more tests assert that the 3.6 excluded role is one of the fixture's privileged
  roles.

## [1.2.0] - 2026-10-23

### Bundle compatibility

- **Contract version.** `CONTRACT_VERSION` is `2026-10-22` (was `2026-10-20`). Evidence is now
  traceable: the validator resolves every evidence reference, and five new validation codes report one
  that does not (`unresolved_evidence_ref`, `evidence_ref_hash_mismatch`,
  `unresolved_report_proof_table_ref`, `unresolved_report_evidence_ref`, `legacy_unresolved_ref`;
  `broken_evidence_ref` also covers an artifact outside the run directory). Older bundles whose
  references name records that do not exist now fail validation when it is recomputed (handoff, the
  explorer, the gates, the customer pack); their files are not rewritten. In a bundle finalized under an
  earlier contract version the failure is reported as `legacy_unresolved_ref`, so that it reads as the old
  builders' citations and not as tampering. It is still an error and the gate still fails closed.
- **New fields.** Evidence references gain `resolved`, `unresolved_reason`, `content_hash` and
  `collected_at`; proof rows gain `collected_at`, `content_hash` and `unresolved_reason`; each finding's
  `proof` summary gains `supported_count`. `proof_status` is `supported` only for a reference that
  resolved, and a finding's `confidence` follows from how many of its references resolved. A new
  normalized section, `intune_policy_assignment_objects`, holds one row per Intune policy the assignment
  read returned.
- **Removed.** The collector-failure rows in `diagnostics.json` and `blockers/blockers.json` no longer
  carry `evidence_refs` (the incomplete-evidence rows from normalization still do); a collector issue cites its row of `blockers/blockers.json` instead (Google Workspace
  collector issues cite the collector's `normalized/coverage_ledger.json` row, not `blockers.json`).
  Consumers that read `evidence_refs` from those rows must read them from the finding.
- **New artifact.** Finalization writes `bundle-hashes.json`, the SHA-256 of every artifact. Handoff,
  the explorer and customer-pack creation recompute it. A bundle whose hash manifest is missing but still
  listed in `run-manifest.json` is `invalid`, not `absent`. A changed or invalid bundle makes the handoff
  `unusable` (see `status_reasons`) and `auditex report customer-pack` refuses to build a pack from one, or
  from a bundle that no longer validates (exit status 2).
- **Breaking for consumers of the OSCAL export.** The export now validates against the OSCAL 1.1.2
  Assessment Results schema, which the earlier shape did not. A finding has a `target` instead of
  `target-ids` and `remediation`; mapped controls are `framework-control` properties; observation
  subjects use `subject-uuid`; the collection time is the run's `created_utc`, not the export time.
- **Citations.** The Global Administrator, standing-privilege and Intune assignment findings cite
  records that exist; they used to cite invented keys.

### Microsoft 365 administrators

- **Effective administrator set.** A new normalized section, `effective_admin_set`, resolves who holds an
  administrator role once for every rule: one row per principal, by every route (direct active, PIM-eligible,
  and inherited through a role-assignable group, nested groups included), with the roles and where each comes
  from, the scope, a guest flag and licence flags (an Exchange Online mailbox or a productivity licence).
  Only users are counted; groups and service principals that hold a role are listed with `counted: false`.
  The set is `complete` only when role definitions, role assignments, both PIM schedule lists and the group
  fan-out were read in full, otherwise `unknown` with the reasons. A PIM schedule read refused with
  `license_required` counts as no schedules; a skipped `identity_governance` collector does not. Every
  `identity.global_admin_*` rule, `identity.privileged_mfa_not_registered`,
  `identity.privileged_stale_account` and the `attack_path.no_mfa_to_tier0` check read it. These rules used to
  see only direct active assignments, so a PIM tenant with one permanent and three eligible Global
  Administrators got a false "only one Global Administrator", and eligible or group-inherited administrators
  were never checked for MFA, a disabled account or a stale password.
- **Unknown set.** When the set is `unknown`, `identity.global_admin_singleton` stays silent (a count of one
  proves nothing), the new diagnostic `identity.admin_set_unverified` is raised, and baseline alignment reads
  every rule that depends on the set as `not_assessed` (`admin_set_unknown:<reasons>`), never `pass`.
- **Global Administrator count.** `identity.global_admin_sprawl` is now raised above four (it was above five,
  against text that said two to five), and each finding carries `framework_thresholds`: CIS `1.1.3` allows two
  to four, SCuBA `MS.AAD.7.1v1` two to eight. Five to eight Global Administrators give a `low` finding that fails
  CIS `1.1.3` while SCuBA `MS.AAD.7.1v1` still reads `pass`; nine or more give a `medium` finding that fails
  both. `identity.global_admin_singleton` carries the same list for the minimum. Groups and service principals
  no longer count towards either rule. The bounds are in `_rule_thresholds` in `configs/control-mappings.json`.
- **Mappings.** `MS.AAD.7.2v1` is no longer mapped to `identity.global_admin_sprawl`: it is a ratio of Global
  Administrators to other highly privileged users, which a count cannot establish. CIS `1.1.4` ("administrative
  accounts use licenses with a reduced application footprint") is added to the framework catalog.
- **New rules.** `identity.admin_holds_productivity_licence` (an administrator with a mailbox or productivity
  licence; CIS `1.1.4`, and partial evidence for the Cyber Essentials requirement `ce.uac.separate_admin_accounts`),
  `identity.stale_guest` (no successful sign-in for 90 days, or `AUDITEX_STALE_GUEST_DAYS`; a stale guest is no
  longer also reported by `identity.stale_enabled_account`), `identity.guest_with_privileged_role`, and the
  diagnostic `identity.admin_set_unverified`. The licence and stale-guest rules read `not_assessed` when licences
  or sign-in activity were not collected.
- **Default profiles.** `identity_governance` is added to the `auto` and `global-reader` profiles and to the
  `full` and `config-only` presets, so PIM schedules are read by default. The `global-reader` application
  permission hints gain `AccessReview.Read.All`, `EntitlementManagement.Read.All` and
  `RoleManagement.Read.Directory`. A profile or preset that collects `identity` without `identity_governance`
  (`identity-only`, `reports-reader`, `exchange-reader`) is unchanged and reports the set as `unknown`.
- **Comparison and gates.** `auditex compare` and the gates no longer call a finding resolved when its rule's
  inputs went unknown in the later run (an administrator set or an MFA verdict that could not be established):
  it is `not_reassessed` with `rule_inputs:<reason>`, as is a finding whose rule needs a normalized section the
  later run did not write.
- **Bundle fields.** `role_assignments` records gain `directory_scope_id` when the source returns it. The
  remediated demo twin now also removes the disabled administrator's PIM schedule.
- **Known gap and follow-up.** PIM for Groups eligible membership of a role-assignable group is not read, so a
  user who is only eligible to join such a group is not in the set. ScubaGear's `MS.AAD.7.1v1` instructions
  count them. Collecting those schedules is a follow-up.

### Microsoft 365 devices, updates and malware (Cyber Essentials)

Product review action 6: device, update and malware evidence for the Cyber Essentials requirements. Every
new read is a GET or a read-only `Get-*` cmdlet that passes the shared read guard, and no Graph scope is
added: each read uses a permission its collector already required. Every check is three-valued; a field that
is absent, `Unknown` or unparseable, a list that was cut, and a read that was blocked are unknown and read
`not_assessed` in baseline alignment, never `pass`.

- **Devices.** `intune` reads `isEncrypted`, `jailBroken`, `managedDeviceOwnerType` (the v1.0 name of the owner
  field; `ownerType` is beta only), `enrolledDateTime` and `deviceEnrollmentType` as well as `lastSyncDateTime`,
  `complianceState`, `osVersion` and `operatingSystem`. `devices` records gain `is_encrypted`, `jail_broken`,
  `owner_type`, `enrolled_at`, `enrollment_type` and `os_family`, and the new `device_posture` section counts the
  devices each check cannot judge. New rules: `intune.device_encryption_off`, `intune.device_jailbroken` (iOS and
  Android only), `intune.device_os_end_of_life`.
- **Stale sync.** `intune.device_stale_sync` now defaults to 14 days (it was 90), the Cyber Essentials window for
  installing updates, and is configurable with `--stale-sync-days` or `AUDITEX_STALE_SYNC_DAYS` (1 to 3650; an invalid
  value is ignored). A device with no last-sync time is unknown. The demo tenant is judged as of its snapshot date, so
  only its April device is stale there.
- **End of life.** `configs/os-end-of-life.json` is a dated table (`verified_on` 2026-10-22, a source for every
  entry) for Windows 10 and 11 builds, macOS, iOS and iPadOS, and Android. Windows dates are Microsoft's; Apple and
  Android publish none, so their dates are marked `derived`. A Windows build whose Home/Pro date has passed and whose
  Enterprise/Education date has not depends on the edition, which `osVersion` does not show, so it is unknown. So is a
  build that a Long-Term Servicing edition shares (LTSC 2019 on 17763, LTSC and IoT LTSC 2021 on 19044, LTSC and IoT
  LTSC 2024 on 26100): between the general date and `ltsc_end_of_support` the device is `edition_dependent`, and only
  after the Long-Term Servicing date is it past end of life. Windows Server is not a Windows client here. iOS and
  iPadOS 17 are not called end of life (Apple issued iPadOS 17.7.11 on 2026-05-11). A Windows 10 device may be
  enrolled in paid Extended Security Updates, which Auditex cannot see, so its finding is medium while that window is
  open.
- **Compliance policies.** `deviceCompliancePolicies` records keep their platform, the settings that matter
  (passcode, encryption, minimum OS, jailbreak block, Defender and firewall requirement where the policy type has
  them) and their assignments (`GET .../deviceCompliancePolicies/{id}/assignments`), in the new
  `compliance_policy_objects` section. New rule: `intune.compliance_policy_missing_platform`. This closes the
  "compliance policy evidence is too thin" finding; Graph v1.0 returns no Defender settings for a Windows policy.
- **Updates.** `intune_depth` identifies Windows Update for Business update rings from the `deviceConfigurations` list
  it already reads, reads their assignments, and reads the quality and feature update profiles and their assignments
  from Graph beta (v1.0 has no equivalent), in the new `update_management_objects` section. New rules:
  `intune_depth.update_ring_not_assigned` and `intune_depth.update_ring_deferral_excessive` (quality deferral, or
  deferral plus deadline and restart grace period, over 14 days; or paused). A tenant that manages updates through an
  assigned update profile or Configuration Manager co-management reads `not_assessed` for the first rule, not failed;
  settings catalog policies, group policy and WSUS are not read.
- **Defender antivirus.** `intune` reads `GET /deviceManagement/managedDevices/{id}/windowsProtectionState` for each
  Windows device (at most 100; beyond that a `fanout_limit` gap in `collection_gaps`). The Intune reports API is a POST export job
  and is not used. A device Intune has no state for is `not_reported`. New rules: `intune.defender_av_off`,
  `intune.defender_realtime_protection_off`, `intune.defender_signatures_stale`. New section `defender_av_objects`.
- **Exchange.** `exchange_policy` adds `Get-MalwareFilterPolicy`, `Get-TransportConfig` and `Get-DkimSigningConfig`.
  New rules: `exchange.malware_filter_weakened` (default policy has the common attachment filter or zero-hour auto
  purge off), `exchange.smtp_auth_enabled_tenant_wide`, `exchange.dkim_signing_disabled` (CIS `2.1.9`, `MS.EXO.3.1v1`;
  a domain `dns_posture.dkim_missing` already reports is left to that rule, and this rule reads `not_assessed` for it).
- **Gaps stay in their own section.** A cut Defender read (more than 100 Windows devices), one failed compliance or update
  assignment read and a failed beta update profile list no longer make the `intune` or `intune_depth` collector `partial`, which
  would have turned every Intune rule, `intune.device_noncompliant` and `intune.device_stale_sync` included, `not_assessed`.
  Their coverage rows carry `section_scoped`, the gap is listed under `collection_gaps`, and only the rules that read the
  section say so (`defender_state_truncated`, `policy_assignments_not_read_for_every_policy`). A failed or cut base list still
  makes the collector `partial`.
- **Mail rules judged on their own rows.** The three Exchange rules read `not_assessed` unless their own command rows were
  read in full, instead of waiting for the whole `exchange_policy` collector, which is partial in every app-only run
  (`Get-ProtectionAlert` needs a Security & Compliance session). `auditex compare` reassesses their findings the same way.
  CIS `2.1.9` and ScubaGear `MS.EXO.3.1v1` no longer pass on DNS evidence alone: `exchange.dkim_signing_disabled` is now
  required as well. The adapter writes Exchange enumerations as names (`ConvertTo-Json -EnumsAsStrings`, used only where
  PowerShell has the switch) and the normalizer reads `DomainType` and `DomainName` whether they arrive as names,
  integers or objects.
- **Evaluation date.** `run_offline`, `build_normalized_snapshot` and `auditex demo` take an evaluation instant (`as_of`) so
  stale sync and end of life are judged as of a fixed day. The bundled demo tenant is pinned to 3 October 2026, the day its
  fictional snapshot was taken, so its scores no longer drift with the clock (they would have moved on 2026-11-11, when
  Windows 11 23H2 Enterprise ends).
- **Detection coverage.** The `defender_alert_api` signal is `on` only when a Defender service raised an alert or a
  Defender service plan is licensed and the alerts API answers; an API that merely answers is `unknown`
  (`alerts_api_answered_no_defender_evidence`). It was `on` for any tenant whose alerts API answered. Its title is now
  "Defender alert source present".
- **Cyber Essentials.** `ce.sum.supported_software`, `ce.sum.automatic_updates`, `ce.sum.vulnerability_fixes_14_days`
  and `ce.mp.antimalware` move from `manual` or `ce_plus_assessor_test` to `partial`: a rule can fail them, and a clean
  result is `not_assessed` (`partial_requirement_no_gap_found`), never `pass`. `ce.mp.app_allow_listing` and the
  provider-responsibility rows are unchanged. The rule mappings and their confidence (all `partial`) are in
  `configs/control-mappings.json`.
- **Bundle fields.** New normalized sections `device_posture`, `compliance_policy_objects`,
  `update_management_objects` and `defender_av_objects`; `exchange_policy_objects` records gain
  `is_default`, `enable_file_filter`, `zap_enabled`, `smtp_client_auth_disabled`, `dkim_enabled`, `dkim_status`,
  `domain_type` and `default_domain`; `update_management_summary` gains `profiles_assigned` and `windows_comanaged_device_count`. `auditex compare` treats `device_posture.os_lifecycle_evaluated_on` as volatile. Two
  offline samples (`endpoint_posture_result.json`, `update_rings_missing_result.json`) join the contract smoke, and
  `docs/provenance/` records the sources of the end-of-life dates.

### Microsoft 365 false positives

Rule id changes (old to new; ids not listed are unchanged):

- `onedrive.external_sharing_enabled` keeps its rule id but is one finding for the tenant,
  `onedrive_posture:tenant:external_sharing_enabled`, instead of one `high` finding per personal site
  (`onedrive_posture:<site id>:external_sharing_enabled`). It is graded by the OneDrive sharing capability:
  anyone links `high`, new and existing guests `low`, existing guests only or off no finding. `medium` replaces
  `high` only when a site inventory shows fewer than half of the personal sites at the anyone level, which needs
  sites that carry a value of their own: a tenant value copied onto every site puts them all at the tenant's level,
  so the usual grade is `high`. The personal sites at that level are listed in the evidence (up to 50, with the
  full count).
- `ca.break_glass_exclusion_missing` keeps its rule id but is one finding for the tenant,
  `conditional_access:ca_break_glass_exclusion:tenant`, naming each policy, instead of one `high` finding per
  policy (`conditional_access:ca_break_glass_exclusion:<policy id>`). It judges enabled policies that require MFA,
  block, or require a compliant or hybrid-joined device with no MFA alternative (judged at `medium`: an emergency
  account on an unmanaged device would be refused), and that can reach the accounts; report-only policies and
  policies whose grant is a session control or a password change are no longer flagged. It takes the operator's accounts from `--break-glass-accounts` or
  `AUDITEX_BREAK_GLASS_ACCOUNTS`; without a list the accounts are inferred from names and Global Administrator
  holders (Security Administrator, Security Operator, Exchange Administrator, Intune Administrator, Global Reader and
  Privileged Role Administrator holders no longer count), and the severity is `medium` at most. `high` needs an
  operator list and a policy that can lock every administrator out.
- `teams.external_federation_open` now fires only when `AllowFederatedUsers` is true and no allow list restricts
  federation. It used to fire on `AllowFederatedUsers` or `AllowPublicUsers`, which are commonly on by default. The collector
  selects `AllowedDomains` and `BlockedDomains`; a bundle that does not carry the allow list, or carries an empty or
  unrecognised one, raises nothing and reads `not_assessed` (`federation_allow_list_not_read`), and an
  `AllowFederatedUsers` that is not a boolean reads `federation_setting_not_read`. An allow list object with no
  domains is an allow list (federation with none), not open federation.
- `intune_depth.policies_without_assignments` (the rule behind the earlier `intune.intune_policies_without_assignments`
  false positive) now also stays silent when the assignment read stopped at the fan-out limit
  (`policy_assignments_not_read_for_every_policy`). It counts device configuration profiles from `intune_depth`
  only and needs both reads in full, as before.
- New rules, graded against what each benchmark accepts (ScubaGear v1.8.0 `SharepointConfig.rego` for SCuBA), each
  finding carrying `framework_thresholds` so that a control fails only where its benchmark does:
  `sharepoint.external_sharing_broad` (CIS `7.2.3`, SCuBA `MS.SHAREPOINT.1.1v1`: anyone links `high`, or `medium`
  when expiring view-only links were read; new and existing guests `low`, which fails SCuBA but not CIS),
  `sharepoint.sharing_domains_unrestricted` (CIS `7.2.6`, `MS.SHAREPOINT.1.3v1`: no list `medium` or `low`; a block
  list `low`, which fails SCuBA, whose requirement is an allow list, but not CIS) and
  `sharepoint.default_link_type_broad` (CIS `7.2.7`, `MS.SHAREPOINT.2.1v1`: anything but specific people fails both;
  anyone `high`, organisation-wide or no default `low`). The findings are `sharepoint_tenant:<rule suffix>`. Microsoft
  Graph returns the sharing capability and the domain restriction but not the default link type or the anonymous-link
  settings, so on a Graph-only run the last rule, and CIS `7.2.7` and `MS.SHAREPOINT.2.1v1` with it, read
  `not_assessed` where the controls used to read `pass` on per-item evidence alone.

New bundle fields (within contract `2026-10-22`): the sections `sharepoint_tenant_settings` and
`break_glass_assessment`; `sharing_capability_source` on `onedrive_posture_objects`; `allow_teams_consumer`,
`allowed_domains_state`, `allowed_domain_count` and `blocked_domain_count` on the Teams federation record; and
`break_glass_*` fields on Conditional Access policy records. A consumer that keyed on the old per-site OneDrive
or per-policy break-glass finding ids must read the tenant-level ones.

### Identity controls and Cyber Essentials rows (CE+ review of 2026-10-22)

- **Exclusions are judged.** A Conditional Access policy that targets all users but excludes the Global
  Administrator role, a staff group or every guest used to read `enforced` (MFA) or `blocked` (legacy
  authentication) and pass CIS `5.2.2.2`/`5.2.2.3` and SCuBA `MS.AAD.3.2v1`/`MS.AAD.1.1v1`. The verdicts gain
  `enforced_with_exclusions` and `blocked_with_exclusions`: `enforced` and `blocked` now need every principal
  excluded from all of the qualifying policies to be an emergency access account the operator listed with
  `--break-glass-accounts` (a role or a guest type is never acceptable). The two rules are raised for the new
  values at medium. Verdict records gain `unsanctioned_exclusions`, `unsanctioned_exclusion_count`,
  `sanctioned_exclusion_source`, `limitations` and `sanctioned` on each excluded principal. **List your
  emergency access accounts**, or a policy that excludes them reads "with exclusions".
- **Administrator MFA is judged.** New `administrator_mfa` verdict (`identity_control_verdicts.json`), read
  against the effective administrator set: security defaults, or a policy for all users or for every role an
  administrator holds, with no administrator role or administrator excluded (an excluded group or guest type
  reads `enforced_with_exclusions`). New rules `ca.admin_mfa_not_enforced` (CIS `5.2.2.1`, SCuBA `MS.AAD.3.6v1`,
  Secure Score `AdminMFAV2`, Cyber Essentials `ce.uac.mfa_admin_accounts`) and
  `ca.admin_phishing_resistant_mfa_not_enforced` (SCuBA `MS.AAD.3.6v1`; low). The registration rules
  (`identity.global_admin_mfa_not_registered`, `identity.privileged_mfa_not_registered`,
  `identity.user_mfa_not_registered`, `attack_path.no_mfa_to_tier0`) no longer map to CIS `5.2.2.1`/`5.2.2.2`, SCuBA
  `MS.AAD.3.1v1`/`3.2v1`/`3.6v1` or `AdminMFAV2`: they showed capability, and passed those controls in a
  tenant where nothing required MFA. `MS.AAD.3.1v1` has no rule until an all-users phishing-resistant
  verdict exists.
- **User consent.** `microsoft-user-default-recommended` and `-low` no longer read `restricted`: the verdict is
  `limited` and the new rule `consent_policy.user_consent_limited` fails CIS `5.1.5.1` and SCuBA
  `MS.AAD.5.2v1`. The companion policy `microsoft-user-default-allow-consent-apps` is recognised as Microsoft
  managed (it read `custom`); an unrecognised `microsoft-` policy reads `unknown` with
  `built_in_permission_grant_policy_not_evaluated`.
- **Cyber Essentials.** `ca.mfa_not_enforced` and the four stale-account rules are `partial` confidence (the
  verdict never reads per-user MFA; the inactivity threshold is Auditex's, not the applicant's), and the
  `ce.uac.mfa_cloud_services` limits say so. A new confidence, `supporting`, lists a rule in a row without letting it
  decide the row: `identity.global_admin_sprawl`, `identity.global_admin_disabled`,
  `identity.guest_with_privileged_role`, `google.super_admin_sprawl`, `google.suspended_admin` (Cyber Essentials
  sets no administrator count, and a disabled account has its privileges disabled) and `intune.device_noncompliant`
  (a compliance state does not say which setting failed) no longer fail `ce.uac.special_access_privileges` or
  `ce.sum.vulnerability_fixes_14_days`. A failing row gains `confidence`; a row whose rules were not evaluated says
  `rules_not_evaluated` with `not_assessed_reasons`. The Markdown report and the explorer show the title, reason,
  confidence and evidence limits of each Cyber Essentials row (the explorer no longer says "no collector in this run
  evidences this control" for a collector that ran).
- **Google Workspace bundles.** The Cyber Essentials section lists only Google rules for a Google bundle (and
  only Microsoft rules for a Microsoft one), and a Google rule that ran clean appears as evaluated.
- **Licence-gated reads.** An identity collector that is partial only because `userSignInActivity` was refused
  (`license_required`, no Microsoft Entra ID P1) no longer makes every identity rule `not_assessed`: the
  administrator rules are evaluated, and the sign-in rules (`identity.stale_enabled_account`,
  `identity.privileged_stale_account`, `identity.stale_guest`) read `not_assessed` with
  `signin_activity_unavailable`; the first two used to pass with no sign-in data at all. An
  `identity_governance` collector that is partial only because the PIM schedules were refused no longer blocks
  `identity.privileged_mfa_not_registered`.
- **Emergency access check.** A role-targeted policy is judged only when an account holds the role (and is
  never `high` unless it covers Global Administrator); a policy for a user action or an authentication context is
  not judged; an excluded group counts when the run read its members (role-assignable groups).
- **Administrator set.** Partner Tier1 Support, Partner Tier2 Support and Directory Writers count as
  administrator roles (matched by template id).
- **Handed over from the coverage and integrity work.** `intune_depth.update_ring_not_assigned` is quiet and reads
  `not_assessed` (with the `update_profiles_gap` reason: `update_profiles_blocked`, `update_profiles_truncated`,
  `profile_assignments_blocked`, `profile_assignments_truncated`, `profile_assignments_absent` or
  `profile_assignments_unknown`) when the beta update-profile lists were refused or cut and no ring is assigned: "no
  profile" was not established. `exchange.mailbox_forwarding_configured` also fires for forwarding to a mail contact
  (`ForwardingAddress`), not only to an SMTP address. `intune.device_noncompliant` reads `not_assessed` while any
  device's compliance was never evaluated (`unknown`, no value, `configManager`) or is in its grace period
  (`inGracePeriod`), where it used to pass; `device_posture_summary` gains `compliance_unknown` and
  `compliance_in_grace_period`. Baseline alignment reads a `closed` or `resolved` finding as closed only when a
  matching waiver stands behind it, as the gate does; without one it stays open (a bare `accepted_risk` is still
  accepted in the baseline rows, where the gate counts it open: the engine writes that status only with its waiver).
- **Demo.** The remediated demo tenant turns user consent off (it limited it, which no longer reads
  restricted), and its emergency-group exclusions read "with exclusions" because the demo lists no
  `--break-glass-accounts`.
- **Emergency-access list is read against the full lists (third CE+ review).** The MFA and legacy-authentication
  verdicts resolved `--break-glass-accounts` against the 20-row inline sample while the Conditional Access graph
  read the chunk files, so on a tenant with more than 20 users an account listed by user principal name, display
  name or group name was ignored and the verdicts read `enforced_with_exclusions` or `not_enforced` (a false high
  `ca.admin_mfa_not_enforced`). The accounts are now resolved once, against the full user and group lists, and
  both the break-glass check and every verdict use that resolution. An entry matches an object ID, user principal
  name, mail or display name; a display name that two accounts share is `ambiguous_display_name`. An entry that
  matches nothing is recorded as unresolved, never dropped: `break_glass_assessment` gains
  `unresolved_account_details` and `unverified_accounts` (object IDs not in the directory read, still honoured), the
  verdict records gain `unresolved_operator_accounts`, and `ca.mfa_not_enforced`, `ca.admin_mfa_not_enforced`,
  `ca.legacy_auth_not_blocked` and `ca.break_glass_exclusion_missing` name them.
- **Security defaults and the benchmark controls.** Security defaults still read `enforced` and `blocked` (Cyber
  Essentials, Zero Trust and Secure Score keep treating them as enforcement), but CIS `5.2.2.1` to `5.2.2.3` and
  SCuBA `MS.AAD.3.2v1` and `MS.AAD.1.1v1` audit a Conditional Access policy and passed on security defaults alone.
  Baseline alignment now reads them `not_assessed` with `conditional_access_policy_required:basis_security_defaults`
  until a qualifying policy backs the verdict (`_verdict_basis_requirements` in `configs/control-mappings.json`).
- **A country block is not the legacy-authentication block.** A policy now counts only when it names both legacy
  client app types (`exchangeActiveSync` and `other`, as ScubaGear and the CIS audit require) and no location
  condition limits it. A block of every client type that exempts the trusted countries (`all`, locations excluded)
  read `blocked` and passed CIS `5.2.2.3`, SCuBA `MS.AAD.1.1v1` and `BlockLegacyAuthentication`; it is now a near miss
  (`legacy_client_app_types_not_targeted`, `excludes_locations`, `narrowed_by_location`). A legacy block that exempts
  a network is a near miss too.
- **Administrator MFA is judged per administrator, across every enabled policy.** An all-users policy that excludes
  the Global Administrator role, plus a policy that includes it, read `not_enforced` (a false high finding and a
  failing Cyber Essentials row) whenever the second policy did not reach every administrator. A role policy that
  reaches only some roles now covers the administrators it reaches (`supplementary_policies`), role policies that
  each reach some administrators cover them together, and when only a policy that cannot be verified could cover an
  excluded administrator the verdict is `unknown` (`authentication_strength_unverified`,
  `administrator_exclusion_unresolved`) instead of `not_enforced`.
- **Exclusions are compared by person.** A user excluded by id from one qualifying policy, through a
  role-assignable group the run read from a second and through an administrator role they hold from a third was
  outside every policy and still read `enforced`. The three verdicts now add such principals to
  `excluded_principals` as `user` rows with the route each policy takes (`via`), so CIS `5.2.2.1`/`5.2.2.2`/`5.2.2.3`
  and SCuBA `MS.AAD.3.2v1`/`MS.AAD.1.1v1` no longer pass on them.
- **Administrator MFA must cover the benchmark role lists.** A policy for the roles held today, or an all-users policy
  that excludes a role nobody holds, passed CIS `5.2.2.1` and SCuBA `MS.AAD.3.6v1`. `administrator_mfa` gains
  `role_catalog_verdict` (the CIS 5.2.2.1 list: 15 roles by template id) and
  `phishing_resistant_role_catalog_verdict` (ScubaGear's 8 default privileged roles) with the uncovered roles; the
  verdict itself, which Cyber Essentials and Secure Score `AdminMFAV2` read, still reads the roles held today. New
  rule `ca.admin_mfa_role_set_incomplete` (medium; CIS `5.2.2.1`) fails the first, and
  `ca.admin_phishing_resistant_mfa_not_enforced` is also raised for the second.
- **Administrator scope reads the full role definitions.** The scope was built from the 20-row inline sample of raw
  role definitions, so only Global Administrator and three template-id roles were privileged and an excluded held
  role such as Security Administrator read `enforced_with_exclusions` (medium) when the administrator set was
  unknown. It is built from the normalized definitions read in full, and the collector now selects `directoryScopeId`
  on role assignments, which the Bundle fields entry above already claimed.
- **Sign-in reason.** A licence-limited identity run now reads the three sign-in rules `not_assessed` with
  `signin_activity_unavailable`, as documented; they stopped at `collector_not_complete:identity`.
- **Verdict logic follow-ups (focused verify).** An excluded group whose members were not read now counts as possibly
  containing a principal another policy excludes by id: the MFA and legacy verdicts read `*_with_exclusions` (a
  `possible` row) and the administrator verdict reads `unknown` (`administrator_exclusion_unresolved`) unless another
  policy covers the administrator. `effective_mfa` credits a role-targeted MFA policy toward an administrator role an
  all-users policy excludes (`covered_by_policy_ids`, `supplementary_policies`), so Cyber Essentials
  `ce.uac.mfa_cloud_services` no longer fails when everyone is covered; `single_policy_verdict` keeps the CIS 5.2.2.2 and
  SCuBA `MS.AAD.3.2v1` reading and the new rule `ca.mfa_split_across_policies` (low) fails those two controls. With the
  administrator set incomplete, an excluded privileged role nobody is known to hold reads `unknown`
  (`administrator_set_unknown`), not a high `not_enforced`, and a covering role policy's user exclusion is doubted
  (`administrator_exclusion_unresolved`). Security defaults beside a Conditional Access policy with gaps list only
  `security_defaults` in `basis`, so the Conditional Access benchmark controls stay `not_assessed`. Two block policies that
  each name one legacy client type keep the verdict `not_blocked` with the reason `legacy_block_split_across_policies`
  and `ca.legacy_auth_not_blocked` is medium.
- **New rule.** `identity.service_principal_privileged_role` (high): a service principal that holds Global
  Administrator or Privileged Role Administrator, directly, PIM-eligible or through a role-assignable group. It maps
  to MCSB `PA-1`/`PA-7` and Zero Trust `identities`, lists `ce.uac.special_access_privileges` as supporting
  evidence, and reads `not_assessed` while the administrator set is `unknown`.

### Google Workspace

Upgrade notes (all in `auditex google`):

- **New scope and API.** The `core-security` and `identity` presets add the `google_policies` collector, which
  reads the 2-step verification policy through the Cloud Identity Policy API. Enable the Cloud Identity API
  and add `https://www.googleapis.com/auth/cloud-identity.policies.readonly` to the delegation entry.
  The scope is requested on its own token, so a tenant that has not added it yet loses only that read
  (the run is partial and the policy is reported as unknown); the other collectors are unaffected.
- **OAuth token caches must be re-consented.** The new scope is part of the OAuth consent set, so an existing
  `--token-cache` does not hold it: the policy read fails until the browser flow is run again (delete the cache
  or let it refresh). Domain-wide delegation needs no re-consent, only the delegation entry.
- **DNS posture checks every verified domain.** It used to assess the `--domain` label only; it now reads the
  Directory domains list, so secondary domains raise their own `google.dns_*` findings. The label stands in
  only when the list cannot be read.
- **`--domain` is a label.** Users and groups are listed for the whole customer (`customer=my_customer`),
  so secondary and alias domains are no longer left out. The internal domain set comes from the Directory
  domains list; without it, or when the list was cut short, the external-principal rules report
  `google.internal_domains_unknown` (status `unknown`, `label_only` or `partial`) instead of returning nothing.
- **Gmail settings are read per user** under domain-wide delegation, on a token narrowed to the two Gmail
  settings scopes (bounded: 500 mailboxes without `--top`, the cut recorded as a coverage gap). With OAuth
  only the signed-in mailbox is read, and the run says so. Drive and Calendar evidence is the delegated admin's view and is labelled `subject_scoped: admin` on its
  coverage rows, capability rows and findings.
- **One `google.collector_issue` per surface** with the object count, replacing one per user, group or
  calendar. Finding ids for per-object failures change to `google.collector_issue:<collector>:<surface>`.
- **Device lists use the `FULL` projection with a field mask**, and `google.mobile_device_compromised` reads
  the API's `deviceCompromisedStatus` (the old `compromisedStatus` key never appeared in real responses).
  The Directory API lists no values for the field, so a value is classified `compromised`, `not_compromised` or
  `unknown` (record field `compromised_state`); an absent or unrecognised value is never a pass or a failure and
  is counted in one `google.evidence_unknown:mobile_compromised_status` finding. The previous substring match
  that treated any text containing "compromise" as compromised is gone.
- **`--stale-device-days`** (default 90, was fixed) sets the sync age for `google.mobile_device_stale_sync` and
  `google.chromeos_device_stale_sync`.

### Collection coverage, run integrity and transport

Contract notes. These are additive to `2026-10-22`, which is unreleased, so the contract version is unchanged:
the validation codes `unwaived_accepted_status` (error) and `unknown_finding_status` (warning), the manifest key
`rule_parameters` (with the emergency-access list `break_glass_accounts`), the manifest key `replay_source`, the gate
codes `bundle_integrity_mismatch`, `bundle_integrity_invalid`, `bundle_integrity_absent`,
`expected_manifest_sha256_mismatch` and `expected_manifest_sha256_invalid`, the truncation reason `pagination_not_followed`, the rule input reason
`bounded_sample:<collector>.<list>`, the normalized section `bounded_samples`, the `update_management_summary`
fields `update_profiles_gap` and `profiles_with_unknown_assignments`, the `forwarding_address` field of mailbox
forwarding records, `graph.redirects` and `graph.redirects_refused` in the observed ledger, coverage rows of an
offline replay, and the `verify-pack` issue codes and options listed below. Changed behaviour a pipeline may
notice: a bundle finalized under `2026-10-22` and found without `bundle-hashes.json` is `invalid` (handoff
`unusable`, no pack), an accepted or closed status on an expired waiver counts as open, a report written into a run
makes the handoff `ready_with_limitations`, an offline replay no longer says its flags were observed in a transport
log, and `source-artifacts/run-manifest.json` in a pack has local paths made pack-relative; the legacy cut-off for unresolved references is the fixed version `2026-10-22` and not the current
`CONTRACT_VERSION`; an operator `--top` below the list length now also cuts `secureScoreControlProfiles`,
`secureScores`, `subscribedSkus` and `domains` (below about 250 it makes `defender` partial); a DNS resolver failure
makes the `dns_posture` collector and the run partial; the mailbox forwarding command text and the eDiscovery
command spellings in `configs/collector-definitions.json` changed; packs use pack-relative paths.

- **Fixed: a resumed run read `ok` over earlier gaps.** `--resume-from` turned a `partial` collector into `skipped`
  (`not_applicable` in the ledger), so the run read `ok`, exited 0 and passed the gate. A finished collector now keeps
  the status it finished with; a `partial` or `failed` collector, a collector the preflight skipped as blocked and an
  `ok` collector whose raw payload is gone are run again and replace their earlier summary and coverage rows; a
  checkpointed collector outside the resumed session that did not finish keeps the run `partial`.
- **Fixed: `gate` and `gate-drift` did not check the hash manifest and compared only finding ids.** Both verify
  `bundle-hashes.json` (a mismatch, an invalid manifest, or a missing one in a bundle finalized under `2026-10-22`
  blocks), compare each finding's status, severity and rule between the findings file and the report pack, and count
  an accepted or closed status only when a matching waiver stands behind it. `gate-drift` and `compare` record and
  compare the rule windows the runs were judged with (`rule_parameters`: `stale_sync_days`, `stale_guest_days`,
  `stale_account_days`, `stale_user_days`, `stale_device_days`), so a laxer later window, or one nobody recorded, is
  `not_reassessed` and not `resolved`. `compare` verifies each run's hash manifest and recorded contract.
- **Fixed: Google Workspace findings read `resolved` when their inputs went unknown.** Reassessment now checks the
  `google_directory` and `google_policies` collectors and the 2-step policy and internal-domain status.
- **Fixed: offline replay ignored error and truncation markers.** A sample section that records a blocked read or a
  cut list replays as a partial collector with a coverage row and blocker (Microsoft 365 and Google Workspace), so
  blocked MFA evidence no longer reads `pass` in a valid bundle.
- **Fixed: unpaged list reads dropped `@odata.nextLink`.** `secureScoreControlProfiles` was cut at 200 rows with
  `collection_truncated: false`. Every list is paged, an unpaged response that carries a next link is a gap
  (`pagination_not_followed`), and a test fails the build when a collector reads a list with a direct `get_json`.
- **Fixed: bounded sign-in and audit samples let `security.*` rules read `pass`.** `security.risky_signin` and
  `security.privilege_change_event` read `not_assessed` (`bounded_sample:security.signIns`,
  `bounded_sample:security.directoryAudits`) when no finding was raised and the newest-500 log was cut.
- **Fixed: mailbox forwarding read the first 50 mailboxes and recorded no gap.** It reads the mailboxes that forward,
  server-side, with a 500-row bound recorded as a `fanout_limit` gap.
- **Fixed: a DNS resolver failure raised high SPF, DMARC and DKIM "missing" findings.** A resolver failure is
  unknown: the record flags are `null`, no such finding is raised (Microsoft 365 and Google Workspace), and it no
  longer mutes `exchange.dkim_signing_disabled`.
- **Fixed: a blocked beta update-profile list could read as "no update ring".** The update summary now says why
  (`update_profiles_gap`); the rule and baseline checks that read it belong to the findings change (see the report).
- **Fixed: the API ledger collapsed long resource names into `{id}`.** Only identifiers are templated, so
  `deviceCompliancePolicies` and its siblings stay distinct and an undeclared one is listed. Content-read detection
  also covers `calendarView`, calendars by id, group threads, conversations and posts, `getAllMessages`, list items
  and To Do tasks, an `$expand` of content, and a query left inside a next-page or `$batch` inner URL. The four
  eDiscovery `purview ... list` commands seen "outside the declared set" are declared (`command_variants` on every
  eDiscovery row), the m365 CLI adapter logs `command.completed` after classifying the output, and resource-token
  requests emit `graph.token.requested`.
- **Fixed: unlisted and symlinked files were read by handoff and copied into the customer pack while integrity read
  `verified`.** A symbolic link anywhere in a run, and an unlisted file where the product reads (except named
  post-finalization outputs), is an integrity mismatch; the pack copies only regular files the hash manifest lists.
- **Fixed: `verify-pack` ignored the copied `bundle-hashes.json`.** It checks the digest against
  `integrity.manifest_sha256` and every copied source artifact against its row, reports unexpected files and symbolic
  links, prints `digests`, and takes `--expect-manifest-sha256` and `--expect-checksums-sha256` (also on the MCP
  tool). Packs carry pack-relative paths and no absolute path of the operator's machine, and a non-empty output
  directory with no earlier pack is refused.
- **Fixed: `verify-pack` skipped its source-artifact check when the pack claimed the run was not verified.** A pack
  whose copied `reports/report-pack.json` was rewritten, with its manifest and `handoff.json` edited to say the run's
  integrity was `absent`, passed with the genuine `--expect-manifest-sha256`. The copied `bundle-hashes.json` is now
  checked whenever the pack carries it, over every listed file under `source-artifacts/` found by where it sits
  (`source_integrity_status_inconsistent` when the pack claims anything but `verified`), and a current-contract pack
  with no copy is `missing_bundle_hashes`.
- **Fixed: a planted SQLite sidecar was excluded from hashing but replayed by every consumer.** A `-wal` file beside
  `index/evidence.sqlite` changed the run id, dates and section counts that `compare`, the gates and the handoff read
  (and could reverse a comparison) while integrity read `verified`. A sidecar beside the hashed index is now an
  `unexpected` file (mismatch); the index is read with SQLite `mode=ro&immutable=1`, which neither replays nor creates
  a sidecar and opens on read-only media; read-only validation copies the hashed file alone. `excluded[].reason`
  `sqlite_sidecar` is no longer written. A bundle no hash manifest covers is read as before.
- **Fixed: the emergency-access list was an unrecorded rule input.** Listing the excluded staff group in a later run
  made the MFA findings `resolved`. `rule_parameters.break_glass_accounts` records the list, and a vanished finding of
  a Conditional Access rule (`ca.*`) is `not_reassessed` (`rule_parameters_changed:break_glass_accounts`, or `..._unrecorded:...`)
  unless both runs used the same list.
- **Fixed: an offline replay claimed "Read-only: True (observed in the transport audit log)".** A replay has no tenant
  traffic. Handoff, pack and `api-calls` say `replayed from <file>, no tenant contact`, the basis is `offline_replay`
  (`api-inventory.json` `safety.observation_basis`, `observed_ledger.basis`), and `run-manifest.json` records
  `replay_source` (file name and SHA-256). Older replay bundles read the same way from `mode: offline`.
- **Fixed: a current-contract bundle stripped of `bundle-hashes.json` was "from before the manifest existed" to the
  handoff.** It is `invalid` (`manifest_missing`), the handoff is `unusable` and `customer-pack` refuses it; only a
  bundle finalized under an older contract is `absent`. The gates keep the code `bundle_integrity_absent`.
- **Fixed: an expired waiver left a `closed` or `resolved` finding closed.** `accepted_risk` on the same waiver failed
  the gate; `closed` passed silently. An expired waiver now reopens every accepted or closed status in `gate` and
  `gate-drift` (`expired_waiver_status_count`; `reason` `stale_accepted_risk` or `expired_waiver`), reported once.
- **Added: `--expect-manifest-sha256` on `gate`, `gate-drift` and `compare`.** The absent-manifest block rests on the
  contract version in the bundle, which can be rewritten with the manifest; the SHA-256 of `bundle-hashes.json`
  received separately cannot. A run with another digest, or none, is blocked first (`expected_manifest_sha256_mismatch`;
  `compare` reads `run_unverified:...` and resolves nothing). `gate-drift` and `compare` take `<run-dir>=<digest>` per
  run. See the output contract, "Expected manifest digest". The MCP compare tool does not take it yet.
- **Fixed: a pack carried the operator's absolute path in `source-artifacts/run-manifest.json`.** The copy has `run_dir`
  set to the run folder name, paths below the run run-relative and other absolute paths reduced to
  `<local-path>/<name>`. Its pack-manifest row has `transformed: "pack_relative_paths"` and `source_sha256` (the digest
  the run's `bundle-hashes.json` lists); `verify-pack` accepts it on that basis, and only `checksums.sha256` binds the copy.
- **Fixed: reports written into a run after it was finalized were unhashed and raised no limitation.** The explorer
  page, `rendered-report.*` and `reports/handoff.md` are readable by an assessor. They stay out of
  `bundle-hashes.json` (adding them would change the digest after it was handed over); the handoff lists them as the
  limitation `unhashed_outputs` and never copies them into a pack.
- **Fixed: handoff, report and pack presented the declared call rows as "Observed calls" and an unqualified
  "Read-only: True".** They render the transport ledger ("Observed calls (transport ledger)"), label the declared
  figure "Declared calls", print the observation basis next to Read-only and No content reads, and never claim
  "stayed read-only" without an observed ledger. Handoff counts gain `declared_calls`, `observed_graph_requests`,
  `observed_commands` and `observed_outside_declared`. Drive readonly is classified `content_capable`.
- **Fixed: packs, rendered reports, the explorer and `--output` payloads took the caller's umask.** They are `0600` in
  `0700` directories through one private writer, including `reports/explorer.html` inside the bundle.
- **Fixed: the legacy cut-off followed `CONTRACT_VERSION`.** It is now the fixed version `2026-10-22`, so a later
  contract bump never labels an edited citation "not a sign of editing".
- **Fixed: fan-out totals and OneDrive sites came from the 20-row inline sample.** Gap rows state the real total, the
  OneDrive finding counts every site read, and the `app_consent` fan-out row carries `rows_collected`.
- **Changed: transport hygiene.** `GraphClient` no longer lets the HTTP library follow redirects: it follows them by
  hand, keeps the bearer token only for a hop on Graph, fetches a Microsoft download host over HTTPS without the
  token, refuses anything else, and logs each hop as host and path only. Command-output samples are redacted before
  they are cut, and JSON-keyed secrets (`"client_secret": "..."`) are redacted. Inbox-rule keyword lists and Gmail
  filter `query`, `negatedQuery` and `subject` are kept as counts and lengths. The guided Exchange module install no
  longer marks PSGallery as trusted.

### Third CE+ product review, coverage lens (2026-10-23)

Contract notes. Additive to `2026-10-22`, which is unreleased, so the contract version is unchanged:
`coverage_gaps[].section_gaps` and `surface_coverage[].section_gap_collectors` in `run-manifest.json` and
`summary.json`, section-scoped records (`section_scoped`, `status`, `error_classes`) in
`normalized/collection_gaps.json`, the validation warnings `section_gap_not_recorded` and
`observed_call_outside_declared`, `observed_ledger.log.empty`, the replay row error class `section_absent`, the
per-collector `since` and `until` of a checkpoint, `normalized/bounded_samples.json` on Google Workspace, the
`casMailboxSmtpAuth` section of `exchange_policy_objects` (a new read-only command, `Get-CASMailbox`, an aggregate
count), and the rule input reasons `registration_report_incomplete:<n>`, `tenant_domains_unknown` and
`risk_detail_hidden`. Changed behaviour a pipeline may notice: an empty or partial MFA registration report, a
SharePoint external-principal check with no domain list and a sign-in sample that hides every risk level now read
`not_assessed` where they read `pass`; a run with section-scoped gaps stays `ok` (exit 0) but its handoff reads
`ready_with_limitations` and the gate warns; a resume now reports on every finished collector of the run folder.

- **Fixed: the MFA registration rules passed on an empty report (high).** `identity.user_mfa_not_registered`,
  `identity.privileged_mfa_not_registered`, `identity.global_admin_mfa_not_registered` and
  `attack_path.no_mfa_to_tier0` judged only the rows the registration report returned, so an enabled user or counted
  administrator with no row was never judged: an empty report passed CIS `5.2.3.4`, the Cyber Essentials MFA rows,
  MCSB IM-6 and PA-1 and Zero Trust identities, live and in an offline replay of `auth_methods` as `{}`, `null` or `[]`.
  The rules now read `not_assessed` with `registration_report_incomplete:<n>`.
- **Fixed: section-scoped gaps were invisible to the run.** A Defender state read for 100 of 150 devices, refused
  beta update profile lists, a refused compliance assignment read, `windowsProtectionState` refused on every device
  and 111 compliance policies cut at 100 left `coverage_gaps` empty, the gate passing and the handoff clean. They are
  now section gaps in the manifest, `collection_gaps.json`, the handoff limitations and a gate warning, without making
  the collector or the run `partial`. A cut or failed beta update profile page no longer leaves a bundle that fails
  validation (`truncated_list_reported_ok`) while the run reads `ok`: `list_truncations` leaves section-scoped rows out.
  The 10-profile assignment fan-out of `intune_depth` is section-scoped, so a tenant with more than ten profiles keeps
  its update ring rules.
- **Fixed: the attack-path rules passed with their graph inputs partial.** `attack_path.app_owner_to_tier0` and
  `attack_path.privilege_escalation` now need `identity`, `app_consent`, `directory_relationships` and
  `identity_governance` (not applicable is tolerated).
- **Fixed: `sharepoint.external_principal` passed with no domain list.** It is gated on `domains_hybrid` and reads
  `tenant_domains_unknown` without a verified domain record; comparison no longer calls a finding resolved when the
  later domain read failed. The tenant name alone is no longer a domain list.
- **Fixed: the mail protection rules judged only the tenant defaults.** `exchange.malware_filter_weakened` judges every
  anti-malware policy, and `exchange.smtp_auth_enabled_tenant_wide` counts mailboxes that switch SMTP AUTH back on
  (`Get-CASMailbox`, a count and no address) and is `not_assessed` until that count was read.
- **Fixed: `security.risky_signin` passed when every sampled sign-in hid its risk.** It reads `not_assessed` with
  `risk_detail_hidden`.
- **Fixed: an offline replay treated a collector that held nothing as complete.** A collector the sample holds as
  `{}`, `null` or a list is `partial` with a failed `section_absent` row for every section of its live run; a domain
  record with a `resolver_error` is a failed `dns_resolver_error` row; a Google Workspace replay is labelled
  `complete_offline_sample`, never `complete_exact_scope`. A collector that holds any key is not second-guessed
  section by section, because minimal fixtures omit sections on purpose.
- **Fixed: a resume that narrowed the collector set reported on half a bundle.** Every finished collector of the run
  folder is carried and judged whether or not it is selected; diagnostics, blockers and findings are rewritten (and
  removed when empty), so a collector that succeeds on resume drops its old blocker; stale `normalized/` sections are
  removed; a checkpointed collector that cannot be carried keeps the run `partial`.
- **Fixed (low): resume coverage and windows.** The writer seeds coverage from `index/coverage.jsonl` as well as
  `coverage.json`, so an interrupted session keeps its rows, and a carried collector with no summary row is added.
  A checkpoint records `since` and `until`; `security` and `defender` are re-run when the resumed session's window differs.
- **Fixed (low): a preflight-blocked collector read `not_applicable`.** It is `blocked_permission` in the ledger, raises a
  blocker with the cause (a 403 is `insufficient_permissions`) and is named by the `--allow-partial` gate warning.
- **Fixed (low): DNS edge cases.** A DoH answer with no `Status` or with `TC` is unknown, not absent; a revoked DKIM key
  (empty `p=`) is an absent selector; an MTA-STS policy fetch that did not answer fails its row.
- **Fixed (low): Google Drive 500-file crawl.** `google.drive_anyone_with_link` and `google.drive_public_discoverable`
  are sample-judged rules (`bounded_sample:google_drive_posture.driveFiles`).
- **Fixed (low): paging leftovers.** `riskyUsers` and the Power Platform environment and DLP policy lists follow their
  next link; a failed page or a list past 50 pages is a marked cut.
- **Fixed (low): API ledger.** An empty audit log next to declared calls is not `read_only`; the PowerShell adapter
  logs the outcome and the command words (`command.completed` `status` and `error_class`, `command.failed` words);
  a call outside the declared set is a validation warning and a gate warning.

### Added

- Google Workspace rules `google.user_2sv_not_enforced`, `google.org_2sv_policy_not_enforced` (high when no
  policy enforces, medium when only some organisational units or groups do), `google.stale_user` (`--stale-user-days`, default 90), `google.never_logged_in_user`,
  `google.chromeos_device_past_aue` and `google.mobile_device_encryption_off`, with the diagnostics
  `google.internal_domains_unknown` and `google.evidence_unknown` (an absent field is unknown, never a pass).
  Delegated admins now get the admin rules (`is_privileged`). Mobile and ChromeOS posture fields (encryption,
  lock, patch level, auto-update expiration) are normalized.
- `auditex google run --waiver-file`, with the Microsoft 365 waiver semantics; an invalid file stops the run
  before any API call. `make contract-smoke` also runs and validates the Google offline sample.
- The SARIF and OSCAL exports are validated in the tests against the official schemas, vendored under
  `tests/schemas/` with the NIST and OASIS notices. `pip install -e '.[test]'` (which `make install` now
  runs) installs `jsonschema` for that.
- The explorer shows a banner when the bundle changed since it was finalized, when it does not validate
  now, or when the only failures are legacy citations.

### Fixed

- `build_run_evidence_index` closes its SQLite connection, so `index/evidence.sqlite` holds the whole
  index as soon as the run is finalized instead of leaving it in a `-wal` sidecar.

## [1.1.0] - 2026-10-22

Everything below is new since the `v1.0.0` tag of 2026-04-18. The package and the bundle contract
changed together, so read the compatibility note before upgrading a pipeline that reads bundles.

### Bundle compatibility

- **Contract version.** `CONTRACT_VERSION` is `2026-10-20` (previously `2026-04-21`). The contract
  changes are additive: new artifacts, new optional fields and two new validation codes
  (`truncated_list_reported_ok`, `collection_gap_not_recorded`). The required root artifact list is
  unchanged.
- **Older bundles still validate.** Bundles written under `2026-04-21` stay valid. A coverage row is
  checked for a recorded truncation reason only when it carries a `truncation_reason`, and older rows
  that flag `collection_truncated` on an `ok` row carry none.
- **Breaking for consumers of one field.** In Google Workspace bundles, `truncated_sections` in
  `normalized/snapshot.json` and in the manifest changed format and meaning. It now lists
  `<collector>.<list>` (for example `google_directory.users`) for each list that was cut, where it
  used to list the collectors whose total item count had reached `--top`. `sample_truncated` is true
  only when a list was cut. Code that matched collector names in this field must change.
- **Related collection changes.** The Google `--top` default changed from 100 to no limit, and
  `top_limit` is omitted from the manifest unless an operator set one. The coverage row
  `result_limit` now holds the effective limit (`null` without `--top`, the sample bound for a sampled
  list, otherwise the operator's limit) instead of repeating the raw `--top` value.
- **New rule ids with contract `2026-10-20`.** `ca.mfa_not_enforced`, `ca.legacy_auth_not_blocked`,
  `ca.enforcement_unverified`, `consent_policy.user_consent_unrestricted`,
  `consent_policy.user_consent_unverified` and `identity.privileged_mfa_not_registered`, plus nine
  rules for builders that previously had none: `ca.break_glass_exclusion_missing`,
  `ca.policy_report_only`, `exchange.mailbox_forwarding_configured`,
  `identity_governance.standing_privilege_only`, `intune_depth.policies_without_assignments`,
  `onedrive.external_sharing_enabled`, `sharepoint.site_orphaned`,
  `sharepoint.site_weak_ownership` and `teams.external_federation_open`. Earlier rule ids arrived with
  the work under "Also since v1.0.0". No finding template (rule id) was removed or renamed since
  `v1.0.0`; the shipped templates grew from 5 to 82.
- **Registration rules reworded, not renamed.** `identity.global_admin_mfa_not_registered` and
  `identity.user_mfa_not_registered` keep their ids. Their text now says they report MFA
  registration only, not whether MFA is required at sign-in; that is what `ca.mfa_not_enforced`
  assesses. `identity.privileged_mfa_not_registered` covers other accounts that hold an
  administrator role, including PIM-eligible assignments; Global Administrators stay on their own
  critical rule.
- **Findings without a `rule_id`.** Every finding this version emits carries a `rule_id`, and the
  finalizer refuses one without. A bundle from an earlier version, or findings imported from
  elsewhere, may still have findings with none; baselines count them under
  `baseline_alignment.unmapped_findings`.
- **Gates and waivers.** `auditex gate` and `auditex gate-drift` now exit non-zero for runs they
  used to read as clean (see Changed). Waiver files that relied on matching a single field are
  refused or narrowed.

### Added

- **Complete evidence normalisation.** Collected evidence is normalised in full through a streaming
  chunk reader, with `normalization_complete`, `normalization_issue_count`,
  `normalization_incomplete_sections` and `collection_limited_sections` in the bundle. The opt-in
  `directory_relationships` collector records group members and owners and application owners as
  bounded relationship inventories.
- **Tenant identity guards.** The operator's input is kept as `tenant_id_requested`, the canonical
  observed UUID is `tenant_id`, and `tenant_identity` records status, source pointers and
  conflicts across the manifest, summary, report pack, AI context and SQLite `run_meta`.
  Conflicting evidence invalidates a bundle; comparisons, explorers and drift gates reject
  different established tenants. `verified` does not authenticate a saved bundle.
- **Collection gaps instead of silent truncation.** Without `--top`, every list is paged to its last
  row. An operator limit, a failed later page, a refused next link or a bounded fan-out is recorded
  per list as a coverage gap in `normalized/collection_gaps.json`, the manifest and validation, and
  marks the collector partial so baselines stop reporting a pass. Google Workspace has the same
  treatment.
- **Effective-MFA verdicts.** `normalized/identity_control_verdicts.json` carries tenant-level
  verdicts for effective MFA, legacy authentication block and user consent, derived from security
  defaults, Conditional Access targeting and the authorization policy. A verdict is `unknown`
  whenever the policy read was blocked, truncated or absent, and registration alone never means
  enforced. The `conditional_access` collector now reads
  `identitySecurityDefaultsEnforcementPolicy` (read-only, within `Policy.Read.All`).
- **Per-rule baseline status.** `baseline_alignment` lists `rule_statuses` (`rule_id`, `status`,
  `evaluated`, and a `reason` when not evaluated) for each control. A rule passes only when it was
  evaluated, and a control passes only when every mapped rule passed.
- **Cyber Essentials v3.3 framework key.** `cyber_essentials` maps the 30 requirements of
  Cyber Essentials Requirements for IT Infrastructure v3.3 (April 2026) with honest statuses
  (`partial`, `manual`, `ce_plus_assessor_test`, `provider_responsibility`) to the identity, access
  and consent rules that evidence them. A partial requirement never reads as a pass, and manual and
  assessor requirements carry no verdict. Reports and the explorer show the section with its
  reasons.
- **External assessment imports.** `auditex assessment sources|import|compare` normalises Maester,
  CISA ScubaGear and Monkey365 JSON reports offline and compares them by explicit control id. It
  runs no external tool and calls no tenant. Each report records whether its tenant identity came
  from the source or the operator, and an unbound report cannot be compared.
- **Model-development tooling.** `auditex model sources|stage|evaluate|combine|prepare` stages
  reference data, checks recorded answers against reviewed cases and writes guarded LoRA recipes and
  reviewed data exports, all offline. Scripts: `scripts/build-lab-model-cases.py`,
  `scripts/build-model-examples.py` and `scripts/run-model-benchmark.py` (local GGUF benchmark). A
  `model_train` extra pins a candidate training environment.
- **Oracle tooling.** `scripts/build-oracle-cases.py` mines labelled cases from CISA ScubaGear's Rego
  policies under OPA, deriving each case's evidence view from the policy's own input dependencies.
  `scripts/split-oracle-cases.py` keeps whole policy groups and reasoning templates in one split,
  deduplicates by masked prompt hash and writes a frozen holdout hash. Cases accept
  `provenance.evidence_view` and `provenance.oracle_outcome`.
- **Prowler consensus.** `scripts/build-prowler-cases.py` and `configs/oracle-policy-map.json` run
  mapped Prowler Microsoft 365 checks offline over the same tenant variants and write per-policy
  verdicts with agree, disagree and unmapped outcomes. Prowler is imported at run time and nothing
  is vendored.
- **Thinking-on benchmark arm.** `scripts/run-model-benchmark.py --enable-thinking` (mutually
  exclusive with `--disable-thinking`) records reasoning presence, length and a best-effort token
  count per case; the thinking-off protocol is unchanged.
- **Checkpoint scoring.** `scripts/score-adapter-checkpoints.py` selects a LoRA checkpoint by greedy
  generated answers on held-out cases, by strict pass rate and then lowest overconfidence and
  over-abstention, never by eval loss.
- **Free-directory lab scenarios.** `tenant-bootstrap/scripts/seed-free-directory.py` and
  `exercise-free-directory.py` seed and exercise isolated Entra Free directory fixtures. These are
  lab tools with write operations, outside the audit-only scope.
- `scripts/generate-rule-packs.py --check` and `make release-check` (lint, tests, contract smoke,
  rule-pack drift, taint scan and a gitleaks scan of the tree).

### Changed

- `auditex gate` and `auditex gate-drift` fail closed. A missing, empty or invalid run, a contract
  that does not validate when recomputed, a findings list that disagrees with the report pack, or
  partial coverage (unless `--allow-partial`) is a blocked result with a `code` and exit `2`.
  Accepted risk is reported, not dropped, and `gate-drift` marks a vanished finding resolved only
  when every collector its rule reads completed.
- Waivers match by AND over every populated field of `finding_id`, `rule_id`, `collector` and
  `category`, and need a `finding_id` or a `rule_id`. Expired waivers do not match. A waiver file
  that is missing, unreadable, malformed or contains an invalid row or date stops the run before
  any tenant call.
- Baselines report a rule as `pass` only when it was evaluated, and read the verdict records.
- The `mcp` extra is capped at `>=1.30.0,<2`. A Dependabot update had widened it to `<3`, but the
  MCP server is only tested against a stand-in for `FastMCP`, so an untested 2.x could silently
  drop the read-only tool annotations. Dependabot is told to skip major `mcp` updates.
- The README, demo and handoff guide call the customer pack checksum-verified; the earlier wording
  overstated the guarantee. `checksums.sha256` is stored inside the pack and is not signed, so
  `verify-pack` detects corruption and edits that were not also re-hashed; it does not authenticate
  who produced the pack.
- Product-site links and the support address use the Magrathean forms:
  `https://magrathean.uk/solutions/auditex/` and `contact+auditex@magrathean.uk`.
  `.github/SECURITY.md` gains a supported-versions table and handling targets, and
  `.github/SUPPORT.md` gains the support address.
- Pre-commit runs Ruff and the trailing-whitespace and final-newline checks on every commit (they
  were manual-only). The tree was cleaned so those hooks pass.

### Also since v1.0.0

Earlier work in the same cycle, listed by headline only; the git history has the detail.

- New collectors (`dns_posture`, `app_credentials`, `mailbox_forwarding`, `cross_tenant_access`,
  `power_platform` and capability-gated stubs), SARIF 2.1.0 and OSCAL exporters, `auditex gate` and
  `auditex gate-drift`, and Jira and GitHub Issues notification sinks.
- Attack paths (conditional hypotheses with ATT&CK techniques and break points), detection
  coverage and public-footprint signals, and current baselines (CIS Microsoft 365 v7, CISA SCuBA,
  Microsoft Secure Score, Zero Trust and MCSB).
- `auditex demo` (a synthetic tenant, offline) and `auditex report explorer` (one self-contained
  HTML page).
- Apache-2.0 licence, and removal of Sentry telemetry.

## [1.0.0] - 2026-04-18

Tagged as `v1.0.0`. The tag predates the work listed under 1.1.0, which is not itemised here.

[2026.12.0]: https://github.com/magrathean-uk/auditex/compare/v2.7.1...2026.12.0
[2.7.1]: https://github.com/magrathean-uk/auditex/compare/v2.7.0...v2.7.1
[2.7.0]: https://github.com/magrathean-uk/auditex/compare/v2.6.0...v2.7.0
[2.6.0]: https://github.com/magrathean-uk/auditex/compare/v2.5.0...v2.6.0
[2.5.0]: https://github.com/magrathean-uk/auditex/compare/v2.4.0...v2.5.0
[2.4.0]: https://github.com/magrathean-uk/auditex/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/magrathean-uk/auditex/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/magrathean-uk/auditex/compare/v2.1.3...v2.2.0
[2.1.3]: https://github.com/magrathean-uk/auditex/compare/v2.1.2...v2.1.3
[2.1.2]: https://github.com/magrathean-uk/auditex/compare/v2.1.1...v2.1.2
[2.1.1]: https://github.com/magrathean-uk/auditex/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/magrathean-uk/auditex/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/magrathean-uk/auditex/compare/v1.8.0...v2.0.0
[1.8.0]: https://github.com/magrathean-uk/auditex/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/magrathean-uk/auditex/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/magrathean-uk/auditex/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/magrathean-uk/auditex/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/magrathean-uk/auditex/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/magrathean-uk/auditex/compare/v1.2.4...v1.3.0
[1.2.4]: https://github.com/magrathean-uk/auditex/compare/v1.2.3...v1.2.4
[1.2.3]: https://github.com/magrathean-uk/auditex/compare/v1.2.2...v1.2.3
[1.2.2]: https://github.com/magrathean-uk/auditex/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/magrathean-uk/auditex/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/magrathean-uk/auditex/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/magrathean-uk/auditex/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/magrathean-uk/auditex/tree/v1.0.0
