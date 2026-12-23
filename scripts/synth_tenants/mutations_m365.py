"""Microsoft 365 fixture operators and raw-evidence predicates for the planted signals."""
from __future__ import annotations

import json
import re
import unicodedata
from collections import defaultdict
from collections.abc import Iterator
from copy import deepcopy
from datetime import datetime, timedelta
from functools import cache
from pathlib import Path
from urllib.parse import urlsplit

from azure_tenant_audit.collectors.mailbox_forwarding import _classify_message_rule
from azure_tenant_audit.data_minimisation import (
    SECURITY_SENDER_SUPPRESSED,
    graph_rule_domains,
)

from . import m365
from .mutate import (
    WINDOW,
    Hit,
    Mutation,
    Row,
    address_key,
    apply_data,
    at,
    data_mutation,
    domain_key,
    fixture_now,
    instant,
    paired,
    recent,
    records,
    rows,
)

GRAPH = "https://learn.microsoft.com/en-us/graph/api/resources/"
AUDIT = GRAPH + "directoryaudit?view=graph-rest-1.0"
RULE = GRAPH + "messagerule?view=graph-rest-1.0"
ACTIONS = GRAPH + "messageruleactions?view=graph-rest-1.0"
PREDICATES = GRAPH + "messagerulepredicates?view=graph-rest-1.0"
FEDERATION = GRAPH + "internaldomainfederation?view=graph-rest-1.0"
PAGING = "https://learn.microsoft.com/en-us/graph/paging"
KEY = GRAPH + "keycredential?view=graph-rest-1.0"
APP_CERTIFICATE = "https://learn.microsoft.com/en-us/graph/applications-how-to-add-certificate"
GRANT = GRAPH + "oauth2permissiongrant?view=graph-rest-1.0"
CA = GRAPH + "conditionalaccesspolicy?view=graph-rest-1.0"
SYNC = GRAPH + "crosstenantidentitysyncpolicypartner?view=graph-rest-1.0"
CREDENTIAL = "m365.app_credential"
CONSENT = "m365.consent_grant"
MAIL = "m365.mail_forwarding_rule"
DOMAIN = "m365.domain_federation"
EXCLUSION = "m365.ca_exclusion"
PARTNER = "m365.partner_relationship"
CROSS_SYNC = "m365.cross_tenant_sync"
SAML = "m365.federation_configuration"
SECURITY_MAIL = "m365.inbox_rule_deletes_security_sender"
VENDOR = "account-security-noreply@accountprotection.microsoft.com"
FORWARD = ("forwardTo", "redirectTo", "forwardAsAttachmentTo")
DELETE_FOLDERS = {"deleteditems", "deleted items"}
HIDE_FOLDERS = DELETE_FOLDERS | {
    "archive", "conversation history", "junkemail", "junk email", "junk e-mail", "rss feeds", "rss subscriptions",
}
BLANK_NAMES = {
    "hangul-filler": "\u3164",
    "halfwidth-hangul-filler": "\uffa0",
    "choseong-filler": "\u115f",
    "braille-blank": "\u2800",
    "zero-width-space": "\u200b",
    "zero-width-no-break-space": "\ufeff",
}
BLANK_NAME_CHARACTERS = frozenset((*BLANK_NAMES.values(), "\u1160"))
MAIL_DERIVED_FIELDS = (
    "forwards_to", "forwards_externally", "forwards_internally", "forwards_externally_state", "external_recipients",
    "internal_recipients", "move_to_folder", "delete_action", "hide_from_user", "hide_from_user_state",
    SECURITY_SENDER_SUPPRESSED,
)
FEDERATION_CHANGES = {"Set domain authentication", "Set federation settings on domain"}
DOMAIN_ADDITIONS = {"Add unverified domain", "Add verified domain", "Verify domain"}
APP_UPDATES = {"Update application", "Update service principal"}
KEY_UPDATES = APP_UPDATES | {
    m365.ACTIVITY_APP_SECRETS, m365.ACTIVITY_APP_SECRETS_LOGGED, m365.ACTIVITY_ADD_SP_CREDENTIAL,
}
KEY_ID = re.compile(r"\[KeyIdentifier=([^,\]]+),")
MAIL_AND_FILE_ROLES = {
    m365.TIER0_ROLES["Mail.ReadWrite"], "b633e1c5-b582-4048-a93e-9f11b44c7e96", "810c84a8-4a9e-49e6-bf7d-12d183f40d01",
    "01d4889c-1287-42c6-ac1f-5d1e02578ef6", "75359482-378d-4052-8f01-80520e7db3cd",
}
DIRECTORY_TIER0 = {m365.GLOBAL_ADMIN, "e8611ab8-c189-46e8-94e1-60213ab1f814"}
CONSENT_SCOPE = re.compile(r"(?:^|,\s*)Scope:\s*(.*?)(?:,|\])")


def _json(value):
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except ValueError:
        return None


@cache
def _risky_scopes() -> set[str]:
    source = Path(__file__).resolve().parents[2] / "configs" / "risky-delegated-permissions.json"
    permissions = json.loads(source.read_text(encoding="utf-8"))["permissions"]
    return {"mail.send", "full_access_as_user", "ews.accessasuser.all"} | {
        entry["Name"].casefold()
        for service in permissions.values()
        for entry in service.get("Delegated", {}).values()
        if entry.get("RiskLevel") in {"High", "Critical"}
    }


def _targets(sample: Row, names: set[str] | None = None) -> Iterator[tuple[Row, Row]]:
    for event in rows(sample, "security", "breachAudits"):
        if names is None or event.get("activityDisplayName") in names:
            yield from ((event, target) for target in records(event.get("targetResources")))


def _properties(target: Row, name: str) -> Iterator[Row]:
    return (prop for prop in records(target.get("modifiedProperties")) if prop.get("displayName") == name)


def _credential_owners(sample: Row) -> Iterator[tuple[str, Row]]:
    for section in ("applicationCredentials", "servicePrincipalCredentials"):
        yield from ((section, row) for row in rows(sample, "app_credentials", section))


def _privileged(sample: Row) -> tuple[set[str], set[str]]:
    sps = {
        assignment["principalId"]
        for group in rows(sample, "app_consent", "servicePrincipalAppRoleAssignments")
        for assignment in records(group.get("assignments"))
        if assignment.get("appRoleId") in m365.TIER0_ROLES.values() and isinstance(assignment.get("principalId"), str)
    }
    sps.update(
        row["principalId"] for row in rows(sample, "identity", "roleAssignments")
        if row.get("roleDefinitionId") in DIRECTORY_TIER0 and isinstance(row.get("principalId"), str)
    )
    app_ids = {
        row["appId"] for row in rows(sample, "identity", "servicePrincipals")
        if row.get("id") in sps and isinstance(row.get("appId"), str)
    }
    return sps, app_ids


def _credentials(sample: Row, now: datetime) -> Iterator[Hit]:
    """An app or SP retains the added credential, or the audit shows a new federated trust."""
    privileged_sps, privileged_app_ids = _privileged(sample)
    app_objects = {row.get("id") for row in rows(sample, "identity", "applications") if row.get("appId") in privileged_app_ids}
    dated = set()
    for section, owner in _credential_owners(sample):
        ident = owner.get("id")
        ends = [instant(cred.get("end_date_time")) for key in ("password_credentials", "key_credentials")
                for cred in records(owner.get(key))]
        if not isinstance(ident, str) or not ident:
            continue
        sp = section == "servicePrincipalCredentials"
        microsoft = owner.get("app_owner_organization_id") in m365.MICROSOFT_TENANT_IDS
        for key in ("password_credentials", "key_credentials"):
            for credential in records(owner.get(key)):
                cred_id = credential.get("key_id")
                if not isinstance(cred_id, str) or not cred_id:
                    continue
                start, end = instant(credential.get("start_date_time")), instant(credential.get("end_date_time"))
                if start is None or end is None or not start <= now < end:
                    continue
                inside = recent(credential.get("start_date_time"), now)
                if inside:
                    dated.add((ident, cred_id))
                if sp and microsoft and (key == "password_credentials" or inside):
                    yield Hit(CREDENTIAL, "first_party", (ident, cred_id))
                elif sp and inside:
                    yield Hit(CREDENTIAL, "sp_credential", (ident, cred_id))
                elif not sp and owner.get("app_id") in privileged_app_ids and inside:
                    yield Hit(CREDENTIAL, "privileged_app", (ident, cred_id))
                elif not sp and inside:
                    rotation = any(other and other != end and abs(other - start) <= WINDOW for other in ends)
                    yield Hit(CREDENTIAL, "ordinary_app", (ident, cred_id), "low" if rotation else "medium")
    for event, target in _targets(sample, KEY_UPDATES):
        if event.get("result") != "success" or not recent(event.get("activityDateTime"), now):
            continue
        for prop in _properties(target, "KeyDescription"):
            old, new = (set(KEY_ID.findall(str(prop.get(key)))) for key in ("oldValue", "newValue"))
            for ident in new - old:
                if (target.get("id"), ident) not in dated:
                    high = target.get("id") in privileged_sps | app_objects
                    yield Hit(CREDENTIAL, "older_certificate", (target["id"], ident), "high" if high else "medium")
    for event, target in _targets(sample, APP_UPDATES):
        if event.get("result") != "success" or not recent(event.get("activityDateTime"), now):
            continue
        for prop in _properties(target, "FederatedIdentityCredentials"):
            old, new = _json(prop.get("oldValue")), _json(prop.get("newValue"))
            if not isinstance(old, list) or not isinstance(new, list):
                continue
            old_ids = {row.get("Id") for row in records(old)}
            for row in records(new):
                ident = row.get("Id")
                if (isinstance(ident, str) and ident and ident not in old_ids
                        and row.get("Issuer") and row.get("Subject") and row.get("Audiences")):
                    high = target.get("id") in privileged_sps | app_objects
                    severity = "high" if high else "medium"
                    yield Hit(CREDENTIAL, f"federated_credential_{severity}", (ident,), severity)


def _consents(sample: Row, now: datetime) -> Iterator[Hit]:
    """A high-impact delegated grant or application permission of an unverified third party, or a successful recent consent."""
    owners = {row.get("id"): row for row in rows(sample, "app_consent", "servicePrincipals")}
    own_tenants = {row.get("id") for row in rows(sample, "identity", "organization")}
    for grant in rows(sample, "app_consent", "oauth2PermissionGrants"):
        client, ident, scopes = grant.get("clientId"), grant.get("id"), grant.get("scope")
        principal = owners.get(client, {})
        owner = principal.get("appOwnerOrganizationId")
        publisher = principal.get("verifiedPublisher")
        if (isinstance(ident, str) and client and isinstance(scopes, str) and owner
                and owner not in own_tenants and owner not in m365.MICROSOFT_TENANT_IDS
                and isinstance(publisher, dict) and not publisher.get("verifiedPublisherId")
                and _risky_scopes().intersection(scopes.casefold().split())):
            yield Hit(CONSENT, "unverified_high_scope", (client, ident))
    for group in rows(sample, "app_consent", "servicePrincipalAppRoleAssignments"):
        for assignment in records(group.get("assignments")):
            client = assignment.get("principalId")
            principal = owners.get(client, {})
            owner, publisher = principal.get("appOwnerOrganizationId"), principal.get("verifiedPublisher")
            if (assignment.get("id") and assignment.get("appRoleId") in MAIL_AND_FILE_ROLES and owner
                    and owner not in own_tenants and owner not in m365.MICROSOFT_TENANT_IDS
                    and isinstance(publisher, dict) and not publisher.get("verifiedPublisherId")):
                yield Hit(CONSENT, "application_permission", (client, assignment["id"]))
    for event, target in _targets(sample, {"Consent to application"}):
        if event.get("result") != "success" or not target.get("id") or not recent(event.get("activityDateTime"), now):
            continue
        for prop in _properties(target, "ConsentAction.Permissions"):
            value = _json(prop.get("newValue"))
            match = CONSENT_SCOPE.search(value) if isinstance(value, str) else None
            if match and match[1].split():
                high = bool(_risky_scopes().intersection(match[1].casefold().split()))
                severity = "high" if high else "medium"
                yield Hit(CONSENT, f"recent_consent_{severity}", (target["id"],), severity)


def _policy_exclusions(user_condition: Row) -> set[str]:
    return {item.lower() for name in ("excludeUsers", "excludeGroups", "excludeRoles")
            if isinstance(items := user_condition.get(name), list)
            for item in items if isinstance(item, str) and item}


def _exclusions(sample: Row, now: datetime) -> Iterator[Hit]:
    """The enabled policy excludes an ordinary principal, with an audit addition for the high label."""
    emergency = {
        row["id"].lower() for row in rows(sample, "identity", "users")
        if re.fullmatch(r"breakglass[0-9]+", str(row.get("userPrincipalName", "")).partition("@")[0], re.I)
        and isinstance(row.get("id"), str)
    }
    added = defaultdict(set)
    for event, target in _targets(sample, {"Update conditional access policy"}):
        if event.get("result") != "success" or not recent(event.get("activityDateTime"), now):
            continue
        for prop in _properties(target, "ConditionalAccessPolicy"):
            old, new = (_json(prop.get(key)) for key in ("oldValue", "newValue"))
            before, after = at(old, "conditions", "users"), at(new, "conditions", "users")
            if isinstance(before, dict) and isinstance(after, dict):
                added[target.get("id")].update(_policy_exclusions(after) - _policy_exclusions(before))
    for policy in rows(sample, "conditional_access", "conditionalAccessPolicies"):
        users = at(policy, "conditions", "users")
        if (policy.get("state") != "enabled" or not isinstance(users, dict)
                or not policy.get("id") or not recent(policy.get("modifiedDateTime"), now)):
            continue
        excluded = _policy_exclusions(users) - emergency
        if excluded:
            severity = "high" if excluded & added[policy["id"]] else "medium"
            yield Hit(EXCLUSION, "user_excluded", (policy["id"],), severity)
        elif users.get("excludeGuestsOrExternalUsers"):
            yield Hit(EXCLUSION, "guests_excluded", (policy["id"],), "medium")


def _domains(sample: Row) -> set[str]:
    return {domain_key(row.get("id")) for row in rows(sample, "domains_hybrid", "domains") if row.get("isVerified") is True}


def _recipients(value) -> Iterator[str]:
    for item in records(value):
        if address := (address_key(at(item, "emailAddress", "address")) or address_key(at(item, "emailAddress", "name"))):
            yield address


def _sender_matches(conditions: Row, candidates: set[str]) -> set[str]:
    exact = set(_recipients(conditions.get("fromAddresses")))
    raw = conditions.get("senderContains")
    words = [word.strip().lower() for word in raw if isinstance(word, str) and word.strip()] if isinstance(raw, list) else []
    if not exact and not words:
        return set()
    return {address for address in candidates if (not exact or address in exact)
            and (not words or any(word in address for word in words))}


def _blank_name(name: str) -> bool:
    return all(char in BLANK_NAME_CHARACTERS or not char.isalnum() for char in name)


def _mail(sample: Row) -> Iterator[Hit]:
    """Read actions and conditions, independently of the collector's derived forwarding and hide flags."""
    domains = _domains(sample)
    candidates = {VENDOR} | {f"{local}@{domain}" for local in ("security", "it", "helpdesk") for domain in domains if domain}
    for rule in rows(sample, "mailbox_forwarding", "messageRules"):
        ident, actions = rule.get("rule_id"), rule.get("actions")
        if rule.get("is_enabled") is not True or not ident or not rule.get("user_id") or not isinstance(actions, dict):
            continue
        move = str(actions.get("moveToFolder") or "").casefold()
        deletes = actions.get("delete") is True or actions.get("permanentDelete") is True or move in DELETE_FOLDERS
        hides = deletes or move in HIDE_FOLDERS or move.endswith(":\\rss feeds")
        if not hides:
            continue
        if any(addr.rpartition("@")[2] not in domains for key in FORWARD for addr in _recipients(actions.get(key))):
            yield Hit(MAIL, "forward_and_hide", (ident,))
        name = rule.get("display_name")
        if isinstance(name, str) and _blank_name(name):
            yield Hit(MAIL, "obscure_name", (ident,))
        conditions, exceptions = rule.get("conditions"), rule.get("exceptions") or {}
        if (deletes and isinstance(conditions, dict) and isinstance(exceptions, dict)
                and not any(value for key, value in conditions.items() if key not in ("senderContains", "fromAddresses"))
                and _sender_matches(conditions, candidates) - _sender_matches(exceptions, candidates)):
            yield Hit(SECURITY_MAIL, "deletes_security_mail", (ident,))


def _domain_and_partner(sample: Row, now: datetime) -> Iterator[Hit]:
    """Successful recent adds/changes, and partner policies currently allowing inbound sync."""
    recent_sync = set()
    for event, target in _targets(sample):
        ident, event_id = target.get("id"), event.get("id")
        if not ident or not event_id or event.get("result") != "success" or not recent(event.get("activityDateTime"), now):
            continue
        name = event.get("activityDisplayName")
        if name in DOMAIN_ADDITIONS:
            yield Hit(DOMAIN, "domain_added", (ident, event_id))
        elif name in FEDERATION_CHANGES:
            yield Hit(DOMAIN, "federation_change", (ident, event_id))
        elif name == "Add partner to company":
            yield Hit(PARTNER, "partner_added", (ident, event_id))
        elif name == m365.ACTIVITY_ADD_SYNC_PARTNER:
            for prop in _properties(target, "tenantId"):
                if isinstance(key := prop.get("newValue"), str):
                    recent_sync.add(key.strip('"'))
    for row in rows(sample, "cross_tenant_access", "partnerIdentitySynchronization"):
        ident = row.get("tenant_id")
        if ident and row.get("read_status") == "read" and row.get("is_sync_allowed") is True:
            kind = "recent_partner_sync_allowed" if ident in recent_sync else "existing_partner_sync_allowed"
            yield Hit(CROSS_SYNC, kind, (ident,))


def _uri_host(value) -> str:
    try:
        uri = urlsplit(value if isinstance(value, str) else "")
        return domain_key(uri.hostname) if uri.scheme in ("http", "https") else ""
    except ValueError:
        return ""


def _federation(sample: Row, now: datetime) -> Iterator[Hit]:
    """A federated domain trusts an unrelated issuer host or an independent second signer."""
    for row in rows(sample, "domains_hybrid", "federationConfigurations"):
        domain, config = row.get("domain"), row.get("configuration")
        if not domain or row.get("status") != "ok" or not isinstance(config, dict):
            continue
        first, second = config.get("signingCertificate"), config.get("nextSigningCertificate")
        if not isinstance(first, dict) or not first.get("thumbprint") or not first.get("subject_hash"):
            continue
        start, end = instant(first.get("not_before")), instant(first.get("not_after"))
        if not start or not end or not start <= now < end:
            continue
        issuer, passive = (_uri_host(config.get(key)) for key in ("issuerUri", "passiveSignInUri"))
        # The synthetic configurations use either first-party AD FS or Okta's shared issuer.
        tenant_suffix = "." + domain_key(domain)
        okta = issuer == "www.okta.com" and passive.endswith(".okta.com")
        if issuer and passive and issuer != passive and not okta and not (
            issuer.endswith(tenant_suffix) and passive.endswith(tenant_suffix)
        ):
            yield Hit(SAML, "issuer_mismatch", (domain,))
        if not isinstance(second, dict) or not second.get("subject_hash"):
            continue
        a, b = first.get("thumbprint"), second.get("thumbprint")
        if not a or not b or a.lower() == b.lower():
            continue
        second_start, second_end = instant(second.get("not_before")), instant(second.get("not_after"))
        if second_start and second_end and second_start <= now < second_end:
            rollover = (first.get("subject_hash") == second.get("subject_hash")
                        and start <= second_start <= end < second_end
                        and end <= now + timedelta(days=45))
            if not rollover:
                yield Hit(SAML, "rogue_second_certificate", (domain,))


def indicators(sample: Row, now: datetime) -> Iterator[Hit]:
    yield from _credentials(sample, now)
    yield from _consents(sample, now)
    yield from _exclusions(sample, now)
    yield from _mail(sample)
    yield from _domain_and_partner(sample, now)
    yield from _federation(sample, now)


def _selected(targets: tuple[Row, ...]) -> set[str]:
    return {ident for label in targets for ident in label["object_ids"]}


def _audit_times(names: set[str], form: str):
    def edit(sample, targets, rng):
        clock = fixture_now(sample)
        ids = _selected(targets)
        selected = {
            event["id"]: event for event, target in _targets(sample, names)
            if event["id"] in ids or target["id"] in ids
            or any(any(ident in str(prop.get("newValue", "")) for ident in ids)
                   for prop in records(target.get("modifiedProperties")))
        }
        if form in {"boundary", "inside"}:
            selected = {key: event for key, event in selected.items() if recent(event.get("activityDateTime"), clock)}
            if selected:
                oldest = min(instant(event["activityDateTime"]) for event in selected.values())
                shift = clock - WINDOW + timedelta(seconds=form == "inside") - oldest
                for event in selected.values():
                    when = instant(event["activityDateTime"]) + shift
                    event["activityDateTime"] = when.isoformat().replace("+00:00", "Z")
        else:
            for event in selected.values():
                apply_data(event, {"op": "time", "path": "/activityDateTime", "value": form}, rng)

    return edit


def _credential_variant(sample, targets, rng):
    ids = _selected(targets)
    for _, owner in _credential_owners(sample):
        for key in ("password_credentials", "key_credentials"):
            for cred in records(owner.get(key)):
                if cred.get("key_id") in ids:
                    apply_data(cred, {"op": "time", "path": "/start_date_time", "value": "fractional"}, rng)
                    cred["display_name"] = unicodedata.normalize(rng.choice(("NFC", "NFD")), " Clé principale ")
    for _, target in _targets(sample, APP_UPDATES):
        for prop in _properties(target, "FederatedIdentityCredentials"):
            for key in ("oldValue", "newValue"):
                value = _json(prop.get(key))
                if isinstance(value, list) and any(row.get("Id") in ids for row in records(value)):
                    prop[key] = json.dumps(value, indent=1, sort_keys=True)


def _certificate(sample, targets, rng):
    ids = _selected(targets)
    for _, owner in _credential_owners(sample):
        passwords = owner.get("password_credentials", [])
        for cred in list(records(passwords)):
            if cred.get("key_id") in ids and recent(cred.get("start_date_time"), fixture_now(sample)):
                start, original_end = instant(cred["start_date_time"]), instant(cred["end_date_time"])
                end = min(original_end, start + timedelta(days=360))
                passwords.remove(cred)
                # Replay carries the collector's credential metadata, which omits key material and usage.
                owner["key_credentials"].append({**cred, "type": "AsymmetricX509Cert",
                                                 "end_date_time": end.isoformat().replace("+00:00", "Z")})


def _reorder_scopes(sample, targets, rng):
    ids = _selected(targets)
    for row in rows(sample, "app_consent", "oauth2PermissionGrants"):
        if (row.get("id") in ids or row.get("clientId") in ids) and isinstance(row.get("scope"), str):
            row["scope"] = " ".join(reversed(row["scope"].split()))
    for _, target in _targets(sample, {"Consent to application"}):
        if target["id"] not in ids:
            continue
        for prop in _properties(target, "ConsentAction.Permissions"):
            text = _json(prop.get("newValue"))
            match = CONSENT_SCOPE.search(text) if isinstance(text, str) else None
            if match:
                prop["newValue"] = json.dumps(text[:match.start(1)] + " ".join(reversed(match[1].split())) + text[match.end(1):])


def _lower_scopes(sample, targets, rng):
    ids = _selected(targets)
    for grant in rows(sample, "app_consent", "oauth2PermissionGrants"):
        if grant.get("id") in ids and isinstance(grant.get("scope"), str):
            grant["scope"] = grant["scope"].lower()


def _duplicate_neighbour(collector, section, id_field, benign):
    def edit(sample, targets, rng):
        ids = _selected(targets)
        entries = at(sample, collector, section, "value")
        if not isinstance(entries, list):
            return
        neighbour = next((row for row in records(entries) if row.get(id_field) not in ids and benign(row, sample)), None)
        index = next((index for index, row in enumerate(entries)
                      if isinstance(row, dict) and row.get(id_field) in ids), None)
        if neighbour is not None and index is not None:
            entries.insert(index, deepcopy(neighbour))

    return edit


def _mail_rules(sample, targets):
    ids = _selected(targets)
    return (row for row in rows(sample, "mailbox_forwarding", "messageRules") if row.get("rule_id") in ids)


def refresh_mail_derivations(base: Row, changed: Row) -> None:
    """Project edited rule metadata into the collector fields consumed by offline replay."""
    def key(rule: Row) -> tuple[str, str]:
        return str(rule.get("user_id")), str(rule.get("rule_id"))

    originals = {key(rule): rule for rule in rows(base, "mailbox_forwarding", "messageRules")}
    domains = graph_rule_domains(changed)
    domains_changed = domains != graph_rule_domains(base)
    inputs = ("actions", "conditions", "exceptions", *MAIL_DERIVED_FIELDS)
    for rule in rows(changed, "mailbox_forwarding", "messageRules"):
        original = originals.get(key(rule), {})
        if not domains_changed and all(rule.get(field) == original.get(field) for field in inputs):
            continue
        # A replay has no folder lookup. Retain the captured resolution for the
        # same opaque move target and treat a new opaque target as unresolved.
        folder = at(rule, "actions", "moveToFolder")
        hide_folders = None
        if isinstance(folder, str) and folder == at(original, "actions", "moveToFolder"):
            if original.get("hide_from_user_state") == "resolved" and not original.get("delete_action"):
                hide_folders = {folder} if original.get("hide_from_user") is True else set()
        classified = _classify_message_rule(
            rule, {}, domains or set(), hide_folders, domains_complete=domains is not None,
        )
        rule.update({field: classified[field] for field in MAIL_DERIVED_FIELDS})


def _blank_rule_name(name):
    def edit(sample, targets, rng):
        for rule in _mail_rules(sample, targets):
            rule["display_name"] = name

    return edit


def _rule_name(sample, targets, rng):
    fullwidth = str.maketrans({char: chr(ord(char) + 0xFEE0) for char in "!,-."})
    for row in _mail_rules(sample, targets):
        name = row.get("display_name") or ""
        if _blank_name(name):
            name = name.translate(fullwidth)
        else:
            name = unicodedata.normalize(rng.choice(("NFC", "NFD")), f"{name} Ｑ Café")
        row["display_name"] = f" {name} "


def _redirect(field):
    def edit(sample, targets, rng):
        for row in _mail_rules(sample, targets):
            if "forwardTo" in row["actions"]:
                apply_data(row, {"op": "rename", "path": "/actions/forwardTo", "value": field}, rng)

    return edit


def _recipient_case(sample, targets, rng):
    for rule in _mail_rules(sample, targets):
        for field in FORWARD:
            for recipient in records(at(rule, "actions", field)):
                address = recipient["emailAddress"]["address"]
                local, sep, domain = address.rpartition("@")
                recipient["emailAddress"]["address"] = f"{local}{sep}{domain.upper()}"


def _idn_recipient(sample, targets, rng):
    for rule in _mail_rules(sample, targets):
        for entry in records(at(rule, "actions", "forwardTo")):
            email = entry["emailAddress"]
            old = email["address"]
            if address_key(old).rpartition("@")[2] in _domains(sample):
                continue
            replacement = old.partition("@")[0] + "@" + "café.example".encode("idna").decode("ascii")
            email.update(address=replacement, name=replacement)


def _delete_variant(field):
    def edit(sample, targets, rng):
        for row in _mail_rules(sample, targets):
            actions = row["actions"]
            if actions.pop("delete", False):
                if field == "permanentDelete":
                    actions[field] = True
                else:
                    actions[field] = "deleteditems"

    return edit


def _exact_sender(sample, targets, rng):
    for row in _mail_rules(sample, targets):
        criteria = row["conditions"]
        if "senderContains" in criteria and all(address_key(value) for value in criteria["senderContains"]):
            criteria["fromAddresses"] = [{"emailAddress": {"address": address.upper()}}
                                         for address in criteria.pop("senderContains")]


def _security_sender_case(sample, targets, rng):
    for row in _mail_rules(sample, targets):
        for index, address in enumerate(row["conditions"].get("senderContains", ())):
            if address_key(address):
                apply_data(row, {"op": "case", "path": f"/conditions/senderContains/{index}", "value": "upper"}, rng)


def _ca_shape(sample, targets, rng):
    ids = _selected(targets)
    for row in rows(sample, "conditional_access", "conditionalAccessPolicies"):
        if row.get("id") not in ids:
            continue
        users = row["conditions"]["users"]
        users["excludeUsers"].reverse()
        if not users.get("excludeGuestsOrExternalUsers"):
            users.pop("excludeGuestsOrExternalUsers", None)
    for _, target in _targets(sample, {"Update conditional access policy"}):
        if target["id"] in ids:
            for prop in _properties(target, "ConditionalAccessPolicy"):
                for key in ("oldValue", "newValue"):
                    value = _json(prop.get(key))
                    if isinstance(value, dict):
                        prop[key] = json.dumps(value, sort_keys=True, indent=1)


def _ca_time(sample, targets, rng):
    _audit_times({"Update conditional access policy"}, "fractional")(sample, targets, rng)
    for policy in rows(sample, "conditional_access", "conditionalAccessPolicies"):
        if policy.get("id") in _selected(targets):
            apply_data(policy, {"op": "time", "path": "/modifiedDateTime", "value": "fractional"}, rng)


def _sync_order(sample, targets, rng):
    for section in ("partnerConfigurations", "partnerIdentitySynchronization"):
        sample["cross_tenant_access"][section]["value"].reverse()


def _federation_text(sample, targets, rng):
    ids = _selected(targets)
    for row in rows(sample, "domains_hybrid", "federationConfigurations"):
        if row.get("domain") in ids and (config := row.get("configuration")):
            # URI DNS hosts compare case-insensitively. Leave case-sensitive paths alone.
            for key in ("issuerUri", "passiveSignInUri"):
                parsed = urlsplit(config[key])
                config[key] = parsed._replace(netloc=parsed.netloc.upper()).geturl()


def _federation_optional(sample, targets, rng):
    ids = _selected(targets)
    for row in rows(sample, "domains_hybrid", "federationConfigurations"):
        if row.get("domain") in ids and (config := row.get("configuration")):
            # activeSignInUri is separate from the passive flow tested by the plant.
            config.pop("activeSignInUri", None)
            if "nextSigningCertificate" not in config:
                config["nextSigningCertificate"] = None


def _federation_dns_absolute(sample, targets, rng):
    ids = _selected(targets)
    for row in rows(sample, "domains_hybrid", "federationConfigurations"):
        if row.get("domain") in ids and (config := row.get("configuration")):
            # The DNS root label does not change the issuer hostname's DNS resolution.
            parsed = urlsplit(config["issuerUri"])
            config["issuerUri"] = parsed._replace(netloc=parsed.netloc + ".").geturl()


def _benign_twins(sample, targets, rng):
    sample["identity"]["users"]["value"].reverse()
    ids = _selected(targets)
    for rule in rows(sample, "mailbox_forwarding", "messageRules"):
        if rule["rule_id"] in ids or not targets:
            rule["display_name"] = f" {rule['display_name']} · Ｑ "
    _recipient_case(sample, targets, rng)
    _credential_variant(sample, targets, rng)
    _reorder_scopes(sample, targets, rng)
    _ca_shape(sample, targets, rng)
    _federation_text(sample, targets, rng)
    _audit_times(set(m365.AUDIT_STREAMS) | {"Remove partner from company"}, "fractional")(sample, targets, rng)
    for sp in rows(sample, "app_consent", "servicePrincipals"):
        if sp.get("id") in ids and isinstance(sp.get("verifiedPublisher"), dict) and sp["verifiedPublisher"].get("displayName"):
            sp["verifiedPublisher"]["displayName"] += " Édition"
    for domain in rows(sample, "identity", "organization"):
        for verified in records(domain.get("verifiedDomains")):
            if verified.get("name") in ids:
                # verifiedDomain.name is DNS text; the labelled domain ID retains its original spelling.
                verified["name"] = verified["name"].upper()


OPERATORS = (
    *paired(CREDENTIAL, "credential-format", f"Graph returns credential display names, DateTimeOffset values and JSON audit strings. {KEY}", _credential_variant),
    *paired(CREDENTIAL, "certificate", f"Application and service principal credentials can be X.509 keys with a validity of up to one year. {APP_CERTIFICATE}",
            _certificate),
    *paired(CONSENT, "scope-order", f"Graph grants record a space-delimited list of delegated permission values. {GRANT}", _reorder_scopes, benign=False),
    Mutation(CONSENT + "/scope-lower-case", "m365", "evasion", CONSENT,
             f"Speculative: Graph returns a delegated scope string, but whether Entra preserves non-canonical casing is unverified. {GRANT}",
             _lower_scopes, ("unverified_high_scope",)),
    *paired(CONSENT, "audit-boundary", f"Audit activityDateTime can land exactly on the inclusive query start. {AUDIT}",
            _audit_times({"Consent to application"}, "boundary"), benign=False),
    *paired(MAIL, "rule-name-format", f"Graph rule displayName is a user-supplied string. {RULE}", _rule_name, benign=False),
    *(Mutation(f"{MAIL}/name-{name}", "m365", "evasion", MAIL,
               f"Graph displayName is a string and the inserted character can render blank. {RULE}",
               _blank_rule_name(char), ("obscure_name",)) for name, char in BLANK_NAMES.items()),
    *paired(MAIL, "duplicate-benign-rule", f"A duplicate benign row models an overlapping Graph list page. {PAGING}",
            _duplicate_neighbour("mailbox_forwarding", "messageRules", "rule_id",
                                 lambda row, _: not (row.get("forwards_externally") or row.get("hide_from_user"))), benign=False),
    Mutation(f"{MAIL}/redirect", "m365", "evasion", MAIL,
             f"Graph messageRuleActions can redirect to the same recipient. {ACTIONS}",
             _redirect("redirectTo"), ("forward_and_hide",)),
    Mutation(f"{MAIL}/forward-as-attachment", "m365", "evasion", MAIL,
             f"Graph can forward the same message as an attachment. {ACTIONS}",
             _redirect("forwardAsAttachmentTo"), ("forward_and_hide",)),
    Mutation(f"{MAIL}/smtp-domain-case", "m365", "evasion", MAIL,
             f"A Graph recipient has an emailAddress string; SMTP DNS domains are case-insensitive. {GRAPH}emailaddress",
             _recipient_case, ("forward_and_hide",)),
    Mutation(f"{MAIL}/external-idn", "m365", "evasion", MAIL,
             f"An external recipient can use the ASCII DNS form of an internationalised domain. {GRAPH}emailaddress",
             _idn_recipient, ("forward_and_hide",)),
    *paired(DOMAIN, "window-start", f"Directory audit events can occur exactly at the window start. {AUDIT}",
            _audit_times(DOMAIN_ADDITIONS | FEDERATION_CHANGES, "boundary"), benign=False),
    *paired(DOMAIN, "window-inside", f"Directory audit events can occur one second after the window start. {AUDIT}",
            _audit_times(DOMAIN_ADDITIONS | FEDERATION_CHANGES, "inside"), benign=False),
    *paired(DOMAIN, "fractional-time", f"Directory audit activityDateTime is DateTimeOffset in UTC. {AUDIT}",
            _audit_times(DOMAIN_ADDITIONS | FEDERATION_CHANGES, "fractional"), benign=False),
    *paired(EXCLUSION, "policy-shape", f"Graph CA user exclusions are collections and audit old/new values are strings. {CA}",
            _ca_shape),
    *paired(EXCLUSION, "duplicate-benign-policy", f"A duplicate older policy models an overlapping Graph list page. {PAGING}",
            _duplicate_neighbour("conditional_access", "conditionalAccessPolicies", "id",
                                 lambda row, sample: (modified := instant(row.get("modifiedDateTime"))) is not None
                                 and modified < fixture_now(sample) - WINDOW), benign=False),
    *paired(EXCLUSION, "fractional-time", f"CA modifiedDateTime and directory audit activityDateTime are DateTimeOffset. {CA}",
            _ca_time),
    *paired(PARTNER, "fractional-time", f"Partner activity is a directory audit with a UTC DateTimeOffset. {AUDIT}",
            _audit_times({"Add partner to company", "Remove partner from company"}, "fractional")),
    *paired(CROSS_SYNC, "partner-list-order", f"List partners may span Graph pages, while inbound sync remains keyed by partner tenant. {PAGING}",
            _sync_order),
    *paired(CROSS_SYNC, "recent-partner-time", f"Cross-tenant partner additions have a directory audit timestamp. {AUDIT}",
            _audit_times({m365.ACTIVITY_ADD_SYNC_PARTNER}, "fractional"), benign=False),
    *paired(SAML, "uri-host-case", f"Graph federation issuer and sign-in addresses are URI strings with case-insensitive DNS hosts. {FEDERATION}",
            _federation_text),
    *paired(SAML, "optional-configuration", f"Active and passive federation endpoints are distinct properties, as is the next certificate. {FEDERATION}",
            _federation_optional),
    *paired(SAML, "absolute-dns-host", "An issuer URI can carry a DNS hostname ending at the root label. "
            "https://learn.microsoft.com/en-us/windows-server/networking/dns/queries-lookups", _federation_dns_absolute),
    *paired(SECURITY_MAIL, "permanent-delete", f"Permanent delete suppresses the same incoming mail without retaining a Deleted Items copy. {ACTIONS}",
            _delete_variant("permanentDelete")),
    *paired(SECURITY_MAIL, "move-deleted-items", f"Synthetic folder alias: Graph folder reads support deleteditems, while moveToFolder normally returns an ID. {GRAPH}mailfolder",
            _delete_variant("moveToFolder")),
    *paired(SECURITY_MAIL, "exact-sender", f"Graph accepts an explicit From recipient instead of a full sender text condition. {PREDICATES}", _exact_sender),
    *paired(SECURITY_MAIL, "sender-case", f"Graph recipient and sender condition strings can retain address casing. {PREDICATES}",
            _security_sender_case),
    data_mutation("m365.any/rule-page-order", "m365", "evasion", None, f"Graph lists can arrive across pages; replay consumes the flattened rows. {PAGING}",
                  [{"op": "shuffle", "path": "/mailbox_forwarding/messageRules/value"}]),
    Mutation("m365.any/benign-twins", "m365", "benign", None, f"Graph collections are paged and their resources carry optional text fields. {PAGING}",
             _benign_twins),
)
