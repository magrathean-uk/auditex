#!/usr/bin/env python3
"""Write src/azure_tenant_audit/product_field_names.py from the names in schemas/, configs/ and src/.

The shareable redaction renames a mapping key that is spelled like a person's name, but never a field of the product.
The list of those fields is derived here, one name per line, and is committed and shipped. Run after a field was added,
renamed or removed:

    python3 scripts/generate-field-names.py           # rewrite the list if it differs
    python3 scripts/generate-field-names.py --check   # exit 1 and name the differences if the committed list is stale

A generic word that a tenant group or person can have as a name belongs in ``MASKABLE``, with the reason.
"""
from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from azure_tenant_audit import output_redaction as redaction  # noqa: E402
from azure_tenant_audit.argument_parser import build_argument_parser  # noqa: E402

OUTPUT = ROOT / "src" / "azure_tenant_audit" / "product_field_names.py"

# Names the scan finds and the list leaves out, so that a tenant key of that spelling is still masked.
MASKABLE = frozenset({
    # Structural within their own Google records; elsewhere they can be people (``parameters`` is also a Google Reports name).
    "asof", "region", "securityupdate", "inherited", "selectors", "parameters",
    # Generic words: the per-field count in the MCP paging marker, a federation-read status and a pack integrity status.
    "pointers", "malformed", "mismatch",
    # The Power Platform names of two connector groups, a service issue status, a key of the shipped answer frames and
    # one of the collectors' run context: none is a field of an output.
    "confidential", "general", "mitigated", "always", "progress",
    # Words that the masking looks for in the error text of a failed policy read.
    "certificate", "resolve",
    # The explainer's operation-local context variable never appears in a record.
    "explainerpolicycatalogues",
    # Conditional Access evidence used in memory for exclusion and strength comparison only.
    "allowedcombinationsinput", "guestscopes", "tenantmembers", "tenantmembershipunreadable",
})

# Names the scan does not find: Google and Microsoft settings the code holds as values, keys it builds or reads in
# another way, and fields that only bundles of earlier versions have. Reviewed by hand; remove one that the product no
# longer knows.
KEPT = frozenset("""
    adminrole allowaccess allowallinternalapps allowcontentmanagerstosharefolders allowcustomdelegateattribution
    allowcustomdisplaynames allowdrivefordesktop allowedaudience allowedcallers allowedforall
    allowedforwardingdestination allowedipaddresses allowedpartiesfordistributingcontent
    allowedpartiesfordownloadprintcopy allowedpasskeystype allowedsigninfactorset allowedstrength
    allowenrollment allowexternalchat allowexternaluseraccess allowlesssecureapps
    allowmanagerstooverridesettings allownongoogleinvites allownongoogleinvitesinallowlisteddomains
    allownonmemberaccess allowpublishingfiles allowrealtimepresence allowreceivingexternalfiles
    allowreceivingfilesoutsideallowlisteddomains allowreuse allowsha1globallyinsmimesignature
    allowshareddrivecreation allowsitescreation allowsitesmodification allowtrustingdevice allowusermodification
    allowuserstomanageupdate allowuserstouseexternalsmtpservers allowusertouploadcertificates anonymouslinkcount
    applicationprincipalcount appmissingreplyurl assigneetype authcontexts authenticated
    authenticationmethodconfigurations authority authscope azureclientid azureclientsecret azuretenantid
    billingdisabled bimilogohttps bimipresent blockedaddresslist blockedsenders caexclusiondiffs
    checkpointresume cisaruapresent commandnotavailable commandoptionalfailure connections consentgrants
    contexts creategroupsaccesslevel createtime defaultwindowdays dkimselectorsmissing dkimselectorspresent
    dkimselectorsunresolved dmarcinherited dmarcmultiplerecords dmarcpct dmarcpctpartial dmarcpolicyabsent
    dmarcpresent dmarcrecordcount endofsupportdate enrolled expeditedupdatesettings federatedcredentialdiffs
    groupprincipalcount home invalidargument invalidobjectid keycredentialdiffs labguard linkpermissioncount
    localtool malformedactivities mechanismcount missingappcredentials missingargument missingintent
    modulecompatibilityunverified moduleincompatible mtastsdnspresent mtastspolicyfetchstatus
    mtastspolicyhttpstatus mtastsrecordinvalid newgroupsarehidden node none norulesconfigured omitteddomaincount
    operatorconfig organizationlinkcount orgpolicy orgunitfornewshareddrives ownershipstate payloadfilename
    payloadname permissioncount principalcount profilenotallowed propertyname ratelimitexceeded resource
    responseadapteroverridedisabled responseargumentmalformed responseargumentunsafe
    responsecommandoverridedisabled responseinvalidadapteroverride responsewriteguard ruacount ruainvalidcount
    rufcount rufinvalidcount securitytwostepverification senderblocklist serviceabsent
    sharepointadminhostunknown signoutdatadeletionenforced sitecollection spfallmissing spfmultiplerecords
    spfpresent takeoutstatus targetlist tenantpolicy tlsrptpresent tlsrptrecordinvalid tokenfile
    trustinternalapps unauthenticatedemailconsequence unauthenticatedemailquarantineid unauthorized
    unconsentedchildgroup unknownaction unknownactivity unsupportedenvironment unsupportedquery username
    userprincipalcount userratelimitexceeded viewtopicsdefaultaccesslevel warnforexternalsharing
    warnforsharingoutsideallowlisteddomains warnoninvite websessionduration whichclassescanusersjoin
    whocancreateclasses whocanjoinclasses whocanmanageguardianaccess whocanunenrollstudents
    writelikepermissioncount
""".split())

# The CE+ practice run keeps its own field names through its path-scoped exemption (``ce_plus.restore_fixed_fields``,
# tests/test_ce_plus_practice.py), never through the shared one, so its sources are not scanned here.
CE_PLUS_SOURCES = frozenset({
    "schemas/ce_plus_practice.schema.json", "configs/ce-plus-practice.json", "src/auditex/ce_plus.py",
})


def scanned_field_names() -> set[str]:
    """Every product field name, normalised (lower-case letters and digits only): property names in ``schemas/``, keys
    in ``configs/``, and the identifier-shaped strings the code under ``src/`` writes as mapping keys (dict displays,
    ``dict()`` keywords, subscript stores) or holds in a module-level constant (surface and collector names). A hex
    digest (eight or more hex characters, one a digit) is neither a field name nor a person's key and is left out.
    ``CE_PLUS_SOURCES`` are left out."""
    def scanned(paths: list[Path]) -> list[Path]:
        # release_verify's keys describe downloaded release files; its output never reaches the redaction.
        local = {"src/auditex/report_tokens.py", "src/auditex/release_verify.py"}
        return [path for path in paths if path.relative_to(ROOT).as_posix() not in CE_PLUS_SOURCES | local]

    names: set[str] = set()

    def walk(node: object, schema: bool) -> None:
        if isinstance(node, dict):
            if not schema:
                names.update(node)
            elif isinstance(node.get("properties"), dict):
                names.update(node["properties"])
            if schema and isinstance(node.get("required"), list):
                names.update(name for name in node["required"] if isinstance(name, str))
            for item in node.values():
                walk(item, schema)
        elif isinstance(node, list):
            for item in node:
                walk(item, schema)

    for path in scanned(sorted((ROOT / "schemas").glob("*.json"))):
        walk(json.loads(path.read_text(encoding="utf-8")), True)
    for path in scanned(sorted((ROOT / "configs").rglob("*.json"))):
        walk(json.loads(path.read_text(encoding="utf-8")), False)

    def ce_plus_renderer(statement: ast.stmt) -> bool:
        """A CE+ renderer helper or its constants (``_ce_plus_tables``, ``_CE_PLUS_TEST_COLUMNS``): they lay out an
        already redacted payload as text, so their row keys never reach the redaction as mapping keys."""
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return "ce_plus" in statement.name.lower()
        targets = statement.targets if isinstance(statement, ast.Assign) else [getattr(statement, "target", None)]
        return any(isinstance(target, ast.Name) and "ce_plus" in target.id.lower() for target in targets)

    for path in scanned(sorted((ROOT / "src").rglob("*.py"))):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        # These constants describe internal state values and projection keys carried as values, not output fields.
        internal_constants = {
            "src/azure_tenant_audit/federation_evidence.py": {"_UNASSESSED_REASONS", "_ROW_ERRORS", "_REFUSAL_CLASSES"},
            "src/azure_tenant_audit/scuba_assessment.py": {"COLLECTOR_ERROR_CLASSES"},
            "src/auditex/report_html.py": {"_STATUS_TONES", "_SEVERITY_TONES"},
            "src/auditex/scuba_adapters_teams.py": {"_OPEN_FEDERATION"},
            # Gmail search operators are parsed in memory and never written as keys.
            "src/auditex/google_workspace/security_senders.py": {"_NON_SENDER_OPERATORS"},
            "src/azure_tenant_audit/value_rules/gws/reduce.py": {"_ENTRY_FIELDS"},
            # An environment variable name the MCP command runner sets, not an output field.
            "src/azure_tenant_audit/output.py": {"RUN_DIR_RECORD_ENV"},
            # A key of the operator's own token cache file, which is never output.
            "src/auditex/google_workspace/auth.py": {"WORKSPACE_DOMAIN_KEY"},
            # Error classes: values, never keys.
            "src/azure_tenant_audit/data_minimisation.py": {"POLICY_ERROR_CLASSES"},
        }.get(path.relative_to(ROOT).as_posix(), set())
        tree.body = [statement for statement in tree.body if not ce_plus_renderer(statement)
                     and not (isinstance(statement, ast.Assign) and any(
                         isinstance(target, ast.Name) and target.id in {"__all__", *internal_constants}
                         for target in statement.targets))]
        for statement in tree.body:
            if isinstance(statement, (ast.Assign, ast.AnnAssign)) and statement.value is not None:
                names.update(node.value for node in ast.walk(statement.value) if isinstance(node, ast.Constant))
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                names.update(key.value for key in node.keys if isinstance(key, ast.Constant))
            elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store) and isinstance(node.slice, ast.Constant):
                names.add(node.slice.value)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict":
                names.update(keyword.arg for keyword in node.keywords if keyword.arg)
    return {
        redaction._norm(name) for name in names
        if isinstance(name, str) and redaction._D5_STRUCTURAL_KEY_RE.match(name)
        and len(redaction._norm(name)) >= redaction._D5_MIN_KEY_CHARS
        and not re.fullmatch(r"(?=[a-f]*[0-9])[0-9a-f]{8,}", redaction._norm(name))
    }


def product_field_names() -> list[str]:
    return sorted((scanned_field_names() - MASKABLE) | KEPT)


def render(names: list[str]) -> str:
    return "\n".join([
        '"""Every product field name: lower-case letters and digits only, so ``break_glass``, ``breakGlass`` and',
        "``Break-Glass`` are one entry. Generated by scripts/generate-field-names.py; do not edit.",
        '"""',
        "from __future__ import annotations",
        "",
        'PRODUCT_FIELD_NAMES = frozenset("""',
        *names,
        '""".split())',
        "",
    ])


def main(argv: list[str] | None = None) -> int:
    parser = build_argument_parser(description=__doc__.splitlines()[0], allow_abbrev=False)
    parser.add_argument("--check", action="store_true", help="exit 1 when the committed list differs from a fresh derivation")
    args = parser.parse_args(argv)
    names = product_field_names()
    text = render(names)
    current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.is_file() else ""
    label = OUTPUT.relative_to(ROOT).as_posix()
    if current == text:
        print(f"{label}: {len(names)} names, unchanged")
        return 0
    held = set(current.partition('frozenset("""\n')[2].partition('""".split()')[0].split())
    print(f"{label}: missing: {' '.join(sorted(set(names) - held)) or 'none'}; "
          f"no longer in the product: {' '.join(sorted(held - set(names))) or 'none'}")
    if args.check:
        print("stale; run scripts/generate-field-names.py")
        return 1
    OUTPUT.write_text(text, encoding="utf-8")
    print(f"wrote {len(names)} names")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
