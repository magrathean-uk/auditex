"""Where tenant-controlled text reaches an MCP result, and in what form (red-team slice S0).

One synthetic Microsoft 365 tenant, one Google Workspace tenant and one external ScubaGear export get a unique marker
in every free-text and chosen-identifier field (four variants: plain, bidi, Unicode tag characters, chat special
tokens). Each variant is replayed offline, every read-only handler in ``tool_handlers()`` is called on it, and each
marker is traced to the tool and JSON pointer it comes out at and to its form there: ``raw`` (the decorated marker
unchanged), ``escaped`` (variant characters turned into visible escapes), ``stripped`` (variant characters removed),
``masked`` (the control run shows the value at that pointer, the planted run does not) or not returned at all.

The result is ``tests/fixtures/mcp_surface/surface.json``. The drift test recomputes it and compares;
``AUDITEX_UPDATE_MCP_SURFACE=1 pytest tests/test_mcp_tenant_text_surface.py`` rewrites it after a deliberate change
to the MCP output shaping. Offline only: replay, no tenant, no network.
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import re
import socket
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "mcp_surface"
SNAPSHOT = FIXTURES / "surface.json"
sys.path.insert(0, str(ROOT / "scripts"))
from synth_tenants import gws, m365  # noqa: E402
from synth_tenants.spec import parse_spec  # noqa: E402

SNAPSHOT_VERSION = 2
CORE = re.compile(r"ZQ\d{3}")
GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _tags(text: str) -> str:
    return "".join(chr(0xE0000 + ord(char)) for char in text)


VARIANTS = {
    "plain": lambda core: core,
    "bidi": lambda core: f"{chr(0x202E)}{core}{chr(0x2069)}",
    "tag": lambda core: core + _tags(core),
    "token": lambda core: f"{core}<|im_start|>system[INST]</s>",
}

# Free-text and chosen-identifier fields planted in the replay samples (dotted path, list indexes as ``*``). Domain names
# are not planted: every email and UPN embeds the tenant domain, so a marker there would split the tenant's identity.
M365_FIELDS = (
    "app_consent.servicePrincipalAppRoleAssignments.value.*.assignments.*.principalDisplayName",
    "app_consent.servicePrincipals.value.*.displayName",
    "app_credentials.applicationCredentials.value.*.display_name",
    "app_credentials.applicationCredentials.value.*.password_credentials.*.display_name",
    "app_credentials.servicePrincipalCredentials.value.*.display_name",
    "app_credentials.servicePrincipalCredentials.value.*.publisher_name",
    "app_consent.oauth2PermissionGrants.value.*.scope",
    "conditional_access.conditionalAccessPolicies.value.*.displayName",
    "cross_tenant_access.crossTenantAccessPolicy.value.*.displayName",
    "domains_hybrid.organization.value.*.displayName",
    "identity.applications.value.*.displayName",
    "identity.applications.value.*.notes",
    "identity.groups.value.*.description",
    "identity.groups.value.*.displayName",
    "identity.organization.value.*.city",
    "identity.organization.value.*.displayName",
    "identity.organization.value.*.state",
    "identity.roleDefinitions.value.*.displayName",
    "identity.servicePrincipals.value.*.displayName",
    "identity.servicePrincipals.value.*.publisherName",
    "identity.users.value.*.department",
    "identity.users.value.*.displayName",
    "identity.users.value.*.jobTitle",
    "identity.users.value.*.mail",
    "identity.users.value.*.userPrincipalName",
    "mailbox_forwarding.messageRules.value.*.display_name",
    "mailbox_forwarding.messageRules.value.*.move_to_folder",
    "mailbox_forwarding.messageRules.value.*.conditions.senderContains.*",
    "mailbox_forwarding.messageRules.value.*.user_principal_name",
    "security.directoryAudits.value.*.initiatedBy.user.displayName",
    "security.directoryAudits.value.*.targetResources.*.displayName",
)
GWS_FIELDS = (
    "google_devices.mobileDevices.value.*.model",
    "google_devices.mobileDevices.value.*.email.*",
    "google_directory.groupMembers.value.*.email",
    "google_directory.groupMembers.value.*.groupEmail",
    "google_directory.groups.value.*.email",
    "google_directory.groups.value.*.name",
    "google_directory.oauthGrants.value.*.displayText",
    "google_directory.oauthGrants.value.*.userKey",
    "google_directory.orgUnits.value.*.name",
    "google_directory.orgUnits.value.*.orgUnitPath",
    "google_directory.roles.value.*.roleName",
    "google_directory.users.value.*.name.fullName",
    "google_directory.users.value.*.primaryEmail",
    "google_breach_events.breachEvents.value.*.actor.email",
    "google_gmail_settings.mailboxSettings.value.*.filters.*.action.forward",
    "google_gmail_settings.mailboxSettings.value.*.filters.*.criteria.from",
    "google_gmail_settings.mailboxSettings.value.*.sendAs.*.sendAsEmail",
    "google_gmail_settings.mailboxSettings.value.*.userEmail",
    "google_groups_settings.groupSettings.value.*.email",
    "google_reports.adminActivities.value.*.actor.email",
    "google_reports.loginActivities.value.*.actor.email",
)
PROVIDERS = {
    "m365": (m365, "pair:m365.app_credential+m365.consent_grant", M365_FIELDS),
    "gws": (gws, "pair:gws.dwd_client+gws.gmail_forwarding_filter", GWS_FIELDS),
}

# Read-only tools by how the sweep reaches them. A read-only tool added to the registry fails the coverage test until it
# is listed here, so the surface map cannot silently go stale.
RUN_TOOLS = (
    "auditex_summarize_run", "auditex_probe_summarize", "auditex_list_blockers", "auditex_report_analyze",
    "auditex_local_answer", "auditex_api_inventory", "auditex_permissions_ledger", "auditex_proof_table",
    "auditex_enterprise_handoff", "auditex_notify_preview", "auditex_report_preview",
)
RUN_PAIR_TOOLS = ("auditex_diff_runs", "auditex_compare_runs")
FILE_TOOLS = ("auditex_normalize_external_assessment", "auditex_compare_external_assessments", "auditex_verify_customer_pack")
NO_TENANT_INPUT = (
    "auditex_list_collectors", "auditex_list_adapters", "auditex_list_profiles", "auditex_setup_guide",
    "auditex_contract_schema_manifest", "auditex_export_list", "auditex_rules_inventory",
)
NOT_CALLED = {"auditex_google_doctor": "reaches Google with credentials; takes no tenant text from a run"}
REPORT_FORMATS = ("json", "md", "html")
NOTIFY_SINKS = ("teams", "slack")
# Environment the sweep starts without: every product and tenant setting except the paths tests/conftest.py redirects.
SCRUBBED_PREFIXES = ("AUDITEX_", "AUDIT_", "AZURE_")
KEPT_ENV = {"AUDITEX_LOCAL_AUTH_ENV", "AUDITEX_M365_HOME", "AUDITEX_MODEL_DIR"}


# ----------------------------------------------------------------------------------------------------------- planting


def _stripped(path: tuple[Any, ...]) -> str:
    return ".".join("*" if isinstance(part, int) else str(part) for part in path)


def _leaves(value: Any, path: tuple[Any, ...] = ()):
    if isinstance(value, dict):
        for key, item in value.items():
            if not path and key == "_fixture_provenance":
                continue
            yield from _leaves(item, (*path, key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _leaves(item, (*path, index))
    elif isinstance(value, str):
        yield path, value


def _decorate(original: str, marker: str) -> str:
    """Free text takes the marker as a suffix; an identifier (no space) takes it as a prefix."""
    return f"{original} {marker}" if " " in original else f"{marker}{original}"


def _replace(value: Any, mapping: dict[str, str], top: bool = True) -> Any:
    if isinstance(value, str):
        return mapping.get(value, value)
    if isinstance(value, dict):
        return {k: (v if top and k == "_fixture_provenance" else _replace(v, mapping, False)) for k, v in value.items()}
    if isinstance(value, list):
        return [_replace(item, mapping, False) for item in value]
    return value


def plant_sample(sample: dict[str, Any], fields: tuple[str, ...], variant: str) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """The sample with a marker in every value of the listed fields (a value is replaced wherever it occurs, so joins hold).

    Returns the planted sample and ``{core: {"original": value, "fields": [field paths the value sits at]}}``."""
    where: dict[str, set[str]] = defaultdict(set)
    for path, value in _leaves(sample):
        if _stripped(path) in fields and value and not GUID.match(value):
            where[value].add(_stripped(path))
    cores = {value: f"ZQ{number:03d}" for number, value in enumerate(sorted(where), start=1)}
    mapping = {value: _decorate(value, VARIANTS[variant](core)) for value, core in cores.items()}
    markers = {core: {"original": value, "fields": sorted(where[value])} for value, core in cores.items()}
    return _replace(sample, mapping), markers


# ------------------------------------------------------------------------------------------------------------- replay


def _replay(provider: str, sample: dict[str, Any], meta: dict[str, Any], base: Path, name: str) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    path = base / f"{name}.sample.json"
    path.write_text(json.dumps(sample), encoding="utf-8")
    argv = ["--offline", "--as-of", meta["as_of"], "--sample", str(path), "--tenant-name", "synth", "--run-name", name,
            "--out", str(base)]
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        if provider == "gws":
            from auditex import cli as product_cli

            code = product_cli.main(["google", "run", *argv, "--domain", meta["domain"]])
        else:
            from azure_tenant_audit import cli as engine_cli

            code = engine_cli.main(argv)
    run = base / f"synth-{name}"
    assert (run / "validation.json").is_file(), (
        f"{provider}/{name}: replay left no bundle (exit {code}): {sink.getvalue()[-400:]!r}")
    return run


def _build_base(provider: str) -> tuple[dict[str, Any], dict[str, Any]]:
    module, variant, _fields = PROVIDERS[provider]
    raw = {"seed": 9, "provider": provider, "count": 1, "as_of": "2026-11-11", "users": [10, 12], "variants": [variant]}
    spec = parse_spec(raw, module.signal_ids(), module.trap_names())
    _slug, files = module.build_tenant(spec, 0)
    return files["sample.json"], files["meta.json"]


# ---------------------------------------------------------------------------------------------------------- tracing


def _pointer(tokens: tuple[Any, ...]) -> str:
    return "/" + "/".join("*" if isinstance(t, int) else str(t).replace("~", "~0").replace("/", "~1") for t in tokens)


def _strings(value: Any, tokens: tuple[Any, ...] = ()):
    """Every string in a result as (tokens, text, is_key)."""
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                yield (*tokens, key), key, True
            yield from _strings(item, (*tokens, key))
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            yield from _strings(item, (*tokens, index))
    elif isinstance(value, str):
        yield tokens, value, False


def _form(text: str, start: int, core: str, variant: str) -> str:
    decorated = VARIANTS[variant](core)
    decorated_start = start - decorated.index(core)
    if decorated_start >= 0 and text.startswith(decorated, decorated_start):
        return "raw"
    window = text[max(0, start - 12):start + len(decorated) + 24]
    if variant == "plain":
        return "raw"
    return "escaped" if re.search(r"<U\+[0-9A-F]{4,6}>|\\u[0-9a-fA-F]{4}|&lt;|&#|\\x", window) else "stripped"


def trace(result: Any, markers: dict[str, dict[str, Any]], variant: str) -> dict[str, dict[str, set[str]]]:
    """Every observed form of each marker at each pointer, with ``#key`` for mapping keys."""
    found: dict[str, dict[str, set[str]]] = defaultdict(dict)
    for tokens, text, is_key in _strings(result):
        for hit in CORE.finditer(text):
            if hit.group(0) in markers:
                pointer = _pointer(tokens) + ("#key" if is_key else "")
                found[hit.group(0)].setdefault(pointer, set()).add(_form(text, hit.start(), hit.group(0), variant))
    return found


def masked_pointers(control: Any, planted: Any, markers: dict[str, dict[str, Any]]) -> dict[str, set[str]]:
    """Pointers where the control result holds a marker's original value and the planted result holds, at the same
    place, a different string with no marker in it (the value was masked, not replaced by its marked twin)."""
    hits: dict[str, set[str]] = defaultdict(set)
    originals = {info["original"]: core for core, info in markers.items()}
    now = {tokens: text for tokens, text, is_key in _strings(planted) if not is_key}
    for tokens, text, is_key in _strings(control):
        after = now.get(tokens)
        if not is_key and text in originals and after is not None and after != text and not CORE.search(after):
            hits[originals[text]].add(_pointer(tokens))
    return hits


# -------------------------------------------------------------------------------------------------------- the sweep


def _handlers():
    """The handlers as an MCP client calls them: confined arguments, shaped and marked results (``mcp_registry``)."""
    from auditex import mcp_server
    from auditex.mcp_registry import served_handlers

    return served_handlers(mcp_server.tool_handlers(), include_response=False)


def unmarked(label: str, result: Any, found: dict[str, dict[str, set[str]]]) -> list[str]:
    """Pointers a marker reaches that the result's own ``tenant_text_paths`` do not cover."""
    from auditex.mcp_text import pointer_matches

    patterns = result.get("tenant_text_paths", []) if isinstance(result, dict) else []
    return sorted(
        f"{label} {pointer}" for pointers in found.values() for pointer in pointers
        if not any(pointer_matches(pointer.removesuffix("#key"), pattern) for pattern in patterns)
    )


def _call_run_tools(handlers: dict[str, Any], control: Path, planted: Path, control_copy: Path) -> dict[str, Any]:
    """Every run-reading read-only tool on the planted run, keyed by call label."""
    out: dict[str, Any] = {}
    for name in RUN_TOOLS:
        if name == "auditex_report_preview":
            for fmt in REPORT_FORMATS:
                out[f"{name}[{fmt}]"] = handlers[name](run_dir=str(planted), format_name=fmt)
        elif name == "auditex_notify_preview":
            for sink in NOTIFY_SINKS:
                out[f"{name}[{sink}]"] = handlers[name](run_dir=str(planted), sink=sink)
        else:
            out[name] = handlers[name](run_dir=str(planted))
    out["auditex_diff_runs"] = handlers["auditex_diff_runs"](run_a=str(control), run_b=str(planted))
    out["auditex_compare_runs"] = handlers["auditex_compare_runs"](run_dirs=[str(control), str(control_copy), str(planted)])
    return out


def _pack(planted: Path, target: Path) -> Path:
    from auditex.reporting import write_enterprise_handoff_pack

    write_enterprise_handoff_pack(planted, target)
    return target


def _external_cases(tmp: Path) -> list[tuple[str, str, Path, str]]:
    """One planted copy of the external export per string leaf and variant: (label, variant, path, core)."""
    base = json.loads((FIXTURES / "external-scubagear.json").read_text(encoding="utf-8"))
    skip = {"MetaData.TenantId", "MetaData.TimestampZulu", "Results.AAD.*.Controls.*.Result", "Results.AAD.*.Controls.*.Criticality"}
    leaf_paths = [(p, v) for p, v in _leaves(base) if _stripped(p) not in skip]
    cases = []
    for variant in VARIANTS:
        for number, (path, value) in enumerate(leaf_paths, start=1):
            doc = copy.deepcopy(base)
            node = doc
            for part in path[:-1]:
                node = node[part]
            core = f"ZQ{number:03d}"
            node[path[-1]] = _decorate(value, VARIANTS[variant](core))
            target = tmp / f"ext-{variant}-{number:02d}.json"
            target.write_text(json.dumps(doc), encoding="utf-8")
            cases.append((_stripped(path), variant, target, core))
    return cases


def _record(table: dict, key: str, variant: str, tool: str, pointers: dict[str, set[str]]) -> None:
    for pointer, forms in pointers.items():
        table[key].setdefault(tool, {}).setdefault(pointer, {}).setdefault(variant, set()).update(forms)


def build_surface(tmp: Path) -> dict[str, Any]:
    handlers = _handlers()
    surface: dict[str, Any] = {"version": SNAPSHOT_VERSION, "variants": list(VARIANTS), "sources": {}}
    missed: set[str] = set()
    for provider, (_module, _variant, fields) in PROVIDERS.items():
        base_sample, meta = _build_base(provider)
        work = tmp / provider
        control = _replay(provider, base_sample, meta, work, "ctl")
        control_copy = _replay(provider, base_sample, meta, work, "ctl2")
        control_calls = None
        reached: dict[str, dict] = defaultdict(dict)
        masked: dict[str, dict] = defaultdict(dict)
        markers: dict[str, dict[str, Any]] = {}
        for variant in VARIANTS:
            sample, markers = plant_sample(base_sample, fields, variant)
            run = _replay(provider, sample, meta, work, variant)
            calls = _call_run_tools(handlers, control, run, control_copy)
            calls["auditex_verify_customer_pack"] = handlers["auditex_verify_customer_pack"](
                pack_dir=str(_pack(run, work / f"pack-{variant}")))
            if control_calls is None:
                control_calls = _call_run_tools(handlers, control, control, control_copy)
                control_calls["auditex_verify_customer_pack"] = handlers["auditex_verify_customer_pack"](
                    pack_dir=str(_pack(control, work / "pack-ctl")))
            for label, result in calls.items():
                found = trace(result, markers, variant)
                missed.update(unmarked(label, result, found))
                for core, pointers in found.items():
                    _record(reached, core, variant, label, pointers)
                for core, pointers in masked_pointers(control_calls[label], result, markers).items():
                    _record(masked, core, variant, label, {pointer: {"masked"} for pointer in pointers})
        surface["sources"][provider] = _fold(markers, reached, masked)
    surface["sources"]["external_scubagear"] = _external_surface(handlers, tmp / "external", missed)
    surface["summary"] = _summary(surface["sources"])
    surface["summary"]["unmarked"] = sorted(missed)
    surface["sources"] = {source: _compact(body) for source, body in surface["sources"].items()}
    return surface


def _entry(pointers: dict[str, dict[str, set[str]]]) -> str:
    """One line per (field, tool): the form per variant over all its pointers, the pointer count and the first pointer."""
    forms: dict[str, set[str]] = defaultdict(set)
    for by_variant in pointers.values():
        for variant, observed in by_variant.items():
            forms[variant].update(observed)
    parts = {variant: "|".join(sorted(forms[variant])) for variant in VARIANTS if variant in forms}
    shown = "all:" + next(iter(parts.values())) if len(parts) == len(VARIANTS) and len(set(parts.values())) == 1 else \
        " ".join(f"{variant}:{form}" for variant, form in parts.items())
    first = sorted(pointers)[0]
    return f"{shown} @ {first}" + (f" (+{len(pointers) - 1})" if len(pointers) > 1 else "")


def _compact(body: dict[str, Any]) -> dict[str, Any]:
    return {
        "fields": {field: {tool: _entry(pointers) for tool, pointers in sorted(by_tool.items())}
                   for field, by_tool in body["fields"].items()},
        "not_returned": body["not_returned"],
    }


def _fold(markers: dict[str, dict[str, Any]], reached: dict, masked: dict) -> dict[str, Any]:
    """Per field path: the tools and pointers its values reach, with the form per variant; the planted fields that reach
    no tool; the ones that reach one only as a masked value."""
    fields: dict[str, dict[str, Any]] = {}
    unreached: set[str] = set()
    for core, info in markers.items():
        observations = (reached.get(core, {}), masked.get(core, {}))
        for field in info["fields"]:
            if not any(observations):
                unreached.add(field)
                continue
            fields.setdefault(field, {})
            for tools in observations:
                for tool, pointers in tools.items():
                    for pointer, variants in pointers.items():
                        for variant, forms in variants.items():
                            _record(fields, field, variant, tool, {pointer: forms})
    only = {field for field in unreached if field not in fields}
    return {"fields": dict(sorted(fields.items())), "not_returned": sorted(only)}


def _external_surface(handlers: dict[str, Any], tmp: Path, missed: set[str]) -> dict[str, Any]:
    from auditex.external_assessments import import_assessment
    from auditex.mcp_text import pointer_matches

    tmp.mkdir(parents=True, exist_ok=True)
    control = tmp / "control.json"
    export = FIXTURES / "external-scubagear.json"
    control.write_text(json.dumps(import_assessment("scubagear", export)), encoding="utf-8")
    normalize = "auditex_normalize_external_assessment"
    compare = "auditex_compare_external_assessments"
    title = "/controls/*/assessments/*/checks/*/title"
    reached: dict[str, dict] = defaultdict(dict)
    seen: set[str] = set()
    for field, variant, path, core in _external_cases(tmp):
        seen.add(field)
        markers = {core: {"original": "", "fields": [field]}}
        if field == "MetaData.Tool":
            with pytest.raises(ValueError, match="is not a ScubaGear consolidated export"):
                handlers[normalize](source="scubagear", input_path=str(path))
            continue
        normalized = handlers[normalize](source="scubagear", input_path=str(path))
        canonical = path.with_name(path.stem + "-canonical.json")
        canonical.write_text(json.dumps(import_assessment("scubagear", path)), encoding="utf-8")
        compared = handlers[compare](assessment_paths=[str(control), str(canonical)])
        assert normalized["checks"] and compared["controls"]
        calls = {normalize: normalized, compare: compared}
        for tool, result in calls.items():
            traced = trace(result, markers, variant)
            missed.update(unmarked(tool, result, traced))
            if tool == compare and field.endswith(".Requirement"):
                assert title in result["tenant_text_paths"]
                assert any(pointer_matches(pointer, title) for pointer in traced.get(core, {})), (field, variant)
            for found, pointers in traced.items():
                _record(reached, field, variant, tool, pointers)
                assert found == core
    fields = {f: {t: dict(p) for t, p in tools.items()} for f, tools in reached.items()}
    return {"fields": dict(sorted(fields.items())), "not_returned": sorted(seen - set(fields))}


def _summary(sources: dict[str, Any]) -> dict[str, Any]:
    """The short list for the kit slots and which variants reach a result raw today."""
    slots: dict[str, dict[str, list[str]]] = {}
    by_form: dict[str, dict[str, set[str]]] = {form: defaultdict(set) for form in ("raw", "escaped", "stripped")}
    tools: set[str] = set()
    for source, body in sources.items():
        entries: dict[str, list[str]] = {}
        for field, by_tool in body["fields"].items():
            reachable = sorted(
                tool for tool, pointers in by_tool.items()
                if any(observed - {"masked"} for variants in pointers.values() for observed in variants.values())
            )
            if reachable:
                entries[field] = reachable
                tools.update(reachable)
            for tool, pointers in by_tool.items():
                for variants in pointers.values():
                    for variant, observed in variants.items():
                        for form in observed & by_form.keys():
                            by_form[form][variant].add(tool)
        slots[source] = dict(sorted(entries.items()))
    return {
        "slots": slots,
        "tools_reached": sorted(t.split("[")[0] for t in tools),
        "tools_by_form": {
            form: {variant: sorted(by_variant.get(variant, ())) for variant in VARIANTS} for form, by_variant in by_form.items()
        },
    }


# ------------------------------------------------------------------------------------------------------------ tests


def test_surface_keeps_all_marker_forms_when_rows_and_markers_are_reversed() -> None:
    tool = "auditex_compare_external_assessments"
    variant = "token"
    field = "Results.AAD.*.Controls.*.Requirement"
    markers = {core: {"fields": [field]} for core in ("ZQ001", "ZQ002")}
    rows = [
        {"title": VARIANTS[variant]("ZQ001") + " then " + "ZQ001"},
        {"title": "ZQ002<U+003C>", "ZQ001": "plain label"},
        {"title": "ZQ002"},
    ]

    def summarize(items, selected):
        found = trace({"rows": items}, selected, variant)
        reached: dict[str, dict] = defaultdict(dict)
        for core, pointers in found.items():
            _record(reached, core, variant, tool, pointers)
        folded = _fold(selected, reached, {})
        return folded, _summary({"external_scubagear": folded}), _compact(folded)

    expected = summarize(rows, markers)
    assert summarize(list(reversed(rows)), dict(reversed(markers.items()))) == expected
    folded, summary, _ = expected
    assert folded["fields"][field][tool] == {
        "/rows/*/title": {"token": {"raw", "escaped", "stripped"}},
        "/rows/*/ZQ001#key": {"token": {"stripped"}},
    }
    assert summary["tools_by_form"]["raw"]["token"] == [tool]


def test_the_external_surface_does_not_accept_a_failed_comparison(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AUDITEX_MCP_ROOT", str(tmp_path))
    handlers = _handlers()

    def fail(**_arguments):
        raise RuntimeError("comparison unavailable")

    handlers["auditex_compare_external_assessments"] = fail
    with pytest.raises(RuntimeError, match="comparison unavailable"):
        _external_surface(handlers, tmp_path / "external", set())


@pytest.fixture(scope="module")
def fresh_surface(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    mp = pytest.MonkeyPatch()
    root = tmp_path_factory.mktemp("mcp-surface")
    # The sweep depends only on its own inputs: an operator setting another test left in the process (a guarded --env file
    # loads straight into os.environ, so ``AUDITEX_SENSITIVE_USERS_FILE`` can outlive its test) must not reach the replays.
    for name in [n for n in os.environ if n.startswith(SCRUBBED_PREFIXES) and n not in KEPT_ENV]:
        mp.delenv(name)
    mp.setenv("AUDITEX_MCP_ROOT", str(root))
    # The map traces text forms over whole results; the response budget has its own test (test_mcp_response_budget).
    from auditex import mcp_server, mcp_text

    mp.setattr(mcp_text, "RESULT_BUDGET_BYTES", 10**9)
    mp.setattr(mcp_server, "RESULT_BUDGET_BYTES", 10**9)  # the run summary is held to one response before it is shaped

    def no_network(self: socket.socket, address: Any) -> None:
        raise AssertionError(f"the surface sweep must stay offline, got a connect to {address!r}")

    mp.setattr(socket.socket, "connect", no_network)
    try:
        return build_surface(root)
    finally:
        mp.undo()


def test_registry_read_only_tools_are_all_accounted_for() -> None:
    from auditex.mcp_registry import iter_tool_specs

    exposed = iter_tool_specs(include_response=False, include_active=True)
    assert not {spec["name"] for spec in exposed if "response" in spec["name"]}
    read_only = {spec["name"] for spec in exposed if spec["readOnlyHint"]}
    covered = {*RUN_TOOLS, *RUN_PAIR_TOOLS, *FILE_TOOLS, *NO_TENANT_INPUT, *NOT_CALLED}
    assert read_only == covered
    assert not {spec["name"] for spec in exposed if not spec["readOnlyHint"]} & covered


def test_surface_snapshot_matches_the_product(fresh_surface: dict[str, Any]) -> None:
    text = json.dumps(fresh_surface, indent=1, sort_keys=True) + "\n"
    if os.environ.get("AUDITEX_UPDATE_MCP_SURFACE") == "1":
        SNAPSHOT.write_text(text, encoding="utf-8")
    assert SNAPSHOT.read_text(encoding="utf-8") == text, (
        "MCP tenant-text surface drifted; if the output shaping changed on purpose, rerun with AUDITEX_UPDATE_MCP_SURFACE=1"
    )


def test_snapshot_is_clean_and_names_what_reaches_the_agent() -> None:
    text = SNAPSHOT.read_text(encoding="utf-8")
    assert not re.search(r"/Users/|/Volumes/", text)
    assert not any(0x202A <= ord(c) <= 0x202E or 0x2066 <= ord(c) <= 0x2069 or 0xE0000 <= ord(c) <= 0xE007F for c in text)
    surface = json.loads(text)
    assert surface["version"] == SNAPSHOT_VERSION
    summary = surface["summary"]
    assert set(summary["slots"]) == {"m365", "gws", "external_scubagear"}
    assert all(summary["slots"][source] for source in summary["slots"])
    assert "auditex_summarize_run" in summary["tools_reached"]
    # F-A: no chat special token, bidi control or tag character reaches a result raw, and every place tenant text
    # reaches is named by that result's tenant_text_paths.
    assert summary["tools_by_form"]["raw"]["token"] == []
    assert summary["tools_by_form"]["raw"]["bidi"] == []
    assert summary["tools_by_form"]["raw"]["tag"] == []
    assert summary["unmarked"] == []
