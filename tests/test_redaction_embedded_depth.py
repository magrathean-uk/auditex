"""Tenant free text that looks like deeply nested JSON is one opaque text value, never a refused export (GWS round 2, C1).

Synthetic values only. The depth guard still holds for structure the product builds.
"""
from __future__ import annotations

import pytest

from azure_tenant_audit.output_redaction import (
    MAX_DEPTH,
    TEXT_PLACEHOLDER,
    RedactionDepthError,
    redact_output,
)

PROFILES = ["shareable", "customer_pack", "explainer"]


def _deep_list(depth: int) -> str:
    return "[" * depth + "]" * depth


def _nested_value(depth: int, leaf: str) -> object:
    value: object = leaf
    for _ in range(depth):
        value = [value]
    return value


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("depth", [MAX_DEPTH + 1, 5000])
def test_a_too_deep_embedded_array_is_text_not_a_refusal(profile: str, depth: int) -> None:
    text = _deep_list(depth)
    out = redact_output({"calendar": {"summary": text}, "s": text}, profile=profile)
    # one visible withheld marker, never the raw text (it could hold keyed secrets): not refused, not silent
    assert out["s"] == TEXT_PLACEHOLDER and out["calendar"]["summary"] == TEXT_PLACEHOLDER


@pytest.mark.parametrize("profile", PROFILES)
def test_a_too_deep_embedded_object_never_shows_its_secret_or_person(profile: str) -> None:
    inner = '{"password": "hunter2-secret", "owner": "Priya Privateperson", "mail": "priya.private@example.test"}'
    text = '{"a":' * (MAX_DEPTH + 5) + inner + "}" * (MAX_DEPTH + 5)
    out = redact_output({"description": text, "users": [{"displayName": "Priya Privateperson", "isPrivileged": True}]},
                        profile=profile)
    rendered = repr(out)
    assert "hunter2-secret" not in rendered
    assert "priya.private@example.test" not in rendered
    assert "Priya Privateperson" not in rendered


def test_a_shallow_embedded_array_is_still_read_as_structure() -> None:
    assert redact_output({"s": '["Priya.Private@example.test"]'})["s"] != '["Priya.Private@example.test"]'
    assert redact_output({"s": _deep_list(60)})["s"] == _deep_list(60)


def test_real_structure_deeper_than_the_limit_still_fails_closed() -> None:
    with pytest.raises(RedactionDepthError):
        redact_output(_nested_value(MAX_DEPTH + 1, "x"))


def test_a_microsoft_365_display_name_that_is_deep_json_is_text() -> None:
    text = _deep_list(MAX_DEPTH + 20)
    out = redact_output({"users": [{"displayName": text, "userPrincipalName": "priya@example.test"}],
                         "groups": [{"description": text}]})
    assert isinstance(out["users"][0]["displayName"], str)  # a person's name is pseudonymised whatever its shape
    assert out["groups"][0]["description"] == TEXT_PLACEHOLDER


def _protected_deep(depth: int, wrapper: str) -> str:
    """Synthetic: a secret under a credential key and a person under a name key, at the bottom of ``depth`` levels."""
    inner = '{"password": "hunter2-secret", "displayName": "Quentin Quietperson", "note": "ok"}'
    return wrapper * depth + inner + "}" * depth if wrapper == '{"a":' else wrapper * depth + inner + "]" * depth


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("wrapper", ['{"a":', "["])
@pytest.mark.parametrize("depth", [MAX_DEPTH + 1, 100_000])  # walk overflow at 101, json.loads RecursionError at 100000
def test_a_too_deep_string_is_withheld_whole_with_a_visible_marker(profile: str, wrapper: str, depth: int) -> None:
    text = _protected_deep(depth, wrapper)
    out = redact_output({"calendar": {"summary": text}, "s": text}, profile=profile)
    rendered = repr(out)
    assert "hunter2-secret" not in rendered
    assert "Quentin" not in rendered and "Quietperson" not in rendered
    assert out["s"] == TEXT_PLACEHOLDER and out["calendar"]["summary"] == TEXT_PLACEHOLDER


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("depth", [MAX_DEPTH + 1, 100_000])
def test_a_person_known_only_from_a_too_deep_string_is_masked_elsewhere(profile: str, depth: int) -> None:
    """Discovery reads the string without the parser's recursion limit, so its directory person is still protected."""
    record = ('{"userPrincipalName": "zed.zeroone@example.test", "displayName": "Zed Zeroone", '
              '"jobTitle": "Engineer"}')
    text = '{"a":' * depth + record + "}" * depth
    out = redact_output({"blob": text, "report": {"detail": "Escalated to Zed Zeroone by the service desk"}},
                        profile=profile)
    rendered = repr(out)
    assert "Zed Zeroone" not in rendered and "Zeroone" not in rendered
    assert "zed.zeroone@example.test" not in rendered


def test_the_flat_parser_matches_json_loads_and_reads_any_depth() -> None:
    import json

    from azure_tenant_audit.output_redaction import _parse_json_flat

    text = '{"a": [1, -2.5e3, true, false, null, "x\\u00e9\\n", {}, [], {"b": {"c": []}}], "d": " "}'
    flat = _parse_json_flat(text)

    def plain(value: object) -> object:
        if isinstance(value, dict):
            return {k: plain(v) for k, v in value.items()}
        if isinstance(value, list):
            return [plain(v) for v in value]
        raw = getattr(value, "raw", None)
        return json.loads(raw) if raw is not None else value

    assert plain(flat) == json.loads(text)
    deep = _parse_json_flat("[" * 100_000 + '"leaf"' + "]" * 100_000)
    assert isinstance(deep, list)
    for bad in ('{"a" 1}', "[1,]", "[1 2]", '{"a":1', "[NaN]", "[1]x", '{"a":1,}'):
        with pytest.raises(ValueError):
            _parse_json_flat(bad)
