"""Tenant free text that looks like deeply nested JSON is one opaque text value, never a refused export (GWS round 2, C1).

Synthetic values only. The depth guard still holds for structure the product builds.
"""
from __future__ import annotations

import pytest

from azure_tenant_audit.output_redaction import (
    MAX_DEPTH,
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
    assert isinstance(out["s"], str) and isinstance(out["calendar"]["summary"], str)
    assert set(out["s"]) <= set("[]")  # nothing dropped silently: the text is still there, as text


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
    assert set(out["groups"][0]["description"]) <= set("[]")
