"""Token inspection for the run's auth context, with no product dependency.

The engine never reads a saved sign-in (DEC-107: the reader app's certificate is the only credential); these functions
only decode the claims of a token the run already holds.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from typing import Any

from .secret_hygiene import sanitize_token_claims
from .utils import parse_csv_list


def b64url_json(segment: str) -> dict[str, Any]:
    if not segment:
        return {}
    padding = "=" * ((4 - len(segment) % 4) % 4)
    raw = base64.urlsafe_b64decode(segment + padding)
    decoded = json.loads(raw.decode("utf-8"))
    return decoded if isinstance(decoded, dict) else {}


def iso_from_epoch(value: Any) -> str | None:
    try:
        epoch = int(value)
    except (TypeError, ValueError):
        return None
    return datetime.fromtimestamp(epoch, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def inspect_token_claims(token: str, *, include_raw_claims: bool = False) -> dict[str, Any]:
    token = token.strip()
    if token.lower().startswith("bearer "):
        token = token.split(" ", 1)[1].strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("token is not a JWT")
    if not all(parts):
        raise ValueError("token is not a complete JWT")
    payload = b64url_json(parts[1])
    delegated_scopes = sorted(parse_csv_list(str(payload.get("scp", "")).replace(" ", ",")) or [])
    app_roles = sorted(str(item) for item in payload.get("roles", []) if isinstance(item, str))
    result = {
        "tenant_id": payload.get("tid"),
        "audience": payload.get("aud"),
        "app_id": payload.get("appid") or payload.get("azp"),
        "subject": payload.get("sub"),
        "user_principal_name": payload.get("upn") or payload.get("preferred_username"),
        "delegated_scopes": delegated_scopes,
        "app_roles": app_roles,
        "issued_at_utc": iso_from_epoch(payload.get("iat")),
        "not_before_utc": iso_from_epoch(payload.get("nbf")),
        "expires_at_utc": iso_from_epoch(payload.get("exp")),
    }
    if include_raw_claims:
        result["raw_claims"] = payload
    return sanitize_token_claims(result)
