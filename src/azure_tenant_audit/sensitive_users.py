"""Bounded local operator input. Addresses must never enter evidence or diagnostics."""
from __future__ import annotations

import hmac
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .operator_lists import parse_operator_list, read_operator_list

BUNDLE_PATH = "operator-inputs/sensitive-users.txt"
KEY_PATH = "operator-inputs/sensitive-users.key"
ENV_VAR = "AUDITEX_SENSITIVE_USERS_FILE"
_LOCAL = re.compile(r"[a-z0-9!#$%&'*+/=?^_`{|}~.-]+", re.ASCII)
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)


class SensitiveUsersError(ValueError):
    """A sanitised usage error, containing neither source text nor a file path."""


def sensitive_users_digest(addresses: tuple[str, ...], key: bytes) -> str:
    """HMAC-SHA256 of the normalised newline-joined list, without a final newline."""
    if len(key) != 32:
        raise SensitiveUsersError("Sensitive-users key must contain 32 bytes.")
    return hmac.new(key, "\n".join(addresses).encode("utf-8"), "sha256").hexdigest()


def read_sensitive_users_key(run_dir: str | Path) -> bytes:
    """Read the private raw key without following links or opening a special file."""
    failed = False
    key = None
    try:
        from .guarded_io import guard_session
        with guard_session() as context:
            context.bind_run(run_dir)
            key = context._private_keys.get(context._absolute(run_dir))
    except OSError:
        failed = True
    if failed or key is None:
        raise SensitiveUsersError("Unable to read the private sensitive-users key.") from None
    return key


def verify_sensitive_users(run_dir: str | Path) -> bool:
    """Support check using the private list and key; false for absent or invalid input.

    This proves consistency with the manifest, not authenticity against a holder
    who can replace the manifest and both private files.
    """
    try:
        from .guarded_io import guard_session
        with guard_session() as context:
            return context.verified_sensitive_users(run_dir) is not None
    except (OSError, ValueError, KeyError, TypeError):
        return False


@dataclass(frozen=True)
class SensitiveUsers:
    addresses: tuple[str, ...] = field(default=(), repr=False)

    def manifest(self, key: bytes = b"") -> dict[str, object]:
        if not self.addresses:
            return {"supplied": False}
        return {
            "supplied": True,
            "count": len(self.addresses),
            "hmac_sha256": sensitive_users_digest(self.addresses, key),
        }


def _error(line: int, reason: str) -> SensitiveUsersError:
    return SensitiveUsersError(f"Sensitive-users input: line {line}: {reason}.")


def _normalise(entry: str, line: int) -> str:
    if "\x00" in entry:
        raise _error(line, "NUL is not allowed")
    parts = entry.split(";")
    if len(parts) > 2:
        raise _error(line, "ambiguous name and e-mail entry")
    address = parts[-1].strip().lower()
    local, sep, domain = address.rpartition("@")
    if (
        not sep or len(address) > 254 or not 1 <= len(local) <= 64
        or not _LOCAL.fullmatch(local) or local.startswith(".") or local.endswith(".") or ".." in local
        or len(domain) > 253 or "." not in domain
        or not all(_LABEL.fullmatch(label) for label in domain.split("."))
    ):
        raise _error(line, "invalid e-mail address")
    return address


def parse_sensitive_users(data: bytes) -> SensitiveUsers:
    """Validate and normalise captured input bytes without reopening a file."""
    return SensitiveUsers(parse_operator_list(data, _normalise, _error, "an e-mail"))


def load_sensitive_users(path: str | Path | None = None) -> SensitiveUsers:
    """Open once, read only, before collection. An explicit path wins over the environment."""
    selected = path if path is not None else (os.environ.get(ENV_VAR) or None)
    if selected is None:
        return SensitiveUsers()
    return parse_sensitive_users(read_operator_list(selected, "sensitive-users", _error))
