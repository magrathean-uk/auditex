"""Bounded customer-confidential domains; private copy and in-memory use only.

SS 2.3 v3.9.1 uses exact trimmed, lower-case strings, without IDNA or wildcard
semantics. Keep its normalisation independent of the sibling sensitive-users list.
"""
from __future__ import annotations

import hmac
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .operator_lists import parse_operator_list, read_operator_list

BUNDLE_PATH = "operator-inputs/partner-domains.txt"
KEY_PATH = "operator-inputs/partner-domains.key"
ENV_VAR = "AUDITEX_PARTNER_DOMAINS_FILE"
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_HEX_LABEL = re.compile(r"0x[0-9a-f]*", re.ASCII)


class PartnerDomainsError(ValueError):
    """A sanitised usage error, containing neither source text nor a file path."""


def partner_domains_digest(domains: tuple[str, ...], key: bytes) -> str:
    """HMAC-SHA256 of the normalised newline-joined list, without a final newline."""
    if len(key) != 32:
        raise PartnerDomainsError("Partner-domains key must contain 32 bytes.")
    return hmac.new(key, "\n".join(domains).encode("utf-8"), "sha256").hexdigest()


def read_partner_domains_key(run_dir: str | Path) -> bytes:
    """Read the private raw key without following links or opening a special file."""
    key = None
    try:
        from .guarded_io import guard_session
        with guard_session() as context:
            context.bind_run(run_dir)
            key = context._partner_private_keys.get(context._absolute(run_dir))
    except OSError:
        pass
    if key is None:
        raise PartnerDomainsError("Unable to read the private partner-domains key.") from None
    return key


def verify_partner_domains(run_dir: str | Path) -> bool:
    """Support check using the private list and key; false for absent or invalid input.

    This proves consistency with the manifest, not authenticity against a holder
    who can replace the manifest and both private files.
    """
    try:
        from .guarded_io import guard_session
        with guard_session() as context:
            return context.verified_partner_domains(run_dir) is not None
    except (OSError, ValueError, KeyError, TypeError):
        return False


@dataclass(frozen=True)
class PartnerDomains:
    domains: tuple[str, ...] = field(default=(), repr=False)

    def manifest(self, key: bytes = b"") -> dict[str, object]:
        if not self.domains:
            return {"supplied": False}
        return {
            "supplied": True,
            "count": len(self.domains),
            "hmac_sha256": partner_domains_digest(self.domains, key),
        }


def _error(line: int, reason: str) -> PartnerDomainsError:
    return PartnerDomainsError(f"Partner-domains input: line {line}: {reason}.")


def _normalise(entry: str, line: int) -> str:
    if "\x00" in entry:
        raise _error(line, "NUL is not allowed")
    domain = entry.strip()
    if not domain.isascii():
        raise _error(line, "non-ASCII domain; use an ASCII DNS name")
    domain = domain.lower().removesuffix(".")
    labels = domain.split(".")
    if (
        len(domain) > 253 or len(labels) < 2 or labels[-1].isdigit() or _HEX_LABEL.fullmatch(labels[-1])
        or not all(_LABEL.fullmatch(label) for label in labels)
    ):
        raise _error(line, "invalid DNS domain name")
    return domain


def parse_partner_domains(data: bytes) -> PartnerDomains:
    """Validate captured input bytes without reopening the source."""
    return PartnerDomains(parse_operator_list(data, _normalise, _error, "a domain"))


def load_partner_domains(path: str | Path | None = None) -> PartnerDomains:
    """Open once, read only, before collection. An explicit path wins over the environment."""
    selected = path if path is not None else (os.environ.get(ENV_VAR) or None)
    if selected is None:
        return PartnerDomains()
    from .guarded_io import UnsafeRunFileError
    try:
        data = read_operator_list(selected, "partner-domains", _error)
    except UnsafeRunFileError:
        raise _error(1, "unable to read a regular local file") from None
    return parse_partner_domains(data)
