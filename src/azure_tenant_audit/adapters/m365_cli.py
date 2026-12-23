from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..secret_hygiene import redact_command_string
from .base import Adapter, AdapterMetadata
from .read_guard import CommandRefused, check_command, refusal_response

# Error of every command handed to the adapter: the CLI for Microsoft 365 is no longer used for live collection.
M365_CLI_NOT_USED = "m365_cli_not_used"


class M365CLIAdapter(Adapter):
    """The CLI for Microsoft 365 (``m365``) adapter, kept by name so old bundles and callers still resolve it.

    It never starts ``m365`` (DEC-108 D2): Exchange is read by exchange_policy with the reader app's certificate.
    """

    metadata = AdapterMetadata(
        name="m365_cli",
        auth_requirements=(),
        tool_dependencies=(),
    )

    def dependency_check(self) -> bool:
        # The CLI for Microsoft 365 is no longer a dependency of any audit (DEC-108 D2).
        return False

    def run(
        self,
        command: str,
        log_event: Callable[[str, str, dict[str, Any] | None], None] | None = None,
    ) -> dict[str, Any]:
        """Never starts ``m365``: Microsoft 365 audits read only with the reader app's certificate (DEC-107).

        A command off the read allowlist is still refused and logged first, as by every adapter. Any other answer is
        a ``command_not_found`` error, the same class a machine without ``m365`` gave, so a caller that falls back
        to Microsoft Graph still does.
        """
        safe_command = redact_command_string(command)
        try:
            check_command(self.name, command)
        except CommandRefused as exc:
            if log_event:
                log_event(
                    "command.refused",
                    "Command refused before execution: not on the read allowlist",
                    {"adapter": self.name, "command": safe_command, "reason": exc.reason},
                )
            return refusal_response(safe_command, exc)
        return {
            "error": M365_CLI_NOT_USED,
            "error_class": "command_not_found",
            "command": safe_command,
            "source": "command",
        }
