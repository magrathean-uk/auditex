"""What a run set out to read: every text that calls a run complete says so only for this."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from azure_tenant_audit.collectors._retired_cli import RETIRED_COLLECTORS
from azure_tenant_audit.resources import load_json_resource

if TYPE_CHECKING:
    from .run_bundle import RunBundle

PROBE_RESULT = (
    "access check only, no audit result. A probe reads a few rows to test which surfaces it can read, and it judges no rule, "
    "so it says nothing about the settings of the tenant. Run an audit for that."
)


def collector_definitions() -> dict[str, Any]:
    return (load_json_resource("configs/collector-definitions.json", default={}) or {}).get("collectors", {})


def selectable_collectors(platform: str, definitions: Mapping[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    """Every collector a run of this platform can select, with its definition where one is recorded. One that is off by
    default (``enabled`` is false) counts: it reads an area that nothing else does. A retired one, which reads nothing, does
    not; a run that still names one counts it as selected."""
    if platform == "google_workspace":
        from .google_workspace.collectors import REGISTRY

        return {name: {} for name in REGISTRY}
    if platform != "m365":
        return {}
    rows = collector_definitions() if definitions is None else definitions
    return {name: row for name, row in rows.items() if isinstance(row, dict) and name not in RETIRED_COLLECTORS}


@dataclass(frozen=True)
class RunScope:
    """``selected`` is every collector the run has a record of, ``()`` when it records none. ``left_out`` are the other
    collectors of the platform and ``opt_in`` those among them that are off by default. ``probe``: the run only tested
    access and judged nothing, and its selection is one of surfaces."""

    selected: tuple[str, ...] = ()
    left_out: tuple[str, ...] = ()
    opt_in: tuple[str, ...] = ()
    probe: bool = False

    @property
    def total(self) -> int:
        return len(self.selected) + len(self.left_out)

    @property
    def names_left_out(self) -> str:
        """The collectors left out, by name: nothing in a report on the run speaks about what they read."""
        default = [name for name in self.left_out if name not in self.opt_in]
        opt_in = f"opt-in: {', '.join(self.opt_in)}" if self.opt_in else ""
        return f"{', '.join(default)} ({opt_in})" if default and opt_in else ", ".join(default) or opt_in

    @property
    def note(self) -> str:
        """One sentence for a format that states whether the coverage of the run was complete, ``""`` when it was."""
        if self.probe:
            return PROBE_RESULT[0].upper() + PROBE_RESULT[1:]
        if self.left_out:
            return f"{len(self.selected)} of {self.total} collectors were selected. Not selected: {self.names_left_out}."
        return "" if self.selected else "The run does not record which collectors it selected."


def collector_names(value: Any) -> list[str]:
    """The collector names of a list of names, or of rows that name one."""
    rows = value if isinstance(value, list) else []
    named = (row.get("name") or row.get("collector") if isinstance(row, Mapping) else row for row in rows)
    return [name for name in named if isinstance(name, str) and name]


def selected_collectors(bundle: RunBundle) -> list[str]:
    """Every collector the run set out to read. ``selected_collectors`` of the manifest leaves out one that a preflight
    found blocked, and after a resume it holds only those of the last session; both are in the summary or the plan."""
    manifest = bundle.manifest()
    _, handling = bundle.data_handling()
    _, preflight = bundle.preflight_plan()
    recorded: Iterable[Any] = (manifest.get("selected_collectors"), manifest.get("collectors"),
                               handling.get("collectors") if isinstance(handling, Mapping) else None)
    names = [name for source in recorded for name in collector_names(source)]
    known = {*selectable_collectors(str(manifest.get("platform") or "m365")), *RETIRED_COLLECTORS}
    carried = (bundle.summary().get("collectors"), preflight.get("skipped_collectors") if isinstance(preflight, Mapping) else None)
    names.extend(name for source in carried for name in collector_names(source) if name in known)
    return list(dict.fromkeys(names))


def run_scope(bundle: RunBundle) -> RunScope:
    manifest = bundle.manifest()
    selected = selected_collectors(bundle)
    if manifest.get("probe_mode"):
        return RunScope(selected=tuple(selected), probe=True)
    catalogue = selectable_collectors(str(manifest.get("platform") or "m365")) if selected else {}
    left_out = tuple(name for name in catalogue if name not in selected)
    return RunScope(tuple(selected), left_out, tuple(name for name in left_out if catalogue[name].get("enabled") is False))
