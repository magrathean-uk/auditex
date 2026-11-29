"""Map upstream Rego rows to the reporters' displayed Result literals."""


def cisa_class(row: dict, *, provider: str, missing_commands: bool = False,
               malformed: bool = False, deleted: bool = False) -> str:
    """Return a reporter Result; caller supplies ScubaGear control overlays."""
    if provider not in {"scubagear", "scubagoggles"}:
        raise ValueError("unknown provider")
    if provider == "scubagear":
        if malformed:
            return "Error"
        if deleted:
            return "-"
        if missing_commands:
            return "Error"
    criticality = row["Criticality"].lower()
    met = row["RequirementMet"]
    if type(met) is not bool:
        raise ValueError("RequirementMet must be a boolean")
    if provider == "scubagoggles":
        if "3rd party" in criticality or "not-implemented" in criticality:
            return "N/A"
        if row.get("NoSuchEvent", False):
            return "No events found"
    if met:
        return "Pass"
    if criticality == "should" or (provider == "scubagoggles" and criticality == "may"):
        return "Warning"
    if provider == "scubagear" and criticality.endswith(("3rd party", "not-implemented")):
        return "N/A"
    return "Fail"
