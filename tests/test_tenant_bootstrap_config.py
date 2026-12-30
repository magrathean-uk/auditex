from __future__ import annotations

import json
from pathlib import Path

CONFIG_PATH = Path("tenant-bootstrap/config.example.json")


def _load_config() -> dict:
    return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))


def _generated_internal_aliases(cfg: dict) -> set[str]:
    aliases = {
        cfg["actors"]["dailyUser"],
        cfg["actors"]["namedAdmin"],
        *cfg["actors"]["breakGlassUsers"],
    }
    for department, count in cfg["departmentDistribution"].items():
        prefix = department.lower()
        for index in range(1, count + 1):
            aliases.add(f"{prefix}.{index:02d}.staff")
    return aliases


def test_bootstrap_actor_aliases_match_generated_users() -> None:
    cfg = _load_config()
    aliases = _generated_internal_aliases(cfg)

    for alias in cfg["actors"]["copilotPilotUsers"] + cfg["actors"]["reportingUsers"]:
        assert alias in aliases
