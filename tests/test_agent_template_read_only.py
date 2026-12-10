"""The shipped agent template and operator skill never invite a tenant write."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "agent" / "tenant-audit-skill.json"


def test_agent_template_actions_are_read_only_auditex_commands() -> None:
    data = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    for action in data["actions"]:
        command = action["command_template"]
        assert "tenant-bootstrap" not in command, action["name"]
        assert "bootstrap" not in action["name"], action["name"]
        assert "writes" not in action["description"].lower(), action["name"]
        assert command.startswith(("auditex ", "ls ")), action["name"]


def test_agent_template_states_read_only_first() -> None:
    data = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    assert data["notes"][0].startswith("Every action is read-only")


def test_shipped_prompt_and_skill_state_read_only_before_lab_seeding() -> None:
    for path in (ROOT / "agent" / "agent-prompt.md", ROOT / "skills" / "auditex-operator" / "SKILL.md"):
        text = path.read_text(encoding="utf-8")
        assert "read-only" in text, path.name
        assert text.index("read-only") < text.index("tenant-bootstrap"), path.name
        assert "must never run" in text, path.name
