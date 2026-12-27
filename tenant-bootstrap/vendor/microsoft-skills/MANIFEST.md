# Microsoft Agent Skills Vendor Manifest

Source:

- Site: https://microsoft.github.io/skills/
- Repository: https://github.com/microsoft/skills
- Vendored commit recorded by the project: `a50fc3f32c922763fef923d8ce4623fd5badbf73`
- License: MIT, copied to `tenant-bootstrap/vendor/microsoft-skills/LICENSE`
- Vendored on: 2026-04-16
- Last refreshed on: 2026-12-26
- Remediated packaging pass: 2026-04-18

## Layout retained in this product tree

This repository keeps a curated subset only. It does not carry the full upstream repository.

- `ALL-SKILLS-CATALOG.md`: generated catalog for the retained skills.
- `skills/`: retained core Microsoft agent skills used by the tenant-auditor workflow.
- `plugins/azure-sdk-python/skills/`: retained Python agent/authentication skills.
- `plugins/azure-skills/skills/`: retained Azure operations skills.

Retained `SKILL.md` count: 10.

## Selected skills

Core selected skills:

- `skills/microsoft-docs`
- `skills/mcp-builder`
- `skills/entra-agent-id`

Python / agent selected skills:

- `plugins/azure-sdk-python/skills/azure-identity-py`
- `plugins/azure-sdk-python/skills/m365-agents-py`
- `plugins/azure-sdk-python/skills/agent-framework-azure-ai-py`

Azure operations selected skills:

- `plugins/azure-skills/skills/entra-app-registration`
- `plugins/azure-skills/skills/azure-diagnostics`
- `plugins/azure-skills/skills/azure-compliance`
- `plugins/azure-skills/skills/microsoft-foundry`

## Removed upstream

The refresh of 26 December 2026 followed upstream and removed the skill `azure-rbac` and the two
`references/acceptance-criteria.md` files of `entra-agent-id` and `mcp-builder`.

A retained `SKILL.md` can name files that are not in this subset. `microsoft-foundry` asks for its dependency set-up
script first; that script installs tools, and it is left out on purpose.

## Notice handling

The retained Microsoft material is MIT-licensed. The license text is copied in this directory and the component is listed in `NOTICE` and `docs/legal/third-party-notices.md`.

`skills/mcp-builder` comes from `anthropics/skills` (Apache License 2.0, Anthropic, PBC). Upstream removed the licence file from its copy; it is kept here as `skills/mcp-builder/LICENSE.txt`.

## Local modifications

- `skills/mcp-builder/scripts/requirements.txt`: MAGRATHEAN UK LTD raised the declared versions to `anthropic>=2.25.0,<3` and `mcp>=2.4.1,<3` (upstream: `anthropic>=0.39.0`, `mcp>=1.1.0`), and added a comment line marking the change.
- `skills/mcp-builder/scripts/connections.py`: MAGRATHEAN UK LTD ported it to version 2 of the MCP SDK (`streamable_http_client` with its own HTTP client, `input_schema`), made it return tool results as plain data, which `evaluation.py` can write as JSON, and added a comment line marking the change.
- `skills/mcp-builder/scripts/evaluation.py`: MAGRATHEAN UK LTD removed one blank line among the imports and passed `strict=False` to a `zip` call, which is what it does without it, and added a comment line marking the change.
- `skills/mcp-builder/LICENSE.txt`: added; it is not in the upstream commit.

Reapply or drop these changes after a refresh, and keep this list current.

## Refresh command

Refresh outside the product tree first, then copy only the selected subset needed by Auditex:

```bash
rm -rf /tmp/microsoft-skills
git clone --depth 1 https://github.com/microsoft/skills.git /tmp/microsoft-skills
git -C /tmp/microsoft-skills rev-parse HEAD
```

After refresh:

1. Copy only selected `SKILL.md` files and required reference files.
2. Keep `LICENSE` beside the vendored subset and `LICENSE.txt` in `skills/mcp-builder`.
3. Regenerate `ALL-SKILLS-CATALOG.md` from retained files only.
4. Update this manifest, `NOTICE` and `docs/legal/third-party-notices.md` if the source commit, retained set or local modifications change.
