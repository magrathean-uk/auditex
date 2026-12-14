# Auditex

Use offline fixtures for development. Keep audit, reporting, export and comparison operations read-only. Never retrieve message bodies or file contents as part of a tenant audit. Keep response features confined to a separately authorised lab. Preserve the owner-controlled legal files.

Start in `src/auditex/` for product interfaces and reporting. The Microsoft 365 engine is in `src/azure_tenant_audit/`. Check the relevant output contract before changing fields that customers consume. Preserve the difference between an absent measurement, an inapplicable rule and a failed check.

## Verification

From the repository root use the project's Python environment. Run `python -m pytest tests/test_cli.py -k offline` for the focused CLI cases. For a rule change check the generated pack for drift using the repository's generator and tests. Inspect the Make targets before an integrated run. Keep normal tests, external acceptance vectors and release checks separate.

Read documentation edits in full. Sign commits and check the staged changes with `gitleaks git --pre-commit --staged --redact --no-banner`. Keep planning tags local.

Report fixture provenance, the changed output and any unavailable acceptance inputs. Keep customer bundles, local environment files, datasets and model weights outside commits. Never substitute a live tenant for missing fixtures.
