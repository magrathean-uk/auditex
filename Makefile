PYTHON := $(shell ./scripts/select-python.sh)
VENV ?= .venv

.PHONY: test
test:
	$(PYTHON) -m pytest

.PHONY: value-rule-acceptance
value-rule-acceptance:
	@if [ -z "$$AUDITEX_REPLAY_KIT" ] && [ -n "$$AUDITEX_TEST_VALUE_RULE_VECTORS_V391" ]; then \
		test -f "$$AUDITEX_TEST_VALUE_RULE_VECTORS_V391" || { echo "make value-rule-acceptance: AUDITEX_TEST_VALUE_RULE_VECTORS_V391 names a missing file: $$AUDITEX_TEST_VALUE_RULE_VECTORS_V391" >&2; exit 2; }; \
		$(PYTHON) -m pytest tests/test_value_rules_replay.py -m value_rule_acceptance -p no:cacheprovider -q -s -o addopts= && \
		$(PYTHON) -m pytest tests/test_value_rules_contract.py -p no:cacheprovider -q -s -o addopts=; \
	else \
		$(PYTHON) -m pytest tests/test_value_rule_replay_kit.py -m value_rule_acceptance -p no:cacheprovider -q -s -o addopts= && \
		$(PYTHON) -m pytest tests/test_value_rules_contract.py -k 'not test_all_external_final_vectors_have_valid_contracts' -p no:cacheprovider -q -s -o addopts=; \
	fi

# Run the rule and explainer acceptance jobs serially.
.PHONY: acceptance
acceptance: value-rule-acceptance
	for chunk in 00 01 02 03; do \
		PYTHONPATH="$$PWD/src" perl -e 'alarm 300; exec @ARGV' $(PYTHON) -B -I -m pytest tests/explainer_checks/test_mutation.py -m explainer_acceptance -k "chunk-$$chunk" -p no:cacheprovider -q -s -o addopts= || exit 1; \
	done
	PYTHONPATH="$$PWD/src" perl -e 'alarm 300; exec @ARGV' $(PYTHON) -B -I -m pytest tests/test_explainer_integration.py -m explainer_acceptance -k twins -p no:cacheprovider -q -s -o addopts=
	PYTHONPATH="$$PWD/src" perl -e 'alarm 300; exec @ARGV' $(PYTHON) -B -I -m pytest tests/test_explainer_integration.py -m explainer_acceptance -k byte_identical -p no:cacheprovider -q -s -o addopts=

# Ruff is pinned once, in the `dev` extra of pyproject.toml, at the .pre-commit-config.yaml hook
# version; the rule set and target version come from [tool.ruff] there. Lookup order: RUFF, .venv,
# the make audit-deps tool environment, then PATH.
RUFF_VERSION = $(shell sed -n 's/^ *"ruff==\([0-9.]*\)".*/\1/p' pyproject.toml)
RUFF_HOOK_VERSION = $(shell sed -n '/astral-sh\/ruff-pre-commit/{n;s/^ *rev: *v//p;}' .pre-commit-config.yaml)
RUFF ?= $(firstword $(wildcard $(VENV)/bin/ruff $(AUDIT_DEPS_DIR)/tool/bin/ruff) ruff)

.PHONY: lint
lint:
	$(PYTHON) -m compileall -q src tests
	@test -n "$(RUFF_VERSION)" && test "$(RUFF_VERSION)" = "$(RUFF_HOOK_VERSION)" || { echo "make lint: the Ruff pin in pyproject.toml ($(RUFF_VERSION)) must equal the .pre-commit-config.yaml hook version ($(RUFF_HOOK_VERSION))" >&2; exit 2; }
	@command -v "$(RUFF)" >/dev/null 2>&1 || { echo "make lint: Ruff $(RUFF_VERSION) not found; install the dev extra (.venv/bin/python -m pip install -e '.[dev]') or put ruff $(RUFF_VERSION) on PATH" >&2; exit 2; }
	@found="$$("$(RUFF)" --version 2>/dev/null)"; test "$$found" = "ruff $(RUFF_VERSION)" || { echo "make lint: Ruff $(RUFF_VERSION) is required, $(RUFF) reports '$$found'; install the dev extra (.venv/bin/python -m pip install -e '.[dev]')" >&2; exit 2; }
	"$(RUFF)" check .

# Local fuzz harnesses (fuzz/README.md): each target for 30 s, Atheris when installed, else the fallback engine.
# A crash not listed in fuzz/known-crashes.txt fails the target. Output goes to fuzz/out/smoke (git-ignored).
FUZZ_SMOKE_TARGETS = graph_normalise google_normalise offline_replay bundle_verify assessment_import report_render mcp_inputs cli_redaction

.PHONY: fuzz-smoke
fuzz-smoke:
	rm -rf fuzz/out/smoke
	status=0; for target in $(FUZZ_SMOKE_TARGETS); do \
		$(PYTHON) fuzz/run.py $$target --seconds 30 --corpus fuzz/out/smoke/corpus/$$target --crashes fuzz/out/smoke/crashes/$$target || status=1; \
	done; exit $$status

.PHONY: sample
sample: source-roots
	$(PYTHON) -m azure_tenant_audit --offline --tenant-name sample --sample examples/sample_audit_bundle/sample_result.json

# The reader app with its certificate (docs/guides/reader-app-permissions.md); no sign-in window opens.
.PHONY: audit-full
audit-full:
	@AUDITEX_PYTHON="$(PYTHON)" ./scripts/tenant-audit-full --tenant-id "$(TENANT_ID)" --tenant-name "$(TENANT_NAME)" --client-id "$(CLIENT_ID)" \
		--certificate-path "$(CERTIFICATE_PATH)" --certificate-thumbprint "$(CERTIFICATE_THUMBPRINT)"

.PHONY: install
install:
	@test -x "$(VENV)/bin/python" || $(PYTHON) -m venv "$(VENV)"
	"$(VENV)/bin/python" -m pip install -e ".[test]"

.PHONY: bootstrap
bootstrap:
	@./scripts/bootstrap-local-tools.sh

.PHONY: setup
setup:
	@auditex setup

.PHONY: doctor
doctor:
	@auditex doctor


AUDIT_DEPS_DIR ?= build/audit-deps
AUDIT_DEPS_IGNORE ?= scripts/audit-deps-ignore.json
# Pins PyPI publishes as a source archive only (no wheel): uv may prepare their metadata from the sdist, which runs
# the package's build backend metadata hook but compiles nothing. Every other package must resolve from wheels.
AUDIT_DEPS_SOURCE_ONLY ?= llama-cpp-python

# Resolves the base install and every extra declared in pyproject.toml (read from it, so a new extra
# is never skipped) to a pinned list with uv for the running interpreter and platform (metadata only:
# --only-binary :all: forbids source distribution builds; no install into $(VENV)), then audits each list with
# pip-audit --no-deps --disable-pip. pip-audit lives in the dev extra and runs from a tool
# environment under $(AUDIT_DEPS_DIR), never from $(VENV). Stale lists are removed first
# so earlier pins never steer resolution; ignore entries need id, package, reason and decision (a DECISIONS.md id).
.PHONY: audit-deps
audit-deps:
	@set -eu; \
		command -v uv >/dev/null 2>&1 || { echo "uv is required for audit-deps (brew install uv)" >&2; exit 2; }; \
		out="$(AUDIT_DEPS_DIR)"; \
		mkdir -p "$$out"; \
		rm -f "$$out"/*.txt; \
		sdist_ok=""; for pkg in $(AUDIT_DEPS_SOURCE_ONLY); do sdist_ok="$$sdist_ok --no-binary $$pkg"; done; \
		resolve() { name=$$1; shift; uv pip compile --quiet --only-binary :all: $$sdist_ok --no-header --no-annotate --python "$(PYTHON)" "$$@" pyproject.toml -o "$$out/$$name.txt" || { echo "audit-deps: metadata-only resolution of $$name failed (only $(AUDIT_DEPS_SOURCE_ONLY) may resolve from a source archive; any other dependency without a wheel needs a pin change)" >&2; exit 1; }; }; \
		resolve base; \
		extras=$$($(PYTHON) -c 'import tomllib; print(" ".join(tomllib.load(open("pyproject.toml", "rb"))["project"]["optional-dependencies"]))'); \
		test -n "$$extras" || { echo "audit-deps: no extras read from pyproject.toml" >&2; exit 1; }; \
		for extra in $$extras; do resolve "$$extra" --extra "$$extra"; done; \
		test -x "$$out/tool/bin/python" || uv venv --quiet --python "$(PYTHON)" "$$out/tool"; \
		uv pip install --quiet --python "$$out/tool/bin/python" -r "$$out/dev.txt"; \
		ignores=$$($(PYTHON) -c 'import json, pathlib, sys; p = pathlib.Path(sys.argv[1]); rows = json.loads(p.read_text(encoding="utf-8")) if p.exists() else []; [sys.exit("ignore entry needs id, package, reason, decision: %r" % r) for r in rows if not all(r.get(k) for k in ("id", "package", "reason", "decision"))]; print(" ".join("--ignore-vuln " + r["id"] for r in rows))' "$(AUDIT_DEPS_IGNORE)"); \
		status=0; \
		for list in "$$out"/*.txt; do \
			echo "== pip-audit $$(basename $$list)"; \
			"$$out/tool/bin/pip-audit" --no-deps --disable-pip --progress-spinner off $$ignores -r "$$list" || status=1; \
		done; \
		exit $$status

.PHONY: release-check
release-check:
	@test -z "$$(git status --porcelain)" || { echo "make release-check: uncommitted changes or untracked files; the checks run on the working tree but release-archive and dist package HEAD, so commit them first" >&2; exit 2; }
	$(MAKE) lint
	$(MAKE) test
	$(MAKE) acceptance
	$(MAKE) contract-smoke
	$(MAKE) release-archive
	$(MAKE) repro-check
	$(PYTHON) scripts/generate-rule-packs.py --check
	$(PYTHON) scripts/generate-report-tokens.py --check
	$(PYTHON) scripts/generate-field-names.py --check
	./scripts/oss-taint-scan.sh
	gitleaks dir . --no-banner --redact

# The setuptools pin in the `test` extra (installed by make install) is the only builder release-archive and dist use.
SETUPTOOLS_VERSION = $(shell sed -n 's/^ *"setuptools==\([0-9.]*\)".*/\1/p' pyproject.toml)
CHECK_SETUPTOOLS = found=$$($(PYTHON) -c 'import setuptools; print(setuptools.__version__)' 2>/dev/null) || found=; \
	test -n "$(SETUPTOOLS_VERSION)" && test "$$found" = "$(SETUPTOOLS_VERSION)" || { echo "make $@: setuptools $(SETUPTOOLS_VERSION) is required in $(PYTHON), found '$${found:-none}'; run make install" >&2; exit 2; }

.PHONY: release-archive
release-archive:
	@set -eu; \
		$(CHECK_SETUPTOOLS); \
		dir=$$(mktemp -d "$${TMPDIR:-/tmp}/auditex-archive.XXXXXX"); \
		trap 'rm -rf "$$dir" 2>/dev/null || echo "warning: could not remove $$dir" >&2' 0; \
		trap 'exit 1' HUP INT TERM; \
		git archive HEAD > "$$dir/source.tar"; \
		tar -tf "$$dir/source.tar" > "$$dir/files"; \
		if grep -E '(^build/|(^|/)[^/]*[.]egg-info/)' "$$dir/files"; then \
			echo "Archive contains build or egg-info directory" >&2; exit 1; \
		fi; \
		mkdir "$$dir/source" "$$dir/wheel"; \
		tar -xf "$$dir/source.tar" -C "$$dir/source"; \
		$(PYTHON) -m pip wheel --no-deps --no-build-isolation --no-index --wheel-dir "$$dir/wheel" "$$dir/source"; \
		$(PYTHON) scripts/check-archive-wheel.py "$$dir/source/src" "$$dir"/wheel/*.whl

# The artefacts land in $(DIST_DIR): the wheel, the sdist, a CycloneDX SBOM for each (<artefact>.cdx.json) and
# SHA256SUMS over those four. Earlier auditex artefacts, SBOMs and SHA256SUMS there are removed first, so the folder
# holds only this build (release smoke takes every wheel and sdist in it).
DIST_DIR ?= dist

.PHONY: dist
dist:
	@set -eu; \
		$(CHECK_SETUPTOOLS); \
		dir=$$(mktemp -d "$${TMPDIR:-/tmp}/auditex-dist.XXXXXX"); \
		trap 'rm -rf "$$dir" 2>/dev/null || echo "warning: could not remove $$dir" >&2' 0; \
		trap 'exit 1' HUP INT TERM; \
		git archive HEAD > "$$dir/source.tar"; \
		mkdir "$$dir/source" "$$dir/artifacts"; \
		umask 022; \
		tar -xf "$$dir/source.tar" -C "$$dir/source"; \
		chmod -R u=rwX,go=rX "$$dir/source"; \
		: "$${SOURCE_DATE_EPOCH:=$$(git show -s --format=%ct HEAD)}"; export SOURCE_DATE_EPOCH; \
		commit=$$(git rev-parse HEAD); \
		cd "$$dir/source"; \
		$(abspath $(PYTHON)) -c 'import setuptools.build_meta as b, sys; b.build_sdist(sys.argv[1])' "$$dir/artifacts"; \
		$(abspath $(PYTHON)) "$(CURDIR)/scripts/check-reproducible-build.py" --normalise-sdist "$$dir"/artifacts/*.tar.gz "$$SOURCE_DATE_EPOCH"; \
		$(abspath $(PYTHON)) -c 'import setuptools.build_meta as b, sys; b.build_wheel(sys.argv[1])' "$$dir/artifacts"; \
		set -- "$$dir"/artifacts/*.whl; test -f "$$1"; \
		set -- "$$dir"/artifacts/*.tar.gz; test -f "$$1"; \
		$(abspath $(PYTHON)) "$(CURDIR)/scripts/generate-release-sbom.py" "$$dir/artifacts" "$$SOURCE_DATE_EPOCH" "$$commit"; \
		mkdir -p "$(abspath $(DIST_DIR))"; \
		rm -f "$(abspath $(DIST_DIR))"/auditex-*.whl "$(abspath $(DIST_DIR))"/auditex-*.tar.gz \
			"$(abspath $(DIST_DIR))"/auditex-*.cdx.json "$(abspath $(DIST_DIR))"/SHA256SUMS; \
		cp "$$dir"/artifacts/* "$(abspath $(DIST_DIR))/"

# Builds the wheel and sdist, then checks their metadata and README rendering as PyPI will (twine check). Twine is
# in the dev extra (make audit-deps installs it into the tool environment). Nothing is uploaded.
TWINE ?= $(firstword $(wildcard $(VENV)/bin/twine $(AUDIT_DEPS_DIR)/tool/bin/twine) twine)

# Two plain `make dist` builds of HEAD in fresh clones (the second under umask 077) must give byte-identical wheels,
# sdists, SBOMs and SHA256SUMS. Uses the interpreter make dist checks for the pinned setuptools.
.PHONY: repro-check
repro-check:
	$(PYTHON) scripts/check-reproducible-build.py

# Builds the release files from HEAD, then creates the signed, annotated release tag YYYY.M.N (the calendar version,
# no "v") whose message carries their SHA256SUMS lines (wheel, sdist, both SBOMs), so the tag signature vouches for the
# bytes auditex verify checks. Signs with your git SSH signing setup; pushes nothing (git push origin YYYY.M.N after).
.PHONY: release-tag
release-tag: dist
	$(PYTHON) scripts/release-tag.py create --dist "$(abspath $(DIST_DIR))"

.PHONY: dist-check
dist-check: dist
	@command -v "$(TWINE)" >/dev/null 2>&1 || { echo "make dist-check: twine not found; run make audit-deps (it installs the dev extra into $(AUDIT_DEPS_DIR)/tool) or put twine on PATH" >&2; exit 2; }
	"$(TWINE)" check --strict "$(abspath $(DIST_DIR))"/auditex-*.whl "$(abspath $(DIST_DIR))"/auditex-*.tar.gz

# contract-smoke only: each sample run's collection made a private 32-byte pseudonym key; this asserts it and
# replaces it with a fixed seed derived from the run folder name, through the file the product reads, so pseudonyms in
# the digested artefacts stay byte-stable. The seed is public and protects nothing: it is for these sample runs only.
SMOKE_SEED_PSEUDONYM_KEY = $(PYTHON) -c 'import hashlib, os, sys; run = os.path.normpath(sys.argv[1]); path = os.path.join(run, "operator-inputs", "pseudonym.key"); assert not os.path.islink(path) and os.path.getsize(path) == 32, path; os.unlink(path); seed = hashlib.sha256(b"auditex-contract-smoke\0" + os.path.basename(run).encode()).digest(); fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600); assert os.write(fd, seed) == 32; os.close(fd)'

# Bind the engine targets to this checkout: a shared editable install may point at another checkout (a worktree would
# otherwise test main's code). source-roots prints the resolved roots so the smoke log shows what it ran.
SOURCE_ROOTS_PYTHONPATH = $(CURDIR)/src$(if $(PYTHONPATH),:$(PYTHONPATH))
test acceptance value-rule-acceptance release-check sample contract-smoke source-roots: export PYTHONPATH := $(SOURCE_ROOTS_PYTHONPATH)

.PHONY: source-roots
source-roots:
	@$(PYTHON) -c 'import auditex, azure_tenant_audit, os; print("azure_tenant_audit source root:", os.path.dirname(azure_tenant_audit.__file__)); print("auditex source root:", os.path.dirname(auditex.__file__))'

.PHONY: contract-smoke
contract-smoke: source-roots
	rm -rf outputs/ci-contract outputs/ci-contract-input
	$(PYTHON) -m azure_tenant_audit --offline --as-of 2026-11-11 --sample examples/sample_audit_bundle/sample_result.json --tenant-name ci --run-name contract --out outputs/ci-contract
	$(SMOKE_SEED_PSEUDONYM_KEY) outputs/ci-contract/ci-contract
	$(PYTHON) -c 'import json; from pathlib import Path; run = Path("outputs/ci-contract/ci-contract"); validation = json.loads((run / "validation.json").read_text(encoding="utf-8")); manifest = json.loads((run / "run-manifest.json").read_text(encoding="utf-8")); assert validation["valid"], validation["issues"]; assert manifest["contract_status"] == "valid"; assert (run / "index" / "evidence.sqlite").exists()'
	$(PYTHON) -m azure_tenant_audit --offline --as-of 2026-11-11 --sample examples/sample_audit_bundle/identity_controls_result.json --tenant-name ci --run-name identity-controls --out outputs/ci-contract
	$(SMOKE_SEED_PSEUDONYM_KEY) outputs/ci-contract/ci-identity-controls
	$(PYTHON) -c 'import json; from pathlib import Path; run = Path("outputs/ci-contract/ci-identity-controls"); validation = json.loads((run / "validation.json").read_text(encoding="utf-8")); assert validation["valid"], validation["issues"]; verdicts = {row["control"]: row["verdict"] for row in json.loads((run / "normalized" / "identity_control_verdicts.json").read_text(encoding="utf-8"))["records"]}; assert verdicts == {"cis_v8_mfa_strength": "unknown", "cis_v8_phishing_resistant_mfa": "unknown", "effective_mfa": "not_enforced", "administrator_mfa": "not_enforced", "legacy_authentication_block": "not_blocked", "user_consent": "unrestricted"}, verdicts; rules = {row.get("rule_id") for row in json.loads((run / "findings" / "findings.json").read_text(encoding="utf-8"))}; expected = {"ca.mfa_not_enforced", "ca.admin_mfa_not_enforced", "ca.legacy_auth_not_blocked", "consent_policy.user_consent_unrestricted", "identity.privileged_mfa_not_registered", "identity.user_mfa_not_registered"}; assert expected <= rules, sorted(expected - rules)'
	$(PYTHON) -m azure_tenant_audit --offline --as-of 2026-11-11 --sample examples/sample_audit_bundle/admin_set_result.json --tenant-name ci --run-name admin-set --out outputs/ci-contract
	$(SMOKE_SEED_PSEUDONYM_KEY) outputs/ci-contract/ci-admin-set
	$(PYTHON) -c 'import json; from pathlib import Path; run = Path("outputs/ci-contract/ci-admin-set"); validation = json.loads((run / "validation.json").read_text(encoding="utf-8")); assert validation["valid"], validation["issues"]; records = json.loads((run / "normalized" / "effective_admin_set.json").read_text(encoding="utf-8"))["records"]; summary = next(row for row in records if row["kind"] == "effective_admin_set_summary"); assert summary["state"] == "complete" and summary["global_admin_count"] == 5 and summary["non_user_principal_count"] == 2, summary; rules = {row.get("rule_id") for row in json.loads((run / "findings" / "findings.json").read_text(encoding="utf-8"))}; expected = {"identity.global_admin_sprawl", "identity.global_admin_mfa_not_registered", "identity.admin_holds_productivity_licence", "identity.guest_with_privileged_role", "identity.service_principal_privileged_role", "identity.stale_guest"}; assert expected <= rules, sorted(expected - rules); assert "identity.admin_set_unverified" not in rules and "identity.global_admin_singleton" not in rules'
	$(PYTHON) -m azure_tenant_audit --offline --as-of 2026-11-11 --sample examples/sample_audit_bundle/endpoint_posture_result.json --tenant-name ci --run-name endpoint-posture --out outputs/ci-contract
	$(SMOKE_SEED_PSEUDONYM_KEY) outputs/ci-contract/ci-endpoint-posture
	$(PYTHON) -c 'import json; from pathlib import Path; run = Path("outputs/ci-contract/ci-endpoint-posture"); validation = json.loads((run / "validation.json").read_text(encoding="utf-8")); assert validation["valid"], validation["issues"]; summary = next(row for row in json.loads((run / "normalized" / "device_posture.json").read_text(encoding="utf-8"))["records"] if row["kind"] == "device_posture_summary"); assert summary["encryption_unknown"] == 1 and summary["last_sync_unknown"] == 1 and summary["read_state"] == "collected", summary; rules = {row.get("rule_id") for row in json.loads((run / "findings" / "findings.json").read_text(encoding="utf-8"))}; expected = {"intune.device_encryption_off", "intune.device_jailbroken", "intune.device_stale_sync", "intune.device_os_end_of_life", "intune.compliance_policy_missing_platform", "intune.defender_av_off", "intune.defender_realtime_protection_off", "intune.defender_signatures_stale", "intune_depth.update_ring_deferral_excessive", "exchange.malware_filter_weakened", "exchange.smtp_auth_enabled_tenant_wide", "exchange.dkim_signing_disabled"}; assert expected <= rules, sorted(expected - rules); assert "intune_depth.update_ring_not_assigned" not in rules; ce = {row["control_id"]: row for row in json.loads((run / "reports" / "report-pack.json").read_text(encoding="utf-8"))["baseline_alignment"]["frameworks"]["cyber_essentials"]["controls"]}; assert ce["ce.mp.antimalware"]["status"] == "fail" and ce["ce.sum.supported_software"]["status"] == "fail" and ce["ce.mp.app_allow_listing"]["status"] == "not_assessed", {key: ce[key]["status"] for key in ce if key.startswith(("ce.sum", "ce.mp"))}'
	$(PYTHON) -m azure_tenant_audit --offline --as-of 2026-11-11 --sample examples/sample_audit_bundle/update_rings_missing_result.json --tenant-name ci --run-name update-rings-missing --out outputs/ci-contract
	$(SMOKE_SEED_PSEUDONYM_KEY) outputs/ci-contract/ci-update-rings-missing
	$(PYTHON) -c 'import json; from pathlib import Path; run = Path("outputs/ci-contract/ci-update-rings-missing"); validation = json.loads((run / "validation.json").read_text(encoding="utf-8")); assert validation["valid"], validation["issues"]; rules = {row.get("rule_id") for row in json.loads((run / "findings" / "findings.json").read_text(encoding="utf-8"))}; assert "intune_depth.update_ring_not_assigned" in rules and "intune_depth.update_ring_deferral_excessive" not in rules, sorted(rules)'
	$(PYTHON) -m auditex google run --offline --as-of 2026-11-11 --sample examples/google_workspace_sample.json --domain example.com --tenant-name ci --run-name google --out outputs/ci-contract
	$(SMOKE_SEED_PSEUDONYM_KEY) outputs/ci-contract/ci-google
	$(PYTHON) -c 'import json; from pathlib import Path; run = Path("outputs/ci-contract/ci-google"); validation = json.loads((run / "validation.json").read_text(encoding="utf-8")); assert validation["valid"], validation["issues"]; snapshot = json.loads((run / "normalized" / "snapshot.json").read_text(encoding="utf-8")); assert snapshot["internal_domains_status"] == "known" and snapshot["subject_scope"]["google_drive_posture"] == "admin", snapshot; rules = {row.get("rule_id") for row in json.loads((run / "findings" / "findings.json").read_text(encoding="utf-8"))}; expected = {"google.user_2sv_not_enforced", "google.org_2sv_policy_not_enforced", "google.stale_user", "google.never_logged_in_user", "google.chromeos_device_past_aue", "google.mobile_device_encryption_off", "google.evidence_unknown"}; assert expected <= rules, sorted(expected - rules)'
	$(PYTHON) -c 'from pathlib import Path; from auditex.rule_assessment import assess_run; from azure_tenant_audit.bundle_integrity import verify_bundle_hashes; from azure_tenant_audit.scuba_assessment import validate_assessment, value_rule_verdict; run = Path("outputs/ci-contract/ci-google"); assessment = assess_run(run); validate_assessment(assessment); rows = assessment["policies"]; assert (len(rows), assessment["totals"]["rule_answered"], sum(r["reason"] == "rule_not_implemented" for r in rows)) == (138, 138, 0), assessment["totals"]; assert {value_rule_verdict(r) for r in rows} == {"met", "not_met", "not_assessed", "not_applicable"}; assert all(r["rule_precheck"]["cell"] is not None for r in rows); assert assessment["endpoint_host"] == "none"; assert verify_bundle_hashes(run)["status"] == "verified"; print("Google Workspace: 138 value-rule rows, all four verdicts, bundle seal verified")'
	$(PYTHON) -c 'import json; from pathlib import Path; sample = json.loads(Path("examples/sample_audit_bundle/admin_set_result.json").read_text(encoding="utf-8")); sample["identity"]["users"].update(collection_truncated=True, truncation_reason="operator_limit", result_limit=5); sample["auth_methods"]["userRegistrationDetails"] = {"error": "Forbidden", "error_class": "insufficient_permissions"}; out = Path("outputs/ci-contract-input"); out.mkdir(parents=True, exist_ok=True); (out / "partial.json").write_text(json.dumps(sample), encoding="utf-8")'
	$(PYTHON) -m azure_tenant_audit --offline --as-of 2026-11-11 --sample outputs/ci-contract-input/partial.json --tenant-name ci --run-name partial --out outputs/ci-contract; test $$? -eq 1
	$(SMOKE_SEED_PSEUDONYM_KEY) outputs/ci-contract/ci-partial
	$(PYTHON) -c 'import json; from pathlib import Path; run = Path("outputs/ci-contract/ci-partial"); validation = json.loads((run / "validation.json").read_text(encoding="utf-8")); assert validation["valid"], validation["issues"]; manifest = json.loads((run / "run-manifest.json").read_text(encoding="utf-8")); assert manifest["overall_status"] == "partial" and manifest["coverage_gaps"], manifest["overall_status"]; ledger = {row["collector"]: row["coverage_status"] for row in json.loads((run / "normalized" / "coverage_ledger.json").read_text(encoding="utf-8"))["records"]}; assert ledger["identity"] == "partial_success" and ledger["auth_methods"] == "blocked_permission" and ledger["licensing"] == "complete_offline_sample", ledger; gaps = {row["source"] for row in json.loads((run / "normalized" / "collection_gaps.json").read_text(encoding="utf-8"))["records"]}; assert "identity.users" in gaps, gaps'

	$(PYTHON) -m azure_tenant_audit --offline --as-of 2026-11-11 --sample examples/demo_tenant/demo_tenant.json --tenant-name ci --run-name projection-demo --out outputs/ci-contract
	$(SMOKE_SEED_PSEUDONYM_KEY) outputs/ci-contract/ci-projection-demo
	$(PYTHON) -c 'import sys; from pathlib import Path; from auditex.rule_assessment import assess_run; from auditex.scuba_projection import project_run; from azure_tenant_audit.bundle_integrity import verify_bundle_hashes; run = Path("outputs/ci-contract/ci-projection-demo"); projection = project_run(run); projected = sum(s["status"] == "projected" for s in projection.report["sections"].values()); assert projected == 5, projected; roles = projection.report["sections"]["privileged_roles"]; assert (roles["reason"], roles["detail"]["kind"]) == ("incomplete_shape", "unseen_shape"), roles; assessment = assess_run(run); rows = assessment["policies"]; assert (len(rows), assessment["totals"]["rule_answered"], sum(r["reason"] == "rule_not_implemented" for r in rows)) == (103, 103, 0), assessment["totals"]; original = [r for r in rows if r["policy_id"] != "MS.SECURITYSUITE.5.2v1"]; assert len(original) == 102 and sum(r["comparison"]["model_status"] in ("pass", "fail") for r in original) == 25; manual = next(r for r in rows if r["policy_id"] == "MS.SECURITYSUITE.5.2v1"); assert manual["rule_precheck"]["cell"] == "manual_check" and manual["comparison"]["model_status"] is None; assert (assessment["endpoint_host"], assessment["model_name"]) == ("none", "rules-only") and "serving" not in assessment; assert verify_bundle_hashes(run)["status"] == "verified"; loaded = sorted(m for m in sys.modules if m.startswith(("auditex.model_", "azure_tenant_audit.model_"))); assert not loaded, loaded; print("Projection demo: 5 projected sections (scuba_config synthesised, accepted_domains extra fields ignored), 103 value-rule rows (102 original, one manual), 0 not assessed for want of a rule; no model calls; privileged_roles artefact written, withheld by the frozen shape gate; bundle seal verified")'
	$(PYTHON) scripts/compare-run-outputs.py --digests tests/fixtures/contract-smoke-digests.json outputs/ci-contract
