#!/usr/bin/env bash
set -euo pipefail
umask 077  # the logs and evidence name the tenant's users

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG="${ROOT_DIR}/config.enterprise-lab-max.json"
RUN_NAME="enterprise-lab-max-$(date +%Y%m%d_%H%M%S)"
STEPS="licenses,windows365,teams,intune,security,devices,exchange,sample"
LIVE=0
DISABLE_SECURITY_DEFAULTS=0
SKIP_IDENTITY=0
SKIP_WORKLOAD=0
SKIP_VERIFY=0
DAYS=""
INTERACTIVE_WORKLOAD=0
CLIENT_ID=""
TOKEN_ENV_PATH="${ROOT_DIR}/.secrets/lab-populator-token.env"

usage() {
  cat <<'USAGE'
Usage: ./run-enterprise-lab-max.sh [options]

  --live              Run live tenant writes. Default is dry-run.
  --run-name NAME     Use a specific run name.
  --days N            Limit sample-data days for this run; 0 creates none.
  --disable-security-defaults
                     Disable Entra security defaults before enforced CA policy creation.
                     They stay on, or are switched on again, when no enforced policy can be created.
  --steps CSV         Workload steps (default: licenses,windows365,teams,intune,security,devices,exchange,sample).
  --interactive-workload
                     Use delegated interactive Graph auth for workload seeding.
  --client-id ID     Public client app ID for delegated interactive Graph auth.
  --token-env PATH    Path to token env file (default: .secrets/lab-populator-token.env if present).
  --skip-identity     Skip identity/group seeding.
  --skip-workload     Skip workload seeding.
  --skip-verify       Skip population verification.
  --help
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --live)
      LIVE=1
      shift
      ;;
    --run-name)
      RUN_NAME="$2"
      shift 2
      ;;
    --days)
      DAYS="$2"
      shift 2
      ;;
    --disable-security-defaults)
      DISABLE_SECURITY_DEFAULTS=1
      shift
      ;;
    --steps)
      STEPS="$2"
      shift 2
      ;;
    --interactive-workload)
      INTERACTIVE_WORKLOAD=1
      shift
      ;;
    --client-id)
      CLIENT_ID="$2"
      shift 2
      ;;
    --token-env)
      TOKEN_ENV_PATH="$2"
      shift 2
      ;;
    --skip-identity)
      SKIP_IDENTITY=1
      shift
      ;;
    --skip-workload)
      SKIP_WORKLOAD=1
      shift
      ;;
    --skip-verify)
      SKIP_VERIFY=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1"
      usage
      exit 2
      ;;
  esac
done

if [[ "$SKIP_WORKLOAD" -eq 0 && -n "$DAYS" && ! "$DAYS" =~ ^[0-9]+$ ]]; then
  echo "--days must be zero or more" >&2
  exit 2
fi

if [[ -f "${ROOT_DIR}/scripts/token-env.sh" ]]; then
  # shellcheck source=/dev/null
  source "${ROOT_DIR}/scripts/token-env.sh"
fi
if [[ -n "${TOKEN_ENV_PATH:-}" && -f "$TOKEN_ENV_PATH" ]]; then
  if ! load_token_env "$TOKEN_ENV_PATH"; then
    echo "Warning: token env not usable from ${TOKEN_ENV_PATH}; running without token fallback."
  else
    echo "Loaded token source from ${TOKEN_ENV_PATH}"
  fi
fi

MODE_ARGS=()
if [[ "$LIVE" -eq 0 ]]; then
  MODE_ARGS+=(--dry-run)
fi

# The workload options are checked before the identity seeder writes anything.
if [[ "$SKIP_WORKLOAD" -eq 0 ]]; then
  WORKLOAD_ARGS=(
    --config "$CONFIG"
    --run-name "${RUN_NAME}-workload"
    --run-dir "${ROOT_DIR}/runs/${RUN_NAME}-workload"
    --steps "$STEPS"
  )
  if [[ -n "$DAYS" ]]; then
    WORKLOAD_ARGS+=(--days "$DAYS")
  fi
  if [[ "$DISABLE_SECURITY_DEFAULTS" -eq 1 ]]; then
    WORKLOAD_ARGS+=(--disable-security-defaults)
  fi
  if [[ "$INTERACTIVE_WORKLOAD" -eq 1 ]]; then
    WORKLOAD_ARGS+=(--interactive --browser-command firefox)
  fi
  if [[ -n "$CLIENT_ID" ]]; then
    WORKLOAD_ARGS+=(--client-id "$CLIENT_ID")
  fi
  if ! python3 "${ROOT_DIR}/scripts/seed-workload-az.py" "${WORKLOAD_ARGS[@]}" --validate-only; then
    echo "The workload options were refused. Nothing was seeded." >&2
    exit 2
  fi
fi

RUN_DIR="${ROOT_DIR}/runs/${RUN_NAME}"
RUN_METADATA="$(python3 -I - "$RUN_DIR" "$CONFIG" "$RUN_NAME" "$LIVE" "$SKIP_IDENTITY" "$SKIP_WORKLOAD" <<'PY'
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

run_dir, config, run_name, live, skip_identity, skip_workload = sys.argv[1:]
tenant = json.loads(Path(config).read_text(encoding="utf-8"))["tenant"]
started_at = datetime.now(UTC).isoformat(timespec="microseconds")
run_id = uuid4().hex
payload = {
    "bootstrapRunId": run_id,
    "runName": run_name,
    "tenantId": tenant["tenantId"],
    "startedAt": started_at,
    "dryRun": live == "0",
    "steps": {"skipIdentity": skip_identity == "1", "skipWorkload": skip_workload == "1"},
}
folder = Path(run_dir)
folder.mkdir(mode=0o700, parents=True, exist_ok=True)
(folder / "run-manifest.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
print(started_at, run_id)
PY
)"
read -r RUN_STARTED_AT AUDITEX_BOOTSTRAP_RUN_ID <<< "$RUN_METADATA"
export AUDITEX_BOOTSTRAP_RUN_ID

if [[ "$SKIP_IDENTITY" -eq 0 ]]; then
  python3 "${ROOT_DIR}/scripts/identity_seed_az.py" \
    --config "$CONFIG" \
    --run-name "${RUN_NAME}-identity" \
    --run-dir "${RUN_DIR}-identity" \
    ${MODE_ARGS[@]+"${MODE_ARGS[@]}"}
fi

if [[ "$SKIP_WORKLOAD" -eq 0 ]]; then
  python3 "${ROOT_DIR}/scripts/seed-workload-az.py" "${WORKLOAD_ARGS[@]}" ${MODE_ARGS[@]+"${MODE_ARGS[@]}"}
fi

if [[ "$SKIP_VERIFY" -eq 0 ]]; then
  VERIFY_ARGS=(
    --config "$CONFIG"
    --run-name "$RUN_NAME"
    --run-dir "$RUN_DIR"
    --bootstrap-root "$ROOT_DIR"
    --run-started-at "$RUN_STARTED_AT"
  )
  python3 "${ROOT_DIR}/scripts/verify-population-az.py" "${VERIFY_ARGS[@]}" ${MODE_ARGS[@]+"${MODE_ARGS[@]}"}
fi

echo "enterprise lab max run: ${RUN_NAME}"
