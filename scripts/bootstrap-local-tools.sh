#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Always this checkout's own .venv: the folder may be emptied below, so it is never taken from the environment.
VENV_DIR="${ROOT_DIR}/.venv"
# The Security & Compliance reads need 3.8.0 or later; a missing or older module is replaced by this exact version.
EXCHANGE_MODULE_MINIMUM="3.8.0"
EXCHANGE_MODULE_VERSION="3.10.1"
INSTALL_EXCHANGE=0
INSTALL_PWSH=0
INSTALL_MCP=0
PYTHON_BIN="${PYTHON_BIN:-}"
PACKAGE_MANAGER="manual"
# The pwsh commands below send no usage data to Microsoft and look for no newer version.
export POWERSHELL_TELEMETRY_OPTOUT=1 POWERSHELL_UPDATECHECK=Off

usage() {
  cat <<'USAGE'
Usage: bootstrap-local-tools.sh [--exchange] [--pwsh] [--mcp]

Installs the local Python package into .venv and adds optional tool packs on demand.
The default path stays runtime-only. Microsoft 365 audits sign in only as the reader app
with a certificate, so no sign-in tool (Azure CLI, CLI for Microsoft 365) is installed.
--exchange installs PowerShell 7 and the ExchangeOnlineManagement module for exchange_policy.
The module is installed from PSGallery at one fixed version; PowerShell asks before it installs from
that gallery, so --exchange needs a terminal when the module is missing or too old.
USAGE
}

detect_package_manager() {
  if command -v brew >/dev/null 2>&1; then
    PACKAGE_MANAGER="brew"
  elif command -v apt-get >/dev/null 2>&1; then
    PACKAGE_MANAGER="apt"
  elif command -v dnf >/dev/null 2>&1; then
    PACKAGE_MANAGER="dnf"
  else
    PACKAGE_MANAGER="manual"
  fi
}

run_package_manager_plan() {
  local install_line="$1"
  local manual_line="$2"

  case "${PACKAGE_MANAGER}" in
    brew)
      echo "Plan: brew install ${install_line}"
      brew install ${install_line}
      ;;
    apt)
      echo "Plan: sudo apt-get update && sudo apt-get install -y ${install_line}"
      sudo apt-get update
      sudo apt-get install -y ${install_line}
      ;;
    dnf)
      echo "Plan: sudo dnf install -y ${install_line}"
      sudo dnf install -y ${install_line}
      ;;
    manual)
      echo "${manual_line}"
      return 1
      ;;
  esac
}

ensure_python() {
  if [[ -n "${PYTHON_BIN}" ]] && command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v "${PYTHON_BIN}")"
    if ensure_supported_python_version "${PYTHON_BIN}"; then
      return 0
    fi
  fi

  if PYTHON_BIN="$("${ROOT_DIR}/scripts/select-python.sh")"; then
    return 0
  fi

  case "${PACKAGE_MANAGER}" in
    brew)
      echo "Plan: brew install python@3.15"
      brew install python@3.15
      ;;
    apt)
      echo "Plan: sudo apt-get update && sudo apt-get install -y python3 python3-venv python3-pip"
      sudo apt-get update
      sudo apt-get install -y python3 python3-venv python3-pip
      ;;
    dnf)
      echo "Plan: sudo dnf install -y python3 python3-venv python3-pip"
      sudo dnf install -y python3 python3-venv python3-pip
      ;;
    manual)
      echo "Python 3.11+ missing. Install it and rerun."
      exit 1
      ;;
  esac

  if ! PYTHON_BIN="$("${ROOT_DIR}/scripts/select-python.sh")"; then
    echo "Python 3.11+ missing. Install it and rerun."
    exit 1
  fi
}

ensure_supported_python_version() {
  local candidate="$1"
  if ! "${candidate}" - <<'PY'
import sys
raise SystemExit(0 if (sys.version_info.major, sys.version_info.minor) >= (3, 11) else 1)
PY
  then
    return 1
  fi
  return 0
}

ensure_pwsh_pack() {
  if command -v pwsh >/dev/null 2>&1; then
    return 0
  fi

  run_package_manager_plan \
    "powershell" \
    "PowerShell 7+ missing. Install it with your platform package manager."
}

ensure_exchange_online_module() {
  if ! command -v pwsh >/dev/null 2>&1; then
    echo "PowerShell 7+ missing. Install it and rerun."
    exit 1
  fi
  if exchange_online_module_supported; then
    return 0
  fi
  local install="Install-Module ExchangeOnlineManagement -Scope CurrentUser -Repository PSGallery -RequiredVersion ${EXCHANGE_MODULE_VERSION} -AllowClobber"
  echo "ExchangeOnlineManagement ${EXCHANGE_MODULE_MINIMUM} or later is not installed."
  if [[ ! -t 0 ]]; then
    echo "PowerShell asks before it installs from PSGallery and no terminal is attached. Run in PowerShell 7:" >&2
    echo "  ${install}" >&2
    exit 1
  fi
  echo "Plan: pwsh ${install}"
  pwsh -NoLogo -NoProfile -Command "${install}" || true
  if ! exchange_online_module_supported; then
    echo "ExchangeOnlineManagement ${EXCHANGE_MODULE_VERSION} was not installed. If an older version is present," >&2
    echo "uninstall it in PowerShell 7 (Uninstall-Module ExchangeOnlineManagement -AllVersions) and rerun." >&2
    exit 1
  fi
}

exchange_online_module_supported() {
  pwsh -NoLogo -NoProfile -Command "if (Get-Module -ListAvailable ExchangeOnlineManagement | Where-Object { \$_.Version -ge [version]'${EXCHANGE_MODULE_MINIMUM}' }) { exit 0 } else { exit 1 }"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --exchange)
      INSTALL_EXCHANGE=1
      shift
      ;;
    --pwsh)
      INSTALL_PWSH=1
      shift
      ;;
    --mcp)
      INSTALL_MCP=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument (not shown); the options are --exchange, --pwsh and --mcp." >&2
      usage
      exit 1
      ;;
  esac
done

detect_package_manager
ensure_python

# venv writes the activate script last, so a creation that stopped half way leaves a Python and no activate script.
venv_usable() {
  [[ -f "${VENV_DIR}/bin/activate" && -x "${VENV_DIR}/bin/python" ]] && ensure_supported_python_version "${VENV_DIR}/bin/python"
}

if ! venv_usable; then
  if [[ -d "${VENV_DIR}" ]]; then
    echo "Recreating ${VENV_DIR}: it is incomplete, or its Python does not start or is older than 3.11."
  fi
  # --clear, not a removal beforehand: PYTHON_BIN can be the Python of this same folder.
  "${PYTHON_BIN}" -m venv --clear "${VENV_DIR}"
fi

# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"

# Venvs made by uv have no pip; install through uv then, or bootstrap pip with ensurepip.
venv_pip_install() {
  if python -m pip --version >/dev/null 2>&1; then
    python -m pip install "$@"
  elif command -v uv >/dev/null 2>&1; then
    uv pip install --python "${VENV_DIR}/bin/python" "$@"
  else
    python -m ensurepip --upgrade
    python -m pip install "$@"
  fi
}

venv_pip_install -e "${ROOT_DIR}"

if [[ "${INSTALL_MCP}" -eq 1 ]]; then
  venv_pip_install -e "${ROOT_DIR}[mcp]"
fi

if [[ "${INSTALL_EXCHANGE}" -eq 1 ]]; then
  if ! ensure_pwsh_pack; then
    exit 1
  fi
  ensure_exchange_online_module
fi

if [[ "${INSTALL_PWSH}" -eq 1 ]]; then
  if ! ensure_pwsh_pack; then
    exit 1
  fi
fi

hash -r
echo "Bootstrap done."
