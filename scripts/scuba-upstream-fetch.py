#!/usr/bin/env python3
"""Fetch the pinned, unvendored SCuBA oracles and OPA into a chosen directory."""

import hashlib
import os
import platform
import subprocess
import tempfile
import urllib.request
from pathlib import Path

from scuba_parity.pins import GOGGLES_REGO_SHA256, SCUBAGEAR_COMMIT, SCUBAGOGGLES_COMMIT

from auditex.scubagear_prune_proof import REGO_SHA256
from azure_tenant_audit.argument_parser import build_argument_parser

# Published GitHub release asset SHA-256 digests for OPA 1.20.2.
OPA_ASSETS = {
    ("Darwin", "arm64"): ("opa_darwin_arm64", "54e7008e696d39e8e4f96594e2b71bcbe45fd9a4f838102bcf1240638bf3fbe1"),
    ("Darwin", "x86_64"): ("opa_darwin_amd64", "e9b8d205db1aeaa6ec350855087b7d7fc014e7728b65cdf822464ee59e63f601"),
    ("Linux", "x86_64"): ("opa_linux_amd64_static", "69da5179ee403d10fa11bab6cfb4ffb0d23dba5f9b682fa977db772a1da5670f"),
    ("Linux", "aarch64"): ("opa_linux_arm64_static", "431bed5a365578241ab06c7cc1c7d0cdff8c11dcbc6f12c3488590deb8b8d66d"),
}


def verify_files(root: Path, hashes: dict[str, str]) -> None:
    for name, digest in hashes.items():
        path = root / name
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"missing or mismatched pin: {path}")


def checkout(root: Path, name: str, commit: str, rego: str, hashes: dict[str, str]) -> None:
    dest = root / name
    if not dest.exists():
        subprocess.run(["git", "clone", "--no-checkout", f"https://github.com/cisagov/{name}.git", str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "checkout", "--detach", commit], check=True)
    head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], check=True,
                          capture_output=True, text=True).stdout.strip()
    if head != commit:
        raise ValueError(f"wrong revision in {dest}; choose another destination")
    verify_files(dest / rego, hashes)


def main() -> None:
    parser = build_argument_parser(prog="scuba-upstream-fetch", description=__doc__)
    parser.add_argument("--directory", type=Path, required=True, help="directory for external upstream checkouts")
    args = parser.parse_args()
    root = args.directory.resolve()
    root.mkdir(parents=True, exist_ok=True)
    checkout(root, "ScubaGear", SCUBAGEAR_COMMIT, "PowerShell/ScubaGear/Rego", REGO_SHA256)
    checkout(root, "ScubaGoggles", SCUBAGOGGLES_COMMIT, "scubagoggles/rego", GOGGLES_REGO_SHA256)
    asset, digest = OPA_ASSETS[(platform.system(), platform.machine())]
    dest = root / f"{asset}-1.20.2"
    if not dest.exists():
        with tempfile.NamedTemporaryFile(dir=root, delete=False) as temporary:
            temp_path = Path(temporary.name)
            try:
                with urllib.request.urlopen(f"https://github.com/open-policy-agent/opa/releases/download/v1.20.2/{asset}") as response:
                    while chunk := response.read(1024 * 1024):
                        temporary.write(chunk)
                temporary.flush()
                if hashlib.sha256(temp_path.read_bytes()).hexdigest() != digest:
                    raise ValueError("OPA download SHA-256 mismatch")
                os.chmod(temp_path, 0o755)
                os.replace(temp_path, dest)
            finally:
                temp_path.unlink(missing_ok=True)
    if hashlib.sha256(dest.read_bytes()).hexdigest() != digest:
        raise ValueError(f"OPA SHA-256 mismatch: {dest}")
    print(f"Verified pinned checkouts and {dest}")


if __name__ == "__main__":
    main()
