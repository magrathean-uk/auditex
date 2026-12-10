# Verify Command

`auditex verify` checks Auditex release files you downloaded (a wheel, an sdist, or the folder holding them) before
you install them. It is read-only: it never writes into the release folder or the git checkout, and it contacts no
network host unless you pass `--fetch-provenance`. It needs only Python, the packages Auditex already ships with, and
`git` with OpenSSH (`ssh-keygen`) for the tag check.

```sh
auditex verify ./downloads/                      # every auditex wheel and sdist in the folder
auditex verify ./downloads/auditex-X.Y.Z-py3-none-any.whl
auditex verify ./downloads/ --json               # machine-readable result
auditex verify ./downloads/ --require tag --require attestation --fetch-provenance
```

## Checks

Each check reports `verified`, `partial`, `mismatch` or `not checked`, with the reason.

| Check | What it compares | Default source |
| --- | --- | --- |
| `sha256` | Each wheel and sdist against its line in `SHA256SUMS` (GNU `digest  name`, `digest *name` or BSD `SHA256 (name) = digest` lines; names match on their last path part). | `SHA256SUMS` next to the files, or `--sums FILE`. |
| `sbom` | The CycloneDX JSON SBOM's own hash in `SHA256SUMS`, its `bomFormat`, and that `metadata.component` names `auditex` at the release version. | `*.cdx.json`, `*.cyclonedx.json` or `*sbom*.json` next to the files, or `--sbom FILE`. |
| `tag` | The annotated tag `vX.Y.Z` through `git verify-tag`, and the signer and key fingerprint it reports. Lightweight, unsigned, OpenPGP-signed and wrongly signed tags are mismatches. | The git checkout you run it in, or `--repo DIR`. |
| `attestation` | PEP 740 provenance for each file: the in-toto statement names this file and its SHA-256, the DSSE signature matches the certificate, and the publisher and certificate name `magrathean-uk/auditex` (or `--expect-repository OWNER/NAME`) and the tag `vX.Y.Z`. | `<file>.provenance`, `<file>.provenance.json` or `<file>.publish.attestation` next to the file, `--provenance FILE` for a single file, or PyPI with `--fetch-provenance`. |

The tag check trusts only the Auditex release signing key built into the command (SSH key fingerprint
`SHA256:mJ3ux0ijg8cGLHuLbdvZcYcTmhfchnTe1AWzE0XD6pQ`), never your own git signing configuration. Pass
`--allowed-signers FILE` (git's `gpg.ssh.allowedSignersFile` format) to trust another list instead. Outside a git
checkout, or when the tag has not been fetched (`git fetch --tags`), the tag is reported as not checked.

The full Sigstore check of an attestation (certificate chain to the Sigstore root and the transparency log entry)
needs the optional `pypi-attestations` package (`pip install pypi-attestations`). With it installed the check runs
offline against its bundled trust root, or refreshes that root when `--fetch-provenance` is given, and a pass is
`verified`. Without it the checks above still run and the result is `partial`, naming the package to install. A bare
`.publish.attestation` file names no publisher, so it can only be checked partly; use the PyPI provenance file for
the full check.

`--fetch-provenance` sends one GET per file to
`https://pypi.org/integrity/auditex/<version>/<file>/provenance`; only the file name and version leave the machine.

## Exit codes and output

| Exit | Meaning |
| --- | --- |
| 0 | Every wheel and sdist matches `SHA256SUMS`, no check contradicts the files, and every `--require`d check is `verified`. |
| 1 | A check contradicts the files: a hash, SBOM, tag signature or attestation does not match. |
| 2 | Could not check: no `SHA256SUMS`, a file not listed in it, an unreadable or ambiguous `SHA256SUMS`, no release file at the target, or a `--require`d check (`tag`, `sbom`, `attestation`) that is not `verified`. |

Checks that are not required and could not run (no SBOM, no checkout, no provenance) are listed as `not checked`
without changing a 0 exit. `--json` prints `{"schema": "auditex.verify/1", "status", "exit_code", "version",
"files", "required", "checks": [{"check", "subject", "status", "detail", ...}]}`; rows add `sha256`, `signer`,
`key`, `commit`, `repository`, `ref`, `publisher` and `source` where they apply. Reports carry file names only,
never the folders they were read from.

## Flags

| Flag | Purpose |
| --- | --- |
| `target` | A wheel, an sdist, or a folder holding them. |
| `--sums FILE` | `SHA256SUMS` file to use instead of the one next to the files. |
| `--sbom FILE` | CycloneDX JSON SBOM to check instead of discovering one. |
| `--provenance FILE` | PEP 740 provenance or attestation file; only with a single wheel or sdist as the target. |
| `--repo DIR` | Git checkout of Auditex for the tag check. |
| `--allowed-signers FILE` | Signers to trust for the tag instead of the built-in release key. |
| `--fetch-provenance` | Fetch provenance from PyPI (network). |
| `--expect-repository OWNER/NAME` | GitHub repository the provenance must name; default `magrathean-uk/auditex`. |
| `--require tag\|sbom\|attestation` | Exit 2 unless that check is `verified`; repeatable. |
| `--json` | JSON output. |

No flag carries a secret, and like every Auditex parser this one refuses abbreviated flags.
