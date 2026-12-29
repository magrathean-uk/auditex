# Verify Command

`auditex verify` checks Auditex release files you downloaded (a wheel, an sdist, or the folder holding them) before
you install them. It is read-only: it never writes into the release folder or the git checkout, and it contacts no
network host unless you pass `--fetch-provenance`. It needs only Python, the packages Auditex already ships with, and
`git` with OpenSSH (`ssh-keygen`) for the tag check.

```sh
auditex verify ./downloads/ --repo ./auditex     # every auditex wheel and sdist in the folder, against the signed tag
auditex verify ./downloads/auditex-YYYY.M.N-py3-none-any.whl --fetch-provenance   # against PyPI's provenance
auditex verify ./downloads/ --repo ./auditex --json                           # machine-readable result
```

## What makes a release verified

A file counts as the release only when a source you did not download next to it vouches for its exact bytes:

- **The signed tag.** In every release after 2.6.0 the release tag carries, inside its signed message, the SHA-256 of the
  wheel, the sdist and both SBOMs (`make release-tag` writes it). Once the tag signature checks out against the
  Auditex release key, every file must appear in that list with the same hash. This needs a git checkout of Auditex
  holding the tag (`git clone`, or `git fetch --tags` in an existing one), passed with `--repo` or used as the current
  folder. Without `--repo`, a checkout of another project is not judged: its tag of the same name is `not checked`. The release tag is the version itself for calendar versions (`2026.12.0` onwards) and `v` + the version for
  the releases before them (`v2.7.1`); the command picks the right one from the file names.
- **A PyPI attestation from this project's Trusted Publisher.** The PEP 740 provenance must be signed through Sigstore
  by GitHub Actions running `publish.yml` in `magrathean-uk/auditex`, environment `pypi`, at that release tag's ref (`refs/tags/2026.12.0`). Any
  other signer (another repository, workflow, environment or branch, a Google, GitLab or CircleCI publisher) is a
  mismatch. All of this, the environment included, is read from the signing certificate, so it also holds for a bare
  `.publish.attestation` file; the publisher that a provenance file names for itself must agree. The full Sigstore
  check needs the optional `pypi-attestations` package; the tests of Auditex use `'pypi-attestations>=0.0.32,<0.1'`.

A `SHA256SUMS` file next to the download is not signed: anyone who can swap the files can rewrite it. Matching it
shows the folder is consistent, nothing more, so the result is `CONSISTENT, NOT AUTHENTICATED` (exit 2).

Exit 0 needs every wheel and sdist vouched for by the signed tag or a verified attestation, no contradiction, and
every `--require`d check `verified`.

## Verify a PyPI download

PyPI serves only the wheel and the sdist (the GitHub Release of the same name carries the same files, checked the
same way). Download them without installing, then check them against the signed tag in
a fresh clone (no `SHA256SUMS` needed):

```sh
v=2026.12.0
mkdir "auditex-$v-pypi"
curl -fsS "https://pypi.org/pypi/auditex/$v/json" \
  | python3 -c 'import json, sys; [print(u["url"]) for u in json.load(sys.stdin)["urls"]]' \
  | (cd "auditex-$v-pypi" && xargs -n 1 curl -fsSLO)
git clone --quiet --filter=blob:none https://github.com/magrathean-uk/auditex "auditex-src"
auditex verify "auditex-$v-pypi" --repo auditex-src --require tag
```

`auditex verify` must come from an Auditex you already trust: an earlier verified install, or one built from the
clone after its tag signature has been checked as in [Verify an Auditex release](../development/release-verification.md),
step 2:

```sh
git -C auditex-src checkout --quiet "$v"    # releases up to 2.7.1: "v$v"
python3 -m venv auditex-verify && auditex-verify/bin/python -m pip install --quiet ./auditex-src
auditex-verify/bin/auditex verify "auditex-$v-pypi" --repo auditex-src --require tag
```

The expected output:

```text
auditex verify: VERIFIED (exit 0)
  sha256       auditex-2026.12.0-py3-none-any.whl  verified     matches the SHA-256 in the signed tag 2026.12.0
  sha256       auditex-2026.12.0.tar.gz            verified     matches the SHA-256 in the signed tag 2026.12.0
  sbom         -                                   not checked  no CycloneDX SBOM next to the files; pass --sbom
  tag          2026.12.0                           verified     signed by auditex-release (SHA256:mJ3u...), trusted by the Auditex release key; 2 file(s) match the SHA-256 list in the tag
  attestation  ...                                 not checked  no PEP 740 provenance next to the file; save it from PyPI or pass --fetch-provenance
```

Add `--fetch-provenance --require attestation` (with `pip install 'pypi-attestations>=0.0.32,<0.1'`) to check PyPI's attestations as
well. Releases up to 2.6.0 have no list in their tag: their tag check is `partial`, and the way to check them is the
rebuild in [Verify an Auditex release](../development/release-verification.md), step 3.

## Checks

Each check reports `verified`, `partial`, `mismatch` or `not checked`, with the reason.

| Check | What it compares | Default source |
| --- | --- | --- |
| `sha256` | Each wheel and sdist against the SHA-256 list in the signed tag when it names the file (`verified`), else against `SHA256SUMS` (GNU `digest  name`, `digest *name` or BSD `SHA256 (name) = digest` lines; names match on their last path part), where a match is only `partial`. | The signed tag; `SHA256SUMS` next to the files, or `--sums FILE`. |
| `sbom` | The CycloneDX JSON SBOM's own hash (signed list `verified`, `SHA256SUMS` only `partial`), its `bomFormat`, that `metadata.component` names `auditex` at the release version, and that the SHA-256 it names is the artefact its file name points at. The release has one SBOM for the wheel and one for the sdist: when some SBOM is there, a checked file that none of them describes (by the SBOM's file name or by the SHA-256 it names) gets a `not checked` row of its own. An SBOM that cannot be read as CycloneDX is `not checked`. | `*.cdx.json`, `*.cyclonedx.json` or `*sbom*.json` next to the files, or `--sbom FILE`. |
| `tag` | The annotated release tag (`YYYY.M.N`, or `vX.Y.Z` up to 2.7.1) through `git verify-tag`, the signer and key fingerprint it reports, that the tag object is that tag, and that every file is in the signed SHA-256 list with its hash. Lightweight, unsigned, OpenPGP-signed and wrongly signed tags, a file missing from the list or a different hash are mismatches; a good signature without a list is `partial`. | The git checkout you run it in, or `--repo DIR`. |
| `attestation` | PEP 740 provenance for each file: the in-toto statement names this file and its SHA-256, the DSSE signature matches the certificate, the publisher and certificate are this project's Trusted Publisher (above; `--expect-repository OWNER/NAME` for a fork), and, with `pypi-attestations`, the certificate chain and transparency log. | `<file>.provenance`, `<file>.provenance.json` or `<file>.publish.attestation` next to the file, `--provenance FILE` for a single file, or only PyPI with `--fetch-provenance`. |

The tag check trusts only the Auditex release signing key built into the command (SSH key fingerprint
`SHA256:mJ3ux0ijg8cGLHuLbdvZcYcTmhfchnTe1AWzE0XD6pQ`), never your own git signing configuration. Pass
`--allowed-signers FILE` (git's `gpg.ssh.allowedSignersFile` format) to trust another list instead. Outside a git
checkout, or when the tag has not been fetched (`git fetch --tags`), the tag is reported as not checked.

With `pypi-attestations` installed the attestation check runs offline against its bundled trust root, or refreshes
that root when `--fetch-provenance` is given, and a pass is `verified`. Without it the identity, name, digest and
signature checks still run and the result is `partial`, naming the package to install. `--fetch-provenance` always
checks PyPI's copy: a provenance file next to the download is then ignored, and `--provenance` cannot be combined
with it. It sends one GET per file to `https://pypi.org/integrity/auditex/<version>/<file>/provenance`; only the file
name and version leave the machine.

## Exit codes and output

| Exit | Meaning |
| --- | --- |
| 0 | Every wheel and sdist is vouched for by the signed tag's list or a verified Trusted Publisher attestation, no check contradicts the files, and every `--require`d check is `verified`. |
| 1 | A check contradicts the files: a hash, SBOM, tag signature, tag file list or attestation does not match. |
| 2 | Could not check or not authenticated: a file no trusted source vouches for (`CONSISTENT, NOT AUTHENTICATED` when they only match an unsigned `SHA256SUMS`), no release file at the target, or a `--require`d check (`tag`, `sbom`, `attestation`) that is not `verified`. |

Checks that could not run are listed as `not checked`. This includes a Git timeout or operating system error while
reading the release tag. With `--require tag`, an unreadable tag yields exit 2 when no check contradicts the files.
When all downloads are authenticated but a required check is incomplete, the headline names that check and the
command still exits 2. Read its detail row, then supply the requested evidence (for example, pass `--sbom FILE` or
provide provenance) and repeat the command. If that extra check is not needed, run again without its `--require`;
the authenticated downloads have not been reported as mismatched.
`--json` prints `{"schema": "auditex.verify/1", "status", "exit_code", "version", "files", "authenticated",
"required", "checks": [{"check", "subject", "status", "detail", ...}]}`; `authenticated` lists the files a trusted
source vouched for, and rows add `sha256`, `signer`, `key`, `commit`, `repository`, `ref`, `publisher` and `source`
where they apply. Reports carry file names only, never the folders they were read from.

## Flags

| Flag | Purpose |
| --- | --- |
| `target` | A wheel, an sdist, or a folder holding them. |
| `--sums FILE` | `SHA256SUMS` file to use instead of the one next to the files (a consistency check only). |
| `--sbom FILE` | CycloneDX JSON SBOM to check instead of discovering one. It covers one file, so with `--require sbom` name that wheel or sdist as the target. |
| `--provenance FILE` | PEP 740 provenance or attestation file; only with a single wheel or sdist as the target, never with `--fetch-provenance`. |
| `--repo DIR` | Git checkout of Auditex for the tag check. The default is the current folder, when it is in one. |
| `--allowed-signers FILE` | Signers to trust for the tag instead of the built-in release key. |
| `--fetch-provenance` | Check PyPI's provenance (network); local provenance files are then ignored. |
| `--expect-repository OWNER/NAME` | GitHub repository the provenance must name; default `magrathean-uk/auditex`. |
| `--require tag\|sbom\|attestation` | Exit 2 unless that check is `verified`; repeatable. |
| `--json` | JSON output. |

No flag carries a secret, and like every Auditex parser this one refuses abbreviated flags.
