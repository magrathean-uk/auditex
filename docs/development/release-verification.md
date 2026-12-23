# Verify an Auditex release

An Auditex release is a signed, annotated tag in [magrathean-uk/auditex](https://github.com/magrathean-uk/auditex)
and a wheel plus a source distribution on [PyPI](https://pypi.org/project/auditex/). From 2026.12.0 Auditex uses
calendar versions, `YYYY.M.N`, and the tag is the version itself (`2026.12.0`); releases up to 2.7.1 were tagged
`vX.Y.Z` (`v2.7.1`) and keep those tags. From 2026.12.0 a GitHub Release with the same name also carries the wheel,
the sdist, both SBOMs and `SHA256SUMS`; those copies are checked exactly like the PyPI downloads below. Every release
can be checked four ways, each independent of the others:

1. **Hashes.** The wheel and sdist on PyPI are byte-identical to what `make dist` builds from the tag, on Linux or
   macOS, so you can rebuild and compare.
2. **Signed tag.** The tag is signed with the maintainer's SSH key, and in releases after 2.6.0 its message carries the SHA-256 of
   the wheel, the sdist and both SBOMs, so the signature vouches for the file bytes.
3. **SBOM.** `make dist` writes a CycloneDX 1.6 SBOM for the wheel and for the sdist, and `SHA256SUMS` over all four
   files.
4. **Attestations.** Releases published by the `publish` workflow carry PEP 740 attestations on PyPI and GitHub
   build-provenance and SBOM attestations, all signed through Sigstore by that workflow.

`auditex verify` runs the checks below that need no rebuild in one command, including a PyPI download checked against
the list in the signed tag: see [Verify Command](../reference/verify-command.md#verify-a-pypi-download). A
`SHA256SUMS` file obtained next to the download proves nothing by itself; trust a hash only from the signed tag, a
rebuild from that tag, or an attestation from this project's Trusted Publisher.

Set the version and its tag once for the commands below:

```sh
v=2026.12.0
t="$v"        # releases up to 2.7.1: t="v$v"
```

## 1. Download the published files

Download the two files PyPI serves for the release, without installing or building anything:

```sh
mkdir -p "auditex-$v-pypi" && cd "auditex-$v-pypi"
curl -fsS "https://pypi.org/pypi/auditex/$v/json" \
  | python3 -c 'import json, sys; [print(u["url"]) for u in json.load(sys.stdin)["urls"]]' \
  | xargs -n 1 curl -fsSLO
ls
cd ..
```

## 2. Check the signed tag

Clone the repository and verify the tag signature. Git checks SSH signatures against an allowed-signers file; the
release signing key is:

```sh
git clone https://github.com/magrathean-uk/auditex "auditex-$v-source"
cd "auditex-$v-source"
cat > ../auditex-allowed-signers <<'EOF'
*@magrathean.uk namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJgtx9tAmjhVnb+7zHA/e7xVuNRTxEc6DBK0y8yFBp38
EOF
git -c gpg.ssh.allowedSignersFile=../auditex-allowed-signers tag -v "$t"
```

The output must include `Good "git" signature`, followed by the ED25519 fingerprint
`SHA256:mJ3ux0ijg8cGLHuLbdvZcYcTmhfchnTe1AWzE0XD6pQ`. The same key signs the commits on `main`
(`git -c gpg.ssh.allowedSignersFile=../auditex-allowed-signers log --show-signature -1 "$t"`).

In releases after 2.6.0 the tag message lists the release files between `-----BEGIN AUDITEX SHA256SUMS-----` and
`-----END AUDITEX SHA256SUMS-----`. Check the downloads against that signed list:

```sh
git cat-file tag "$t" | sed -n '/^-----BEGIN AUDITEX SHA256SUMS-----$/,/^-----END AUDITEX SHA256SUMS-----$/p' \
  | sed '1d;$d' > ../auditex-signed-sums
cd ../"auditex-$v-pypi"
sha256sum --ignore-missing -c ../auditex-signed-sums   # macOS: shasum -a 256 --ignore-missing -c ...
cd ../"auditex-$v-source"
```

Both the wheel and the sdist must print `OK`.

## 3. Rebuild and compare the hashes

From the verified tag, build with the pinned `setuptools` (the only build dependency; its pin is in the `test`
extra of `pyproject.toml`). Linux and macOS give the same bytes (2.6.0 was rebuilt byte for byte from its tag with
Python 3.12 on Ubuntu and Python 3.15 on macOS):

```sh
git checkout --quiet "$t"
python3 -m venv .venv
.venv/bin/python -m pip install --quiet "setuptools==$(sed -n 's/^ *"setuptools==\([0-9.]*\)".*/\1/p' pyproject.toml)"
make dist PYTHON=.venv/bin/python
cd dist
sha256sum -c SHA256SUMS          # macOS: shasum -a 256 -c SHA256SUMS
cd ../../"auditex-$v-pypi"
sha256sum --ignore-missing -c "../auditex-$v-source/dist/SHA256SUMS"   # macOS: shasum -a 256 --ignore-missing -c ...
```

The last command must print `OK` for both the wheel and the sdist: the files on PyPI are exactly the ones the signed
tag builds. Tags before the SBOM change (2.6.0 and earlier) build only the wheel and sdist, with no `SHA256SUMS`:
compare `sha256sum dist/*` with the downloaded files instead. `make dist` sets `SOURCE_DATE_EPOCH` to the tag's commit time and normalises the sdist, so neither the
build date, the machine nor the umask changes the bytes. Maintainers check this before every release with
`make repro-check` (two clean builds, compared byte for byte).

## 4. Read the SBOM

The rebuild in step 3 writes `dist/auditex-$v-py3-none-any.whl.cdx.json` and `dist/auditex-$v.tar.gz.cdx.json`
(CycloneDX 1.6 JSON). Each one names its artefact with its SHA-256 (`metadata.component.hashes`), the source commit
(`auditex:git-commit` property), the licence, and every dependency the artefact declares: the base install as
`scope: required`, each extra as `scope: optional` with an `auditex:extra` property. Auditex does not pin its
dependencies, so each dependency carries its declared range as a `vers:pypi/` string in the `auditex:version-range`
property rather than a version; your installer picks the actual versions. The SBOM bytes depend only on the artefact
and the commit, so your rebuild's SBOM is the published one.

## 5. Check the attestations

Releases published by the `publish` workflow (`.github/workflows/publish.yml`) also carry signed attestations.
Releases made before that workflow existed (2.6.0 and earlier) have none; steps 1 to 4 still apply to them.

PyPI attestations (PEP 740), with the [`pypi-attestations`](https://pypi.org/project/pypi-attestations/) tool:

```sh
python3 -m pip install --quiet 'pypi-attestations>=0.0.32,<0.1'
pypi-attestations verify pypi --repository https://github.com/magrathean-uk/auditex \
  "pypi:auditex-$v-py3-none-any.whl" "pypi:auditex-$v.tar.gz"
```

GitHub build provenance and SBOM attestations, with the [GitHub CLI](https://cli.github.com/), run in the folder
holding the downloaded files:

```sh
for f in "auditex-$v-py3-none-any.whl" "auditex-$v.tar.gz"; do
  gh attestation verify "$f" --repo magrathean-uk/auditex \
    --signer-workflow magrathean-uk/auditex/.github/workflows/publish.yml
  gh attestation verify "$f" --repo magrathean-uk/auditex \
    --signer-workflow magrathean-uk/auditex/.github/workflows/publish.yml \
    --predicate-type https://cyclonedx.org/bom
done
```

The SBOM attestation contains the SBOM itself; to save it:

```sh
gh attestation verify "auditex-$v-py3-none-any.whl" --repo magrathean-uk/auditex \
  --predicate-type https://cyclonedx.org/bom --format json \
  --jq '.[0].verificationResult.statement.predicate' > "auditex-$v-py3-none-any.whl.cdx.json"
```

The workflow run that published the release also keeps the full `dist/` folder (wheel, sdist, both SBOMs and
`SHA256SUMS`) as its `dist` artifact for 90 days.
