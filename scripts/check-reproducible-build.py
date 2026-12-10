#!/usr/bin/env python3
"""Compare two plain `make dist` builds of the current Git commit, or normalise an sdist.

Each build runs in a fresh clone of HEAD, the second under umask 077, and SOURCE_DATE_EPOCH is unset so make dist
takes the commit time. Every file make dist writes (wheel, sdist, both CycloneDX SBOMs and SHA256SUMS) must be
byte-identical across the two builds, and each SHA256SUMS must match the files beside it.
"""
import gzip
import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalise_sdist(path: Path, epoch: int) -> None:
    """Rewrite an sdist so its bytes depend only on member names, contents, exec bits and epoch."""
    with tarfile.open(path, 'r:gz') as archive:
        members = sorted(archive.getmembers(), key=lambda m: m.name)
        payload = [(m, archive.extractfile(m).read() if m.isfile() else None) for m in members]
        fmt = archive.format
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=fmt) as out:
        for member, data in payload:
            member.mtime = epoch
            member.uid = member.gid = 0
            member.uname = member.gname = ''
            member.pax_headers = {}
            member.mode = 0o755 if member.isdir() or member.mode & 0o111 else 0o644
            out.addfile(member, io.BytesIO(data) if data is not None else None)
    with open(path, 'wb') as handle:
        with gzip.GzipFile(filename='', mode='wb', fileobj=handle, compresslevel=9, mtime=epoch) as stream:
            stream.write(raw.getvalue())


def sdist_members(path: Path) -> list[tuple[str, str]]:
    with tarfile.open(path, 'r:gz') as archive:
        members = []
        for member in archive.getmembers():
            if member.isfile():
                stream = archive.extractfile(member)
                if stream is None:
                    raise ValueError(f'Cannot read {member.name}')
                value = digest(stream.read())
            else:
                value = digest(f'{member.type!r}:{member.linkname}'.encode())
            members.append((member.name, value))
        return sorted(members)


SBOM_SUFFIX = '.cdx.json'
SUMS_NAME = 'SHA256SUMS'


def release_files(output: Path) -> dict[str, Path]:
    """The make dist output by role; refuse anything but one wheel, one sdist, their SBOMs and SHA256SUMS."""
    wheels = sorted(output.glob('*.whl'))
    sdists = sorted(output.glob('*.tar.gz'))
    if len(wheels) != 1 or len(sdists) != 1:
        raise ValueError('Expected exactly one wheel and one sdist')
    files = {'wheel': wheels[0], 'sdist': sdists[0], 'sums': output / SUMS_NAME,
             'wheel sbom': output / (wheels[0].name + SBOM_SUFFIX),
             'sdist sbom': output / (sdists[0].name + SBOM_SUFFIX)}
    missing = sorted(path.name for path in files.values() if not path.is_file())
    if missing:
        raise ValueError(f'make dist did not write {", ".join(missing)}')
    extra = sorted({path.name for path in output.iterdir()} - {path.name for path in files.values()})
    if extra:
        raise ValueError(f'unexpected files in the dist folder: {", ".join(extra)}')
    return files


def sums_problems(files: dict[str, Path]) -> list[str]:
    """Check SHA256SUMS lists exactly the other four files, sorted, with their current digests."""
    expected = sorted((path.name, digest(path.read_bytes())) for role, path in files.items() if role != 'sums')
    listed = []
    for line in files['sums'].read_text(encoding='ascii').splitlines():
        value, sep, name = line.partition('  ')
        listed.append((name, value) if sep else (line, ''))
    if listed == expected:
        return []
    return [f'{files["sums"].parent.name}/{SUMS_NAME} does not match the files beside it']


def build(root: Path, umask: int = 0o022) -> dict[str, Path]:
    """Run plain `make dist` (no SOURCE_DATE_EPOCH) under `umask` in a fresh clone of HEAD; return its files."""
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    clone = root / 'clone'
    subprocess.run(['git', 'clone', '--quiet', '--no-checkout', '--no-hardlinks', str(ROOT), str(clone)], check=True)
    subprocess.run(['git', 'checkout', '--quiet', '--detach', head], cwd=clone, check=True)
    env = {k: v for k, v in os.environ.items() if k != 'SOURCE_DATE_EPOCH'}
    previous = os.umask(umask)
    try:
        subprocess.run(['make', 'dist', f'PYTHON={sys.executable}'], cwd=clone, env=env, check=True,
                       stdout=sys.stderr)
    finally:
        os.umask(previous)
    return release_files(clone / 'dist')


def differences(wheel1: Path, wheel2: Path, sdist1: Path, sdist2: Path) -> list[str]:
    """Name each artefact whose bytes differ between the two builds."""
    found = []
    for label, a, b in (('wheel', wheel1, wheel2), ('sdist', sdist1, sdist2)):
        if a.name != b.name:
            found.append(f'{label} name: {a.name} != {b.name}')
        elif digest(a.read_bytes()) != digest(b.read_bytes()):
            found.append(f'{label} bytes differ: {a.name}')
    return found


def release_differences(first: dict[str, Path], second: dict[str, Path]) -> list[str]:
    """Name every make dist file that differs between two builds, and any SHA256SUMS that does not verify."""
    found = differences(first['wheel'], second['wheel'], first['sdist'], second['sdist'])
    for role in ('wheel sbom', 'sdist sbom', 'sums'):
        a, b = first[role], second[role]
        if a.name != b.name:
            found.append(f'{role} name: {a.name} != {b.name}')
        elif digest(a.read_bytes()) != digest(b.read_bytes()):
            found.append(f'{role} bytes differ: {a.name}')
    return found + sums_problems(first) + sums_problems(second)


def expected_sums_problems(built: tuple[dict[str, Path], ...], expected: Path) -> list[str]:
    """Each build's SHA256SUMS must equal, byte for byte, the one of the folder that will be attested and published."""
    want = expected.read_bytes()
    return [f'{files["sums"].parent.parent.parent.name}/{SUMS_NAME} differs from {expected.name} given with --expect-sums'
            for files in built if files['sums'].read_bytes() != want]


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[0] == '--normalise-sdist':
        normalise_sdist(Path(argv[1]), int(argv[2]))
        return 0
    expected = None
    if len(argv) == 2 and argv[0] == '--expect-sums':
        expected = Path(argv[1]).resolve()
        if not expected.is_file():
            print(f'check-reproducible-build.py: {argv[1]} does not exist', file=sys.stderr)
            return 2
    elif argv:
        print('usage: check-reproducible-build.py [--expect-sums SHA256SUMS | --normalise-sdist PATH EPOCH]',
              file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix='auditex-repro-', dir=os.environ.get('TMPDIR') or tempfile.gettempdir(), ignore_cleanup_errors=True) as tmp:
        first = Path(tmp) / 'first'
        second = Path(tmp) / 'second'
        first.mkdir()
        second.mkdir()
        built = (build(first, 0o022), build(second, 0o077))
        for files in built:
            for path in files.values():
                print(f'{path.parent.parent.parent.name}/{path.name} sha256={digest(path.read_bytes())}')
        found = release_differences(*built) + (expected_sums_problems(built, expected) if expected else [])
        if found:
            for line in found:
                print(f'MISMATCH {line}')
            sdist1, sdist2 = built[0]['sdist'], built[1]['sdist']
            if sdist1.name == sdist2.name and sdist_members(sdist1) == sdist_members(sdist2):
                print('diagnostic: sdist members are identical; only archive framing differs')
            print('reproducible build mismatch')
            return 1
        print('reproducible build ok')
        return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
