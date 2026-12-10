import gzip
import importlib.util
import io
import tarfile
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location('repro', Path(__file__).parents[1] / 'scripts/check-reproducible-build.py')
repro = importlib.util.module_from_spec(spec)
spec.loader.exec_module(repro)


def archive(path, entries):
    with tarfile.open(path, 'w:gz') as tar:
        for name, content in entries:
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))


def gz_archive(path, entries, mtime, mode=0o644, owner=0, member_mtime=None):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w') as tar:
        for name, content in entries:
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mtime = mtime if member_mtime is None else member_mtime
            info.mode = mode
            info.uid = info.gid = owner
            tar.addfile(info, io.BytesIO(content))
    with open(path, 'wb') as handle:
        with gzip.GzipFile(filename='', mode='wb', fileobj=handle, mtime=mtime) as stream:
            stream.write(raw.getvalue())


def test_identical_members_with_different_gzip_headers_are_different_bytes(tmp_path):
    a, b = tmp_path / 'x' / 'a.tar.gz', tmp_path / 'y' / 'a.tar.gz'
    a.parent.mkdir()
    b.parent.mkdir()
    gz_archive(a, [('a', b'one')], mtime=1, member_mtime=0)
    gz_archive(b, [('a', b'one')], mtime=2, member_mtime=0)
    assert repro.sdist_members(a) == repro.sdist_members(b)
    assert repro.differences(a, a, a, b) == [f'sdist bytes differ: {a.name}']
    assert repro.differences(a, a, a, a) == []


def test_wheel_difference_is_named(tmp_path):
    w1, w2, s = tmp_path / 'p' / 'w.whl', tmp_path / 'q' / 'w.whl', tmp_path / 's.tar.gz'
    for path, data in ((w1, b'1'), (w2, b'2'), (s, b'3')):
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
    assert repro.differences(w1, w2, s, s) == ['wheel bytes differ: w.whl']


def test_normalise_makes_framing_irrelevant(tmp_path):
    a, b = tmp_path / 'a.tar.gz', tmp_path / 'b.tar.gz'
    gz_archive(a, [('z', b'two'), ('a', b'one')], mtime=5, mode=0o600, owner=501)
    gz_archive(b, [('a', b'one'), ('z', b'two')], mtime=9, mode=0o664, owner=0)
    assert a.read_bytes() != b.read_bytes()
    repro.normalise_sdist(a, 100)
    repro.normalise_sdist(b, 100)
    assert a.read_bytes() == b.read_bytes()
    with tarfile.open(a) as tar:
        assert [m.name for m in tar.getmembers()] == ['a', 'z']
        assert {(m.mtime, m.uid, m.gid, m.uname, m.gname, m.mode) for m in tar} == {(100, 0, 0, '', '', 0o644)}


def test_normalise_keeps_exec_bit(tmp_path):
    a = tmp_path / 'a.tar.gz'
    gz_archive(a, [('run', b'#!')], mtime=1, mode=0o775)
    repro.normalise_sdist(a, 7)
    with tarfile.open(a) as tar:
        assert tar.getmember('run').mode == 0o755


def test_sdist_comparison_ignores_order_but_detects_content_and_names(tmp_path):
    a, b = tmp_path / 'a.tar.gz', tmp_path / 'b.tar.gz'
    archive(a, [('a', b'one'), ('b', b'two')])
    archive(b, [('b', b'two'), ('a', b'one')])
    assert repro.sdist_members(a) == repro.sdist_members(b)
    archive(b, [('a', b'changed'), ('b', b'two')])
    assert repro.sdist_members(a) != repro.sdist_members(b)
    archive(b, [('a', b'one'), ('c', b'two')])
    assert repro.sdist_members(a) != repro.sdist_members(b)


def _dist(folder, wheel=b'w', sdist=b's', sbom=b'{}'):
    folder.mkdir(parents=True)
    names = {'a-1-py3-none-any.whl': wheel, 'a-1.tar.gz': sdist,
             'a-1-py3-none-any.whl.cdx.json': sbom, 'a-1.tar.gz.cdx.json': sbom}
    for name, data in names.items():
        (folder / name).write_bytes(data)
    (folder / 'SHA256SUMS').write_text(''.join(f'{repro.digest(data)}  {name}\n' for name, data in sorted(names.items())),
                                       encoding='ascii')
    return repro.release_files(folder)


def test_identical_release_folders_have_no_differences(tmp_path):
    assert repro.release_differences(_dist(tmp_path / 'one'), _dist(tmp_path / 'two')) == []


def test_a_differing_sbom_is_named(tmp_path):
    found = repro.release_differences(_dist(tmp_path / 'one'), _dist(tmp_path / 'two', sbom=b'{"x": 1}'))
    assert 'wheel sbom bytes differ: a-1-py3-none-any.whl.cdx.json' in found
    assert 'sdist sbom bytes differ: a-1.tar.gz.cdx.json' in found
    assert 'sums bytes differ: SHA256SUMS' in found


def test_a_sums_file_that_does_not_match_its_folder_is_named(tmp_path):
    first, second = _dist(tmp_path / 'one'), _dist(tmp_path / 'two')
    for files in (first, second):
        files['wheel'].write_bytes(b'tampered')
    assert repro.release_differences(first, second) == ['one/SHA256SUMS does not match the files beside it',
                                                        'two/SHA256SUMS does not match the files beside it']


def test_release_files_refuses_missing_and_unexpected_files(tmp_path):
    files = _dist(tmp_path / 'one')
    files['sdist sbom'].unlink()
    with pytest.raises(ValueError, match='did not write a-1.tar.gz.cdx.json'):
        repro.release_files(tmp_path / 'one')
    _dist(tmp_path / 'two')
    (tmp_path / 'two' / 'notes.txt').write_text('x')
    with pytest.raises(ValueError, match='unexpected files in the dist folder: notes.txt'):
        repro.release_files(tmp_path / 'two')


def test_expect_sums_names_a_build_whose_sums_differ_from_the_published_folder(tmp_path):
    # Review M20 L2: the two repro builds must also equal the dist/ that the workflow attests and uploads.
    built = []
    for name in ('first', 'second'):
        sums = tmp_path / name / 'clone' / 'dist' / 'SHA256SUMS'
        sums.parent.mkdir(parents=True)
        sums.write_text('a' * 64 + '  auditex-1.0.0.tar.gz\n')
        built.append({'sums': sums})
    published = tmp_path / 'SHA256SUMS'
    published.write_text('a' * 64 + '  auditex-1.0.0.tar.gz\n')
    assert repro.expected_sums_problems(tuple(built), published) == []
    published.write_text('b' * 64 + '  auditex-1.0.0.tar.gz\n')
    assert len(repro.expected_sums_problems(tuple(built), published)) == 2
    assert repro.main(['--expect-sums', str(tmp_path / 'missing')]) == 2
