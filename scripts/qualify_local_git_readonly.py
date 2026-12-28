"""Check the requirements reader against actual read-only and writable mounts."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def run(*args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--image', required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit('This disposable Docker fixture needs root to assign distinct owner IDs')
    source = Path(__file__).resolve().parents[1] / 'maple'
    with tempfile.TemporaryDirectory(prefix='maple-readonly-git-') as temporary:
        root = Path(temporary)
        root.chmod(0o755)
        work, repository = root / 'work', root / 'rules.git'
        work.mkdir()
        run('git', 'init', '-q', str(work))
        (work / 'rules.md').write_text('Synthetic rules.\n')
        run('git', '-C', str(work), 'add', 'rules.md')
        run('git', '-C', str(work), '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.org',
            'commit', '-q', '-m', 'fixture')
        run('git', 'clone', '--bare', '-q', str(work), str(repository))
        for directory, dirs, files in os.walk(repository):
            for name in dirs + files:
                os.chown(Path(directory) / name, 10000, 10012, follow_symlinks=False)
            os.chown(directory, 10000, 10012)
        repository.chmod(0o750)
        check = '''
import os
from maple.local_git_repository import ReadOnlyGitRepository
assert bool(os.statvfs('/trusted.git').f_flag & os.ST_RDONLY) == (os.environ['EXPECT_READONLY'] == '1')
try:
    repo = ReadOnlyGitRepository('/trusted.git', owner_uid=10000)
except ValueError:
    assert os.environ['EXPECT_READONLY'] == '0'
else:
    assert os.environ['EXPECT_READONLY'] == '1'
    assert repo._git('rev-parse', '--is-bare-repository')[1] == b'true\\n'
    assert repo._git('cat-file', '-t', 'HEAD')[1] == b'commit\\n'
    assert b'rules.md' in repo._git('ls-tree', '-r', 'HEAD')[1]
    assert repo._git('diff', '--no-ext-diff', '--no-textconv', 'HEAD', 'HEAD')[1] == b''
    try:
        repo._git('update-ref', 'refs/heads/main', '0' * 40)
    except ValueError:
        pass
    else:
        raise AssertionError('write command accepted')
'''
        for readonly in (True, False):
            mount = f'type=bind,source={repository},target=/trusted.git' + (',readonly' if readonly else '')
            run('docker', 'run', '--rm', '--network', 'none', '--read-only', '--user', '10001:10001',
                '--group-add', '10012', '--memory', '256m', '--pids-limit', '32',
                '--tmpfs', '/tmp:rw,nosuid,nodev,size=32m,mode=1777',
                '--mount', f'type=bind,source={source},target=/opt/maple/maple,readonly',
                '--mount', mount, '--env', 'EXPECT_READONLY=' + ('1' if readonly else '0'),
                '--entrypoint', 'python3', args.image, '-c', check)
            print('Read-only mount accepted' if readonly else 'Writable mount rejected')


if __name__ == '__main__':
    main()
