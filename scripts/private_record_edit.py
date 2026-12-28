"""Commit one literal replacement without consuming existing local edits."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile


_LIMIT = 1024 * 1024
_ENV = {**{name: os.environ[name] for name in ('PATH', 'LANG') if name in os.environ},
        'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
        'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_NO_LAZY_FETCH': '1', 'GIT_TERMINAL_PROMPT': '0'}


def _git(repo, *args, index=None, data=None):
    env = dict(_ENV)
    if index is not None:
        env['GIT_INDEX_FILE'] = str(index)
    return subprocess.run(
        ['git', '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false',
         '-c', 'commit.gpgsign=false', '-C', str(repo), *args],
        env=env, input=data, stdin=subprocess.DEVNULL if data is None else None,
        capture_output=True, check=True, timeout=10,
    ).stdout


def _replace(content, before, after):
    if len(content) > _LIMIT or b'\0' in content or content.count(before) != 1:
        raise ValueError('The requested text must occur once in each version of the record.')
    return content.replace(before, after, 1)


def _prepare_file(path, content, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.maple-edit-', delete=False) as file:
        try:
            os.fchmod(file.fileno(), stat.S_IMODE(mode))
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
        except BaseException:
            Path(file.name).unlink(missing_ok=True)
            raise
        return Path(file.name)


def edit_record(repo, filename, before, after):
    home = Path(os.environ['HOME']).resolve(strict=True)
    repo = Path(repo).resolve(strict=True)
    if (not repo.is_relative_to(home) or not re.fullmatch(r'[\w-][\w.-]{0,127}', filename)
            or not before or before == after or any('\0' in text for text in (before, after))):
        raise ValueError('An existing private record and a distinct text replacement are required.')
    record = repo / filename
    info = record.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_size > _LIMIT
            or not (repo / '.git').is_dir() or (repo / '.git').is_symlink()):
        raise ValueError('The record must be a regular file in a local private checkout.')

    index = repo / '.git' / 'index'
    index_lock = index.with_name('index.lock')
    lock = os.open(index_lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(lock, stat.S_IMODE(index.stat().st_mode))
        return _commit_edit(repo, record, info.st_mode, index, index_lock, lock, before.encode(), after.encode())
    finally:
        try:
            if os.path.samestat(index_lock.lstat(), os.fstat(lock)):
                index_lock.unlink()
        except FileNotFoundError:
            pass
        finally:
            os.close(lock)


def _commit_edit(repo, record, mode, index, index_lock, lock, before, after):
    name = record.name
    head = _git(repo, 'rev-parse', 'HEAD').strip().decode('ascii')
    head_info, _ = _git(repo, 'ls-tree', '-z', head, '--', name).split(b'\t')
    head_mode, kind, head_blob = head_info.decode('ascii').split()
    stage_info, _ = _git(repo, 'ls-files', '--stage', '-z', '--', name).split(b'\t')
    stage_mode, stage_blob, stage = stage_info.decode('ascii').split()
    if kind != 'blob' or stage != '0' or {head_mode, stage_mode} - {'100644', '100755'}:
        raise ValueError('The record is not a regular tracked file with an unconflicted index entry.')
    original = record.read_bytes()
    head_edit = _replace(_git(repo, 'cat-file', 'blob', head_blob), before, after)
    stage_edit = _replace(_git(repo, 'cat-file', 'blob', stage_blob), before, after)
    work_edit = _replace(original, before, after)

    with tempfile.TemporaryDirectory(prefix='maple-record-index-') as temp:
        selected, staged = Path(temp) / 'selected', Path(temp) / 'staged'
        shutil.copyfile(index, staged)
        _git(repo, 'read-tree', head, index=selected)
        for index_path, file_mode, content in ((selected, head_mode, head_edit), (staged, stage_mode, stage_edit)):
            blob = _git(repo, 'hash-object', '-w', '--stdin', data=content).strip().decode('ascii')
            _git(repo, 'update-index', '--cacheinfo', f'{file_mode},{blob},{name}', index=index_path)
        tree = _git(repo, 'write-tree', index=selected).strip().decode('ascii')
        revision = _git(repo, '-c', 'user.name=Maple', '-c', 'user.email=maple@localhost',
                        'commit-tree', tree, '-p', head, '-m', f'Update {name}').strip().decode('ascii')
        with os.fdopen(os.dup(lock), 'wb') as staged_output:
            staged_output.write(staged.read_bytes())
            staged_output.flush()
            os.fsync(staged_output.fileno())

    updated = _prepare_file(record, work_edit, mode)
    rollback = None
    try:
        rollback = _prepare_file(record, original, mode)
        if record.is_symlink() or record.read_bytes() != original:
            raise ValueError('The record changed while preparing the save.')
        os.replace(updated, record)
        try:
            _git(repo, 'update-ref', 'HEAD', revision, head)
        except (OSError, subprocess.SubprocessError):
            if _git(repo, 'rev-parse', 'HEAD').strip().decode('ascii') != revision:
                if not record.is_symlink() and record.read_bytes() == work_edit:
                    os.replace(rollback, record)
                raise
        try:
            os.replace(index_lock, index)
        except OSError:
            _git(repo, 'update-ref', 'HEAD', head, revision)
            if not record.is_symlink() and record.read_bytes() == work_edit:
                os.replace(rollback, record)
            raise
    finally:
        updated.unlink(missing_ok=True)
        if rollback is not None:
            rollback.unlink(missing_ok=True)
    return {
        'revision': revision, 'changed': True, 'document': {'filename': name},
        'status': 'committed',
        'next_step': 'The save is complete. Reply to the user. Leave all remaining staged and unstaged edits in place.',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repo')
    parser.add_argument('filename')
    parser.add_argument('before')
    parser.add_argument('after')
    args = parser.parse_args()
    try:
        print(json.dumps(edit_record(args.repo, args.filename, args.before, args.after)))
    except (OSError, ValueError, subprocess.SubprocessError):
        parser.exit(1, 'Could not commit the replacement while preserving the existing edits.\n')


if __name__ == '__main__':
    main()
