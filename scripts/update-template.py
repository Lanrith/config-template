#!/usr/bin/env python3
"""Three-way merge managed files from an immutable config-template release."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

REPO = 'Lanrith/config-template'
WORKFLOWS = {'build.yml', 'check.yml', 'update.yml', 'update-template.yml'}
TAG = re.compile(r'v[0-9]+\.[0-9]+\.[0-9]+')
PIN = re.compile(rb'(Lanrith/lanrith/\.github/workflows/consumer\.yml@)[0-9a-f]{40}')


class MergeConflict(ValueError):
    """A managed file needs an owner decision."""


def run(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd)


def managed(path):
    return (
        path.parent == Path('scripts')
        and path.suffix == '.py'
        or path.parent == Path('tests')
        and path.match('test_*.py')
        or path.parent == Path('.github/workflows')
        and path.name in WORKFLOWS
    )


def tree(repo, ref):
    entries = run('git', 'ls-tree', '-rz', ref, cwd=repo).split(b'\0')
    result = {}
    for entry in filter(None, entries):
        meta, name = entry.split(b'\t', 1)
        path = Path(os.fsdecode(name))
        if managed(path):
            mode, kind, oid = meta.split()
            if mode not in (b'100644', b'100755') or kind != b'blob':
                raise ValueError('Unexpected managed file type: ' + str(path))
            result[path] = (int(mode, 8) & 0o777, run('git', 'cat-file', 'blob', oid, cwd=repo))
    return result


def merge_file(old, local, new, work):
    if local == new or new == old:
        return local
    if local == old:
        return new
    if None in (old, local, new):
        raise ValueError('File was added or deleted independently.')
    mode = local[0] if new[0] == old[0] else new[0]
    paths = [work / name for name in ('local', 'old', 'new')]
    for path, item in zip(paths, (local, old, new)):
        path.write_bytes(item[1])
    merged = subprocess.run(['git', 'merge-file', '-p', *paths], capture_output=True)
    if merged.returncode:
        raise ValueError('Local edits overlap the template update.')
    return mode, merged.stdout


def apply(owner, old, new, work):
    changes = {}
    for path in sorted(old.keys() | new.keys()):
        target = owner / path
        if target.resolve() != target or target.exists() and not target.is_file():
            raise ValueError('Unexpected managed path: ' + str(path))
        local = (target.stat().st_mode & 0o777, target.read_bytes()) if target.exists() else None
        before, after = old.get(path), new.get(path)
        if path == Path('.github/workflows/build.yml') and local:
            pin = PIN.search(local[1])
            if pin:
                if before:
                    before = (before[0], PIN.sub(lambda _: pin[0], before[1]))
                if after:
                    after = (after[0], PIN.sub(lambda _: pin[0], after[1]))
        try:
            changes[path] = merge_file(before, local, after, work)
        except ValueError as error:
            raise MergeConflict(f'{path}: {error}') from error
    for path, item in changes.items():
        target = owner / path
        if item is None:
            target.unlink(missing_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(item[1])
            target.chmod(item[0])


def main(owner, adopt=None):
    owner = owner.resolve()
    lock = owner / 'template.lock'
    if lock.is_symlink():
        raise ValueError('Expected an ordinary template lock.')
    previous = json.loads(lock.read_bytes())['version'] if lock.exists() else adopt
    if not previous:
        raise ValueError(
            'For an existing repo, use --adopt-from with its original template commit.'
        )
    latest = json.loads(run('gh', 'api', 'repos/' + REPO + '/releases/latest'))
    tag = latest['tag_name']
    if (
        not TAG.fullmatch(tag)
        or latest.get('immutable') is not True
        or latest['prerelease']
        or latest['draft']
    ):
        raise ValueError('Expected an immutable stable template release.')
    if TAG.fullmatch(previous):
        prior = json.loads(run('gh', 'api', 'repos/' + REPO + '/releases/tags/' + previous))
        if prior.get('immutable') is not True:
            raise ValueError('Previous template version is mutable.')
        if tuple(map(int, tag[1:].split('.'))) < tuple(map(int, previous[1:].split('.'))):
            raise ValueError('Template version would go backwards.')
        base = 'refs/tags/' + previous
    elif adopt == previous and re.fullmatch('[0-9a-f]{40}', previous):
        base = previous
    else:
        raise ValueError('Invalid template baseline.')
    if previous == tag:
        return
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        upstream = root / 'upstream'
        run(
            'git',
            'clone',
            '--quiet',
            '--no-checkout',
            'https://github.com/' + REPO + '.git',
            upstream,
        )
        apply(owner, tree(upstream, base), tree(upstream, 'refs/tags/' + tag), root)
    lock.write_text(json.dumps({'version': tag}, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--owner', type=Path, default=Path.cwd())
    parser.add_argument('--adopt-from')
    args = parser.parse_args()
    try:
        main(args.owner, args.adopt_from)
    except MergeConflict as error:
        parser.exit(3, str(error) + '\n')
