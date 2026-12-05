#!/usr/bin/env python3
"""Refresh a rolling PR from its current head, keeping the owner's commits."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

TOOLS = Path(__file__).resolve().parent


def git(repo, *args, check=True):
    return subprocess.run(
        [
            'git',
            '-c',
            'core.hooksPath=/dev/null',
            '-c',
            'credential.helper=',
            '-c',
            'credential.https://github.com.helper=!gh auth git-credential',
            '-C',
            repo,
            *args,
        ],
        capture_output=True,
        text=True,
        check=check,
    )


def report_conflict(repository, number, kind, detail=None):
    message = detail or (
        f'The {kind} update conflicts with this proposal. Merge the latest main, '
        'resolve the affected files on this branch and rerun the proposal. '
        'The updater preserved the current branch.'
    )
    endpoint = f'repos/{repository}/issues/{number}/comments'
    pages = json.loads(
        subprocess.check_output(['gh', 'api', '--paginate', '--slurp', endpoint + '?per_page=100'])
    )
    if not any(item['body'] == message for page in pages for item in page):
        subprocess.run(
            ['gh', 'pr', 'comment', str(number), '--repo', repository, '--body', message],
            check=True,
        )


def propose(kind, repository, main_sha):
    branch = 'automation/lanrith-' + kind
    title = 'Update Lanrith ' + ('base image' if kind == 'platform' else 'template tools')
    gh = [
        'gh',
        'pr',
        'list',
        '--repo',
        repository,
        '--base',
        'main',
        '--head',
        branch,
        '--state',
        'all',
        '--json',
        'number,state,headRefOid,isCrossRepository',
    ]
    previous = [pr for pr in json.loads(subprocess.check_output(gh)) if not pr['isCrossRepository']]
    opened = next((pr for pr in previous if pr['state'] == 'OPEN'), None)
    with tempfile.TemporaryDirectory() as folder:
        repo = Path(folder)
        git(repo, 'init', '-q')
        git(repo, 'remote', 'add', 'origin', 'https://github.com/' + repository + '.git')
        git(repo, 'fetch', '-q', 'origin', '+refs/heads/*:refs/remotes/origin/*')
        if git(repo, 'rev-parse', 'origin/main').stdout.strip() != main_sha:
            raise ValueError('Main advanced. Rerun the update using its latest revision.')
        head = git(
            repo, 'rev-parse', '--verify', '--quiet', 'refs/remotes/origin/' + branch, check=False
        )
        old = head.stdout.strip() if head.returncode == 0 else ''
        merged = any(pr['state'] == 'MERGED' and pr['headRefOid'] == old for pr in previous)
        if (
            old
            and not opened
            and any(pr['state'] == 'CLOSED' and pr['headRefOid'] == old for pr in previous)
        ):
            raise ValueError('The proposal was closed with unmerged work. Reopen it to resume.')
        if opened and old != opened['headRefOid']:
            raise ValueError('Proposal advanced. Rerun the update.')
        resume = bool(old) and (bool(opened) or not merged)
        git(repo, 'checkout', '-q', '-b', branch, old if resume else main_sha)
        git(repo, 'config', 'user.name', 'Lanrith updates')
        git(repo, 'config', 'user.email', 'lanrith-updates@users.noreply.github.com')
        if resume:
            if git(repo, 'merge', '--no-edit', main_sha, check=False).returncode:
                if opened:
                    report_conflict(repository, opened['number'], kind)
                raise ValueError('Merge main into the proposal branch to resolve the conflict.')
        # The proposal tree is data. Execute only the updater from reviewed main.
        command = [sys.executable, '-I', TOOLS / ('update-' + kind + '.py')]
        if kind == 'template':
            command.append('--record-conflicts')
        result = subprocess.run([*command, '--owner', repo])
        if result.returncode:
            if opened and result.returncode == 3:
                report_conflict(repository, opened['number'], kind)
            raise SystemExit(result.returncode)
        body = 'Review the verified pins, configuration checks, and changes before merging.'
        if kind == 'template':
            pending = json.loads((repo / 'template.lock').read_bytes()).get('pending')
            if pending:
                body = (
                    'Template '
                    + pending['version']
                    + ' overlaps your edits in '
                    + ', '.join('`' + p + '`' for p in pending['files'])
                    + '. Resolve those files on this branch, run `python3 scripts/update-template.py --accept-resolutions`, and commit the resulting lock.'
                )
                if opened:
                    report_conflict(repository, opened['number'], kind, body)
        git(repo, 'add', '-A')
        if git(repo, 'diff', '--cached', '--quiet', check=False).returncode:
            git(repo, 'commit', '-qm', title)
        current = git(repo, 'rev-parse', 'HEAD').stdout.strip()
        if (current == old and opened) or git(
            repo, 'diff', '--quiet', main_sha, 'HEAD', check=False
        ).returncode == 0:
            return
        if current != old:
            git(
                repo,
                'push',
                '--force-with-lease=refs/heads/' + branch + ':' + old,
                'origin',
                'HEAD:refs/heads/' + branch,
            )
        if not opened:
            subprocess.run(
                [
                    'gh',
                    'pr',
                    'create',
                    '--repo',
                    repository,
                    '--base',
                    'main',
                    '--head',
                    branch,
                    '--title',
                    title,
                    '--body',
                    body,
                ],
                check=True,
            )


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kind', choices=('platform', 'template'))
    args = parser.parse_args()
    propose(args.kind, os.environ['GITHUB_REPOSITORY'], os.environ['GITHUB_SHA'])
