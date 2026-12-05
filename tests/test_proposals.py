"""Exercise rolling branches in a real local Git repository."""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


def module(name):
    file = Path(__file__).parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, file)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


rolling = module('propose')
template = module('update-template')


class Proposals(unittest.TestCase):
    def test_two_versions_preserve_owner_commit_and_open_one_pr(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        remote = root / 'remote.git'
        work = root / 'work'
        tools = root / 'tools'
        tools.mkdir()
        subprocess.run(['git', 'init', '--bare', '-q', '-b', 'main', remote], check=True)
        subprocess.run(['git', 'clone', '-q', remote, work], check=True, capture_output=True)

        def git(*args):
            return subprocess.check_output(['git', '-C', work, *args], text=True).strip()

        git('config', 'user.email', 'owner@example.test')
        git('config', 'user.name', 'Owner')
        (work / 'config.yaml').write_text('owner: first\n')
        git('add', '.')
        git('commit', '-qm', 'owner configuration')
        git('push', '-q', 'origin', 'main')
        main = git('rev-parse', 'HEAD')
        (tools / 'update-platform.py').write_text(
            'from pathlib import Path\nimport sys\n'
            "(Path(sys.argv[-1])/'platform.lock').write_bytes(Path(__file__).with_name('version').read_bytes())\n"
        )
        real_git = rolling.git
        real_run = subprocess.run
        prs = []

        def local(repo, *args, **kwargs):
            if args[:2] == ('remote', 'add'):
                args = (*args[:3], str(remote))
            return real_git(repo, *args, **kwargs)

        def run(args, **kwargs):
            if args[:3] == ['gh', 'pr', 'create']:
                prs.append({'number': 1, 'state': 'OPEN', 'isCrossRepository': False})
                return subprocess.CompletedProcess(args, 0)
            if args[:3] == ['gh', 'pr', 'list']:
                return subprocess.CompletedProcess(args, 0, stdout=json.dumps(prs).encode())
            return real_run(args, **kwargs)

        branch = 'automation/lanrith-platform'
        with (
            patch.object(rolling, 'git', side_effect=local),
            patch.object(rolling, 'TOOLS', tools),
            patch('subprocess.run', side_effect=run),
        ):
            (tools / 'version').write_text('1')
            rolling.propose('platform', 'example/router', main)
            git('fetch', '-q', 'origin')
            git('checkout', '-q', '-b', branch, 'origin/' + branch)
            (work / 'config.yaml').write_text('owner: migrated\n')
            git('commit', '-qam', 'owner migration')
            git('push', '-q', 'origin', branch)
            migration = git('rev-parse', 'HEAD')
            prs[0]['headRefOid'] = migration
            (tools / 'version').write_text('2')
            rolling.propose('platform', 'example/router', main)
            git('fetch', '-q', 'origin')
            second = git('rev-parse', 'origin/' + branch)
            self.assertEqual(git('show', second + ':config.yaml'), 'owner: migrated')
            self.assertEqual(git('show', second + ':platform.lock'), '2')
            git('merge-base', '--is-ancestor', migration, second)
            prs[0]['headRefOid'] = second
            rolling.propose('platform', 'example/router', main)
            git('fetch', '-q', 'origin')
            self.assertEqual(git('rev-parse', 'origin/' + branch), second)
            self.assertEqual(len(prs), 1)

    def test_conflicting_template_does_not_partially_replace_owner_files(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        owner = home / 'owner'
        scripts = owner / 'scripts'
        scripts.mkdir(parents=True)
        paths = [Path('scripts/a.py'), Path('scripts/z.py')]
        old = {p: (0o644, b'original\n') for p in paths}
        new = {p: (0o644, b'new version\n') for p in paths}
        for path in paths:
            (owner / path).write_bytes(old[path][1])
        (owner / paths[1]).write_bytes(b'owner change\n')
        with self.assertRaisesRegex(template.MergeConflict, 'z.py'):
            template.apply(owner, old, new, home)
        self.assertEqual((owner / paths[0]).read_bytes(), b'original\n')
        self.assertEqual((owner / paths[1]).read_bytes(), b'owner change\n')
        template.apply(owner, old, new, home, resolved=[str(paths[1])])
        self.assertEqual((owner / paths[0]).read_bytes(), b'new version\n')
        self.assertEqual((owner / paths[1]).read_bytes(), b'owner change\n')

    def test_template_update_preserves_base_pin_config_and_owner_workflow_settings(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        owner = home / 'owner'
        managed = Path('.github/workflows/build.yml')
        workflow = owner / managed
        workflow.parent.mkdir(parents=True)
        upstream = b'name: Build\njobs:\n  image:\n    uses: Lanrith/lanrith/.github/workflows/consumer.yml@'
        prior = upstream + b'a' * 40 + b'\n    timeout-minutes: 10\n'
        next_version = upstream + b'b' * 40 + b'\n    timeout-minutes: 20\n'
        custom = prior.replace(b'a' * 40, b'c' * 40).replace(b'name: Build', b'name: My router')
        workflow.write_bytes(custom)
        (owner / 'config.yaml').write_bytes(b'# owner settings\n')
        template.apply(owner, {managed: (0o644, prior)}, {managed: (0o644, next_version)}, home)
        self.assertEqual(
            workflow.read_bytes(), custom.replace(b'timeout-minutes: 10', b'timeout-minutes: 20')
        )
        self.assertEqual((owner / 'config.yaml').read_bytes(), b'# owner settings\n')

    def test_first_template_conflict_can_be_reviewed_and_completed_on_one_branch(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        owner, upstream = root / 'owner', root / 'source'
        for directory in (owner, upstream):
            (directory / 'scripts').mkdir(parents=True)
        subprocess.run(['git', 'init', '-q', upstream], check=True)

        def source(*args):
            return subprocess.check_output(
                [
                    'git',
                    '-C',
                    upstream,
                    '-c',
                    'user.email=dev@example.test',
                    '-c',
                    'user.name=Template',
                    *args,
                ]
            )

        for tag, data in (('v1.0.0', 'first'), ('v1.1.0', 'second')):
            (upstream / 'scripts/setup.py').write_text(data + '\n')
            source('add', 'scripts/setup.py')
            source('commit', '-qm', tag)
            source('tag', tag)
        (owner / 'scripts/setup.py').write_text('owner custom setting\n')
        lock = owner / 'template.lock'
        lock.write_text('{"version":"v1.0.0"}')
        original = template.run

        def run(*args, cwd=None):
            if args[:2] == ('gh', 'api'):
                return json.dumps(
                    {'tag_name': 'v1.1.0', 'immutable': True, 'draft': False, 'prerelease': False}
                ).encode()
            if args[:2] == ('git', 'clone'):
                args = (*args[:-2], upstream, args[-1])
            return original(*args, cwd=cwd)

        with patch.object(template, 'run', side_effect=run):
            template.main(owner, record_conflicts=True)
            self.assertEqual(
                json.loads(lock.read_bytes()),
                {
                    'version': 'v1.0.0',
                    'pending': {'version': 'v1.1.0', 'files': ['scripts/setup.py']},
                },
            )
            self.assertEqual((owner / 'scripts/setup.py').read_text(), 'owner custom setting\n')
            (owner / 'scripts/setup.py').write_text('owner reviewed second version\n')
            template.main(owner, accept_resolutions=True)
            self.assertEqual(json.loads(lock.read_bytes()), {'version': 'v1.1.0'})
            self.assertEqual(
                (owner / 'scripts/setup.py').read_text(), 'owner reviewed second version\n'
            )
