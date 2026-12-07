"""Setup reads only owned private files and imports the validated bytes."""

import importlib.util
import base64
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('setup', Path(__file__).parents[1]/'scripts/setup.py')
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)


class SetupInputTests(unittest.TestCase):
    def test_repository_profile_succeeds_without_environment_or_ruleset_access(self):
        def api(repository, suffix, value=None):
            self.assertEqual(repository, 'example/router')
            if suffix == '':
                return {'private': True, 'default_branch': 'main', 'permissions': {'admin': True}}
            if suffix == '/actions/secrets':
                return {'secrets': []}
            if suffix == '/actions/variables?per_page=100':
                return {'variables': []}
            self.fail('Free-compatible setup requested paid controls: '+suffix)
        with patch.object(setup, 'api', side_effect=api), patch.object(setup, 'gh') as gh, \
                patch('sys.argv', ['setup.py', 'example/router', '--signing-profile', 'repository']):
            setup.main()
        gh.assert_called_once_with('variable', 'set', 'LANRITH_SIGNING_PROFILE', '--repo',
                                   'example/router', '--body', 'repository')

    def test_a_different_selected_profile_cannot_silently_move_keys(self):
        def api(repository, suffix, value=None):
            if suffix == '':
                return {'private': True, 'default_branch': 'main', 'permissions': {'admin': True}}
            if suffix == '/actions/secrets':
                return {'secrets': []}
            return {'variables': [{'name': 'LANRITH_SIGNING_PROFILE', 'value': 'protected'}]}
        with patch.object(setup, 'api', side_effect=api), patch.object(setup, 'gh') as gh, \
                patch.object(setup, 'key_matches') as read_keys, \
                patch('sys.argv', ['setup.py', 'example/router', '--signing-profile', 'repository', '--import-keys']):
            with self.assertRaisesRegex(ValueError, 'different signing profile'):
                setup.main()
        gh.assert_not_called()
        read_keys.assert_not_called()

    def test_protected_mode_refuses_missing_capabilities_before_reading_keys(self):
        def api(repository, suffix, value=None):
            if suffix == '':
                return {'private': True, 'default_branch': 'main', 'permissions': {'admin': True}}
            raise subprocess.CalledProcessError(1, ['gh', 'api'])
        with patch.object(setup, 'api', side_effect=api), patch.object(setup, 'gh') as gh, \
                patch.object(setup, 'key_matches') as read_keys, \
                patch('sys.argv', ['setup.py', 'example/router', '--import-keys']):
            with self.assertRaises(subprocess.CalledProcessError):
                setup.main()
        gh.assert_not_called()
        read_keys.assert_not_called()

    @unittest.skipUnless(importlib.util.find_spec('nacl'), 'PyNaCl is used for signing file imports')
    def test_authority_files_keep_reviewed_bytes_in_the_selected_signing_scope(self):
        from nacl.public import PrivateKey, SealedBox

        github_key = PrivateKey.generate()
        with tempfile.TemporaryDirectory(prefix='lanrith-profile-test.', dir='/dev/shm') as temporary:
            root = Path(temporary)
            (root/'trust').mkdir()
            files = {}
            for name in ('boot', 'pcr', 'evidence'):
                subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=Lanrith Disposable Profile Test', '-keyout', str(root/(name+'.key')),
                    '-out', str(root/'trust'/(name+'.crt'))], check=True, capture_output=True)
                (root/(name+'.key')).chmod(0o600)
                pem = (root/'trust'/(name+'.crt')).read_bytes()
                self.assertTrue(pem.endswith(b'\n'))
                files['LANRITH_'+name.upper()+'_CERTIFICATE'] = pem
                files['LANRITH_'+name.upper()+'_KEY'] = (root/(name+'.key')).read_bytes()

            for profile in ('solo', 'repository'):
                with self.subTest(profile=profile):
                    imported = {}

                    def api(repository, suffix, value=None, method=None):
                        self.assertEqual(repository, 'example/router')
                        if suffix == '':
                            return {'default_branch': 'main'}
                        if suffix == '/actions/variables?per_page=100':
                            return {'variables': [{'name': 'LANRITH_SIGNING_PROFILE', 'value': profile}]}
                        if suffix == '/actions/secrets':
                            return {'secrets': []}
                        if suffix == '/rules/branches/main?per_page=100':
                            return [
                                {'type': 'pull_request', 'parameters': {'required_approving_review_count': 0,
                                     'dismiss_stale_reviews_on_push': True}},
                                {'type': 'required_status_checks', 'parameters': {
                                     'required_status_checks': [{'context': 'Configuration checks'}]}},
                            ]
                        if suffix.endswith('/deployment-branch-policies'):
                            return {'total_count': 1, 'branch_policies': [{'type': 'branch', 'name': 'main'}]}
                        if suffix in ['/environments/lanrith-'+s for s in ('signing', 'evidence', 'updates')]:
                            return {'deployment_branch_policy': {'custom_branch_policies': True}}
                        if suffix.endswith('/secrets/public-key'):
                            return {'key': base64.b64encode(bytes(github_key.public_key)), 'key_id': 'test-key'}
                        self.assertEqual((method, value['key_id']), ('PUT', 'test-key'))
                        imported[suffix] = SealedBox(github_key).decrypt(base64.b64decode(value['encrypted_value']))

                    arguments = ['setup.py', 'example/router', '--signing-profile', profile,
                                 '--import-keys', '--boot-key', str(root/'boot.key'),
                                 '--evidence-key', str(root/'evidence.key'), '--pcr-key', str(root/'pcr.key')]
                    with patch.object(setup, 'ROOT', root), patch.object(setup, 'api', side_effect=api), \
                            patch.object(setup, 'gh') as gh, patch('sys.argv', arguments):
                        setup.main()

                    expected = {}
                    for name, data in files.items():
                        scope = '/actions'
                        if profile == 'solo':
                            scope = '/environments/lanrith-' + ('evidence' if 'EVIDENCE' in name else 'signing')
                        expected[scope+'/secrets/'+name] = data
                    self.assertEqual(imported, expected)
                    gh.assert_not_called()

    @unittest.skipUnless(importlib.util.find_spec('nacl'), 'PyNaCl is used for service file imports')
    def test_service_file_upload_seals_the_exact_bytes_in_the_selected_environment(self):
        from nacl.public import PrivateKey, SealedBox

        key = PrivateKey.generate()
        raw = b"literal ${NAME} and 'quotes'\nsecond line\n"
        name = 'LANRITH_SERVICE_MONITOR'
        def api(repo, suffix, value=None, method=None):
            self.assertEqual(repo, 'example/router')
            if method is None:
                self.assertEqual(suffix, '/environments/lanrith-signing/secrets/public-key')
                return {'key':base64.b64encode(bytes(key.public_key)), 'key_id':'key'}
            self.assertEqual((method, suffix), ('PUT','/environments/lanrith-signing/secrets/'+name))
            self.assertEqual(value['key_id'], 'key')
            self.assertEqual(SealedBox(key).decrypt(base64.b64decode(value['encrypted_value'])),raw)
        with patch.object(setup,'api',side_effect=api) as calls:
            setup.store_secret_bytes('example/router','lanrith-signing',name,raw)
        self.assertEqual(calls.call_count,2)

    def test_private_material_rejects_shared_readable_linked_and_oversized_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root/'credential'
            source.write_bytes(b'synthetic protected test material')
            source.chmod(0o600)
            self.assertEqual(setup.private_material(source), source.read_bytes())
            source.chmod(0o644)
            with self.assertRaises(ValueError):
                setup.private_material(source)
            source.chmod(0o600)
            link = root/'link'
            link.symlink_to(source)
            with self.assertRaises(OSError):
                setup.private_material(link)
            hardlink = root/'shared'
            os.link(source, hardlink)
            with self.assertRaises(ValueError):
                setup.private_material(source)
            hardlink.unlink()
            source.write_bytes(b'x'*65537)
            with self.assertRaises(ValueError):
                setup.private_material(source)

    def test_real_disposable_key_must_match_the_reviewed_certificate(self):
        with tempfile.TemporaryDirectory(prefix='lanrith-setup-test.', dir='/dev/shm') as temporary:
            root = Path(temporary)
            for name in ('first', 'second'):
                subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=Lanrith Disposable Setup Test', '-keyout', str(root/(name+'.key')),
                    '-out', str(root/(name+'.crt'))], check=True, capture_output=True)
                (root/(name+'.key')).chmod(0o600)
            self.assertEqual(setup.key_matches(root/'first.key', root/'first.crt'), (root/'first.key').read_bytes())
            with self.assertRaises(ValueError):
                setup.key_matches(root/'first.key', root/'second.crt')
