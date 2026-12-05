#!/usr/bin/env python3
"""Select owner signing controls and import independently managed keys."""

import argparse
import base64
import sys
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def gh(*arguments, data=None):
    result = subprocess.run(['gh', *arguments], input=data, check=True, capture_output=True)
    return result.stdout


def api(repository, suffix, value=None, method=None):
    args = ['api', 'repos/'+repository+suffix]
    if value is not None:
        args += ['--method', method or ('PUT' if suffix.startswith('/environments/') else 'POST'), '--input', '-']
    body = gh(*args, data=json.dumps(value).encode() if value is not None else None)
    return json.loads(body) if body.strip() else None


def private_material(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid() and
                not info.st_mode & 0o077 and 0 < info.st_size <= 65536,
                'Private material must be an owned mode-0600 regular file.')
        data = stream.read(65537)
        after = os.fstat(stream.fileno())
        require(len(data) == info.st_size and info.st_size == after.st_size and
                info.st_mtime_ns == after.st_mtime_ns, 'Private material changed while reading.')
        return data


def key_matches(key, certificate):
    data = private_material(key)
    private = subprocess.run(['openssl', 'pkey', '-pubout'], input=data,
                             check=True, capture_output=True, timeout=15).stdout
    public = subprocess.run(['openssl', 'x509', '-in', str(certificate), '-pubkey', '-noout'],
                            check=True, capture_output=True).stdout
    require(private == public, 'Private key does not match the reviewed public certificate.')
    return data


def credential_scope(repository, profile, environment):
    return ['--repo', repository]+(['--env', environment] if profile != 'repository' else [])


def store_service_bytes(repository, environment, name, data):
    """Seal the exact bytes for GitHub, including trailing newlines in native formats."""
    try:
        from nacl.public import PublicKey, SealedBox
    except ImportError:
        raise ValueError('Install PyNaCl (python3-nacl) to import service credentials.') from None
    scope = '/environments/'+environment if environment else '/actions'
    key = api(repository, scope+'/secrets/public-key')
    box = SealedBox(PublicKey(base64.b64decode(key['key'],validate=True)))
    encrypted = base64.b64encode(box.encrypt(data)).decode('ascii')
    api(repository, scope+'/secrets/'+name, {'key_id':key['key_id'],'encrypted_value':encrypted}, method='PUT')


def validate_for_import(root):
    # The updater authenticates the selection before its compiler may execute.
    lock = root/'platform.lock'
    sha = subprocess.check_output([sys.executable,'-I',root/'scripts/update-platform.py','--verify-lock',lock],text=True).strip()
    require(re.fullmatch('[0-9a-f]{40}',sha), 'Invalid verified compiler commit.')
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run(['git','init','-q',folder],check=True)
        subprocess.run(['git','-C',folder,'fetch','--quiet','--depth=1','https://github.com/Lanrith/lanrith.git',sha],check=True)
        subprocess.run(['git','-C',folder,'checkout','--quiet','--detach',sha],check=True)
        return json.loads(subprocess.check_output([sys.executable,'-m','lanrith','validate-owner','--owner',root],cwd=folder))['credentials']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repository')
    parser.add_argument('--signing-profile', choices=('protected', 'solo', 'repository'), default='protected')
    parser.add_argument('--release-passphrase-file', type=Path)
    parser.add_argument('--service-credentials-file', type=Path)
    parser.add_argument('--configure-protections', action='store_true')
    parser.add_argument('--import-keys', action='store_true')
    parser.add_argument('--boot-key', type=Path)
    parser.add_argument('--evidence-key', type=Path)
    parser.add_argument('--import-update-credentials', action='store_true')
    parser.add_argument('--update-app-id')
    parser.add_argument('--update-app-key', type=Path)
    parser.add_argument('--update-token', type=Path)
    parser.add_argument('--guided', action='store_true')
    parser.add_argument('--service-directory', type=Path, help='Files named by active credential references')
    parser.add_argument('--service-reference', action='append', help='Import only this active logical reference')
    parser.add_argument('--pcr-key', type=Path)
    parser.add_argument('--serial-hash-file', type=Path)
    parser.add_argument('--recovery-hash-file', type=Path)
    args = parser.parse_args()
    require(re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', args.repository), 'Invalid repository.')
    require(not args.service_reference or args.service_directory, '--service-reference requires --service-directory.')
    if args.guided:
        from guided import configure
        configure(ROOT, args)
    repository = api(args.repository, '')
    require(repository['default_branch'] == 'main', 'Use main as the default branch.')
    variables = api(args.repository, '/actions/variables?per_page=100')
    selected = [item['value'] for item in variables['variables'] if item['name'] == 'LANRITH_SIGNING_PROFILE']
    require(not selected or selected == [args.signing_profile],
            'The repository already selects a different signing profile. Review its credentials before changing modes.')
    require(not args.configure_protections or args.signing_profile != 'repository',
            'Use --configure-protections with the protected or solo signing profile.')
    if args.configure_protections:
        require(repository.get('permissions', {}).get('admin'), 'Repository administration is required for setup.')
        rules = api(args.repository, '/rulesets?per_page=100')
        if not any(r['name'] == 'lanrith-reviewed-main' for r in rules):
            api(args.repository, '/rulesets', {'name': 'lanrith-reviewed-main', 'target': 'branch', 'enforcement': 'active',
                'conditions': {'ref_name': {'include': ['refs/heads/main'], 'exclude': []}},
                'rules': [{'type': 'deletion'}, {'type': 'non_fast_forward'},
                    {'type': 'pull_request', 'parameters': {'required_approving_review_count': int(args.signing_profile=='protected'),
                        'dismiss_stale_reviews_on_push': True, 'require_code_owner_review': False,
                        'require_last_push_approval': args.signing_profile=='protected', 'required_review_thread_resolution': True}},
                    {'type': 'required_status_checks', 'parameters': {'strict_required_status_checks_policy': True,
                        'required_status_checks': [{'context': 'Configuration checks'}]}}]})
        for name in ('lanrith-signing', 'lanrith-evidence', 'lanrith-updates'):
            path = '/environments/'+name
            solo = args.signing_profile == 'solo'
            existing = api(args.repository, '/environments?per_page=100')['environments']
            if not any(env['name']==name for env in existing):
                api(args.repository, path, {'deployment_branch_policy': {'protected_branches': not solo, 'custom_branch_policies': solo}})
            if solo:
                policies = api(args.repository,path+'/deployment-branch-policies')
                if policies['total_count']==0:
                    api(args.repository,path+'/deployment-branch-policies',{'type':'branch','name':'main'},method='POST')
    if args.signing_profile != 'repository':
        rules = api(args.repository, '/rules/branches/main?per_page=100')
        require(any(r['type']=='pull_request' and r['parameters']['required_approving_review_count']>=int(args.signing_profile=='protected')
                    and r['parameters']['dismiss_stale_reviews_on_push'] for r in rules)
                and any(r['type']=='required_status_checks' and any(c['context']=='Configuration checks'
                    for c in r['parameters']['required_status_checks']) for r in rules), 'Main requires a PR and Configuration checks.')
        for name in ('lanrith-signing','lanrith-evidence','lanrith-updates'):
            path='/environments/'+name
            policy=api(args.repository,path).get('deployment_branch_policy') or {}
            if args.signing_profile=='solo':
                branches=api(args.repository,path+'/deployment-branch-policies')
                require(policy.get('custom_branch_policies') and branches['total_count']==1
                        and [(b['type'],b['name']) for b in branches['branch_policies']]==[('branch','main')],
                        'Solo environments must select only main.')
            else:
                require(policy.get('protected_branches') and not policy.get('custom_branch_policies'),
                        'Signing environments must restrict deployments to protected branches.')
    else:
        api(args.repository, '/actions/secrets')
    if not selected:
        require(repository.get('permissions', {}).get('admin'), 'Repository administration is required to select signing controls.')
        gh('variable', 'set', 'LANRITH_SIGNING_PROFILE', '--repo', args.repository, '--body', args.signing_profile)
    def store(name, data, environment):
        gh('secret', 'set', name, *credential_scope(args.repository, args.signing_profile, environment), data=data)

    labels = validate_for_import(ROOT) if args.guided or args.service_directory else {}
    if labels:
        print('Active credential references:')
        for reference, variable in sorted(labels.items()):
            print('  '+reference+' -> '+(variable or 'private file'))
    if args.release_passphrase_file:
        password = private_material(args.release_passphrase_file).removesuffix(b'\n')
        require(16 <= len(password) <= 1024 and all(32 <= byte <= 126 for byte in password),
                'Use 16 to 1024 printable ASCII characters for the release passphrase.')
        store('LANRITH_RELEASE_PASSPHRASE', password, 'lanrith-signing')
        if args.signing_profile != 'repository':
            store('LANRITH_RELEASE_PASSPHRASE', password, 'lanrith-evidence')
    require(not (args.service_directory and args.service_credentials_file), 'Select one credential import mode.')
    if args.service_directory:
        names = args.service_reference or sorted(labels)
        require(set(names) <= labels.keys(), 'Select a credential reference used by an active service.')
        imports = []
        for reference in names:
            variable = labels[reference]
            require(isinstance(variable,str) and re.fullmatch(r'LANRITH_SERVICE_[A-Z0-9_]+',variable)
                    and variable!='LANRITH_SERVICE_CREDENTIALS','Expected named service sources.')
            source = args.service_directory/reference
            require(source.resolve().is_relative_to(args.service_directory.resolve()), 'Invalid credential file.')
            data = private_material(source)
            require(len(data)<=48*1024 and b'\0' not in data, 'Invalid Actions credential length or encoding.')
            data.decode('utf-8')
            imports.append((variable,data))
        for variable,data in imports:
            store_service_bytes(args.repository, 'lanrith-signing' if args.signing_profile != 'repository' else None,
                                variable,data)
    for name, path in (('LANRITH_SERIAL_PASSPHRASE_HASH',args.serial_hash_file),
                       ('LANRITH_RECOVERY_PASSPHRASE_HASH',args.recovery_hash_file)):
        if path:
            store(name,private_material(path).strip(),'lanrith-signing')
    if args.pcr_key:
        cert=ROOT/'trust/pcr.crt'
        store('LANRITH_PCR_KEY',key_matches(args.pcr_key,cert),'lanrith-signing')
        store('LANRITH_PCR_CERTIFICATE',cert.read_bytes(),'lanrith-signing')
    if args.service_credentials_file:
        bundle = private_material(args.service_credentials_file)
        require(len(bundle) <= 48 * 1024 and isinstance(json.loads(bundle), dict),
                'Supply a JSON credential bundle within the GitHub secret size limit.')
        store('LANRITH_SERVICE_CREDENTIALS', bundle, 'lanrith-signing')
    if args.import_keys:
        require(args.boot_key is not None and args.evidence_key is not None, 'Provide both existing key paths.')
        boot_key = key_matches(args.boot_key, ROOT/'trust/boot.crt')
        evidence_key = key_matches(args.evidence_key, ROOT/'trust/evidence.crt')
        certificates = [subprocess.run(['openssl', 'x509', '-in', str(ROOT/'trust'/name), '-pubkey', '-noout'],
                                      check=True, capture_output=True, timeout=15).stdout
                        for name in ('boot.crt', 'evidence.crt')]
        require(certificates[0] != certificates[1],
                'Boot and evidence authorities must be separate.')
        for environment, values in (
            ('lanrith-signing', {'LANRITH_BOOT_KEY': boot_key, 'LANRITH_BOOT_CERTIFICATE': (ROOT/'trust/boot.crt').read_bytes()}),
            ('lanrith-evidence', {'LANRITH_EVIDENCE_KEY': evidence_key, 'LANRITH_EVIDENCE_CERTIFICATE': (ROOT/'trust/evidence.crt').read_bytes()})):
            for name, data in values.items():
                gh('secret', 'set', name, *credential_scope(args.repository, args.signing_profile, environment), data=data)
    if args.import_update_credentials:
        app = args.update_app_id is not None or args.update_app_key is not None
        require(app != (args.update_token is not None), 'Choose exactly one GitHub App or repository-scoped update token.')
        prefix = '/environments/lanrith-updates' if args.signing_profile != 'repository' else '/actions'
        scope = credential_scope(args.repository, args.signing_profile, 'lanrith-updates')
        configured = api(args.repository, prefix+'/secrets')
        names = {item['name'] for item in configured['secrets']}
        if app:
            require(args.update_app_id is not None and re.fullmatch(r'[1-9][0-9]*', args.update_app_id) and
                    args.update_app_key is not None and 'LANRITH_UPDATE_TOKEN' not in names,
                    'Supply both App inputs; remove any previous alternative update token first.')
            data = private_material(args.update_app_key)
            subprocess.run(['openssl', 'rsa', '-check', '-noout'], input=data,
                           check=True, capture_output=True, timeout=15)
            gh('variable', 'set', 'LANRITH_UPDATE_APP_ID', *scope, '--body', args.update_app_id)
            gh('secret', 'set', 'LANRITH_UPDATE_APP_PRIVATE_KEY', *scope, data=data)
        else:
            variables = api(args.repository, prefix+'/variables')
            require('LANRITH_UPDATE_APP_PRIVATE_KEY' not in names and
                    not any(item['name']=='LANRITH_UPDATE_APP_ID' for item in variables['variables']),
                    'Remove previous alternative App credentials before selecting an update token.')
            data = private_material(args.update_token).strip()
            require(data and all(33 <= byte <= 126 for byte in data), 'Update token has an invalid encoding.')
            gh('secret', 'set', 'LANRITH_UPDATE_TOKEN', *scope, data=data)
    print('Signing profile '+args.signing_profile+' and selected credential imports verified.')
    if args.guided:
        print('Review config.yaml, platform.lock, template.lock, the generated workflow and public certificates on your bootstrap PR. A main-branch merge starts the build.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error) if isinstance(error, ValueError) else
                         'Setup failed. Check repository permissions and private-environment support; use local signing if unavailable.')
