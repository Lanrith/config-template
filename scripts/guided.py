"""Interactive bootstrap for one owner repository."""

from pathlib import Path
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import uuid

import yaml


def prompt(label, default=None):
    answer = input(label + (f' [{default}]' if default else '') + ': ').strip()
    if not answer and default is None:
        raise ValueError('A value is required for ' + label + '.')
    return answer or default


def starter(root):
    config = root / 'config.yaml'
    value = yaml.safe_load(config.read_bytes())
    if value.get('hostname') != 'example-router':
        print('Using your existing config.yaml.')
        return value
    source = input('Path to existing owner YAML, or Enter for a basic WAN/LAN: ').strip()
    if source:
        raw = Path(source).expanduser().read_bytes()
        value = yaml.safe_load(raw)
        if not value.get('hardware', {}).get('machine_id'):
            raise ValueError(
                'Set a permanent hardware.machine_id in the imported config. For a fresh router use python3 -c "import uuid; print(uuid.uuid4().hex)".'
            )
        config.write_bytes(raw)
        return value
    value['hostname'] = prompt('Router hostname')
    value['hardware']['machine_id'] = uuid.uuid4().hex
    for name in ('wan', 'lan'):
        mac = prompt(name.upper() + ' MAC address').lower()
        if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac):
            raise ValueError('Invalid ' + name + ' MAC address.')
        value['hardware']['interfaces'][name]['match'] = {'mac': mac}
    address = ipaddress.IPv4Interface(prompt('LAN gateway/prefix', '192.168.10.1/24'))
    start = ipaddress.IPv4Address(
        prompt('First DHCP address', str(address.network.network_address + 100))
    )
    end = ipaddress.IPv4Address(
        prompt('Last DHCP address', str(address.network.network_address + 200))
    )
    if (
        start not in address.network
        or end not in address.network
        or start > end
        or start <= address.ip <= end
    ):
        raise ValueError('DHCP pool must fit the LAN and exclude its gateway.')
    lan = value['networks']['home']
    lan['addresses'][0] = str(address)
    lan['dhcp4']['pool'] = [str(start), str(end)]
    key = Path(prompt('Administrator SSH public key file')).expanduser().read_text().strip()
    if not key.startswith(('ssh-', 'sk-', 'ecdsa-')) or '\n' in key:
        raise ValueError('Select an OpenSSH public key.')
    value['administration']['authorized_keys'] = [key]
    config.write_text(yaml.safe_dump(value, sort_keys=False))
    return value


def authorities(root, args, tpm):
    directory = (
        Path(prompt('Private key backup directory outside the repository')).expanduser().resolve()
    )
    if directory == root or root in directory.parents:
        raise ValueError('Choose backup storage outside the repository.')
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.stat().st_mode & 0o077:
        raise ValueError('The key backup directory must have mode 0700.')
    trust = root / 'trust'
    trust.mkdir(exist_ok=True)
    for role in ('boot', 'evidence', *(('pcr',) if tpm else ())):
        public = trust / (role + '.crt')
        key = directory / (role + '.key')
        if public.exists() and not key.exists():
            key = Path(prompt('Existing ' + role + ' key matching ' + str(public))).expanduser()
        elif not key.exists():
            private = input('Existing ' + role + ' key path, or Enter to generate: ').strip()
            if private:
                key = Path(private).expanduser()
            else:
                cert = directory / (role + '.crt')
                if cert.exists():
                    raise ValueError('Existing certificate without its private key: ' + str(cert))
                subprocess.run(
                    [
                        'openssl',
                        'req',
                        '-x509',
                        '-newkey',
                        'rsa:2048',
                        '-nodes',
                        '-days',
                        '3650',
                        '-subj',
                        '/CN=Lanrith ' + role,
                        '-keyout',
                        key,
                        '-out',
                        cert,
                    ],
                    check=True,
                )
        if not public.exists():
            backed_up = directory / (role + '.crt')
            cert = (
                backed_up
                if backed_up.exists()
                else Path(prompt('Existing ' + role + ' public certificate')).expanduser()
            )
            shutil.copyfile(cert, public)
        setattr(args, role + '_key', key)
    args.import_keys = True


def configure(root, args, validate_owner):
    os.umask(0o077)
    value = starter(root)
    subprocess.run(
        [sys.executable, root / 'scripts/update-platform.py', '--owner', root], check=True
    )
    tpm = value['hardware'].get('boot', {}).get('tpm', 'required') == 'required'
    authorities(root, args, tpm)
    references = validate_owner(root)
    if references:
        print('Active service credentials:')
        for reference, variable in sorted(references.items()):
            print('  ' + reference + ' -> ' + (variable or 'private file'))
    args.configure_protections = args.signing_profile != 'repository'
    args.release_passphrase_file = Path(prompt('Private release passphrase file')).expanduser()
    if references and all(variable is None for variable in references.values()):
        args.service_credentials_file = Path(
            prompt('Private JSON service credential bundle')
        ).expanduser()
    elif references:
        args.service_directory = Path(
            prompt('Private directory containing one file per active credential reference')
        ).expanduser()
    if value.get('administration', {}).get('serial', {}).get('enabled'):
        args.serial_hash_file = Path(prompt('Private serial passphrase hash file')).expanduser()
    if tpm:
        args.recovery_hash_file = Path(prompt('Private recovery-menu hash file')).expanduser()
    print(
        'Install your update App on this repository with Contents, Workflows, and Pull requests write access.'
    )
    args.update_app_id = prompt('Update App ID')
    args.update_app_key = Path(prompt('Update App private key file')).expanduser()
    args.import_update_credentials = True
    return references
