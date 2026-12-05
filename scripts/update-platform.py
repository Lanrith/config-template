#!/usr/bin/env python3
"""Propose an authenticated qualified platform and matching workflow pin."""

import base64
import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import yaml

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = 'Lanrith/lanrith'
RELEASE_SECRETS = ('LANRITH_RELEASE_PASSPHRASE', 'LANRITH_SERVICE_CREDENTIALS')
ADDITIONAL_SECRETS = ('LANRITH_PCR_KEY', 'LANRITH_PCR_CERTIFICATE',
                      'LANRITH_RECOVERY_PASSPHRASE_HASH', *RELEASE_SECRETS)


def run(*argv):
    return subprocess.run(argv, check=True, capture_output=True, text=True).stdout


def fresh_assessment(report, selection, now=None):
    if report.get('schema') != 1 or report.get('inventory_sha256') != selection['files']['inventory.json']:
        raise ValueError('Security assessment describes another inventory.')
    assessed = datetime.datetime.fromisoformat(report['assessed_at'])
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if assessed.tzinfo is None or not datetime.timedelta(0) <= now-assessed <= datetime.timedelta(hours=24):
        raise ValueError('Platform security assessment is stale or future-dated.')


def check_workflow_support(selection, *, qualification=False):
    name = 'consumer-qualification.yml' if qualification else 'consumer.yml'
    response = json.loads(run('gh', 'api', 'repos/'+REPOSITORY+
        '/contents/.github/workflows/'+name+'?ref='+selection['signer_commit']))
    if response.get('encoding') != 'base64' or not 0 < response.get('size', 0) <= 65536:
        raise ValueError('Qualified consumer workflow is unavailable or oversized.')
    source = base64.b64decode(''.join(response['content'].split()), validate=True)
    if len(source) != response['size']:
        raise ValueError('Qualified consumer workflow response is incomplete.')
    workflow = yaml.safe_load(source)
    events = workflow.get('on', workflow.get(True, {}))
    if qualification:
        image = workflow.get('jobs', {}).get('image', {})
        if 'workflow_call' not in events or events['workflow_call'] not in (None, {}) or \
                image.get('if') != "github.repository == 'Lanrith/config-template-qualification'":
            raise ValueError('The selected platform lacks the isolated consumer qualification contract.')
        return
    profile = events.get('workflow_call', {}).get('inputs', {}).get('signing-profile')
    if profile != {'type': 'string', 'default': 'protected'}:
        raise ValueError('This template needs a qualified platform with private signing profiles. Keep the existing pin until one is published.')

    declared = events['workflow_call'].get('secrets', {})
    if not all(name in declared for name in ADDITIONAL_SECRETS):
        raise ValueError('The selected platform predates protected installer and update releases.')


def bind_release_secrets(text):
    """Add the owner secret bindings on the same proposal as the supported workflow pin."""
    job = next(job for job in yaml.safe_load(text)['jobs'].values()
               if job.get('uses', '').startswith(REPOSITORY+'/.github/workflows/consumer.yml@'))
    supplied = job.get('secrets', {})
    missing = [name for name in ADDITIONAL_SECRETS if name not in supplied]
    if not missing:
        return text
    anchor = '      LANRITH_BOOT_KEY: ${{ secrets.LANRITH_BOOT_KEY }}\n'
    if text.count(anchor) != 1:
        raise ValueError('Cannot locate the owner workflow secret mapping.')
    new = ''.join('      '+name+': ${{ secrets.'+name+' }}\n' for name in missing)
    return text.replace(anchor, anchor+new)


def main():
    pages = json.loads(run('gh', 'api', '--paginate', '--slurp', 'repos/'+REPOSITORY+'/releases?per_page=100'))
    if not isinstance(pages, list) or not all(isinstance(page, list) for page in pages):
        raise ValueError('Published release enumeration is malformed.')
    all_releases = [item for page in pages for item in page]
    candidates = all_releases
    candidates = [r for r in candidates if not r['draft'] and not r['prerelease'] and
                  re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', r['tag_name'])]
    if not candidates:
        raise ValueError('No production-qualified Lanrith release is available. Keep the existing accepted image.')
    chosen = max(candidates, key=lambda r: tuple(map(int, r['tag_name'][1:].split('.'))))
    if chosen.get('immutable') is not True:
        raise ValueError('The selected platform release is not immutable.')
    with tempfile.TemporaryDirectory(prefix='lanrith-platform-proposal.') as temporary:
        work = Path(temporary)
        run('gh', 'release', 'download', chosen['tag_name'], '--repo', REPOSITORY, '--dir', str(work),
            '--pattern', 'selection.json', '--pattern', 'selection.json.intoto.jsonl',
            '--pattern', 'security.json', '--pattern', 'security.json.intoto.jsonl')
        value = json.loads((work/'selection.json').read_text())
        if value.get('repository') != REPOSITORY or value.get('version') != chosen['tag_name']:
            raise ValueError('Published platform selection has an unexpected identity.')
        for field in ('source_commit', 'signer_commit', 'security_workflow_commit'):
            if not re.fullmatch(r'[0-9a-f]{40}', value.get(field, '')):
                raise ValueError('Published platform selection has an invalid commit.')
        for name in ('selection.json', 'security.json'):
            run('gh', 'attestation', 'verify', str(work/name), '--bundle', str(work/(name+'.intoto.jsonl')),
                '--repo', REPOSITORY, '--signer-workflow', REPOSITORY+'/.github/workflows/build-base.yml',
                '--signer-digest', value['signer_commit'], '--source-digest', value['source_commit'],
                '--cert-oidc-issuer', 'https://token.actions.githubusercontent.com', '--source-ref', 'refs/heads/main', '--deny-self-hosted-runners',
                '--predicate-type', 'https://slsa.dev/provenance/v1')
        security = json.loads((work/'security.json').read_text())
        if hashlib.sha256((work/'security.json').read_bytes()).hexdigest() != value['files']['security.json'] or \
                security.get('production_qualified') is not True or security.get('slsa_build_level') != 3 or \
                security.get('slsa_spec') != '1.2' or security.get('qualification', {}).get('result') != 'pass':
            raise ValueError('The selected release has incomplete production qualification.')
        # A workflow change is proposed for review, never executed by this updater.
        fresh = security
        assessments = [r for r in all_releases if not r['draft'] and
                       re.fullmatch(r'assessment-[0-9]{8}T[0-9]{6}Z-'+value['files']['inventory.json'][:12], r['tag_name'])]
        if assessments:
            latest = max(assessments, key=lambda r: r['tag_name'])
            if latest.get('immutable') is not True:
                raise ValueError('The retained assessment is not immutable.')
            run('gh','release','download',latest['tag_name'],'--repo',REPOSITORY,'--dir',str(work),
                '--pattern','security-assessment.json','--pattern','security-assessment.json.intoto.jsonl')
            assessment = json.loads((work/'security-assessment.json').read_text())
            head = assessment.get('source_commit', '')
            if not re.fullmatch(r'[0-9a-f]{40}', head):
                raise ValueError('Invalid proposed security workflow identity.')
            run('gh','attestation','verify',str(work/'security-assessment.json'),'--bundle',
                str(work/'security-assessment.json.intoto.jsonl'),'--repo',REPOSITORY,'--signer-workflow',
                REPOSITORY+'/.github/workflows/security-audit.yml','--signer-digest',head,'--source-digest',head,
                '--cert-oidc-issuer','https://token.actions.githubusercontent.com','--source-ref', 'refs/heads/main', '--deny-self-hosted-runners',
                '--predicate-type', 'https://slsa.dev/provenance/v1')
            if assessment.get('result') != 'pass' or assessment.get('failures') != [] or \
                    assessment.get('platform_version') != value['version'] or \
                    assessment.get('inventory_sha256') != value['files']['inventory.json'] or \
                    set(value['files'].values()) & set(assessment.get('revoked_sha256', [])):
                raise ValueError('Latest retained assessment rejects the selected platform.')
            value['security_workflow_commit'] = head
            fresh = assessment
        fresh_assessment(fresh, value)
        pins = [match for path in (ROOT/'.github/workflows').glob('*.yml')
                for match in re.findall(
                    r'Lanrith/lanrith/\.github/workflows/(consumer(?:-qualification)?\.yml)@([0-9a-f]{40})',
                    path.read_text())]
        if len(pins) != 1:
            raise ValueError('Expected exactly one pinned owner or canary build workflow.')
        check_workflow_support(value, qualification=pins[0][0] == 'consumer-qualification.yml')
        workflows = {}
        for path in (ROOT/'.github/workflows').glob('*.yml'):
            text = path.read_text()
            if REPOSITORY+'/.github/workflows/consumer.yml@' in text:
                text = bind_release_secrets(text)
            text = re.sub(r'(Lanrith/lanrith/\.github/workflows/consumer(?:-qualification)?\.yml@)[0-9a-f]{40}',
                          r'\g<1>'+value['signer_commit'], text)
            workflows[path] = text
        (ROOT/'platform.lock').write_text(json.dumps(value, sort_keys=True, indent=2)+'\n')
        for path, text in workflows.items():
            path.write_text(text)
    print('Qualified platform and workflow pins proposed. Review the diff before merging.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error) if isinstance(error, ValueError) else 'Platform proposal failed closed.')
