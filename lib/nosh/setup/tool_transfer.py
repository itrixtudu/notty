"""Portable tool-review evidence and drafts, without workspace approvals."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tarfile

from nosh.setup import host


KIND = 'NoshToolReviewExport'
INPUT_FILES = ('allow.json', 'not-yet.json', 'rules-review.json',
               'planning.config.toml', 'implementation.config.toml')
DRAFT = 'review/draft.json'
COMMANDS = 'review/command-policy-draft.json'
ALLOWED = frozenset((*INPUT_FILES, DRAFT, COMMANDS, 'requests.sqlite3'))
MAX_INPUT_BYTES = 25 * 1024 * 1024
MAX_REVIEW_BYTES = 8 * 1024 * 1024
MAX_EVIDENCE_BYTES = 2 * 1024 ** 3
MAX_ARCHIVE_BYTES = MAX_EVIDENCE_BYTES + MAX_INPUT_BYTES + 2 * MAX_REVIEW_BYTES + 1024 * 1024


def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False) + '\n').encode()


def sha256(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def audit(directory):
    """Read the exact snapshot bytes and verify its reusable evidence."""
    directory = host.private_path(Path(directory).absolute(), True)
    policy = host.helper('nosh-tool-policy')
    files = {name: policy.read_file(directory / name, os.getuid(), True)
             for name in INPUT_FILES}
    if sum(map(len, files.values())) > MAX_INPUT_BYTES:
        raise ValueError('Tool audit exceeds the 25 MiB input limit')
    inputs = {name: json.loads(data) for name, data in files.items() if name.endswith('.json')}
    groups = set()
    try:
        for category in ('allow', 'not-yet'):
            report = inputs[category + '.json']
            if (report['schema_version'] not in (1, 2) or type(report['schema_version']) is not int
                    or report['category'] != category or type(report['complete']) is not bool
                    or not isinstance(report['entries'], list)):
                raise ValueError('Unsupported tool audit report')
            count = 0
            for group in report['entries']:
                identity = [category, group['tool'], group['form'], group['reason']]
                if (any(not isinstance(item, str) for item in identity)
                        or type(group['count']) is not int or group['count'] < 0
                        or not isinstance(group['examples'], list) or len(group['examples']) > 3
                        or any(not isinstance(item.get('source'), str)
                               or type(item.get('line')) is not int or item['line'] < 1
                               for item in group['examples'])):
                    raise ValueError('Invalid tool audit group')
                group_id = hashlib.sha256(json.dumps(identity, ensure_ascii=False,
                                                     separators=(',', ':')).encode()).hexdigest()
                if group_id in groups:
                    raise ValueError('Duplicate tool audit group')
                groups.add(group_id)
                count += group['count']
            if count != report['totals'][category + '_requests']:
                raise ValueError('Tool audit group counts disagree')
        allowed, pending = inputs['allow.json'], inputs['not-yet.json']
        totals = allowed['totals']
        keys = ('unique_requests', 'raw_requests', 'duplicate_requests', 'allow_requests', 'not-yet_requests')
        if (totals != pending['totals'] or any(type(totals[key]) is not int or totals[key] < 0 for key in keys)
                or totals['unique_requests'] != totals['allow_requests'] + totals['not-yet_requests']
                or totals['raw_requests'] != totals['unique_requests'] + totals['duplicate_requests']
                or allowed['complete'] != pending['complete']
                or allowed.get('history_scope') != pending.get('history_scope')):
            raise ValueError('Tool audit totals or history scopes disagree')
        scope = allowed.get('history_scope')
        if scope is not None and (
                not isinstance(scope, dict) or scope.get('kind') not in ('repo', 'directory', 'all')
                or scope.get('dates') != 'all' or not isinstance(scope.get('excluded_roots'), list)
                or any(not isinstance(root, str) or not root.startswith('/') for root in scope['excluded_roots'])
                or (scope['kind'] == 'all' and scope.get('root') is not None)
                or (scope['kind'] != 'all' and (not isinstance(scope.get('root'), str) or not scope['root'].startswith('/')))
                or any(type(scope.get(key)) is not int or scope[key] < 0
                       for key in ('excluded_requests', 'unattributed_requests'))):
            raise ValueError('Invalid tool audit history scope')
        rules = inputs['rules-review.json']
        if not isinstance(rules['entries'], list) or not isinstance(rules['errors'], dict):
            raise ValueError('Invalid tool rules report')
        for rule in rules['entries']:
            if (any(not isinstance(rule.get(key), str) for key in ('source', 'executable', 'reason'))
                    or type(rule.get('line')) is not int or rule['line'] < 1
                    or type(rule.get('prefix_tokens')) is not int or rule['prefix_tokens'] < 0
                    or rule.get('decision') not in ('allow', 'prompt', 'forbidden')
                    or type(rule.get('needs_review')) is not bool):
                raise ValueError('Invalid tool rule reference')
        evidence = policy.validate_request_evidence(directory, inputs, os.getuid())
    except (KeyError, TypeError, AttributeError, policy.sqlite3.Error) as error:
        raise ValueError('Invalid tool audit evidence') from error
    hashes = ''.join(name + '\0' + hashlib.sha256(files[name]).hexdigest() + '\n'
                     for name in INPUT_FILES)
    return files, sha256(hashes.encode()), groups, evidence


def draft(value, snapshot, groups):
    if value is None:
        decisions = {key: {'choice': 'unreviewed', 'note': ''} for key in sorted(groups)}
    else:
        if (not isinstance(value, dict) or value.get('kind') not in ('NoshToolReviewDraft', 'NoshToolReviewProposal')
                or value.get('enforcing') is not False or value.get('snapshotDigest') != snapshot
                or type(value.get('schemaVersion')) is not int):
            raise ValueError('Tool selections belong to a different audit snapshot')
        decisions = host.helper('nosh-tool-policy').normalize_tool_proposal(value)['decisions']
        if set(decisions) != groups:
            raise ValueError('Tool selections must cover every audit group exactly once')
    result = {'kind': 'NoshToolReviewDraft', 'schemaVersion': 2, 'enforcing': False,
              'snapshotDigest': snapshot, 'reviewer': '', 'acknowledged': False, 'decisions': decisions}
    if len(encoded(result)) > MAX_REVIEW_BYTES:
        raise ValueError('Tool selections exceed the review limit')
    return result


def command_draft(value, snapshot):
    if (not isinstance(value, dict) or value.get('kind') != 'NoshCommandPolicyDraft'
            or type(value.get('schemaVersion')) is not int or value['schemaVersion'] != 1
            or value.get('enforcing') is not False or value.get('snapshotDigest') != snapshot
            or not isinstance(value.get('rules'), list) or len(value['rules']) > 500):
        raise ValueError('Invalid command-policy draft or different audit snapshot')
    catalogue = json.loads((host.REPO / 'policy-review/modules/command-policy/catalogue.json').read_text())
    ids = set()
    for rule in value['rules']:
        if (not isinstance(rule, dict) or not isinstance(rule.get('id'), str)
                or not rule['id'] or len(rule['id']) > 100 or '\0' in rule['id'] or rule['id'] in ids
                or not isinstance(rule.get('command'), str) or rule['command'] not in catalogue
                or type(rule.get('anySwitches')) is not bool
                or rule.get('mode') not in ('read-only', 'implementation')
                or any(not isinstance(rule.get(key), list) for key in ('allowedSwitches', 'requiredSwitches'))
                or len(rule['allowedSwitches']) + len(rule['requiredSwitches']) > 100
                or any(not isinstance(switch, str) or len(switch) > 100 or not re.fullmatch(r'--?[^\s=\0]+', switch)
                       for switch in rule['allowedSwitches'] + rule['requiredSwitches'])
                or not isinstance(rule.get('optionValues'), dict) or len(rule['optionValues']) > 100):
            raise ValueError('Invalid command-policy rule')
        ids.add(rule['id'])
        for key, patterns in rule['optionValues'].items():
            if (not re.fullmatch(r'--?[^\s=*?\0]+', key) or not isinstance(patterns, list)
                    or not 1 <= len(patterns) <= 100
                    or any(not isinstance(pattern, str) or len(pattern) > 1024 or '\0' in pattern for pattern in patterns)):
                raise ValueError('Invalid command-policy option values')
        if rule['command'] == 'sed':
            aliases = {'--quiet': '-n', '--silent': '-n', '--expression': '-e', '--file': '-f',
                       '--in-place': '-i', '--regexp-extended': '-E', '-r': '-E', '--separate': '-s',
                       '--unbuffered': '-u', '--null-data': '-z', '--zero-terminated': '-z', '--line-length': '-l'}
            names = [aliases.get(key, key) for key in rule['optionValues']]
            if len(set(names)) != len(names):
                raise ValueError('Command-policy option values contain duplicate switch aliases')
    if len(encoded(value)) > MAX_REVIEW_BYTES:
        raise ValueError('Command-policy draft exceeds the review limit')
    return value


def export_report(directory, output):
    directory, output = Path(directory), Path(output)
    files, snapshot, groups, evidence = audit(directory)
    selected = None
    for name in (DRAFT, 'review/proposal.json'):
        if (directory / name).exists():
            selected = host.read_json(directory / name, maximum=MAX_REVIEW_BYTES)
            break
    files[DRAFT] = encoded(draft(selected, snapshot, groups))
    if (directory / COMMANDS).exists():
        files[COMMANDS] = encoded(command_draft(host.read_json(directory / COMMANDS,
                                                              maximum=MAX_REVIEW_BYTES), snapshot))
    members = {name: {'bytes': len(data), 'digest': sha256(data)} for name, data in files.items()}
    if evidence:
        members['requests.sqlite3'] = {'bytes': evidence['bytes'], 'digest': evidence['digest']}
    manifest = {'kind': KIND, 'schemaVersion': 1, 'authority': 'review-only',
                'snapshotDigest': snapshot, 'files': members}
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, 'wb') as stream, tarfile.open(fileobj=stream, mode='w') as archive:
            for name, data in [('manifest.json', encoded(manifest)), *files.items()]:
                info = tarfile.TarInfo(name)
                info.mode, info.size = 0o600, len(data)
                archive.addfile(info, io.BytesIO(data))
            if evidence:
                source = host.private_path(directory / 'requests.sqlite3')
                fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, 'rb') as database:
                    before = os.fstat(database.fileno())
                    if before.st_size != evidence['bytes']:
                        raise ValueError('Request evidence changed during export')
                    info = tarfile.TarInfo('requests.sqlite3')
                    info.mode, info.size = 0o600, evidence['bytes']
                    copied = HashReader(database)
                    archive.addfile(info, copied)
                    if copied.digest() != evidence['digest']:
                        raise ValueError('Request evidence changed during export')
        return output
    except BaseException:
        output.unlink(missing_ok=True)
        raise


class HashReader:
    def __init__(self, stream):
        self.stream = stream
        self.hash = hashlib.sha256()

    def read(self, size=-1):
        data = self.stream.read(size)
        self.hash.update(data)
        return data

    def digest(self):
        return 'sha256:' + self.hash.hexdigest()


def import_report(filename, destination):
    """Unpack only verified evidence and drafts into a new private report."""
    filename, destination = Path(filename), Path(destination)
    fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    created = False
    try:
        with os.fdopen(fd, 'rb') as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_ARCHIVE_BYTES:
                raise ValueError('Expected a bounded Tools Policy tar file')
            with tarfile.open(fileobj=source, mode='r|') as archive:
                first = archive.next()
                if (first is None or first.name != 'manifest.json' or not first.isreg()
                        or first.sparse is not None or not 0 <= first.size <= 65536):
                    raise ValueError('Tools Policy bundle must begin with its manifest')
                manifest = json.loads(archive.extractfile(first).read())
                if (not isinstance(manifest, dict)
                        or set(manifest) != {'kind', 'schemaVersion', 'authority', 'snapshotDigest', 'files'}
                        or manifest['kind'] != KIND or type(manifest['schemaVersion']) is not int
                        or manifest['schemaVersion'] != 1 or manifest['authority'] != 'review-only'
                        or not isinstance(manifest['files'], dict)):
                    raise ValueError('Expected a review-only Tools Policy bundle')
                members = manifest['files']
                if not set(INPUT_FILES + (DRAFT,)) <= set(members) <= ALLOWED:
                    raise ValueError('Tools Policy bundle contains missing or unsupported files')
                for name, detail in members.items():
                    maximum = MAX_EVIDENCE_BYTES if name == 'requests.sqlite3' else (
                        MAX_REVIEW_BYTES if name.startswith('review/') else MAX_INPUT_BYTES)
                    if (not isinstance(detail, dict) or set(detail) != {'bytes', 'digest'}
                            or type(detail['bytes']) is not int or not 0 <= detail['bytes'] <= maximum
                            or not isinstance(detail['digest'], str) or not re.fullmatch(r'sha256:[a-f0-9]{64}', detail['digest'])):
                        raise ValueError('Invalid Tools Policy member descriptor')
                if sum(members[name]['bytes'] for name in INPUT_FILES) > MAX_INPUT_BYTES:
                    raise ValueError('Tool audit exceeds the 25 MiB input limit')
                if destination.absolute().resolve() != destination.absolute():
                    raise ValueError('Report destination must not traverse symlinks')
                destination.mkdir(mode=0o700)
                created = True
                (destination / 'review').mkdir(mode=0o700)
                seen = set()
                while (member := archive.next()) is not None:
                    name = member.name
                    if (name not in members or name in seen or not member.isreg()
                            or member.sparse is not None or member.size != members[name]['bytes']):
                        raise ValueError('Unsupported, duplicate, or changed Tools Policy member')
                    seen.add(name)
                    extracted = HashReader(archive.extractfile(member))
                    target = os.open(destination / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(target, 'wb') as output:
                        shutil.copyfileobj(extracted, output, 1024 * 1024)
                    if extracted.digest() != members[name]['digest']:
                        raise ValueError('Tools Policy file digest does not match its manifest')
                if seen != set(members):
                    raise ValueError('Tools Policy bundle is incomplete')
        _, snapshot, groups, evidence = audit(destination)
        if snapshot != manifest['snapshotDigest'] or bool(evidence) != ('requests.sqlite3' in members):
            raise ValueError('Tools Policy bundle has inconsistent audit evidence')
        normalized = draft(host.read_json(destination / DRAFT, maximum=MAX_REVIEW_BYTES), snapshot, groups)
        # Import always resets acknowledgements, even for hand-written bundles.
        (destination / DRAFT).write_bytes(encoded(normalized))
        if (destination / COMMANDS).exists():
            command_draft(host.read_json(destination / COMMANDS, maximum=MAX_REVIEW_BYTES), snapshot)
        return destination
    except (tarfile.TarError, EOFError) as error:
        if created:
            shutil.rmtree(destination)
        raise ValueError('Invalid or truncated Tools Policy tar file') from error
    except BaseException:
        if created:
            shutil.rmtree(destination)
        raise
