"""Private, per-workspace web review snapshots and host-only output bindings.

The UI receives only the review root. Its sibling review-bindings directory is
never mounted; browser-controlled documents cannot select a host write target.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import tempfile
import stat
import subprocess
import sys
import urllib.parse
import webbrowser

ID = re.compile(r'^[a-f0-9]{64}$')
MAX_JSON = 25 * 1024 * 1024
TOOL_INPUTS = ('allow.json', 'not-yet.json', 'rules-review.json', 'planning.config.toml', 'implementation.config.toml')
OUTPUTS = {'network': ('draft.json', 'decisions.json'),
           'tools': ('draft.json', 'proposal.json', 'environment-policy.json', 'command-policy-draft.json')}


def private(path, directory=False):
    path = Path(path).absolute()
    info = path.lstat()
    if path.resolve() != path or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('Review paths must be private, owned, and free of symlinks')
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError('Review directory is invalid')
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError('Review file must be a singly linked regular file')
    return path


def read(path, maximum=MAX_JSON):
    path = private(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > maximum:
            raise ValueError('Review file is not a bounded private owned file')
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError('Review file exceeds the size limit')
    return data


def write(path, data):
    path = Path(path)
    private(path.parent, True)
    temporary = path.with_name('.' + path.name + '.' + secrets.token_hex(8))
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def copy_evidence(source, destination, descriptor):
    """Copy potentially large request evidence without loading it into memory."""
    private(source)
    private(destination.parent, True)
    temporary = destination.with_name('.evidence-' + secrets.token_hex(8))
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    total = 0
    digest = hashlib.sha256()
    try:
        with os.fdopen(fd, 'rb') as incoming:
            before = os.fstat(incoming.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or before.st_mode & 0o077 or before.st_nlink != 1 or before.st_size != descriptor['bytes']:
                raise ValueError('Request evidence is not a private unchanged regular file')
            out_fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(out_fd, 'wb') as outgoing:
                while True:
                    chunk = incoming.read(64 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > descriptor['bytes']:
                        raise ValueError('Request evidence grew during registration')
                    digest.update(chunk)
                    outgoing.write(chunk)
                outgoing.flush()
                os.fsync(outgoing.fileno())
            after = os.fstat(incoming.fileno())
            signature = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns, value.st_mode, value.st_nlink)
            if total != descriptor['bytes'] or 'sha256:' + digest.hexdigest() != descriptor.get('digest') or signature(before) != signature(after):
                raise ValueError('Request evidence changed since the audit')
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def json_write(path, value):
    write(path, (json.dumps(value, indent=2) + '\n').encode())


def roots(root=None):
    value = root or os.environ.get('NOSH_SETUP_SESSION_DIR')
    if not value:
        raise ValueError('Open nosh setup before registering a review')
    root = private(Path(value), True)
    bindings = root.parent / 'review-bindings'
    bindings.mkdir(mode=0o700, exist_ok=True)
    return root, private(bindings, True)


def tool_digest(directory):
    parts = []
    size = 0
    for name in TOOL_INPUTS:
        data = read(directory / name)
        size += len(data)
        if size > MAX_JSON:
            raise ValueError('Tool inputs exceed the size limit')
        parts.append(name + '\0' + hashlib.sha256(data).hexdigest() + '\n')
    return 'sha256:' + hashlib.sha256(''.join(parts).encode()).hexdigest()


def register(kind, source, root=None):
    if kind not in OUTPUTS:
        raise ValueError('Invalid review kind')
    root, bindings = roots(root)
    source = private(Path(source), True)
    if kind == 'network':
        metadata = json.loads(read(source / 'runtime/review-session.json'))
        graph_bytes = read(source / 'runtime/review.graph.json')
        graph = json.loads(graph_bytes)
        if metadata.get('kind') != 'NoshPolicyReviewSession' or metadata.get('schemaVersion') != 1 or graph.get('contentDigest') != metadata.get('graphContentDigest'):
            raise ValueError('Network session does not match its frozen graph')
        digest = metadata['graphContentDigest']
        source_output = private(source / 'decisions', True)
    else:
        digest = tool_digest(source)
        metadata = {'kind': 'NoshToolReviewSession', 'schemaVersion': 1,
                    'token': secrets.token_hex(32), 'snapshotDigest': digest,
                    'origin': os.environ['NOSH_SETUP_ORIGIN']}
        source_output = source / 'review'
        source_output.mkdir(mode=0o700, exist_ok=True)
        private(source_output, True)
        binding = source_output / 'snapshot.json'
        if binding.exists():
            if json.loads(read(binding)).get('snapshotDigest') != digest:
                raise ValueError('Audit changed since its saved review; create a fresh audit directory')
        else:
            json_write(binding, {'snapshotDigest': digest})
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', digest):
        raise ValueError('Invalid review digest')
    identifier = hashlib.sha256((kind + '\0' + str(source) + '\0' + digest).encode()).hexdigest()
    directory = root / identifier
    if directory.exists():
        resolve_review(identifier, root, sync=False)
        return summary(identifier, root)
    destination = directory
    directory = Path(tempfile.mkdtemp(prefix='.register-', dir=root))
    try:
        output = directory / 'output'
        output.mkdir(mode=0o700)
        inputs = directory / 'input'
        inputs.mkdir(mode=0o700)
        if kind == 'network':
            write(directory / 'graph.json', graph_bytes)
        else:
            for name in TOOL_INPUTS:
                write(inputs / name, read(source / name))
            descriptor = json.loads(read(source / 'allow.json')).get('request_evidence')
            if descriptor:
                if descriptor.get('file') != 'requests.sqlite3' or not isinstance(descriptor.get('bytes'), int) or not 0 < descriptor['bytes'] <= 2 * 1024**3:
                    raise ValueError('Invalid request evidence descriptor')
                copy_evidence(source / 'requests.sqlite3', inputs / 'requests.sqlite3', descriptor)
        for name in (*OUTPUTS[kind], 'applied.json'):
            if (source_output / name).exists():
                write(output / name, read(source_output / name, 8 * 1024**2))
        json_write(directory / 'session.json', metadata)
        json_write(directory / 'context.json', {'schemaVersion': 1, 'id': identifier, 'kind': kind,
                                              'digest': digest, 'name': source.name})
        # This mapping never crosses the UI mount boundary.
        json_write(bindings / (identifier + '.json'), {'kind': kind, 'source': str(source), 'digest': digest})
        os.rename(directory, destination)
        return summary(identifier, root)
    finally:
        if directory.exists():
            shutil.rmtree(directory)


def summary(identifier, root=None):
    root, _ = roots(root)
    if not ID.fullmatch(identifier):
        raise ValueError('Invalid review identifier')
    item = json.loads(read(private(root / identifier, True) / 'context.json'))
    if item.get('id') != identifier or item.get('kind') not in OUTPUTS:
        raise ValueError('Invalid review context')
    return {**item, 'url': ('/policy-review' if item['kind'] == 'network' else '/tool-review') + '?session=' + identifier}


def list_reviews(root=None):
    root, _ = roots(root)
    return [summary(entry.name, root) for entry in sorted(root.iterdir()) if ID.fullmatch(entry.name)]


def resolve_review(identifier, root=None, sync=True):
    root, bindings = roots(root)
    if not isinstance(identifier, str) or not ID.fullmatch(identifier):
        raise ValueError('Invalid review identifier')
    binding = json.loads(read(bindings / (identifier + '.json')))
    kind = binding.get('kind')
    if kind not in OUTPUTS:
        raise ValueError('Invalid host review binding')
    source = private(Path(binding['source']), True)
    if kind == 'network':
        session = json.loads(read(source / 'runtime/review-session.json'))
        graph = json.loads(read(source / 'runtime/review.graph.json'))
        digest = graph.get('contentDigest')
        if digest != session.get('graphContentDigest'):
            raise ValueError('Original network review changed')
        destination = source / 'decisions'
    else:
        digest = tool_digest(source)
        destination = source / 'review'
    if digest != binding['digest']:
        raise ValueError('Review snapshot changed; reopen review')
    if sync:
        private(destination, True)
        directory = private(root / identifier / 'output', True)
        for name in OUTPUTS[kind]:
            if (directory / name).exists():
                # The ordinary check/apply validators still establish authority.
                data = read(directory / name, 8 * 1024**2)
                document = json.loads(data)
                bound = document.get('graphContentDigest') if kind == 'network' else document.get('snapshotDigest')
                if bound is not None and bound != digest:
                    raise ValueError('Saved output belongs to a different snapshot')
                write(destination / name, data)
    return source


def sync_review(identifier, root=None):
    return resolve_review(identifier, root, sync=True)


def ensure_connection(workspace, repo):
    if os.environ.get('NOSH_SETUP_SESSION_DIR') and os.environ.get('NOSH_SETUP_ORIGIN'):
        return {'origin': os.environ['NOSH_SETUP_ORIGIN'], 'sessionDir': os.environ['NOSH_SETUP_SESSION_DIR'], 'url': os.environ['NOSH_SETUP_ORIGIN'] + '/'}
    result = subprocess.run([sys.executable, '-I', '-S', str(Path(repo) / 'scripts/nosh-setup-web.py'),
                             '--workdir', str(workspace), '--connection-json'], capture_output=True, text=True)
    if result.returncode:
        raise ValueError(result.stderr.strip() or 'The local setup service could not start; check its prerequisites')
    connection = json.loads(result.stdout)
    os.environ['NOSH_SETUP_SESSION_DIR'] = connection['sessionDir']
    os.environ['NOSH_SETUP_ORIGIN'] = connection['origin']
    return connection


def open_review(item, connection, open_browser=True):
    base = connection['url']
    parsed = urllib.parse.urlsplit(base)
    if parsed.fragment:
        values = dict(urllib.parse.parse_qsl(parsed.fragment))
        values.update(review=item['id'], type=item['kind'])
        url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, '/', '', urllib.parse.urlencode(values)))
    else:
        url = connection['origin'] + item['url']
    print('Review: ' + url)
    if open_browser and not os.environ.get('NOSH_SETUP_WEB_JOB'):
        try:
            if not webbrowser.open(url):
                print('Browser did not open; use the review URL above.')
        except webbrowser.Error:
            print('Browser did not open; use the review URL above.')
    return item


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('kind', choices=(*OUTPUTS, 'connection'))
    parser.add_argument('source', type=Path, nargs='?')
    parser.add_argument('--connection-file', type=Path)
    parser.add_argument('--workdir', type=Path, default=Path.cwd())
    parser.add_argument('--no-browser', action='store_true')
    args = parser.parse_args(argv)
    repo = Path(__file__).resolve().parents[3]
    if args.connection_file:
        connection = json.loads(read(args.connection_file, 8192))
        if not re.fullmatch(r'http://127\.0\.0\.1:[0-9]+', connection.get('origin', '')):
            raise ValueError('Invalid setup origin')
        os.environ['NOSH_SETUP_SESSION_DIR'] = str(private(connection['sessionDir'], True))
        os.environ['NOSH_SETUP_ORIGIN'] = connection['origin']
    else:
        connection = ensure_connection(args.workdir, repo)
    if args.kind == 'connection':
        print(json.dumps(connection))
        return
    if args.source is None:
        parser.error('review source is required')
    item = register(args.kind, args.source)
    open_review(item, connection, not args.no_browser)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        print('Setup review: ' + str(error), file=sys.stderr)
        sys.exit(1)
