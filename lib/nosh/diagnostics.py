"""Small host-side launch explanations; never changes admission or repairs state."""

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unicodedata

REPORT_LIMIT = 64 * 1024


def safe(value):
    """Bound and escape terminal data, with defence-in-depth credential redaction."""
    text = str(value)
    text = re.sub(r'(?i)(bearer\s+)\S+', r'\1<redacted>', text)
    text = re.sub(r'''(?ix)(?<![\w])(["']?(?:[a-z0-9_]*(?:token|password|secret|verifier)|authorization|api[_-]?key|spawn[_-]?otp)["']?\s*[:=]\s*)
                     ("[^"\n]*"|'[^'\n]*'|[^\s,;]+)''', r'\1<redacted>', text)
    text = re.sub(r'\bsk-[A-Za-z0-9_-]{12,}\b', '<redacted>', text)
    text = re.sub(r'(https?://)[^/\s:@]+:[^/\s@]+@', r'\1<redacted>@', text)
    return ''.join(c if not unicodedata.category(c).startswith('C') else
                   f'\\u{ord(c):04x}' for c in text[:8192])


class LaunchDiagnostic(ValueError):
    def __init__(self, summary, *, found=(), why='', next_steps=(), expected='', stage=None):
        self.summary = str(summary)
        self.found = list(found)
        self.why = str(why)
        self.next_steps = list(next_steps)
        self.expected = str(expected)
        self.stage = stage
        super().__init__(self.summary)

    def to_dict(self):
        return dict(summary=safe(self.summary), found=[safe(item) for item in self.found], why=safe(self.why),
                    next_steps=[safe(item) for item in self.next_steps], expected=safe(self.expected),
                    stage=safe(self.stage) if self.stage is not None else None)

    @classmethod
    def from_dict(cls, value):
        if not isinstance(value, dict) or not isinstance(value.get('summary'), str):
            raise ValueError('invalid launch diagnostic')
        for key in ('found', 'next_steps'):
            if not isinstance(value.get(key, []), list) or any(
                    not isinstance(item, str) for item in value.get(key, [])):
                raise ValueError('invalid launch diagnostic facts')
        for key in ('why', 'expected', 'stage'):
            if value.get(key) is not None and not isinstance(value[key], str):
                raise ValueError('invalid launch diagnostic text')
        return cls(**{key: value[key] for key in
                     ('summary', 'found', 'why', 'next_steps', 'expected', 'stage') if key in value})

    def __str__(self):
        return render(self)


def describe(error, *, operation='launch', next_steps=()):
    if isinstance(error, LaunchDiagnostic):
        if not error.next_steps and next_steps:
            fields = error.to_dict()
            fields['next_steps'] = list(next_steps)
            return LaunchDiagnostic.from_dict(fields)
        return error
    if isinstance(error, subprocess.TimeoutExpired):
        facts = [f'The operation exceeded its {error.timeout}s command timeout.']
    elif isinstance(error, subprocess.CalledProcessError):
        facts = [f'A subprocess exited with status {error.returncode}.']
    elif isinstance(error, OSError):
        facts = [f'{error.strerror or type(error).__name__}; path={error.filename!r}; errno={error.errno}']
    else:
        facts = [str(error)]
    return LaunchDiagnostic(operation, found=facts,
        why='The selected operation could not complete. A more specific cause has not been established.',
        next_steps=next_steps or ['nosh status --no-prompt'],
        expected='Use the inspection result to identify the failed prerequisite before retrying; no repair was performed.')


def render(error, *, operation='launch', next_steps=()):
    diagnostic = describe(error, operation=operation, next_steps=next_steps)
    lines = ['Stopped: ' + safe(diagnostic.summary)]
    if diagnostic.stage:
        lines.append('  Stage: ' + safe(diagnostic.stage))
    lines.extend('  Found: ' + safe(fact) for fact in diagnostic.found)
    lines.append('  Why: ' + safe(diagnostic.why or 'The requested launch prerequisite was not met.'))
    lines.extend('  Next: ' + safe(step) for step in diagnostic.next_steps or ['nosh status --no-prompt'])
    lines.append('  Expected: ' + safe(diagnostic.expected or 'Resolve the reported prerequisite, then retry the selected operation.'))
    return '\n'.join(lines)


def emit(error, *, operation='launch', next_steps=()):
    text = render(error, operation=operation, next_steps=next_steps) + '\n'
    print(text, file=sys.stderr, end='', flush=True)
    report = os.environ.get('NOSH_DIAGNOSTIC_FILE')
    if not report:
        return
    descriptor = None
    try:
        descriptor = os.open(report, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            return
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        remaining = max(0, REPORT_LIMIT - os.fstat(descriptor).st_size)
        payload = text.encode('utf-8')[:remaining].decode('utf-8', errors='ignore').encode('utf-8')
        os.write(descriptor, payload)
    except OSError:
        # Report retention must never replace the original launch error.
        pass
    finally:
        if descriptor is not None:
            os.close(descriptor)


def report_marker():
    """Return the size of a valid action report, without reading its contents."""
    path = os.environ.get('NOSH_DIAGNOSTIC_FILE')
    if not path:
        return None
    descriptor = None
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(descriptor)
        if (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1):
            return info.st_size
    except OSError:
        pass
    finally:
        if descriptor is not None:
            os.close(descriptor)
    return None


@contextmanager
def report_context():
    """Retain final host errors while leaving the interactive terminal untouched."""
    previous = os.environ.get('NOSH_DIAGNOSTIC_FILE')
    with tempfile.TemporaryDirectory(prefix='nosh-diagnostic-') as directory:
        path = Path(directory) / 'report'
        path.touch(mode=0o600)
        os.environ['NOSH_DIAGNOSTIC_FILE'] = str(path)
        try:
            yield path
        finally:
            if previous is None:
                os.environ.pop('NOSH_DIAGNOSTIC_FILE', None)
            else:
                os.environ['NOSH_DIAGNOSTIC_FILE'] = previous
